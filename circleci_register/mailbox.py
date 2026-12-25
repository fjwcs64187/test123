"""Mailbox helpers: mail.cx (free) temp mail + verification-link extraction."""

from __future__ import annotations

import re
import time
from typing import Callable, Optional

import requests

from .mail_errors import MailboxTimeoutError
from .log import log as default_log

# Reuse mail.cx client by importing from github-regkit if available; otherwise
# provide a minimal inline implementation.
try:
    import sys, os
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "github-regkit-mibp"))
    from github_register.mailcx import MailCxClient as _MailCxClient
except Exception:
    _MailCxClient = None

if _MailCxClient is None:
    # Inline minimal mail.cx client
    import random, string
    from urllib.parse import quote

    class _MailCxClient:  # type: ignore
        API_BASE = "https://mail.cx/v1"
        _DEFAULT_DOMAINS = ["uqu.me", "ddker.com", "9k3r.com"]

        def __init__(self, domain: str = ""):
            self.domain = domain
            self.session = requests.Session()
            self._domains = []
            self._last_email = ""

        def _get_domains(self):
            if self._domains:
                return self._domains
            try:
                resp = self.session.get(f"{self.API_BASE}/config", timeout=10)
                data = resp.json()
                self._domains = [d["domain"] for d in data.get("system_domains", []) if isinstance(d, dict)]
            except Exception:
                self._domains = list(self._DEFAULT_DOMAINS)
            return self._domains or self._DEFAULT_DOMAINS

        def create_mailbox(self):
            local = "".join(random.choices(string.ascii_lowercase + string.digits, k=random.randint(6, 12)))
            domain = self.domain or random.choice(self._get_domains())
            email = f"{local}@{domain}"
            self._last_email = email
            return email, email

        def get_messages(self, address):
            encoded = quote(address, safe="")
            try:
                resp = self.session.get(f"{self.API_BASE}/inbox/{encoded}", timeout=30)
                if resp.status_code == 204:
                    return []
                data = resp.json()
                if isinstance(data, list):
                    msgs = data
                elif isinstance(data, dict):
                    msgs = data.get("emails") or data.get("items") or []
                else:
                    msgs = []
            except Exception:
                return []
            # The inbox list only has preview text; fetch the full body by id.
            out = []
            for m in msgs:
                if isinstance(m, dict) and m.get("id") and not (m.get("text_body") or m.get("html_body")):
                    try:
                        detail = self.session.get(f"{self.API_BASE}/email/{m['id']}", timeout=20)
                        if detail.status_code < 400:
                            m = {**m, **detail.json()}
                    except Exception:
                        pass
                out.append(m)
            return out

        @property
        def last_order_id(self):
            return self._last_email


MailCxClient = _MailCxClient


def extract_verification_link(text: str) -> str:
    """Extract a CircleCI/Auth0 email-verification URL from message body."""
    if not text:
        return ""
    # Common verification link patterns (CircleCI/Customer.io tracking link first)
    patterns = [
        r"https?://email\.circleci\.com/c/[^\s\"'<>)]+",
        r"https?://[^\s\"'<>]+email-verification[^\s\"'<>]*",
        r"https?://auth\.circleci\.com[^\s\"'<>]*",
        r"https?://[^\s\"'<>]+verify[^\s\"'<>]*",
        r"https?://[^\s\"'<>]+token=[^\s\"'<>]+",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            return m.group(0).rstrip(").,")
    # fallback: any https link
    m = re.search(r"https?://[^\s\"'<>]+", text)
    return m.group(0).rstrip(").,") if m else ""


class Mailbox:
    """Thin wrapper around a temp mail provider exposing get_verification_link."""

    def __init__(self, provider: str = "mailcx", domain: str = "", log=default_log):
        self.provider = provider
        self.log = log
        self.client = MailCxClient(domain) if provider == "mailcx" else None
        self.email = ""
        self.order_id = ""

    def create(self) -> str:
        if self.client is None:
            raise RuntimeError("unsupported mail provider")
        self.email, self.order_id = self.client.create_mailbox()
        self.log(f"[*] created mailbox: {self.email}")
        return self.email

    def wait_for_verification_link(self, timeout: int = 240) -> str:
        started = time.time()
        while time.time() - started < timeout:
            msgs = self.client.get_messages(self.email)
            for m in msgs:
                body = ""
                # Full bodies first; preview_text is a truncated fallback only.
                for f in ("text_body", "html_body", "body", "text", "html", "content"):
                    v = m.get(f, "")
                    if v:
                        body += "\n" + str(v)
                if not body.strip():
                    body = str(m.get("preview_text", ""))
                # also subject
                body = (m.get("subject", "") + "\n" + body)
                link = extract_verification_link(body)
                if link:
                    self.log(f"[*] verification link found")
                    return link
            time.sleep(5)
        raise MailboxTimeoutError("no verification email received")