"""Hybrid registration: browser only fetches the reCAPTCHA ticket, HTTP does the rest.

Flow (Dec 2026):
  1. HTTP GET /authentication/signup -> 302 to Auth0 Universal Login
     /u/signup/identifier?state=... (server-rendered form + cookies).
  2. Browser (headless first, headed on retry) opens that exact URL with the
     HTTP session cookies, solves reCAPTCHA and returns the ticket
     (g-recaptcha-response / captcha form values).
  3. HTTP POST the signup form, then the password form.
  4. Wait for the verification email, fetch the link over HTTP.
  5. HTTP GET /authentication/login -> Auth0 identifier form; browser returns
     the captcha ticket again; HTTP POST identifier, password, MFA enrollment
     (TOTP code + recovery code) and lands on app.circleci.com with cookies.

Everything except the captcha ticket is plain HTTP (requests).
"""

from __future__ import annotations

import json
import re
import time
from html.parser import HTMLParser
from typing import Callable

import requests
from playwright.sync_api import sync_playwright

from .browser import _create_api_token, _ensure_organization, _totp, BrowserError
from .captcha import CaptchaError, solve_recaptcha

AUTH_HOST = "https://auth.circleci.com"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/131.0.0.0 Safari/537.36")


class HybridError(Exception):
    pass


class _FormParser(HTMLParser):
    """Collect all forms (fields/checkbox/action) and pick the primary one.

    Auth0 pages can contain helper forms (e.g. "Scan QR code instead" toggle)
    before the real form; the primary form is marked data-form-primary="true".
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {
                "attrs": a,
                "action": a.get("action") or None,
                "method": (a.get("method") or "post").lower(),
                "fields": {},
                "checkboxes": {},
            }
            self.forms.append(self._cur)
            return
        if self._cur is None:
            return
        name = a.get("name")
        if not name:
            return
        cur = self._cur
        if tag == "input":
            t = (a.get("type") or "text").lower()
            if t == "checkbox":
                cur["checkboxes"][name] = a.get("value", "on")
                return
            if t == "submit":
                return
            cur["fields"][name] = a.get("value", "")
        elif tag == "textarea":
            cur["fields"][name] = ""
        elif tag == "button":
            if (a.get("type") or "submit").lower() == "submit":
                cur["fields"].setdefault(name, a.get("value", ""))

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None

    def primary(self) -> dict | None:
        if not self.forms:
            return None
        for f in self.forms:
            if f["attrs"].get("data-form-primary") == "true":
                return f
        # Fallback: the form with the most fields, else the first.
        return max(self.forms, key=lambda f: len(f["fields"]))


def _parse_form(html: str, current_url: str) -> tuple[str, dict[str, str]]:
    p = _FormParser()
    try:
        p.feed(html or "")
    except Exception:
        pass
    f = p.primary()
    if not f:
        return current_url.split("#")[0], {}
    action = f["action"] or ""
    if action.startswith("/"):
        m = re.match(r"https?://[^/]+", current_url)
        action = (m.group(0) if m else AUTH_HOST) + action
    elif not action.startswith("http"):
        action = current_url.split("#")[0]
    return action, f["fields"]


def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Origin": AUTH_HOST,
        "Upgrade-Insecure-Requests": "1",
    })
    return s


def _cookies_for_browser(s: requests.Session, url: str) -> list[dict]:
    out = []
    for c in s.cookies:
        domain = c.domain or ""
        target = url if not domain else ("https://" + domain.lstrip(".") + (c.path or "/"))
        out.append({"name": c.name, "value": c.value, "url": target})
    return out


def _browser_ticket(url: str, cookies: list[dict], log: Callable[[str], None],
                    headless: bool, timeout_s: int) -> tuple[dict[str, str], str]:
    """Open `url` in Chromium with the HTTP cookies, solve reCAPTCHA.

    Returns (form_fields_as_seen_by_page, captcha_token).
    """
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=headless,
            args=["--disable-blink-features=AutomationControlled"],
        )
        # dsf=3 gives sharper tiles in headless. In headed mode (e.g. xvfb)
        # Chromium screenshots of the challenge iframe come out blank at dsf>1.
        ctx = browser.new_context(locale="en-US", viewport={"width": 1280, "height": 900},
                                  device_scale_factor=3 if headless else 1)
        ctx.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>undefined});")
        try:
            if cookies:
                try:
                    ctx.add_cookies(cookies)
                except Exception as exc:
                    log(f"[*] hybrid: cookie inject issue: {exc}")
            page = ctx.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=60000)
            page.wait_for_timeout(2500)
            # reCAPTCHA may load lazily; wait a bit for the anchor iframe.
            for _ in range(10):
                if page.query_selector("iframe[title='reCAPTCHA'], iframe[src*='recaptcha'][src*='anchor']"):
                    break
                page.wait_for_timeout(1000)
            token = solve_recaptcha(page, log=log, timeout_s=timeout_s)
            page.wait_for_timeout(800)
            info = page.evaluate(
                "() => { const f = document.querySelector('form'); const o = {};"
                " if (f) for (const e of f.querySelectorAll('input,textarea,select')) {"
                "   if (e.name) o[e.name] = e.value || ''; }"
                " return {fields: o, token: o['g-recaptcha-response'] || o['captcha'] || ''}; }"
            )
            fields = info.get("fields") or {}
            tok = info.get("token") or token
            # The hidden "captcha" input may still be empty; make sure it is set.
            if tok and not fields.get("captcha"):
                fields["captcha"] = tok
            if tok and not fields.get("g-recaptcha-response"):
                fields["g-recaptcha-response"] = tok
            return fields, tok
        finally:
            try:
                browser.close()
            except Exception:
                pass


def _http_get(s: requests.Session, url: str) -> requests.Response:
    r = s.get(url, timeout=90, allow_redirects=True)
    return r


def _http_form(s: requests.Session, url: str, fields: dict[str, str],
               referer: str = "", allow_redirects: bool = True) -> requests.Response:
    headers = {"Referer": referer or url}
    r = s.post(url, data=fields, headers=headers, timeout=150,
               allow_redirects=allow_redirects)
    return r


def _body_text(html: str) -> str:
    text = re.sub(r"<script[\s\S]*?</script>", " ", html or "", flags=re.I)
    text = re.sub(r"<style[\s\S]*?</style>", " ", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"&nbsp;", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _cookie_dict(s: requests.Session, host_contains: str = "") -> dict[str, str]:
    out = {}
    for c in s.cookies:
        if host_contains and host_contains not in (c.domain or ""):
            continue
        out[c.name] = c.value
    return out


def http_signup(s: requests.Session, email: str, password: str,
                log: Callable[[str], None], headless: bool, timeout_s: int) -> None:
    """Sign up via HTTP; browser only fetches the reCAPTCHA ticket."""
    log("[*] hybrid: GET signup page over HTTP")
    r = _http_get(s, "https://app.circleci.com/authentication/signup")
    page_url = r.url
    html = r.text
    if "/u/signup/identifier" not in page_url:
        raise HybridError(f"signup page not on Auth0 identifier (url={page_url[:120]})")
    log("[*] hybrid: solving signup captcha in browser")
    fields, token = _browser_ticket(page_url, _cookies_for_browser(s, page_url),
                                    log, headless, timeout_s)
    if not token:
        raise HybridError("signup captcha ticket is empty")
    fields["email"] = email
    fields.setdefault("action", "default")
    action = page_url
    log("[*] hybrid: POST signup form over HTTP")
    r = _http_form(s, action, fields, referer=page_url)
    if "/u/signup/password" not in r.url and "password" not in r.text.lower()[:5000]:
        log(f"[!] hybrid: signup post landed at {r.url[:120]}: {_body_text(r.text)[:160]}")
        raise HybridError(f"signup form rejected (url={r.url[:120]})")
    # Password page
    action, fields = _parse_form(r.text, r.url)
    fields["password"] = password
    fields.setdefault("action", "default")
    log("[*] hybrid: POST password over HTTP")
    r = _http_form(s, action, fields, referer=r.url)
    log(f"[*] hybrid: after password -> {r.url[:120]}")
    text = _body_text(r.text)
    if "email-not-verified" in r.url or "verify your email" in text.lower() or "email-not-verified" in r.text.lower():
        return
    if "error" in text.lower()[:400] or r.status_code >= 400:
        raise HybridError(f"password step failed: {text[:200]}")


def http_verify_email(s: requests.Session, link: str, log: Callable[[str], None]) -> None:
    """Fetch the verification link over HTTP, retrying until it succeeds."""
    deadline = time.time() + 240
    attempt = 0
    last = ""
    while time.time() < deadline:
        attempt += 1
        try:
            r = _http_get(s, link)
        except requests.RequestException as exc:
            last = str(exc)
            log(f"[*] hybrid: verify network error: {exc}")
            time.sleep(5)
            continue
        text = _body_text(r.text)
        low = text.lower()
        log(f"[*] hybrid: verify attempt {attempt} ({r.url[:70]}): {text[:90]}")
        if "verified" in low and "bad request" not in low:
            return
        if "continue" in low and "verify" in low and "email" in low:
            _action, fields = _parse_form(r.text, r.url)
            fields.setdefault("action", "default")
            r2 = _http_form(s, _parse_form(r.text, r.url)[0], fields, referer=r.url)
            text2 = _body_text(r2.text).lower()
            log(f"[*] hybrid: verify after Continue: {text2[:90]}")
            if "verified" in text2 and "bad request" not in text2:
                return
        last = text[:120]
        time.sleep(5)
    raise HybridError(f"email verification via HTTP failed: {last}")


def http_login(s: requests.Session, email: str, password: str,
               log: Callable[[str], None], headless: bool, timeout_s: int,
               totp_secret: str = "") -> dict:
    """Log in over HTTP; browser only fetches the reCAPTCHA ticket.

    Returns dict with totp_secret, recovery_code, final_url, cookies.
    """
    out = {"totp_secret": totp_secret, "recovery_code": "", "final_url": "", "cookies": {}}
    r = _http_get(s, "https://app.circleci.com/authentication/login")
    page_url = r.url
    html = r.text
    if (
        "/u/login/identifier" not in page_url
        and "mfa-otp-enrollment" not in page_url
        and "mfa-recovery-code" not in page_url
        and not (page_url.startswith("https://app.circleci.com") and "/authentication/" not in page_url)
    ):
        raise HybridError(f"login page not on Auth0 identifier (url={page_url[:120]})")
    if "/u/login/identifier" in page_url:
        log("[*] hybrid: solving login captcha in browser")
        fields, token = _browser_ticket(page_url, _cookies_for_browser(s, page_url),
                                        log, headless, timeout_s)
        if not token:
            raise HybridError("login captcha ticket is empty")
        fields["username"] = email
        fields.setdefault("action", "default")
        log("[*] hybrid: POST login identifier over HTTP")
        r = _http_form(s, page_url, fields, referer=page_url)
        if "password" not in r.text.lower():
            log(f"[!] hybrid: identifier landed at {r.url[:120]}: {_body_text(r.text)[:160]}")
            raise HybridError(f"login identifier rejected (url={r.url[:120]})")
        action, fields = _parse_form(r.text, r.url)
        fields["password"] = password
        fields.setdefault("action", "default")
        log("[*] hybrid: POST login password over HTTP")
        r = _http_form(s, action, fields, referer=r.url)
        log(f"[*] hybrid: after password -> {r.url[:120]}")
        html = r.text
    else:
        # The HTTP session is already authenticated (signup + email verify
        # in the same session), so Auth0 goes straight to MFA enrollment.
        log(f"[*] hybrid: session already logged in -> {r.url[:120]}")
        html = r.text

    if "mfa-otp-enrollment" in r.url or "mfa-recovery-code" in r.url:
        # TOTP enrollment: secret is in the otpauth URL inside the page.
        m = re.search(r"secret=([A-Z2-7]{16,})=?&", html)
        if not m:
            m = re.search(r"secret=([A-Z2-7]{16,})=?['\"&]", html)
        if not m:
            m = re.search(r"\b([A-Z2-7]{32})\b", _body_text(html))
        if not m:
            raise HybridError("MFA enrollment page had no TOTP secret")
        secret = m.group(1)
        log(f"[*] hybrid: TOTP secret captured ({len(secret)} chars)")
        out["totp_secret"] = secret
        action, fields = _parse_form(html, r.url)
        fields["code"] = _totp(secret)
        fields.setdefault("action", "default")
        log("[*] hybrid: POST TOTP code over HTTP")
        r = _http_form(s, action, fields, referer=r.url)
        html = r.text
        log(f"[*] hybrid: after TOTP -> {r.url[:110]}")
        if "mfa-recovery-code-enrollment" not in r.url:
            try:
                open("/tmp/hybrid_mfa_debug.html", "w", encoding="utf-8").write(html or "")
            except Exception:
                pass
            log(f"[!] hybrid: TOTP POST status={r.status_code} action={action[:90]} "
                f"fields={sorted(fields)} text={_body_text(html)[:240]}")
            raise HybridError(f"MFA enrollment did not reach recovery page (url={r.url[:100]})")

    if "mfa-recovery-code-enrollment" in r.url:
        text = _body_text(html)
        rc = re.search(r"\b[A-Z0-9]{20,32}\b", text)
        if rc:
            out["recovery_code"] = rc.group(0)
            log(f"[*] hybrid: recovery code captured ({len(rc.group(0))} chars)")
        action, fields = _parse_form(html, r.url)
        # Tick the "I have recorded my recovery code" checkbox if present.
        for name, val in _FormParser_checked(html).items():
            fields[name] = val
        fields.setdefault("action", "default")
        log("[*] hybrid: POST recovery code page over HTTP")
        r = _http_form(s, action, fields, referer=r.url)
        html = r.text
        log(f"[*] hybrid: after recovery -> {r.url[:110]}")
        if "mfa-otp-challenge" not in r.url and not r.url.startswith("https://app.circleci.com"):
            try:
                open("/tmp/hybrid_recovery_debug.html", "w", encoding="utf-8").write(html or "")
            except Exception:
                pass
            log(f"[!] hybrid: recovery POST status={r.status_code} fields={sorted(fields)} "
                f"text={_body_text(html)[:240]}")

    if "mfa-otp-challenge" in r.url:
        if not out["totp_secret"]:
            raise HybridError("login requires MFA but no TOTP secret is known")
        action, fields = _parse_form(html, r.url)
        fields["code"] = _totp(out["totp_secret"])
        fields.setdefault("action", "default")
        log("[*] hybrid: POST MFA challenge code over HTTP")
        r = _http_form(s, action, fields, referer=r.url)

    # Follow auth0 callback/redirects until we reach app.circleci.com.
    for _ in range(6):
        if r.url.startswith("https://app.circleci.com") and "/authentication/" not in r.url:
            break
        if "password" in r.url.lower() or "error" in _body_text(r.text).lower()[:200]:
            break
        href = None
        mm = re.search(r"https?://app\.circleci\.com[^\"'\s<>]+", r.text or "")
        if mm:
            href = mm.group(0)
        if not href:
            # look for a meta refresh or JS location
            mm = re.search(r"(?:location(?:\.href)?\s*=\s*|content=[\"']\d+;\s*url=)[\"']?(https?://[^\"'\s>]+)", r.text or "", re.I)
            if mm:
                href = mm.group(1)
        if not href:
            break
        r = _http_get(s, href)

    out["final_url"] = r.url
    log(f"[*] hybrid: final url -> {r.url[:120]}")
    out["cookies"] = _cookie_dict(s, "circleci.com")
    if "email-not-verified" in r.url:
        raise HybridError("login landed on email-not-verified")
    return out


def _FormParser_checked(html: str) -> dict[str, str]:
    """Return checked checkbox fields of the primary form."""
    p = _FormParser()
    try:
        p.feed(html or "")
    except Exception:
        pass
    f = p.primary()
    out = {}
    if f:
        for name, val in f["checkboxes"].items():
            out[name] = val
    return out


def create_api_token_from_cookies(cookies: dict[str, str], log: Callable[[str], None],
                                  headless: bool = True, email: str = "") -> dict:
    """Create a 1-year Admin API token and ensure an organization exists using the logged-in browser session.

    The tokens & org pages are JS apps; we inject the session cookies into Chromium
    and reuse the existing UI actions (only this step stays in the browser).
    """
    recorded: list[dict] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless,
                                    args=["--disable-blink-features=AutomationControlled"])
        ctx = browser.new_context(locale="en-US", viewport={"width": 1280, "height": 900})
        try:
            for name, value in (cookies or {}).items():
                for domain in ("https://app.circleci.com", "https://circleci.com"):
                    try:
                        ctx.add_cookies([{"name": name, "value": value, "url": domain}])
                    except Exception:
                        pass
            page = ctx.new_page()

            def _on_req(req):
                if req.method == "GET":
                    return
                u = req.url
                if "circleci" not in u:
                    return
                recorded.append({
                    "method": req.method, "url": u,
                    "headers": {k: v for k, v in req.headers.items()
                                if k.lower() in ("content-type", "authorization", "origin", "referer", "x-csrf-token")},
                    "post_data": (req.post_data or "")[:4000],
                })

            page.on("request", _on_req)
            out = _create_api_token(page, log)
            try:
                log("[*] hybrid: ensuring CircleCI organization exists")
                org = _ensure_organization(page, log, email=email, api_token=out.get("api_token", ""))
                out.update(org)
            except Exception as exc:
                log(f"[!] hybrid: organization creation failed: {exc}")
                out["org_error"] = str(exc)
            try:
                with open("/tmp/hybrid_token_api.json", "w") as f:
                    json.dump(recorded, f, indent=1)
            except Exception:
                pass
            return out
        finally:
            try:
                browser.close()
            except Exception:
                pass


def register(email: str, password: str, mailbox, log: Callable[[str], None] = print,
             headless: bool = True, captcha_timeout_s: int = 240) -> dict:
    """Hybrid register: browser ticket + HTTP flow. Raises HybridError on failure."""
    s = _session()
    log(f"=== [hybrid] registering {email} (headless={headless}) ===")
    http_signup(s, email, password, log, headless, captcha_timeout_s)
    log("[*] hybrid: signup done; waiting for verification email")
    link = mailbox.wait_for_verification_link(timeout=240)
    http_verify_email(s, link, log)
    log("[*] hybrid: email verified; logging in over HTTP")
    login_res = http_login(s, email, password, log, headless, captcha_timeout_s)
    result = {
        "email": email,
        "password": password,
        "totp_secret": login_res.get("totp_secret", ""),
        "recovery_code": login_res.get("recovery_code", ""),
        "final_url": login_res.get("final_url", ""),
        "cookies": login_res.get("cookies", {}),
    }
    # API token + organization creation: kept in the browser for now.
    try:
        log("[*] hybrid: creating personal API token (1 year expiry) and organization")
        tok = create_api_token_from_cookies(login_res.get("cookies", {}), log, headless=headless, email=email)
        result.update(tok)
    except Exception as exc:
        log(f"[!] hybrid: API token/org creation failed: {exc}")
        result["api_token_error"] = str(exc)
    return result
