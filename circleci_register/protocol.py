"""Protocol (Auth0) registration for CircleCI.

Attempts to create an account via Auth0's database-connection signup endpoint,
then verifies the email by fetching the verification link, then logs in via the
Resource-Owner-Password (or password-realm) grant to obtain an access token.

This is best-effort: Auth0 may require a CAPTCHA / bot verification, in which
case ProtocolRegistrationError is raised so the caller can fall back to the
browser (web proxy) path.
"""

from __future__ import annotations

import re
import time
from typing import Optional

import requests

AUTH0_URL = "https://auth.circleci.com"
CLIENT_ID = "Qh5oDv3qI84jqqnrL1IxmqBC2H3TBdz4"
CONNECTION = "Username-Password-Authentication"

DEFAULT_SCOPES = "openid profile email offline_access"


class ProtocolError(Exception):
    pass


class ProtocolBlocked(ProtocolError):
    """Auth0 rejected the request (captcha / bot protection / rate limit)."""


class ProtocolRegistrationError(ProtocolError):
    pass


def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "application/json",
    })
    return s


def signup(s: requests.Session, email: str, password: str, captcha: str = "") -> dict:
    """Create the Auth0 user. Returns the parsed response dict."""
    url = f"{AUTH0_URL}/dbconnections/signup"
    payload = {
        "client_id": CLIENT_ID,
        "email": email,
        "password": password,
        "connection": CONNECTION,
    }
    if captcha:
        payload["captcha"] = captcha
    try:
        resp = s.post(url, json=payload, timeout=30)
    except requests.RequestException as exc:
        raise ProtocolError(f"network error during signup: {exc}")
    try:
        data = resp.json()
    except Exception:
        data = {"raw": resp.text}
    if resp.status_code >= 400:
        code = data.get("code") or data.get("name") or ""
        desc = data.get("description") or data.get("error_description") or resp.text
        if "verification" in str(code).lower() or "captcha" in str(code).lower() or "suspicious" in str(desc).lower():
            raise ProtocolBlocked(f"Auth0 requires verification: {code} {desc}")
        raise ProtocolRegistrationError(f"signup failed ({resp.status_code}): {code} {desc}")
    return data


def verify_email(s: requests.Session, link: str) -> bool:
    """Fetch the verification link to confirm the email."""
    if not link:
        return False
    try:
        resp = s.get(link, timeout=30, allow_redirects=True)
        return resp.status_code < 400
    except requests.RequestException:
        return False


def login(s: requests.Session, email: str, password: str) -> dict:
    """Log in via password grant and return token response."""
    url = f"{AUTH0_URL}/oauth/token"
    # Try password-realm first (Auth0 specific), then plain password grant
    for grant in ("http://auth0.com/oauth/grant-type/password-realm", "password"):
        payload = {
            "grant_type": grant,
            "username": email,
            "password": password,
            "client_id": CLIENT_ID,
            "scope": DEFAULT_SCOPES,
        }
        if grant.startswith("http"):
            payload["realm"] = CONNECTION
        try:
            resp = s.post(url, data=payload, timeout=30)
        except requests.RequestException as exc:
            raise ProtocolError(f"network error during login: {exc}")
        if resp.status_code < 400:
            try:
                return resp.json()
            except Exception:
                return {"raw": resp.text}
        # if invalid_grant / requires verification, try next
    raise ProtocolRegistrationError(f"login failed: {resp.status_code} {resp.text[:300]}")


def register(email: str, password: str, mailbox, log=None) -> dict:
    """Full protocol registration flow. Returns dict with tokens/account info.

    Raises ProtocolBlocked / ProtocolRegistrationError on failure.
    """
    if log is None:
        log = print
    s = _session()
    log(f"[*] protocol: signing up {email}")
    signup(s, email, password)
    log("[*] protocol: signup accepted; waiting for verification email")
    link = mailbox.wait_for_verification_link(timeout=240)
    log(f"[*] protocol: verifying email via {link[:80]}...")
    if not verify_email(s, link):
        raise ProtocolRegistrationError("email verification link fetch failed")
    log("[*] protocol: email verified; logging in")
    tokens = login(s, email, password)
    log("[*] protocol: login successful")
    return {
        "email": email,
        "password": password,
        "tokens": tokens,
        "access_token": tokens.get("access_token"),
        "id_token": tokens.get("id_token"),
        "refresh_token": tokens.get("refresh_token"),
    }