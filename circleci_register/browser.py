"""Browser (web proxy) fallback registration for CircleCI.

Uses Playwright to drive the Auth0/Next.js signup and login pages. The
reCAPTCHA v2 widget is solved locally with the vision model flow (see
captcha.py), replaying the captcha flow of claude-register-py: real mouse
clicks + local vision model, no paid captcha service.

Observed flow (Dec 2026):
  signup email + captcha -> auth0 /u/signup/password -> password ->
  circleci.com/email-not-verified -> verification email link ->
  auth0 /u/email-verification ("Email Verified")
  login email + captcha -> auth0 /u/login/password -> password ->
  auth0 /u/mfa-otp-enrollment (TOTP secret in page) -> code ->
  auth0 /u/mfa-recovery-code-enrollment -> checkbox + Continue ->
  app.circleci.com
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from datetime import date, timedelta
from typing import Optional

import requests
from playwright.sync_api import sync_playwright

from .captcha import CaptchaError, solve_recaptcha

SIGNUP_URL = "https://app.circleci.com/authentication/signup"
LOGIN_URL = "https://app.circleci.com/authentication/login"


class BrowserError(Exception):
    pass


def _totp(secret: str) -> str:
    """Generate a 6-digit TOTP code (SHA1, 30s) from a base32 secret."""
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[19] & 15
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"


def _primary_submit(page) -> bool:
    """Click the Auth0 primary action button (not secondary toggles)."""
    for sel in (
        "button[data-action-button-primary='true']:visible",
        "button:has-text('Continue'):visible",
        "button[type='submit']:visible",
    ):
        try:
            loc = page.locator(sel)
            if loc.count():
                loc.first.click()
                return True
        except Exception:
            continue
    return False


def _fill(page, selector: str, value: str) -> None:
    loc = page.locator(selector).first
    loc.wait_for(state="visible", timeout=20000)
    loc.fill(value)


def _wait_until(page, pred, timeout: float = 20.0, interval: float = 0.5) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if pred():
                return True
        except Exception:
            pass
        page.wait_for_timeout(int(interval * 1000))
    return False


def _solve_if_present(page, log, timeout_s: int) -> str:
    """Solve reCAPTCHA when the widget exists on the current page."""
    if not page.query_selector("iframe[title='reCAPTCHA'], iframe[src*='recaptcha'][src*='anchor']"):
        return ""
    log("[*] browser: solving reCAPTCHA...")
    return solve_recaptcha(page, log=log, timeout_s=timeout_s)


def _mfa_enroll(page, log) -> tuple[str, str]:
    """Complete TOTP enrollment and recovery-code enrollment.

    Returns (totp_secret, recovery_code).
    """
    html = page.content()
    m = re.search(r"secret=([A-Z2-7]{16,})=?&", html)
    if not m:
        # The secret is also shown behind "Trouble Scanning?"; toggle if needed.
        try:
            page.get_by_text("Trouble Scanning", exact=False).first.click()
            page.wait_for_timeout(1000)
        except Exception:
            pass
        m = re.search(r"secret=([A-Z2-7]{16,})=?&", page.content())
        if not m:
            m = re.search(r"\b([A-Z2-7]{32})\b", page.locator("body").inner_text())
    if not m:
        raise BrowserError("MFA enrollment page did not expose a TOTP secret")
    secret = m.group(1)
    log(f"[*] browser: TOTP secret captured ({len(secret)} chars)")
    code = _totp(secret)
    _fill(page, "input[name='code'], input#code", code)
    page.wait_for_timeout(300)
    _primary_submit(page)
    # Recovery code page
    if not _wait_until(page, lambda: "mfa-recovery-code-enrollment" in page.url, timeout=15):
        raise BrowserError("MFA enrollment did not advance to recovery code page")
    body = page.locator("body").inner_text()
    # Recovery codes are uppercase alphanumeric (observed 25 chars).
    rc = re.search(r"\b[A-Z0-9]{20,32}\b", body)
    recovery = rc.group(0) if rc else ""
    log(f"[*] browser: recovery code captured ({len(recovery)} chars)")
    try:
        cb = page.locator("input[type='checkbox']").first
        if cb.count():
            cb.check()
    except Exception:
        pass
    try:
        if not page.locator("input[type='checkbox']").first.is_checked():
            page.get_by_text("safely recorded", exact=False).first.click()
    except Exception:
        pass
    _primary_submit(page)
    return secret, recovery


def _login(page, email: str, password: str, log, captcha_timeout_s: int,
           totp_secret: str = "") -> tuple[str, str]:
    """Log in through Auth0 Universal Login. Returns (totp_secret, recovery_code)."""
    page.goto(LOGIN_URL, wait_until="domcontentloaded", timeout=60000)
    page.wait_for_timeout(3000)
    _fill(page, "input[name='email'], input[type='email'], input[name='username']", email)
    page.wait_for_timeout(1000)
    _solve_if_present(page, log, captcha_timeout_s)
    _primary_submit(page)
    if not _wait_until(page, lambda: page.locator("input[name='password']").count() > 0, timeout=20):
        raise BrowserError(f"login: password page not reached (url={page.url[:100]})")
    _fill(page, "input[name='password']", password)
    _primary_submit(page)
    page.wait_for_timeout(6000)
    url = page.url
    secret = ""
    recovery = ""
    if "mfa-otp-enrollment" in url:
        log("[*] browser: enrolling TOTP MFA")
        secret, recovery = _mfa_enroll(page, log)
        page.wait_for_timeout(6000)
    elif "mfa-otp-challenge" in url:
        if not totp_secret:
            raise BrowserError("login requires an MFA code but no TOTP secret is known")
        _fill(page, "input[name='code'], input#code", _totp(totp_secret))
        page.wait_for_timeout(300)
        _primary_submit(page)
        page.wait_for_timeout(6000)
        secret = totp_secret
    # Wait for the app to finish loading
    _wait_until(
        page,
        lambda: "app.circleci.com" in page.url and "/authentication/" not in page.url,
        timeout=25,
    )
    if "email-not-verified" in page.url:
        raise BrowserError("login landed on email-not-verified (email not verified?)")
    return secret, recovery


def _find_visible(page, selectors: list[str]):
    for sel in selectors:
        try:
            loc = page.locator(sel)
            n = loc.count()
            for i in range(n):
                el = loc.nth(i)
                if el.is_visible():
                    return el
        except Exception:
            continue
    return None


def _create_api_token(page, log) -> dict:
    """Create a personal API token with the maximum (1 year) expiry.

    Returns a dict with api_token, api_token_expires_at, api_token_level.
    """
    out: dict = {"api_token": "", "api_token_expires_at": "", "api_token_level": ""}
    page.goto("https://app.circleci.com/settings/user/tokens", wait_until="domcontentloaded", timeout=60000)
    page.wait_for_timeout(6000)
    log(f"[*] browser: tokens page url={page.url[:110]}")
    try:
        body = page.locator("body").inner_text()
    except Exception:
        body = ""
    log(f"[*] browser: tokens page text: {body[:240]!r}")

    # Open the create-token dialog.
    opened = False
    for pat in (re.compile(r"create new token", re.I), re.compile(r"create token", re.I),
                re.compile(r"new token", re.I)):
        try:
            btn = page.get_by_role("button", name=pat)
            if btn.count():
                btn.first.click()
                opened = True
                break
        except Exception:
            continue
    if not opened:
        try:
            page.get_by_text(re.compile(r"create new token", re.I)).first.click()
            opened = True
        except Exception:
            pass
    if not opened:
        try:
            with open("/tmp/tokens_page.html", "w") as f:
                f.write(page.content())
        except Exception:
            pass
        raise BrowserError("API token dialog did not open")
    page.wait_for_timeout(2000)

    # Token name.
    name = f"freebuff-{date.today().isoformat()}"
    name_el = _find_visible(page, [
        "input[name='name']", "input[name='tokenName']", "input[name='token_name']",
        "input[placeholder*='name' i]", "input[placeholder*='Token' i]",
        "input[type='text']",
    ])
    if name_el is None:
        raise BrowserError("API token name input not found")
    name_el.fill(name)

    # Access level: prefer Admin, else Write.
    level = ""
    for cand in ("Admin", "Write", "Read"):
        try:
            sel = page.locator("select")
            if sel.count():
                sel.first.select_option(label=cand)
                level = cand
                break
        except Exception:
            pass
        try:
            opt = page.get_by_role("radio", name=re.compile(cand, re.I))
            if opt.count():
                opt.first.check()
                level = cand
                break
        except Exception:
            pass
        try:
            lab = page.get_by_label(re.compile(cand, re.I))
            if lab.count():
                lab.first.check()
                level = cand
                break
        except Exception:
            pass
        try:
            txt = page.get_by_text(re.compile(rf"^{cand}$", re.I))
            if txt.count():
                txt.first.click()
                level = cand
                break
        except Exception:
            pass
    log(f"[*] browser: token access level: {level or 'default'}")

    # Expiry: max one year in the future.
    expiry = date.today() + timedelta(days=364)
    expiry_iso = expiry.isoformat()
    date_el = _find_visible(page, [
        "input[type='date']", "input[name*='expir' i]", "input[name*='date' i]",
        "input[placeholder*='date' i]", "input[placeholder*='MM' i]", "input[placeholder*='YYYY' i]",
    ])
    if date_el is not None:
        try:
            date_el.fill(expiry_iso)
        except Exception:
            try:
                date_el.click()
                page.wait_for_timeout(300)
                date_el.fill(f"{expiry.month:02d}/{expiry.day:02d}/{expiry.year}")
            except Exception as exc:
                log(f"[!] browser: expiry fill issue: {exc}")
    else:
        log("[!] browser: expiry input not found; trying default expiry")
    page.wait_for_timeout(500)

    try:
        with open("/tmp/tokens_dialog.html", "w") as f:
            f.write(page.content())
    except Exception:
        pass

    # Submit: click the dialog's Add API Token button.
    submitted = False
    for pat in (re.compile(r"add api token", re.I), re.compile(r"create", re.I),
                re.compile(r"add token", re.I)):
        try:
            btn = page.get_by_role("button", name=pat)
            if btn.count():
                btn.last.click()
                submitted = True
                break
        except Exception:
            continue
    if not submitted:
        raise BrowserError("API token submit button not found")
    page.wait_for_timeout(5000)
    try:
        with open("/tmp/tokens_after.html", "w") as f:
            f.write(page.content())
        page.screenshot(path="/tmp/tokens_after.png", full_page=True)
    except Exception:
        pass

    # Capture the token value: look in visible inputs then in page text.
    token = ""
    try:
        vals = page.evaluate(
            "() => [...document.querySelectorAll('input, textarea')]"
            ".filter(e => e.offsetParent !== null).map(e => e.value || '').filter(Boolean)"
        )
        for v in vals:
            v = str(v).strip()
            if re.fullmatch(r"[a-fA-F0-9]{40,64}", v) or v.startswith("CCIPAT_"):
                token = v
                break
    except Exception:
        pass
    if not token:
        try:
            body = page.locator("body").inner_text()
            m = re.search(r"(?:CCIPAT_[A-Za-z0-9_\-]+|[a-fA-F0-9]{40})", body)
            if m:
                token = m.group(0)
        except Exception:
            pass
    if not token:
        raise BrowserError("API token value was not found after creation")
    log(f"[*] browser: API token created ({len(token)} chars, expiry {expiry_iso})")
    out["api_token"] = token
    out["api_token_expires_at"] = expiry_iso
    out["api_token_level"] = level or "default"
    return out


def _check_collaborations(api_token: str) -> list[dict]:
    """Return CircleCI collaborations (organizations) for an API token."""
    if not api_token:
        return []
    try:
        resp = requests.get(
            "https://circleci.com/api/v2/me/collaborations",
            headers={"Circle-Token": api_token, "Accept": "application/json"},
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list):
                return data
    except Exception:
        pass
    return []


def _ensure_organization(page, log, email: str = "", api_token: str = "") -> dict:
    """Ensure the CircleCI account has at least one organization.

    New email-registered CircleCI accounts start with 0 organizations; without
    an org, Terraform/Forgejo binding and /api/v2/me/collaborations fail.
    Returns a dict with org_id, org_name, org_slug.
    """
    out: dict = {"org_id": "", "org_name": "", "org_slug": ""}

    collabs = _check_collaborations(api_token)
    if collabs:
        c0 = collabs[0]
        out["org_id"] = str(c0.get("id") or "")
        out["org_name"] = str(c0.get("name") or "")
        out["org_slug"] = str(c0.get("slug") or "")
        log(f"[*] browser: existing org found: {out['org_name']} ({out['org_id']})")
        return out

    prefix = re.sub(r"[^a-z0-9]", "", (email.split("@")[0] if email else "org").lower())[:10] or "org"
    org_name = f"org-{prefix}-{secrets.token_hex(2)}"

    # Primary path: pure HTTP REST API (POST /api/v2/organization with vcs_type="circleci").
    if api_token:
        try:
            resp = requests.post(
                "https://circleci.com/api/v2/organization",
                headers={
                    "Circle-Token": api_token,
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                json={"name": org_name, "vcs_type": "circleci"},
                timeout=20,
            )
            if 200 <= resp.status_code < 300:
                data = resp.json()
                out["org_id"] = str(data.get("id") or "")
                out["org_name"] = str(data.get("name") or org_name)
                out["org_slug"] = str(data.get("slug") or "")
                log(f"[*] api: org created: {out['org_name']} ({out['org_slug']})")
                return out
            log(f"[!] api: POST /api/v2/organization HTTP {resp.status_code}: {resp.text[:160]}")
        except Exception as exc:
            log(f"[!] api: POST /api/v2/organization error: {exc}")

    for start_url in ("https://app.circleci.com/organization/create", "https://app.circleci.com/home"):
        try:
            page.goto(start_url, wait_until="domcontentloaded", timeout=60000)
            page.wait_for_timeout(5000)
            log(f"[*] browser: org page url={page.url[:110]}")
        except Exception as exc:
            log(f"[!] browser: goto {start_url} failed: {exc}")
            continue

        # Handle optional onboarding / create-org trigger buttons before form appears.
        for _ in range(3):
            name_el = _find_visible(page, [
                "input[name='name']",
                "input[name='organizationName']",
                "input[name='orgName']",
                "input[name='organization_name']",
                "input[placeholder*='organization' i]",
                "input[placeholder*='org' i]",
                "input[placeholder*='company' i]",
                "input[placeholder*='team' i]",
                "input[type='text']",
            ])
            if name_el is not None:
                break
            clicked_trigger = False
            for pat in (
                re.compile(r"create\s+(an?\s+|new\s+)?org", re.I),
                re.compile(r"new\s+organization", re.I),
                re.compile(r"get\s+started", re.I),
                re.compile(r"skip", re.I),
                re.compile(r"continue", re.I),
            ):
                try:
                    btn = page.get_by_role("button", name=pat)
                    if btn.count():
                        btn.first.click()
                        page.wait_for_timeout(2500)
                        clicked_trigger = True
                        break
                except Exception:
                    pass
                try:
                    lnk = page.get_by_role("link", name=pat)
                    if lnk.count():
                        lnk.first.click()
                        page.wait_for_timeout(2500)
                        clicked_trigger = True
                        break
                except Exception:
                    pass
            if not clicked_trigger:
                break

        name_el = _find_visible(page, [
            "input[name='name']",
            "input[name='organizationName']",
            "input[name='orgName']",
            "input[name='organization_name']",
            "input[placeholder*='organization' i]",
            "input[placeholder*='org' i]",
            "input[placeholder*='company' i]",
            "input[placeholder*='team' i]",
            "input[type='text']",
        ])
        if name_el is None:
            continue

        try:
            name_el.fill(org_name)
            page.wait_for_timeout(800)
            submitted = False
            for pat in (
                re.compile(r"create\s+(an?\s+)?org", re.I),
                re.compile(r"let'?s\s+go", re.I),
                re.compile(r"^create$", re.I),
                re.compile(r"continue", re.I),
                re.compile(r"next", re.I),
                re.compile(r"submit", re.I),
            ):
                try:
                    btn = page.get_by_role("button", name=pat)
                    if btn.count():
                        btn.first.click()
                        submitted = True
                        break
                except Exception:
                    continue
            if not submitted:
                name_el.press("Enter")
            page.wait_for_timeout(6000)
            log(f"[*] browser: submitted org '{org_name}', url={page.url[:110]}")
        except Exception as exc:
            log(f"[!] browser: org form submit error: {exc}")
            continue

        # Verify via CircleCI API collaborations endpoint.
        for _ in range(4):
            collabs = _check_collaborations(api_token)
            if collabs:
                c0 = collabs[0]
                out["org_id"] = str(c0.get("id") or "")
                out["org_name"] = str(c0.get("name") or org_name)
                out["org_slug"] = str(c0.get("slug") or "")
                log(f"[*] browser: org created & verified: {out['org_name']} ({out['org_id']})")
                return out
            page.wait_for_timeout(2000)

    log("[!] browser: organization creation did not verify via collaborations API")
    return out


def register(email: str, password: str, mailbox, proxy: Optional[str] = None,
             headless: bool = False, log=None, captcha_timeout_s: int = 240) -> dict:
    if log is None:
        log = print
    result = {"email": email, "password": password}
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=headless,
            args=["--disable-blink-features=AutomationControlled"],
            proxy={"server": proxy} if proxy else None,
        )
        # dsf=3 gives sharper screenshots for the vision model in headless.
        # Headed screenshots of the challenge iframe come out blank at dsf>1.
        context = browser.new_context(locale="en-US", viewport={"width": 1280, "height": 900},
                                      device_scale_factor=3 if headless else 1)
        context.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>undefined});")
        page = context.new_page()
        try:
            log("[*] browser: opening signup page")
            page.goto(SIGNUP_URL, wait_until="domcontentloaded", timeout=60000)
            time.sleep(3)
            _fill(page, "input[name='email'], input[type='email']", email)
            log("[*] browser: email filled")

            try:
                token = _solve_if_present(page, log, captcha_timeout_s)
                if not token:
                    raise CaptchaError("reCAPTCHA widget not found on signup page")
                result["captcha_token"] = token
            except CaptchaError as exc:
                raise BrowserError(f"captcha not solved: {exc}")

            log("[*] browser: clicking Continue")
            _primary_submit(page)
            if not _wait_until(
                page,
                lambda: "signup/password" in page.url or page.locator("input[type='password']").count() > 0,
                timeout=25,
            ):
                raise BrowserError(f"signup: password page not reached (url={page.url[:100]})")
            _fill(page, "input[name='password']", password)
            _primary_submit(page)
            log("[*] browser: password set; waiting for verification page")
            _wait_until(page, lambda: "auth.circleci.com" not in page.url, timeout=25)

            link = mailbox.wait_for_verification_link(timeout=240)
            log("[*] browser: opening verification link in a fresh context")
            # The verification ticket is rejected inside the signup session's
            # auth0 cookies (page shows "Bad request"); use a clean context.
            lctx = browser.new_context(locale="en-US", viewport={"width": 1280, "height": 900})
            lctx.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>undefined});")
            lpage = lctx.new_page()
            verified = False
            # The ticket can be rejected briefly right after the email arrives
            # ("Bad request"); keep retrying the same link for a few minutes.
            deadline = time.time() + 240
            attempt = 0
            while time.time() < deadline:
                attempt += 1
                try:
                    lpage.goto(link, wait_until="domcontentloaded", timeout=60000)
                except Exception as exc:
                    log(f"[*] browser: verify nav error: {exc}")
                    time.sleep(5)
                    continue
                time.sleep(3)
                try:
                    body = lpage.locator("body").inner_text()[:200].replace("\n", " ")
                except Exception:
                    body = ""
                low = body.lower()
                log(f"[*] browser: verify attempt {attempt} ({lpage.url[:70]}): {body[:90]}")
                if "verified" in low and "bad request" not in low:
                    verified = True
                    break
                if "continue" in low and "verify your email" in low:
                    # Auth0 asks the user to confirm verification with Continue.
                    _primary_submit(lpage)
                    time.sleep(3)
                    try:
                        body2 = lpage.locator("body").inner_text()[:200].lower()
                    except Exception:
                        body2 = ""
                    log(f"[*] browser: verify after Continue: {body2[:90]!r}")
                    if "verified" in body2 and "bad request" not in body2:
                        verified = True
                        break
                time.sleep(5)
            if not verified:
                raise BrowserError("email verification link failed (Bad request)")

            log("[*] browser: logging in")
            secret, recovery = _login(
                lpage, email, password, log, captcha_timeout_s
            )
            result["totp_secret"] = secret
            result["recovery_code"] = recovery
            result["final_url"] = lpage.url

            # Create a personal API token with 1-year (max) expiry.
            try:
                log("[*] browser: creating personal API token (1 year expiry)")
                tok = _create_api_token(lpage, log)
                result.update(tok)
            except Exception as exc:
                log(f"[!] browser: API token creation failed: {exc}")
                result["api_token_error"] = str(exc)

            # Ensure at least one CircleCI organization exists for this account.
            try:
                log("[*] browser: ensuring CircleCI organization exists")
                org = _ensure_organization(lpage, log, email=email, api_token=result.get("api_token", ""))
                result.update(org)
            except Exception as exc:
                log(f"[!] browser: organization creation failed: {exc}")
                result["org_error"] = str(exc)

            # Collect session cookies / tokens for the saved account record.
            cookies = {c["name"]: c["value"] for c in lctx.cookies()}
            result["cookies"] = cookies
            token = None
            for name, value in cookies.items():
                if any(k in name.lower() for k in ("token", "access", "session")):
                    token = value
                    break
            page = lpage
            context = lctx
            if not token:
                try:
                    token = page.evaluate(
                        "() => Object.entries(localStorage).find(([k]) => /token|access/i.test(k))?.[1] || null"
                    )
                except Exception:
                    token = None
            result["access_token"] = token
            try:
                page.screenshot(path="accounts/last_login.png")
            except Exception:
                pass
            log("[*] browser: finished")
        finally:
            try:
                browser.close()
            except Exception:
                pass
    return result
