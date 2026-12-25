"""Registration flow: protocol first, hybrid (browser ticket + HTTP) next,
browser (web proxy) fallback last."""

from __future__ import annotations

from .config import Config
from .log import log
from .mailbox import Mailbox
from .personas import generate_password
from .protocol import ProtocolBlocked, ProtocolError, ProtocolRegistrationError, register as protocol_register
from .hybrid import register as hybrid_register
from .browser import BrowserError, register as browser_register
from .captcha import configure_cf_pool
from .hosting import upload_circleci_credential
from .store import default_account, save_account


class RegistrationFailed(Exception):
    pass


def _finalize_account(account: dict, cfg: Config) -> None:
    if cfg.upload_to_monitor and cfg.monitor_admin_token:
        res = upload_circleci_credential(
            account,
            monitor_url=cfg.monitor_url,
            admin_token=cfg.monitor_admin_token,
            mode=cfg.upload_mode,
            repo_name=cfg.upload_repo,
            project=cfg.upload_project,
            log=log,
        )
        account["monitor_upload"] = res
    save_account(account, cfg.accounts_jsonl, cfg.accounts_txt)


def register_one(cfg: Config) -> dict:
    configure_cf_pool(cfg.monitor_url, cfg.monitor_admin_token, cfg.cf_pool_project)
    mailbox = Mailbox(provider=cfg.mail_provider, domain=cfg.mailcx_domain, log=log)
    email = mailbox.create()
    password = (cfg.password or "").strip() or generate_password()

    account = default_account(email, password)

    # 1. Protocol first (no browser at all)
    if cfg.protocol_first:
        try:
            log(f"=== [protocol] registering {email} ===")
            res = protocol_register(email, password, mailbox, log=log)
            account.update(res)
            account["status"] = "registered"
            account["method"] = "protocol"
            _finalize_account(account, cfg)
            log(f"=== [protocol] success: {email} ===")
            return account
        except (ProtocolBlocked, ProtocolRegistrationError, ProtocolError) as exc:
            log(f"[!] protocol failed: {exc}")
            if not cfg.browser_fallback and not cfg.hybrid_first:
                raise RegistrationFailed(str(exc))

    # 2. Hybrid: browser only fetches the reCAPTCHA ticket, HTTP does the rest.
    #    Headless first, then headed.
    if cfg.hybrid_first:
        for headless in (True, False):
            mode = "headless" if headless else "headed"
            try:
                log(f"=== [hybrid/{mode}] registering {email} ===")
                res = hybrid_register(email, password, mailbox, log=log,
                                      headless=headless,
                                      captcha_timeout_s=cfg.captcha_timeout_s)
                account.update(res)
                account["status"] = "registered"
                account["method"] = f"hybrid-{mode}"
                _finalize_account(account, cfg)
                log(f"=== [hybrid/{mode}] success: {email} ===")
                return account
            except Exception as exc:
                log(f"[!] hybrid/{mode} failed: {exc}")
                if not cfg.browser_fallback:
                    raise RegistrationFailed(str(exc))

    # 3. Full browser fallback
    if cfg.browser_fallback:
        try:
            log(f"=== [browser] registering {email} ===")
            res = browser_register(email, password, mailbox, proxy=cfg.proxy,
                                   headless=cfg.headless, log=log,
                                   captcha_timeout_s=cfg.captcha_timeout_s)
            account.update(res)
            account["status"] = "registered"
            account["method"] = "browser"
            _finalize_account(account, cfg)
            log(f"=== [browser] success: {email} ===")
            return account
        except (BrowserError, Exception) as exc:
            log(f"[!] browser failed: {exc}")
            raise RegistrationFailed(str(exc))
    raise RegistrationFailed("all registration modes failed")
