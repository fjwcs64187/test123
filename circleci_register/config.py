"""Configuration for the CircleCI registrar."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Config:
    count: int = 1
    headless: bool = False
    proxy: str = ""
    mail_provider: str = "mailcx"
    mailcx_domain: str = ""
    password: str = ""
    protocol_first: bool = True
    hybrid_first: bool = True
    accounts_jsonl: str = "accounts/accounts.jsonl"
    accounts_txt: str = "accounts/accounts.txt"
    browser_fallback: bool = True
    captcha_timeout_s: int = 240
    monitor_url: str = "https://gh-api-monitor.gh-api-monitor-4e8c.workers.dev"
    monitor_admin_token: str = ""
    cf_pool_project: str = "backup"
    upload_to_monitor: bool = True
    upload_mode: str = "standby"
    upload_repo: str = ""
    upload_project: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Config":
        return cls(
            count=int(raw.get("count", 1)),
            headless=bool(raw.get("headless", False)),
            proxy=str(raw.get("proxy", "")),
            mail_provider=str(raw.get("mail_provider", "mailcx")),
            mailcx_domain=str(raw.get("mailcx_domain", "")),
            password=str(raw.get("password", "")),
            protocol_first=bool(raw.get("protocol_first", True)),
            hybrid_first=bool(raw.get("hybrid_first", True)),
            accounts_jsonl=str(raw.get("accounts_jsonl", "accounts/accounts.jsonl")),
            accounts_txt=str(raw.get("accounts_txt", "accounts/accounts.txt")),
            browser_fallback=bool(raw.get("browser_fallback", True)),
            captcha_timeout_s=int(raw.get("captcha_timeout_s", 240)),
            monitor_url=str(raw.get("monitor_url", "https://gh-api-monitor.gh-api-monitor-4e8c.workers.dev")),
            monitor_admin_token=str(raw.get("monitor_admin_token", "")),
            cf_pool_project=str(raw.get("cf_pool_project", "backup")),
            upload_to_monitor=bool(raw.get("upload_to_monitor", True)),
            upload_mode=str(raw.get("upload_mode", "standby")),
            upload_repo=str(raw.get("upload_repo", "")),
            upload_project=str(raw.get("upload_project", "")),
        )


def load_config(path: str | None = None) -> Config:
    raw = {}
    if path is None:
        path = "config.json"
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            raw = json.load(f) or {}
    # env overrides
    if os.environ.get("CIRCLECI_PROXY"):
        raw["proxy"] = os.environ["CIRCLECI_PROXY"]
    if os.environ.get("CIRCLECI_HEADLESS"):
        raw["headless"] = os.environ["CIRCLECI_HEADLESS"].lower() in ("1", "true", "yes")
    if os.environ.get("CIRCLECI_MAIL_PROVIDER"):
        raw["mail_provider"] = os.environ["CIRCLECI_MAIL_PROVIDER"]
    if os.environ.get("CAPTCHA_TIMEOUT_MS"):
        try:
            raw["captcha_timeout_s"] = max(30, int(os.environ["CAPTCHA_TIMEOUT_MS"]) // 1000)
        except ValueError:
            pass
    if os.environ.get("GH_MONITOR_URL") or os.environ.get("HOSTING_CENTER_URL"):
        raw["monitor_url"] = os.environ.get("GH_MONITOR_URL") or os.environ.get("HOSTING_CENTER_URL")
    if os.environ.get("GH_MONITOR_ADMIN_TOKEN") or os.environ.get("HOSTING_CENTER_TOKEN"):
        raw["monitor_admin_token"] = os.environ.get("GH_MONITOR_ADMIN_TOKEN") or os.environ.get("HOSTING_CENTER_TOKEN")
    if os.environ.get("CF_POOL_PROJECT"):
        raw["cf_pool_project"] = os.environ["CF_POOL_PROJECT"]
    if os.environ.get("CIRCLECI_UPLOAD_MONITOR"):
        raw["upload_to_monitor"] = os.environ["CIRCLECI_UPLOAD_MONITOR"].lower() in ("1", "true", "yes")
    if os.environ.get("CIRCLECI_UPLOAD_MODE"):
        raw["upload_mode"] = os.environ["CIRCLECI_UPLOAD_MODE"]
    if os.environ.get("CIRCLECI_UPLOAD_REPO"):
        raw["upload_repo"] = os.environ["CIRCLECI_UPLOAD_REPO"]
    if os.environ.get("CIRCLECI_UPLOAD_PROJECT"):
        raw["upload_project"] = os.environ["CIRCLECI_UPLOAD_PROJECT"]
    return Config.from_dict(raw)