"""Account storage helpers."""

from __future__ import annotations

import json
import os
from datetime import datetime


def _ensure(path: str) -> None:
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)


def save_account(account: dict, jsonl_path: str = "accounts/accounts.jsonl",
                txt_path: str = "accounts/accounts.txt") -> None:
    _ensure(jsonl_path)
    _ensure(txt_path)
    with open(jsonl_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(account, ensure_ascii=False) + "\n")
    token = account.get('api_token') or account.get('access_token') or ''
    line = f"{account.get('email','')}----{account.get('password','')}----{token}\n"
    with open(txt_path, "a", encoding="utf-8") as f:
        f.write(line)


def default_account(email: str, password: str) -> dict:
    return {
        "email": email,
        "password": password,
        "created": datetime.now().isoformat(timespec="seconds"),
        "status": "registered",
    }