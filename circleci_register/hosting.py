"""Hosting center (gh-api-monitor) integration for circleci-register.

Provides two capabilities:
  1. Pull active Cloudflare Workers AI credentials from the hosting center's
     backup pool (GET /api/admin/cf-tokens?project=backup&active_only=1&reveal=1).
  2. Upload newly registered CircleCI Personal API Tokens to the hosting center
     (POST /api/admin/standby-gh or POST /api/admin/circleci/import).
"""

from __future__ import annotations

from typing import Any, Callable

import requests

DEFAULT_MONITOR_URL = "https://gh-api-monitor.gh-api-monitor-4e8c.workers.dev"


def _clean_url(url: str) -> str:
    return (url or DEFAULT_MONITOR_URL).strip().rstrip("/")


def fetch_cf_backup_credentials(
    monitor_url: str = DEFAULT_MONITOR_URL,
    admin_token: str = "",
    project: str = "backup",
    timeout: int = 15,
    log: Callable[[str], None] | None = None,
) -> list[tuple[str, str]]:
    """Fetch active (cf_api_token, cf_account_id) pairs from the hosting center."""
    token = (admin_token or "").strip()
    if not token:
        return []
    base = _clean_url(monitor_url)
    params = {"reveal": "1", "active_only": "1"}
    if project:
        params["project"] = project
    url = f"{base}/api/admin/cf-tokens"
    try:
        resp = requests.get(
            url,
            params=params,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": "circleci-register/1.0",
            },
            timeout=timeout,
        )
        if resp.status_code != 200:
            if log:
                log(f"[!] hosting center cf-tokens HTTP {resp.status_code}: {resp.text[:160]}")
            return []
        data = resp.json()
    except Exception as exc:  # noqa: BLE001
        if log:
            log(f"[!] hosting center cf-tokens fetch error: {exc}")
        return []

    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in data.get("tokens") or []:
        cf_tok = str(item.get("token") or "").strip()
        acc_id = str(item.get("account_id") or "").strip()
        if cf_tok and acc_id and (cf_tok, acc_id) not in seen:
            seen.add((cf_tok, acc_id))
            pairs.append((cf_tok, acc_id))
    if log:
        log(f"[*] pulled {len(pairs)} CF backup credential(s) from hosting center")
    return pairs


def upload_circleci_credential(
    account: dict[str, Any],
    monitor_url: str = DEFAULT_MONITOR_URL,
    admin_token: str = "",
    mode: str = "standby",
    repo_name: str = "",
    project: str = "",
    label: str = "",
    timeout: int = 20,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Upload a registered CircleCI API token to the hosting center."""
    admin = (admin_token or "").strip()
    api_token = str(account.get("api_token") or "").strip()
    email = str(account.get("email") or "").strip()
    if not admin:
        return {"ok": False, "skipped": True, "reason": "monitor_admin_token not configured"}
    if not api_token:
        return {"ok": False, "skipped": True, "reason": "no api_token in account"}

    base = _clean_url(monitor_url)
    headers = {
        "Authorization": f"Bearer {admin}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "circleci-register/1.0",
    }
    use_import = (mode or "").strip().lower() == "import" or bool((repo_name or "").strip())
    if use_import:
        url = f"{base}/api/admin/circleci/import"
        payload: dict[str, Any] = {
            "token": api_token,
            "label": label or f"circleci-register ({email})" if email else "circleci-register",
        }
        if repo_name:
            payload["repo_name"] = repo_name
        if project:
            payload["project"] = project
    else:
        url = f"{base}/api/admin/standby-gh"
        payload = {
            "token": api_token,
            "provider": "circleci",
            "label": label or (f"circleci-register ({email})" if email else "circleci-register"),
        }

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=timeout)
        try:
            body = resp.json()
        except Exception:
            body = {"raw": resp.text[:300]}
        if 200 <= resp.status_code < 300 and body.get("ok", True):
            if log:
                log(f"[*] uploaded CircleCI credential to hosting center ({'import' if use_import else 'standby'})")
            return {"ok": True, "status": resp.status_code, "response": body}
        if log:
            log(f"[!] hosting center upload failed (HTTP {resp.status_code}): {body}")
        return {"ok": False, "status": resp.status_code, "response": body}
    except Exception as exc:  # noqa: BLE001
        if log:
            log(f"[!] hosting center upload error: {exc}")
        return {"ok": False, "error": str(exc)}
