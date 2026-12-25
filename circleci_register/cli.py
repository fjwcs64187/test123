"""CLI for the CircleCI registrar."""

from __future__ import annotations

import argparse
import time

from .captcha import configure_cf_pool
from .config import load_config
from .flow import RegistrationFailed, register_one
from .hosting import fetch_cf_backup_credentials
from .log import log


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="CircleCI account registration")
    ap.add_argument("-n", "--count", type=int, default=None)
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--headless", action="store_true")
    ap.add_argument("--hybrid", action="store_true",
                    help="优先走混合模式：浏览器只取验证码票，其余走 HTTP")
    ap.add_argument("--proxy", default=None)
    ap.add_argument("--captcha-timeout", type=int, default=0, help="reCAPTCHA 求解超时（秒）")
    ap.add_argument("--check-cf-pool", action="store_true",
                    help="仅从托管中心拉取备用池 CF 凭证并打印数量后退出")
    ap.add_argument("--no-upload", action="store_true",
                    help="注册后不上传凭证到托管中心")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    if args.count is not None:
        cfg.count = args.count
    if args.headless:
        cfg.headless = True
    if args.hybrid:
        cfg.hybrid_first = True
    if args.proxy:
        cfg.proxy = args.proxy
    if args.captcha_timeout:
        cfg.captcha_timeout_s = max(30, args.captcha_timeout)
    if args.no_upload:
        cfg.upload_to_monitor = False

    configure_cf_pool(cfg.monitor_url, cfg.monitor_admin_token, cfg.cf_pool_project)

    if args.check_cf_pool:
        pairs = fetch_cf_backup_credentials(
            monitor_url=cfg.monitor_url,
            admin_token=cfg.monitor_admin_token,
            project=cfg.cf_pool_project,
            log=log,
        )
        log(f"CF backup pool ready: {len(pairs)} pair(s)")
        return 0 if pairs else 1

    ok = 0
    fail = 0
    for i in range(cfg.count):
        log(f"--- account {i+1}/{cfg.count} ---")
        try:
            register_one(cfg)
            ok += 1
        except RegistrationFailed as exc:
            log(f"[x] failed: {exc}")
            fail += 1
        except KeyboardInterrupt:
            log("interrupted")
            break
        if i < cfg.count - 1:
            time.sleep(2)
    log(f"done: {ok} success, {fail} failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())