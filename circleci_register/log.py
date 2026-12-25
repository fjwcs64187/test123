"""Logging helpers for the CircleCI registrar."""


def log(msg: str) -> None:
    print(msg, flush=True)


def debug(msg: str) -> None:
    print(f"[debug] {msg}", flush=True)