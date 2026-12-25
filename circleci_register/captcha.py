"""Local reCAPTCHA v2 solver for CircleCI signup.

Follows the captcha flow of claude-register-py:
  1. Trigger the widget with a real mouse click;
  2. If an image challenge appears, screenshot the challenge iframe;
  3. Ask the local vision model (Cloudflare Workers AI Qwen/Gemma) which
     grid tiles match the prompt;
  4. Click the tiles with real mouse clicks, then click VERIFY;
  5. Repeat until the reCAPTCHA token is present.

No paid captcha service is used.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

import threading

import requests

# Cloudflare Workers AI credentials are pulled dynamically from the hosting
# center (gh-api-monitor) backup pool. When a credential hits HTTP 429 (daily
# neuron quota exhausted), it is marked exhausted for the current UTC day and
# rotated automatically to the next credential in the pool.
_DEFAULT_CF_CREDENTIALS: list[tuple[str, str]] = []
_DEFAULT_CF_MODEL = "@cf/google/gemma-4-26b-a4b-it"
_FALLBACK_CF_MODEL = "@cf/qwen/qwen3.8-27b"
_PREFERRED_CRED = 0
_CRED_LOCK = threading.Lock()
_REMOTE_POOL_CFG: dict[str, str] = {"url": "", "token": "", "project": "backup"}
_REMOTE_CF_CACHE: list[tuple[str, str]] | None = None
_REMOTE_CF_CACHE_AT: float = 0.0
_REMOTE_CF_TTL_S: float = 300.0
_EXHAUSTED_TODAY: dict[tuple[str, str], str] = {}


def _utc_today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


class CaptchaError(RuntimeError):
    pass


def configure_cf_pool(monitor_url: str = "", admin_token: str = "", project: str = "backup") -> None:
    """Configure hosting-center backup pool for Cloudflare Workers AI credentials."""
    global _REMOTE_CF_CACHE, _REMOTE_CF_CACHE_AT
    with _CRED_LOCK:
        _REMOTE_POOL_CFG["url"] = (monitor_url or "").strip()
        _REMOTE_POOL_CFG["token"] = (admin_token or "").strip()
        _REMOTE_POOL_CFG["project"] = (project or "backup").strip()
        _REMOTE_CF_CACHE = None
        _REMOTE_CF_CACHE_AT = 0.0


def _remote_cf_credentials(force_refresh: bool = False) -> list[tuple[str, str]]:
    """Fetch and cache active CF credentials from the hosting center backup pool."""
    global _REMOTE_CF_CACHE, _REMOTE_CF_CACHE_AT
    now = time.time()
    with _CRED_LOCK:
        if not force_refresh and _REMOTE_CF_CACHE is not None and (now - _REMOTE_CF_CACHE_AT) < _REMOTE_CF_TTL_S:
            return list(_REMOTE_CF_CACHE)
        url = _REMOTE_POOL_CFG["url"] or os.environ.get("GH_MONITOR_URL") or os.environ.get("HOSTING_CENTER_URL") or ""
        token = _REMOTE_POOL_CFG["token"] or os.environ.get("GH_MONITOR_ADMIN_TOKEN") or os.environ.get("HOSTING_CENTER_TOKEN") or ""
        project = _REMOTE_POOL_CFG["project"] or os.environ.get("CF_POOL_PROJECT") or "backup"
    if not token:
        return []
    from .hosting import fetch_cf_backup_credentials
    pairs = fetch_cf_backup_credentials(monitor_url=url, admin_token=token, project=project)
    with _CRED_LOCK:
        _REMOTE_CF_CACHE = list(pairs)
        _REMOTE_CF_CACHE_AT = time.time()
    return pairs


def _cf_credentials(force_refresh: bool = False) -> list[tuple[str, str]]:
    """Return Cloudflare (token, account_id) pairs to try.

    Priority:
      1. Explicit env CF_API_TOKEN + CF_ACCOUNT_ID (optional override)
      2. Hosting center backup pool (gh-api-monitor /api/admin/cf-tokens?project=backup&reveal=1)
    Filters out credentials already marked quota-exhausted (HTTP 429) for today.
    """
    tokens = [t.strip() for t in (
        os.environ.get("CF_API_TOKEN")
        or os.environ.get("CLOUDFLARE_API_TOKEN")
        or os.environ.get("CFUT_API_TOKEN")
        or ""
    ).split(",") if t.strip()]
    accounts = [a.strip() for a in (
        os.environ.get("CF_ACCOUNT_ID")
        or os.environ.get("CLOUDFLARE_ACCOUNT_ID")
        or os.environ.get("CFUT_ACCOUNT_ID")
        or ""
    ).split(",") if a.strip()]
    if tokens:
        pairs = [(t, accounts[i] if i < len(accounts) else (accounts[0] if accounts else ""))
                 for i, t in enumerate(tokens)]
        pairs = [p for p in pairs if p[0] and p[1]]
    else:
        pairs = _remote_cf_credentials(force_refresh=force_refresh)

    today = _utc_today()
    with _CRED_LOCK:
        available = [p for p in pairs if _EXHAUSTED_TODAY.get(p) != today]
    return available or pairs


def _cf_model() -> str:
    return os.environ.get("CF_VISION_MODEL") or _DEFAULT_CF_MODEL


def ask_vision(image_bytes: bytes, question: str, timeout: int = 60, max_tokens: int = 300,
               model: str | None = None) -> str:
    """Ask the Cloudflare Workers AI vision model about an image.

    If `model` is given, only that model is tried (no fallback), so callers can
    ask several models and vote (claude-register-py style).
    """
    global _PREFERRED_CRED
    creds = _cf_credentials()
    if not creds:
        creds = _cf_credentials(force_refresh=True)
    if not creds:
        raise CaptchaError("no Cloudflare Workers AI credentials available from hosting center")
    model_explicit = model is not None
    model = model or _cf_model()
    img = base64.b64encode(image_bytes).decode()
    body = {
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": question},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64," + img}},
                ],
            }
        ],
        "max_tokens": max_tokens,
        "temperature": 0,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    models = [model]
    if not model_explicit and _FALLBACK_CF_MODEL not in models:
        models.append(_FALLBACK_CF_MODEL)
    with _CRED_LOCK:
        start = _PREFERRED_CRED % len(creds)
    ordered = creds[start:] + creds[:start]
    last_exc: Exception | None = None
    for cred_idx, (token, account) in enumerate(ordered):
        real_idx = (start + cred_idx) % len(creds)
        quota_exhausted = False
        for try_model in models:
            url = f"https://api.cloudflare.com/client/v4/accounts/{account}/ai/run/{try_model}"
            try:
                resp = requests.post(
                    url,
                    json=body,
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    timeout=timeout,
                )
                if resp.status_code == 429:
                    with _CRED_LOCK:
                        _EXHAUSTED_TODAY[(token, account)] = _utc_today()
                    last_exc = CaptchaError(f"vision http 429 (quota exhausted): {resp.text[:200]}")
                    quota_exhausted = True
                    break
                if resp.status_code >= 400:
                    last_exc = CaptchaError(f"vision http {resp.status_code}: {resp.text[:200]}")
                    continue
                data = resp.json()
                result = data.get("result", data)
                msg = result["choices"][0]["message"]
                content = (msg.get("content") or "").strip()
                if content:
                    with _CRED_LOCK:
                        _PREFERRED_CRED = real_idx
                    return content
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                continue
        if quota_exhausted:
            continue
    if last_exc:
        raise last_exc
    raise CaptchaError("vision model returned no content")


def _parse_json(text: str) -> Any:
    raw = (text or "").strip()
    m = re.search(r"```(?:json)?\s*(.*?)```", raw, re.S)
    if m:
        raw = m.group(1).strip()
    try:
        return json.loads(raw)
    except Exception:
        pass
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end > start:
        try:
            return json.loads(raw[start : end + 1])
        except Exception:
            pass
    return None


def parse_prompt(text: str) -> str:
    """Extract the target prompt from a reCAPTCHA challenge body text."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    stop_re = re.compile(
        r"^(click verify|if there are none|please try again|please select|skip$|verify$|reload$|audio|visual challenge)",
        re.I,
    )
    for i, ln in enumerate(lines):
        m = re.match(r"(?:select all|select every|choose all)\s+(?:squares|images|tiles)?\s*with\b\s*(.*)", ln, re.I)
        if m:
            # the target may wrap onto the next line(s) until the hint line
            parts = [m.group(1).strip()] if m.group(1).strip() else []
            for nxt in lines[i + 1 :]:
                if stop_re.match(nxt):
                    break
                parts.append(nxt)
            out = " ".join(parts).strip()
            out = re.split(
                r"\s+(?:If there are none|Click verify|Please try again|Please select|VERIFY|Skip|Reload)",
                out,
                maxsplit=1,
                flags=re.I,
            )[0]
            return out.strip()
        m2 = re.match(r"select all\s+(.*)", ln, re.I)
        if m2 and "click verify" not in ln.lower():
            return m2.group(1).strip()
    # fallback: whole text without trailing hint
    text = re.sub(r"click verify.*", "", text, flags=re.I | re.S)
    return text.strip()


_DETECT_PROMPT_JS = r"""
() => {
  const b = document.body;
  return b ? (b.innerText || b.textContent || '') : '';
}
"""

_TILES_JS = r"""
() => {
  const tiles = [...document.querySelectorAll('td.rc-imageselect-tile, td[class*="rc-imageselect-tile"]')];
  const rect = (el) => {
    const r = el.getBoundingClientRect();
    return { x: r.x, y: r.y, w: r.width, h: r.height };
  };
  return tiles.map((el, i) => ({
    index: i,
    selected: /selected|dynamic-selected/.test(el.className || ''),
    ...rect(el),
  }));
}
"""


def _frame_of(iframe_el):
    try:
        return iframe_el.content_frame()
    except Exception:
        return None


def _find_anchor_iframe(page):
    for sel in (
        "iframe[title='reCAPTCHA']",
        "iframe[src*='recaptcha'][src*='anchor']",
    ):
        el = page.query_selector(sel)
        if el:
            return el
    return None


def _find_challenge_iframe(page):
    for sel in (
        "iframe[title*='recaptcha challenge']",
        "iframe[name^='c-']",
        "iframe[src*='recaptcha'][src*='bframe']",
    ):
        for el in page.query_selector_all(sel):
            try:
                box = el.bounding_box()
                if (
                    box
                    and box.get("width", 0) > 150
                    and box.get("height", 0) > 150
                    and box.get("y", 0) > -100
                    and el.is_visible()
                ):
                    return el
            except Exception:
                pass
    return None


def _read_token(page) -> str:
    try:
        v = page.eval_on_selector("textarea[name='g-recaptcha-response']", "e => e.value") or ""
        if v:
            return v
    except Exception:
        pass
    try:
        v = page.eval_on_selector("input[name='captcha']", "e => e.value") or ""
        if v:
            return v
    except Exception:
        pass
    return ""


def _real_click(page, x: float, y: float) -> None:
    page.mouse.move(x - 2, y - 2)
    time.sleep(0.1)
    page.mouse.move(x, y, steps=4)
    time.sleep(0.05)
    page.mouse.down()
    time.sleep(0.05)
    page.mouse.up()


_CLASSIFY_CACHE: dict[str, bool] = {}


def _ask_yes(image_bytes: bytes, question: str, model: str | None = None) -> bool | None:
    try:
        raw = ask_vision(image_bytes, question, max_tokens=8, model=model)
    except Exception:
        return None
    return raw.strip().lower().startswith("yes")


def _ask_grid_nums(image_bytes: bytes, prompt: str, n: int, cols: int,
                   model: str) -> set[int] | None:
    """Ask a model to list matching tile numbers from the whole challenge image."""
    rows = max(1, (n + cols - 1) // cols)
    q = (f"This is a reCAPTCHA image grid ({rows} rows x {cols} columns). "
         f"Number the tiles row by row from 1 to {n}. "
         f"Which tiles contain {prompt}? Answer only with comma-separated numbers "
         f"from 1 to {n}, or NONE if there are none.")
    try:
        raw = ask_vision(image_bytes, q, max_tokens=40, model=model)
    except Exception:
        return None
    low = raw.strip().lower()
    if "none" in low and not re.search(r"\d", low):
        return set()
    nums = {int(x) for x in re.findall(r"\d+", raw) if 1 <= int(x) <= n}
    if not nums and "none" not in low:
        return None
    return nums


def _tile_is_match(image_bytes: bytes, prompt: str,
                   extra_votes: list[bool] | None = None) -> bool:
    """Two models + reworded question, plus optional whole-grid votes.

    Gemma is the primary model, Qwen is the second opinion (claude-register-py
    notes Gemma is more accurate on these grids when the two disagree).
    """
    import hashlib

    key = hashlib.sha256(image_bytes).hexdigest() + "|" + prompt.lower()
    if not extra_votes and key in _CLASSIFY_CACHE:
        return _CLASSIFY_CACHE[key]
    q1 = (f"Does this image contain {prompt}?"
          f" Include a small or partially visible part. Answer only YES or NO.")
    q2 = (f"This square is cropped from a photo grid. The task says: select all squares "
          f"with {prompt}. Does this square show any part of {prompt}? Answer only YES or NO.")
    primary = _DEFAULT_CF_MODEL
    fallback = _FALLBACK_CF_MODEL
    votes: list[bool] = list(extra_votes or [])
    errors: list[str] = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [
            pool.submit(_ask_yes, image_bytes, q1, primary),
            pool.submit(_ask_yes, image_bytes, q1, fallback),
            pool.submit(_ask_yes, image_bytes, q2, primary),
        ]
        for f in futs:
            try:
                ans = f.result(timeout=45)
                if ans is not None:
                    votes.append(ans)
                else:
                    errors.append("model call failed")
            except Exception as exc:
                errors.append(str(exc)[:160])
    if len(votes) <= len(extra_votes or []):
        # Every local model call failed.
        if not votes:
            # Every model call failed (usually the free Workers AI quota is used up).
            raise CaptchaError(f"vision model unavailable: {errors[0] if errors else 'no answer'}")
    result = sum(1 for v in votes if v) > len(votes) / 2
    _CLASSIFY_CACHE[key] = result
    return result


def _crop_tile(page, iframe_box: dict, tile: dict) -> bytes | None:
    clip = {
        "x": iframe_box["x"] + tile["x"],
        "y": iframe_box["y"] + tile["y"],
        "width": tile["w"],
        "height": tile["h"],
    }
    try:
        return page.screenshot(clip=clip)
    except Exception:
        return None


def _crop_tiles_from_full(full: bytes, iframe_box: dict, tiles: list[dict]) -> dict[int, bytes]:
    """Crop tiles out of one challenge screenshot (works in headed mode too)."""
    import io
    from PIL import Image

    out: dict[int, bytes] = {}
    try:
        im = Image.open(io.BytesIO(full))
    except Exception:
        return out
    sx = im.width / float(iframe_box.get("width") or 1)
    sy = im.height / float(iframe_box.get("height") or 1)
    for t in tiles:
        x0 = max(0, int(t["x"] * sx))
        y0 = max(0, int(t["y"] * sy))
        x1 = min(im.width, int((t["x"] + t["w"]) * sx))
        y1 = min(im.height, int((t["y"] + t["h"]) * sy))
        if x1 - x0 < 8 or y1 - y0 < 8:
            continue
        buf = io.BytesIO()
        im.crop((x0, y0, x1, y1)).save(buf, format="PNG")
        out[int(t["index"]) + 1] = buf.getvalue()
    return out


def _ask_tiles(page, iframe_el, iframe_box: dict, tiles: list[dict], prompt: str,
               log: Callable[[str], None]) -> list[int]:
    """Classify each unselected tile separately (1-based indices of matches)."""
    pending = [t for t in tiles if not t.get("selected")]
    # One screenshot of the whole challenge iframe: used for the whole-grid
    # opinion and to crop tiles (page.screenshot can miss iframes in headed).
    try:
        full = _shot_challenge(page, iframe_el)
    except Exception:
        full = None
    crops: list[tuple[int, bytes]] = []
    from_full = _crop_tiles_from_full(full, iframe_box, pending) if full else {}
    for t in pending:
        idx1 = int(t["index"]) + 1
        img = from_full.get(idx1) or _crop_tile(page, iframe_box, t)
        if img:
            crops.append((idx1, img))
    if not crops:
        return []
    # Whole-grid opinion: one call per model, global context, helps with
    # partially visible objects (claude-register-py montage idea).
    grid_votes: dict[int, list[bool]] = {}
    n = len(tiles)
    cols = 3 if n == 9 else (4 if n == 16 else max(1, int(round(n ** 0.5))))
    if full:
        grid_img = full
        try:
            import io
            from PIL import Image
            im = Image.open(io.BytesIO(full))
            if im.width > 800:
                im = im.resize((800, max(1, int(im.height * 800 / im.width))), Image.LANCZOS)
                buf = io.BytesIO()
                im.convert("RGB").save(buf, format="JPEG", quality=85)
                grid_img = buf.getvalue()
        except Exception:
            grid_img = full
        with ThreadPoolExecutor(max_workers=2) as pool:
            gf = pool.submit(_ask_grid_nums, grid_img, prompt, n, cols, _DEFAULT_CF_MODEL)
            qf = pool.submit(_ask_grid_nums, grid_img, prompt, n, cols, _FALLBACK_CF_MODEL)
            for fut in (gf, qf):
                try:
                    s = fut.result(timeout=60)
                except Exception:
                    s = None
                if s is not None:
                    for idx1 in [int(t["index"]) + 1 for t in tiles]:
                        grid_votes.setdefault(idx1, []).append(idx1 in s)
    # Fast path: when both grid models agree on a tile, trust them (saves
    # ~3 vision calls per tile, which matters for long multi-round challenges).
    matches: list[int] = []
    need_local: list[tuple[int, bytes]] = []
    for idx1, img in crops:
        gv = grid_votes.get(idx1) or []
        if len(gv) >= 2 and len(set(gv)) == 1:
            if gv[0]:
                matches.append(idx1)
        else:
            need_local.append((idx1, img))
    errors: list[str] = []
    if need_local:
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = [(idx1, pool.submit(_tile_is_match, img, prompt, grid_votes.get(idx1)))
                       for idx1, img in need_local]
            for idx1, fut in futures:
                try:
                    if fut.result(timeout=60):
                        matches.append(idx1)
                except Exception as exc:
                    errors.append(str(exc))
                    log(f"[captcha] tile {idx1} classify error: {exc}")
    if len(errors) == len(need_local) and not grid_votes:
        raise CaptchaError(f"vision model unavailable: {errors[0][:200]}")
    matches.sort()
    log(f"[captcha] tiles with '{prompt}': {matches}")
    return matches


def _shot_challenge(page, iframe_el) -> bytes | None:
    try:
        return iframe_el.screenshot(timeout=8000)
    except Exception as exc:
        err1 = exc
    try:
        box = iframe_el.bounding_box()
        if box:
            return page.screenshot(clip=box)
        err2 = "no box"
    except Exception as exc:
        err2 = exc
    return None


def _solve_challenge_round(page, iframe_el, log: Callable[[str], None]) -> int:
    frame = _frame_of(iframe_el)
    if frame is None:
        return 0
    time.sleep(1.0)
    try:
        text = frame.evaluate(_DETECT_PROMPT_JS)
    except Exception:
        text = ""
    prompt = parse_prompt(text)
    log(f"[captcha] challenge: {prompt!r}")
    if not prompt:
        prompt = "the requested object in the prompt"
    low_text = (text or "").lower()
    if "please try again" in low_text or "please select all matching images" in low_text:
        log("[captcha] previous answer rejected; reloading challenge")
        try:
            rr = frame.evaluate(
                "() => { const b = document.querySelector('#recaptcha-reload-button');"
                " if (!b) return null; const r = b.getBoundingClientRect();"
                " return {x: r.x, y: r.y, w: r.width, h: r.height}; }"
            )
            if rr:
                reload_box = iframe_el.bounding_box()
                if reload_box:
                    _real_click(page, reload_box["x"] + rr["x"] + rr["w"] / 2,
                                reload_box["y"] + rr["y"] + rr["h"] / 2)
                time.sleep(2.5)
                return 0
        except Exception:
            pass
    tiles = frame.evaluate(_TILES_JS) or []
    if not tiles:
        log("[captcha] no grid tiles found")
        return 0
    box = iframe_el.bounding_box()
    if not box:
        return 0
    clicks = 0
    stale_skips = 0
    for _round in range(12):
        frame = _frame_of(iframe_el)
        if frame is not None:
            try:
                tiles = frame.evaluate(_TILES_JS) or tiles
                text = frame.evaluate(_DETECT_PROMPT_JS) or text
            except Exception:
                pass
        try:
            fresh_box = iframe_el.bounding_box()
            if fresh_box:
                box = fresh_box
        except Exception:
            pass
        targets = _ask_tiles(page, iframe_el, box, tiles, prompt, log)
        if targets:
            for idx1 in targets:
                idx = idx1 - 1
                if idx < 0 or idx >= len(tiles):
                    continue
                t = tiles[idx]
                cx = box["x"] + t["x"] + t["w"] / 2
                cy = box["y"] + t["y"] + t["h"] / 2
                _real_click(page, cx, cy)
                clicks += 1
                log(f"[captcha] clicked tile {idx1}")
                time.sleep(0.35)
            time.sleep(1.5)
            # tiles may be replaced after click; refresh geometry
            continue
        # No new matching tiles: click the current action button (VERIFY/NEXT,
        # or SKIP when nothing matched). Its label changes after tiles are
        # selected, so read it live instead of using the stale prompt text.
        try:
            rect = None
            label = ""
            if frame is not None:
                try:
                    info = frame.evaluate(
                        "() => { const btns = [...document.querySelectorAll('button, #recaptcha-verify-button, [role=button]')];"
                        " let b = document.querySelector('#recaptcha-verify-button');"
                        " if (!b) b = btns.find(x => /verify|skip|next/i.test((x.innerText || x.textContent || '').trim()));"
                        " if (!b) return null; const r = b.getBoundingClientRect();"
                        " return {x: r.x, y: r.y, w: r.width, h: r.height, label: (b.innerText || b.textContent || '').trim()}; }"
                    )
                except Exception:
                    info = None
                if info:
                    rect = info
                    label = info.get("label", "") or ""
            if label.strip().lower().startswith("skip") and clicks > 0 and stale_skips < 3:
                # Tiles were already clicked this round, so the button should read
                # NEXT/VERIFY. If it still says SKIP, the dynamic grid likely just
                # refreshed: wait and classify the new tiles again.
                stale_skips += 1
                log("[captcha] button still SKIP after clicks; re-checking tiles")
                time.sleep(1.5)
                continue
            log(f"[captcha] no more matching tiles; clicking {label or 'VERIFY'}")
            if rect:
                _real_click(page, box["x"] + rect["x"] + rect["w"] / 2, box["y"] + rect["y"] + rect["h"] / 2)
            else:
                _real_click(page, box["x"] + box["width"] - 40, box["y"] + box["height"] - 28)
        except Exception as exc:
            log(f"[captcha] verify click issue: {exc}")
        time.sleep(2.5)
        break
    return clicks


def _reload_challenge(page, iframe_el) -> None:
    try:
        frame = _frame_of(iframe_el)
        if frame is None:
            return
        rr = frame.evaluate(
            "() => { const b = document.querySelector('#recaptcha-reload-button');"
            " if (!b) return null; const r = b.getBoundingClientRect();"
            " return {x: r.x, y: r.y, w: r.width, h: r.height}; }"
        )
        box = iframe_el.bounding_box()
        if rr and box:
            _real_click(page, box["x"] + rr["x"] + rr["w"] / 2, box["y"] + rr["y"] + rr["h"] / 2)
            time.sleep(2.5)
    except Exception:
        pass


def _click_checkbox(page, anchor) -> None:
    """Click the reCAPTCHA checkbox; fall back to a DOM click if the real
    mouse click did not open the challenge (seen in headed mode under xvfb)."""
    box = anchor.bounding_box()
    if box:
        _real_click(page, box["x"] + 28, box["y"] + box["height"] / 2)
    time.sleep(1.5)
    if _find_challenge_iframe(page):
        return
    try:
        fr = _frame_of(anchor)
        if fr is not None:
            fr.eval_on_selector(".recaptcha-checkbox", "e => e.click()")
    except Exception:
        pass
    time.sleep(0.5)


def solve_recaptcha(
    page,
    log: Callable[[str], None] = print,
    timeout_s: int = 240,
) -> str:
    """Solve the reCAPTCHA v2 widget on the current page. Returns the token."""
    deadline = time.time() + timeout_s
    if _read_token(page):
        return _read_token(page)
    anchor = _find_anchor_iframe(page)
    if anchor is None:
        time.sleep(2)
        anchor = _find_anchor_iframe(page)
    if anchor is None:
        raise CaptchaError("reCAPTCHA widget not found on page")
    box = anchor.bounding_box()
    if not box:
        raise CaptchaError("reCAPTCHA widget has no layout box")
    log("[captcha] clicking reCAPTCHA checkbox")
    _click_checkbox(page, anchor)
    time.sleep(0.5)

    rounds = 0
    stall = 0
    idle_since = time.time()
    while time.time() < deadline:
        token = _read_token(page)
        if token:
            log(f"[captcha] token obtained ({len(token)} chars)")
            return token
        chal = _find_challenge_iframe(page)
        if chal:
            idle_since = time.time()
            rounds += 1
            log(f"[captcha] challenge round {rounds}")
            clicks = 0
            try:
                clicks = _solve_challenge_round(page, chal, log)
            except CaptchaError as exc:
                if "vision model unavailable" in str(exc):
                    raise
                log(f"[captcha] round error: {exc}")
            if clicks == 0:
                stall += 1
            else:
                stall = 0
            if stall >= 2:
                log("[captcha] no progress; reloading challenge")
                _reload_challenge(page, chal)
                stall = 0
            time.sleep(1.5)
            continue
        # No challenge and no token: the checkbox may need another click
        # (for example after the challenge was dismissed by SKIP).
        if time.time() - idle_since > 5:
            log("[captcha] no challenge shown; re-clicking reCAPTCHA checkbox")
            fresh_box = anchor.bounding_box()
            if fresh_box:
                box = fresh_box
            _click_checkbox(page, anchor)
            idle_since = time.time()
        time.sleep(0.5)
    raise CaptchaError("reCAPTCHA was not solved before timeout")
