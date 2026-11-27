#!/usr/bin/env python3
"""Monitor bug-bounty platforms for new public programs and send Discord alerts.

Platforms (bbscope codes): h1 (HackerOne), bc (Bugcrowd), it (Intigriti),
ywh (YesWeHack). Select one per invocation with --platform (default: h1).

Usage:
    python3 program-monitor.py --platform h1               # Single check and notify
    python3 program-monitor.py --platform bc --daemon      # Run continuously (always-on)
    python3 program-monitor.py --platform it --dry-run     # Check without sending webhooks
    python3 program-monitor.py --platform ywh --bounty-only# BBPs only (skip VDPs)
    python3 program-monitor.py --platform h1 --wildcard-only
    python3 program-monitor.py --platform h1 --reset       # Clear state, re-seed next run
    python3 program-monitor.py --platform h1 --list [-v]   # Show tracked programs
    python3 program-monitor.py --platform h1 --stats       # Counts and last check time
    python3 program-monitor.py --platform h1 --test-webhook
    python3 program-monitor.py --platform h1 --webhook-url <url>

Data source: BBScope API (aggregates H1/Bugcrowd/Intigriti/YesWeHack directories).
State: ~/.program-monitor/<platform>/state.json
Logs:  ~/.program-monitor/<platform>/monitor.log (daemon mode)
PID:   ~/.program-monitor/<platform>/pid (daemon mode)
Webhook: --webhook-url flag > per-platform DISCORD_<PLATFORM>_MONITOR_WEBHOOK_URL env > .env file
"""

from __future__ import annotations

import argparse
import fcntl
import json
import logging
import os
import signal
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

# Platform configuration: bbscope platform code -> metadata.
# Each platform notifies its own Discord webhook secret.
PLATFORMS: dict[str, dict[str, str]] = {
    "h1":  {"label": "HackerOne",  "base_url": "https://hackerone.com",      "webhook_env": "DISCORD_H1_MONITOR_WEBHOOK_URL"},
    "bc":  {"label": "Bugcrowd",   "base_url": "https://bugcrowd.com",       "webhook_env": "DISCORD_BC_MONITOR_WEBHOOK_URL"},
    "it":  {"label": "Intigriti",  "base_url": "https://app.intigriti.com",  "webhook_env": "DISCORD_IT_MONITOR_WEBHOOK_URL"},
    "ywh": {"label": "YesWeHack",  "base_url": "https://yeswehack.com",      "webhook_env": "DISCORD_YWH_MONITOR_WEBHOOK_URL"},
}
DEFAULT_PLATFORM = "h1"

# These are rebound per-platform by set_platform() in main() before any use.
PLATFORM = DEFAULT_PLATFORM
STATE_DIR = Path.home() / ".program-monitor" / PLATFORM
STATE_FILE = STATE_DIR / "state.json"
LOCK_FILE = STATE_DIR / "monitor.lock"
PID_FILE = STATE_DIR / "pid"
LOG_FILE = STATE_DIR / "monitor.log"


def set_platform(platform: str) -> None:
    """Point global platform + state paths at the selected platform."""
    global PLATFORM, STATE_DIR, STATE_FILE, LOCK_FILE, PID_FILE, LOG_FILE
    PLATFORM = platform
    STATE_DIR = Path.home() / ".program-monitor" / platform
    STATE_FILE = STATE_DIR / "state.json"
    LOCK_FILE = STATE_DIR / "monitor.lock"
    PID_FILE = STATE_DIR / "pid"
    LOG_FILE = STATE_DIR / "monitor.log"


def platform_label() -> str:
    return PLATFORMS[PLATFORM]["label"]


BBSCOPE_API = "https://bbscope.com/api/v1"
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
)

# Minimum plausible program count from BBScope. If the API returns fewer than
# this, treat it as an API error rather than a mass program removal.
MIN_PROGRAM_THRESHOLD = 50

# Discord embed colors
COLOR_BBP = 3066993  # green
COLOR_VDP = 9807270  # grey
COLOR_SUMMARY = 3447003  # blue
COLOR_TEST = 16776960  # yellow

# Discord limits
DISCORD_MAX_EMBEDS = 10
DISCORD_MAX_TITLE = 256
DISCORD_MAX_DESC = 4096

DEFAULT_INTERVAL = 300  # 5 minutes

log = logging.getLogger("h1-monitor")

# Daemon shutdown flag
_shutdown = False


def _signal_handler(signum: int, _frame: Any) -> None:
    global _shutdown
    sig_name = signal.Signals(signum).name
    log.info("received %s, shutting down gracefully", sig_name)
    _shutdown = True


# ── Logging ───────────────────────────────────────────────────────────────


def setup_logging(daemon: bool, verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s %(levelname)s %(message)s"
    datefmt = "%Y-%m-%dT%H:%M:%S"

    root = logging.getLogger("h1-monitor")
    root.setLevel(level)
    root.handlers.clear()

    # Always log to stderr
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(logging.Formatter(fmt, datefmt=datefmt))
    root.addHandler(stderr_handler)

    # In daemon mode, also log to file with rotation
    if daemon:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3
        )
        file_handler.setFormatter(logging.Formatter(fmt, datefmt=datefmt))
        root.addHandler(file_handler)


# ── File locking ──────────────────────────────────────────────────────────


class LockError(RuntimeError):
    pass


class FileLock:
    """Non-blocking exclusive file lock via fcntl. Prevents concurrent runs."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._fd: int | None = None

    def acquire(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._fd = os.open(str(self._path), os.O_CREAT | os.O_RDWR)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self._fd)
            self._fd = None
            raise LockError(
                f"another instance is running (lock: {self._path})"
            )

    def release(self) -> None:
        if self._fd is not None:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            os.close(self._fd)
            self._fd = None
            try:
                self._path.unlink(missing_ok=True)
            except OSError:
                pass

    def __enter__(self) -> FileLock:
        self.acquire()
        return self

    def __exit__(self, *_: Any) -> None:
        self.release()


# ── HTTP ──────────────────────────────────────────────────────────────────


def request_json(url: str, retries: int = 4) -> Any:
    """GET JSON with exponential backoff on transient errors."""
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    last: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            last = exc
            if exc.code in {429, 500, 502, 503, 504}:
                # Respect Retry-After header if present
                retry_after = exc.headers.get("Retry-After") if hasattr(exc, "headers") else None
                if retry_after:
                    try:
                        wait = float(retry_after)
                    except (ValueError, TypeError):
                        wait = 2 * (attempt + 1)
                else:
                    wait = 2 * (attempt + 1)
                log.debug("HTTP %d for %s, retrying in %ds", exc.code, url, wait)
                time.sleep(wait)
                continue
            raise
        except (urllib.error.URLError, OSError) as exc:
            last = exc
            wait = 2 * (attempt + 1)
            log.debug("network error for %s: %s, retrying in %ds", url, exc, wait)
            time.sleep(wait)
        except Exception as exc:
            last = exc
            log.debug("unexpected error for %s: %s", url, exc)
            time.sleep(2 * (attempt + 1))
    assert last is not None
    raise last


# ── BBScope API ───────────────────────────────────────────────────────────


def fetch_programs() -> list[dict[str, Any]]:
    """Fetch all public programs for the selected platform via BBScope."""
    data = request_json(f"{BBSCOPE_API}/programs?format=json")
    programs = data.get("programs", [])
    return [p for p in programs if p.get("platform") == PLATFORM]


def fetch_program_detail(handle: str) -> dict[str, Any] | None:
    """Fetch scope detail for a single program. Returns None on failure."""
    encoded = urllib.parse.quote(urllib.parse.unquote(handle), safe="")
    try:
        return request_json(f"{BBSCOPE_API}/programs/{PLATFORM}/{encoded}")
    except Exception as exc:
        log.debug("failed to fetch detail for %s: %s", handle, exc)
        return None


def has_wildcard(detail: dict[str, Any]) -> bool:
    for item in detail.get("in_scope") or []:
        raw = str(item.get("target_raw") or item.get("target") or "")
        if "*" in raw:
            return True
    return False


# ── State management ──────────────────────────────────────────────────────


def load_state() -> dict[str, Any]:
    if not STATE_FILE.exists():
        return {
            "seen_handles": {},
            "last_check": None,
            "created": datetime.now(timezone.utc).isoformat(),
        }
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as exc:
        # Corrupted state file — back it up and start fresh
        backup = STATE_FILE.with_suffix(f".corrupt-{int(time.time())}.json")
        log.warning("state file corrupted (%s), backing up to %s", exc, backup.name)
        try:
            STATE_FILE.rename(backup)
        except OSError:
            pass
        return {
            "seen_handles": {},
            "last_check": None,
            "created": datetime.now(timezone.utc).isoformat(),
            "_recovered_from": str(backup),
        }


def save_state(state: dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    tmp.rename(STATE_FILE)


# ── Webhook URL resolution ────────────────────────────────────────────────


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a .env file, handling comments, blank lines, and quoted values."""
    result: dict[str, str] = {}
    if not path.exists():
        return result
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        # Strip surrounding quotes if present
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        result[key] = val
    return result


def resolve_webhook_url(args: argparse.Namespace) -> str | None:
    """Resolve the platform's webhook URL: flag > env var > .env file."""
    if args.webhook_url:
        return args.webhook_url
    env_name = PLATFORMS[PLATFORM]["webhook_env"]
    url = os.environ.get(env_name)
    if url:
        return url
    # Fall back to a .env beside the script or in a parent dir (local use)
    for env_file in (
        Path(__file__).resolve().parent / ".env",
        Path(__file__).resolve().parents[1] / ".env",
    ):
        env_vars = parse_env_file(env_file)
        if env_vars.get(env_name):
            return env_vars[env_name]
    return None


# ── Discord webhook ──────────────────────────────────────────────────────


def _post_webhook(webhook_url: str, payload: dict[str, Any]) -> bool:
    """POST a single webhook payload with rate-limit handling."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )
    max_retries = 3
    for attempt in range(max_retries):
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status in {200, 204}:
                    return True
                log.warning("webhook returned unexpected %d", resp.status)
                return False
        except urllib.error.HTTPError as exc:
            raw_retry = exc.headers.get("Retry-After") if hasattr(exc, "headers") else None
            try:
                retry_after = float(raw_retry) if raw_retry else None
            except (ValueError, TypeError):
                retry_after = None
            if exc.code == 429:
                wait = retry_after if retry_after else 2.0
                log.debug("Discord rate limited, waiting %.1fs", wait)
                time.sleep(wait)
                continue
            if exc.code >= 500 and attempt < max_retries - 1:
                wait = retry_after if retry_after else 2.0 * (attempt + 1)
                log.debug("webhook %d, retrying in %.1fs", exc.code, wait)
                time.sleep(wait)
                continue
            log.error("webhook HTTP %d: %s", exc.code, exc.read(200).decode("utf-8", "replace"))
            return False
        except Exception as exc:
            log.error("webhook error: %s: %s", type(exc).__name__, getattr(exc, "reason", str(exc)))
            if attempt < max_retries - 1:
                time.sleep(1)
                continue
            return False
    return False


def send_discord_webhook(
    webhook_url: str, new_programs: list[dict[str, Any]]
) -> bool:
    """Send Discord embeds for new programs, batched to respect limits."""
    if not new_programs:
        return True

    bbp = [p for p in new_programs if p.get("is_bbp")]
    vdp = [p for p in new_programs if not p.get("is_bbp")]

    summary_embed = {
        "title": f"{platform_label()} — New Programs Alert",
        "description": (
            f"**{len(new_programs)}** new program(s) detected\n"
            f"BBP: **{len(bbp)}** | VDP: **{len(vdp)}**"
        ),
        "color": COLOR_SUMMARY,
        "footer": {"text": "h1-program-monitor"},
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    program_embeds = []
    for p in new_programs:
        is_bbp = p.get("is_bbp", False)
        handle = p.get("handle", "?")
        url = p.get("url") or f"{PLATFORMS[PLATFORM]['base_url']}/{handle}"
        in_scope = p.get("in_scope_count", "?")
        out_scope = p.get("out_of_scope_count", "?")
        categories = p.get("categories") or []
        has_wc = p.get("_has_wildcard")

        desc_parts = [
            f"**Type:** {'Bounty' if is_bbp else 'VDP'}",
            f"**Scope:** {in_scope} in / {out_scope} out",
        ]
        if has_wc is not None:
            desc_parts.append(f"**Wildcard:** {'Yes' if has_wc else 'No'}")
        if categories:
            desc_parts.append(
                f"**Categories:** {', '.join(str(c) for c in categories[:6])}"
            )
        desc_parts.append(f"[Open program]({url})")

        title = str(handle)[:DISCORD_MAX_TITLE]
        desc = "\n".join(desc_parts)[:DISCORD_MAX_DESC]

        program_embeds.append(
            {"title": title, "description": desc, "color": COLOR_BBP if is_bbp else COLOR_VDP}
        )

    # Batch into groups of max 10 embeds per message
    all_embeds = [summary_embed] + program_embeds
    ok = True
    for i in range(0, len(all_embeds), DISCORD_MAX_EMBEDS):
        batch = all_embeds[i : i + DISCORD_MAX_EMBEDS]
        if not _post_webhook(webhook_url, {"embeds": batch}):
            ok = False
        # Rate limit: wait between batches
        if i + DISCORD_MAX_EMBEDS < len(all_embeds):
            time.sleep(1.5)
    return ok


# ── Enrichment ────────────────────────────────────────────────────────────


def enrich_with_wildcards(programs: list[dict[str, Any]]) -> None:
    """Fetch scope details for new programs to check for wildcard assets."""
    for p in programs:
        handle = p.get("handle", "")
        if not handle:
            continue
        detail = fetch_program_detail(handle)
        if detail:
            p["_has_wildcard"] = has_wildcard(detail)
            p["_in_scope_items"] = [
                str(item.get("target_raw") or item.get("target") or "")
                for item in (detail.get("in_scope") or [])
            ]
        time.sleep(0.3)


# ── State entry builders ─────────────────────────────────────────────────


def program_to_state_entry(
    p: dict[str, Any],
    prev: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a state entry, preserving first_seen and has_wildcard from existing."""
    now = datetime.now(timezone.utc).isoformat()
    entry: dict[str, Any] = {
        "url": p.get("url", ""),
        "is_bbp": p.get("is_bbp", False),
        "in_scope_count": p.get("in_scope_count", 0),
        "out_of_scope_count": p.get("out_of_scope_count", 0),
        "categories": p.get("categories") or [],
        "first_seen": (prev.get("first_seen") if prev else None) or now,
        "last_seen": now,
    }
    # Preserve has_wildcard: new enrichment > existing state > absent
    if p.get("_has_wildcard") is not None:
        entry["has_wildcard"] = p["_has_wildcard"]
    elif prev and "has_wildcard" in prev:
        entry["has_wildcard"] = prev["has_wildcard"]
    return entry


def merge_state(
    existing: dict[str, dict[str, Any]],
    programs: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Merge API response into existing state, preserving persistent fields."""
    merged = dict(existing)
    for p in programs:
        handle = p.get("handle", "")
        if not handle:
            continue
        prev = merged.get(handle)
        merged[handle] = program_to_state_entry(p, prev)
    return merged


# ── Commands ──────────────────────────────────────────────────────────────


def cmd_check(args: argparse.Namespace) -> int:
    state = load_state()
    seen_handles = state.get("seen_handles", {})
    seen_keys = set(seen_handles.keys())

    log.info("fetching %s programs from BBScope", platform_label())
    try:
        programs = fetch_programs()
    except Exception as exc:
        log.error("failed to fetch programs: %s", exc)
        return 1

    log.info("found %d public %s programs", len(programs), platform_label())

    # Guard against API returning empty/partial data
    if len(programs) < MIN_PROGRAM_THRESHOLD and seen_keys:
        log.warning(
            "BBScope returned only %d programs (threshold: %d) — "
            "possible API error, skipping state update",
            len(programs),
            MIN_PROGRAM_THRESHOLD,
        )
        state["last_check"] = datetime.now(timezone.utc).isoformat()
        save_state(state)
        return 0

    current_handles = {p.get("handle", "") for p in programs if p.get("handle")}
    new_handles = current_handles - seen_keys
    removed_handles = seen_keys - current_handles
    new_programs = [p for p in programs if p.get("handle") in new_handles]

    if removed_handles:
        log.info(
            "%d program(s) no longer in API: %s",
            len(removed_handles),
            ", ".join(sorted(removed_handles)[:10]),
        )

    # First run: seed state without notifications
    if not seen_keys:
        log.info("first run — seeding %d programs (no notifications)", len(programs))
        state["seen_handles"] = merge_state({}, programs)
        state["last_check"] = datetime.now(timezone.utc).isoformat()
        save_state(state)
        return 0

    if not new_programs:
        log.info("no new programs")
        state["seen_handles"] = merge_state(seen_handles, programs)
        state["last_check"] = datetime.now(timezone.utc).isoformat()
        save_state(state)
        return 0

    # Enrich new programs with wildcard scope info
    log.info("enriching %d new program(s) with scope details", len(new_programs))
    enrich_with_wildcards(new_programs)

    # Apply notification filters
    notify_programs = list(new_programs)
    if args.bounty_only:
        notify_programs = [p for p in notify_programs if p.get("is_bbp")]
    if args.wildcard_only:
        notify_programs = [p for p in notify_programs if p.get("_has_wildcard")]

    bbp_count = sum(1 for p in notify_programs if p.get("is_bbp"))
    vdp_count = len(notify_programs) - bbp_count
    log.info(
        "new: %d total, %d after filters (%d BBP, %d VDP)",
        len(new_programs),
        len(notify_programs),
        bbp_count,
        vdp_count,
    )
    for p in notify_programs:
        handle = p.get("handle", "?")
        kind = "BBP" if p.get("is_bbp") else "VDP"
        wc = " [wildcard]" if p.get("_has_wildcard") else ""
        log.info("  + %s (%s)%s", handle, kind, wc)

    webhook_ok = True
    if notify_programs and not args.dry_run:
        webhook_url = resolve_webhook_url(args)
        if webhook_url:
            webhook_ok = send_discord_webhook(webhook_url, notify_programs)
            log.info(
                "discord: %s (%d program(s))",
                "sent" if webhook_ok else "partial failure",
                len(notify_programs),
            )
        else:
            webhook_ok = False
            log.error(
                "no webhook URL — set %s or use --webhook-url",
                PLATFORMS[PLATFORM]["webhook_env"],
            )

    # Merge state: if webhook failed, exclude new programs so they retry next cycle
    if webhook_ok:
        state["seen_handles"] = merge_state(seen_handles, programs)
    else:
        existing_only = [p for p in programs if p.get("handle") not in new_handles]
        state["seen_handles"] = merge_state(seen_handles, existing_only)
        log.warning(
            "webhook failed — %d new program(s) will retry next cycle",
            len(new_handles),
        )
    state["last_check"] = datetime.now(timezone.utc).isoformat()
    save_state(state)

    # Machine-readable summary
    summary = {
        "new_total": len(new_programs),
        "notified": len(notify_programs),
        "bbp": bbp_count,
        "vdp": vdp_count,
        "handles": [p.get("handle") for p in notify_programs],
    }
    log.debug("summary: %s", json.dumps(summary))
    return 0


def cmd_daemon(args: argparse.Namespace) -> int:
    """Run check loop continuously at the configured interval."""
    interval = args.interval
    log.info("starting daemon (interval=%ds, pid=%d)", interval, os.getpid())

    # Write PID file
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(str(os.getpid()), encoding="utf-8")

    # Register signal handlers
    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGHUP, _signal_handler)

    check_count = 0
    error_count = 0

    try:
        while not _shutdown:
            check_count += 1
            log.info("check #%d starting", check_count)
            try:
                result = cmd_check(args)
                if result != 0:
                    error_count += 1
                    log.warning(
                        "check #%d failed (exit=%d, errors=%d/%d)",
                        check_count,
                        result,
                        error_count,
                        check_count,
                    )
                else:
                    log.info("check #%d complete", check_count)
            except LockError:
                log.warning("check #%d skipped — another instance holds the lock", check_count)
            except Exception as exc:
                error_count += 1
                log.error("check #%d crashed: %s", check_count, exc, exc_info=True)

            # Interruptible sleep: check _shutdown every second
            for _ in range(interval):
                if _shutdown:
                    break
                time.sleep(1)
    finally:
        try:
            PID_FILE.unlink(missing_ok=True)
        except OSError:
            pass
        log.info(
            "daemon stopped (checks=%d, errors=%d)", check_count, error_count
        )

    return 0


def cmd_reset(_args: argparse.Namespace) -> int:
    if STATE_FILE.exists():
        STATE_FILE.unlink()
        log.info("state cleared — next run will seed with current programs")
    else:
        log.info("no state file found")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    state = load_state()
    seen = state.get("seen_handles", {})
    if not seen:
        print("No programs tracked. Run a check first.")
        return 0

    bbp = {h: v for h, v in seen.items() if v.get("is_bbp")}
    vdp = {h: v for h, v in seen.items() if not v.get("is_bbp")}
    wc = {h: v for h, v in seen.items() if v.get("has_wildcard")}

    print(
        f"Tracked: {len(seen)} ({len(bbp)} BBP, {len(vdp)} VDP, {len(wc)} wildcard)"
    )
    print(f"Last check: {state.get('last_check', 'never')}")

    if args.verbose:
        for handle in sorted(seen):
            info = seen[handle]
            kind = "BBP" if info.get("is_bbp") else "VDP"
            scope = info.get("in_scope_count", "?")
            wc_flag = " [wc]" if info.get("has_wildcard") else ""
            first = info.get("first_seen", "?")[:10]
            print(f"  {handle} ({kind}, {scope} assets{wc_flag}, since {first})")
    return 0


def cmd_stats(_args: argparse.Namespace) -> int:
    state = load_state()
    seen = state.get("seen_handles", {})
    bbp = sum(1 for v in seen.values() if v.get("is_bbp"))
    vdp = len(seen) - bbp
    wc = sum(1 for v in seen.values() if v.get("has_wildcard"))
    daemon_running = PID_FILE.exists()
    daemon_pid = None
    if daemon_running:
        try:
            daemon_pid = int(PID_FILE.read_text().strip())
            # Verify PID is actually alive
            os.kill(daemon_pid, 0)
        except (ValueError, ProcessLookupError, PermissionError):
            daemon_running = False
            daemon_pid = None
    print(
        json.dumps(
            {
                "total": len(seen),
                "bbp": bbp,
                "vdp": vdp,
                "wildcard": wc,
                "last_check": state.get("last_check"),
                "state_file": str(STATE_FILE),
                "daemon_running": daemon_running,
                "daemon_pid": daemon_pid,
            },
            indent=2,
        )
    )
    return 0


def cmd_test_webhook(args: argparse.Namespace) -> int:
    webhook_url = resolve_webhook_url(args)
    if not webhook_url:
        log.error(
            "no webhook URL — set %s or use --webhook-url",
            PLATFORMS[PLATFORM]["webhook_env"],
        )
        return 1
    test_embed = {
        "title": f"{platform_label()} Monitor — Test",
        "description": (
            "Webhook connectivity verified.\n"
            f"**Time:** {datetime.now(timezone.utc).isoformat()}\n"
            f"**Host:** {os.uname().nodename}"
        ),
        "color": COLOR_TEST,
        "footer": {"text": "h1-program-monitor --test-webhook"},
    }
    ok = _post_webhook(webhook_url, {"embeds": [test_embed]})
    if ok:
        log.info("test webhook sent successfully")
    else:
        log.error("test webhook failed")
    return 0 if ok else 1


# ── CLI ───────────────────────────────────────────────────────────────────


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument(
        "--daemon", action="store_true", help="Run continuously (always-on mode)"
    )
    p.add_argument(
        "--interval",
        type=int,
        default=DEFAULT_INTERVAL,
        help=f"Poll interval in seconds for daemon mode (default: {DEFAULT_INTERVAL})",
    )
    p.add_argument("--dry-run", action="store_true", help="Check without sending webhooks")
    p.add_argument("--reset", action="store_true", help="Clear state file")
    p.add_argument("--list", action="store_true", help="List tracked programs")
    p.add_argument("--stats", action="store_true", help="Show counts and last check time")
    p.add_argument(
        "--test-webhook", action="store_true", help="Send a test message to Discord"
    )
    p.add_argument("--bounty-only", action="store_true", help="Only notify for bounty programs")
    p.add_argument(
        "--wildcard-only",
        action="store_true",
        help="Only notify for programs with wildcard scope",
    )
    p.add_argument("--webhook-url", help="Discord webhook URL override")
    p.add_argument(
        "--platform",
        choices=list(PLATFORMS),
        default=DEFAULT_PLATFORM,
        help=f"bbscope platform to monitor (default: {DEFAULT_PLATFORM})",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    set_platform(args.platform)
    setup_logging(daemon=args.daemon, verbose=args.verbose)

    if args.reset:
        return cmd_reset(args)
    if args.list:
        return cmd_list(args)
    if args.stats:
        return cmd_stats(args)
    if args.test_webhook:
        return cmd_test_webhook(args)

    # Acquire exclusive lock for check and daemon modes
    lock = FileLock(LOCK_FILE)
    try:
        lock.acquire()
    except LockError as exc:
        log.error("%s", exc)
        return 1

    try:
        if args.daemon:
            return cmd_daemon(args)
        return cmd_check(args)
    finally:
        lock.release()


if __name__ == "__main__":
    raise SystemExit(main())
