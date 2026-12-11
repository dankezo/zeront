#!/usr/bin/env python3
"""Stale-feed watchdog check.

Fails (exit 1) when feed.json is missing, unparseable, not built from
the live KEV catalog, or older than --max-age-hours. Used by
.github/workflows/feed-watchdog.yml and as a post-build gate in
update.yml, so a dead or silently degraded pipeline turns into a red
workflow (and an issue) instead of a quietly aging feed.

Run: python3 tools/check_feed_fresh.py [--feed feed.json]
     [--max-age-hours 36] [--now 2026-12-11T00:00:00Z]
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def parse_ts(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def check(feed, now, max_age_hours):
    """Return (ok, message). Pure function so tests can drive it."""
    if not isinstance(feed, dict):
        return False, "feed is not a JSON object"
    gen_raw = feed.get("generated_at")
    if not gen_raw:
        return False, "feed.json has no generated_at"
    try:
        gen = parse_ts(gen_raw)
    except (ValueError, TypeError):
        return False, f"generated_at {gen_raw!r} is not YYYY-MM-DDTHH:MM:SSZ"
    if feed.get("kev_source") != "live":
        return False, (f"kev_source is {feed.get('kev_source')!r}, not 'live' "
                       "(seed fallback data must never pass as fresh)")
    age_h = (now - gen).total_seconds() / 3600
    if age_h < 0:
        return False, f"generated_at {gen_raw} is {-age_h:.1f}h in the future"
    if age_h > max_age_hours:
        return False, (f"feed is stale: generated_at {gen_raw} is {age_h:.1f}h old "
                       f"(limit {max_age_hours}h)")
    return True, f"feed fresh: generated_at {gen_raw}, age {age_h:.1f}h (limit {max_age_hours}h)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed", default=str(ROOT / "feed.json"))
    ap.add_argument("--max-age-hours", type=float, default=36)
    ap.add_argument("--now", default=None,
                    help="override current time (YYYY-MM-DDTHH:MM:SSZ), for tests")
    args = ap.parse_args()
    now = parse_ts(args.now) if args.now else datetime.now(timezone.utc)
    try:
        feed = json.loads(Path(args.feed).read_text(encoding="utf-8"))
    except Exception as e:
        print(f"FAIL: cannot read {args.feed}: {e}")
        return 1
    ok, msg = check(feed, now, args.max_age_hours)
    print(("PASS " if ok else "FAIL ") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
