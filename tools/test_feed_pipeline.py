#!/usr/bin/env python3
"""Behaviour tests for the feed pipeline (window, schema, staleness).

These can fail: they drive the real select_recent / fingerprint /
freshness functions with synthetic data, and validate the committed
feed outputs against the pre-upgrade schema (backward compatibility:
same field names, additive fields only).

Run: python3 tools/test_feed_pipeline.py  (exit 0 = all pass)
"""
import copy
import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_feed  # noqa: E402
import check_feed_fresh  # noqa: E402

FAIL = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" - {detail}" if detail else ""))
    if not ok:
        FAIL.append(name)


def main():
    # 1. Window selection: newest 100 of 150, sorted, deterministic ties.
    vulns = [{"cveID": f"CVE-2026-{i:06d}",
              "dateAdded": (datetime(2026, 1, 1) + timedelta(days=i // 3)).strftime("%Y-%m-%d")}
             for i in range(150)]
    recent = build_feed.select_recent(vulns)
    check("window size is 100", len(recent) == 100, f"got {len(recent)}")
    check("window is newest-first",
          all(recent[i]["dateAdded"] >= recent[i + 1]["dateAdded"]
              for i in range(len(recent) - 1)))
    check("window drops the oldest 50",
          recent[-1]["cveID"] == "CVE-2026-000050", recent[-1]["cveID"])
    check("window selection is deterministic",
          build_feed.select_recent(list(reversed(vulns))) == recent)
    check("MAX_RECENT is at least 100", build_feed.MAX_RECENT >= 100)

    # 2. Fingerprint: clock drift is not a change, a new CVE is.
    feed = json.loads((ROOT / "feed.json").read_text(encoding="utf-8"))
    drifted = copy.deepcopy(feed)
    drifted["generated_at"] = "2099-01-01T00:00:00Z"
    if drifted["kev_recent"]:
        drifted["kev_recent"][0]["due_in_days"] = -999
        drifted["kev_recent"][0]["epss"] = 0.1234
    check("fingerprint ignores generated_at/due_in_days/epss drift",
          build_feed.substantive_fingerprint(feed)
          == build_feed.substantive_fingerprint(drifted))
    changed = copy.deepcopy(feed)
    changed["kev_recent"] = [{"cve": "CVE-2026-999999", "added": "2026-12-11",
                              "due": "2026-12-20", "ransomware": "Unknown"}] \
        + changed["kev_recent"]
    check("fingerprint changes when a KEV entry is added",
          build_feed.substantive_fingerprint(feed)
          != build_feed.substantive_fingerprint(changed))

    # 3. Stale detection, including the seed-fallback mask.
    now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
    fresh = {"generated_at": "2026-12-11T01:15:31Z", "kev_source": "live"}
    stale = {"generated_at": "2026-12-06T01:15:31Z", "kev_source": "live"}
    seeded = {"generated_at": "2026-12-11T11:59:00Z", "kev_source": "seed"}
    check("fresh feed passes watchdog", check_feed_fresh.check(fresh, now, 36)[0])
    ok, msg = check_feed_fresh.check(stale, now, 36)
    check("5-day-old feed fails watchdog", not ok, msg)
    check("seed fallback fails watchdog even when new",
          not check_feed_fresh.check(seeded, now, 36)[0])
    check("missing generated_at fails watchdog",
          not check_feed_fresh.check({"kev_source": "live"}, now, 36)[0])
    check("future generated_at fails watchdog",
          not check_feed_fresh.check(
              {"generated_at": "2026-12-12T00:00:00Z", "kev_source": "live"},
              now, 36)[0])

    # 4. Watchdog CLI end to end on a simulated stale feed file.
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "feed.json"
        p.write_text(json.dumps(stale), encoding="utf-8")
        r = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "check_feed_fresh.py"),
             "--feed", str(p), "--max-age-hours", "36",
             "--now", "2026-12-11T12:00:00Z"],
            capture_output=True, text=True)
        check("watchdog CLI exits 1 on stale feed", r.returncode == 1,
              r.stdout.strip())
        p.write_text(json.dumps(fresh), encoding="utf-8")
        r = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "check_feed_fresh.py"),
             "--feed", str(p), "--max-age-hours", "36",
             "--now", "2026-12-11T12:00:00Z"],
            capture_output=True, text=True)
        check("watchdog CLI exits 0 on fresh feed", r.returncode == 0,
              r.stdout.strip())

    # 5. Committed outputs: backward-compatible schema, window, RSS.
    old_top = {"schema", "generated_at", "generator", "kev_source",
               "kev_catalog_released", "data_policy", "stats", "featured",
               "kev_recent", "incidents", "match_rules", "watchlist",
               "sources"}
    check("feed.json keeps every pre-upgrade top-level field",
          old_top <= set(feed), f"missing {old_top - set(feed)}")
    check("schema string unchanged", feed["schema"] == "zeront-feed/2")
    old_stats = {"sites_tracked_vn", "warnings_sent", "replies_received",
                 "kev_total", "kev_new_this_week", "aggregates_updated"}
    check("stats keeps every pre-upgrade field",
          old_stats <= set(feed["stats"]))
    old_entry = {"cve", "vendor", "product", "name", "added", "due",
                 "due_in_days", "ransomware", "desc", "impact_vi",
                 "impact_en", "plain_vi", "link", "epss", "epss_pct"}
    check("every kev_recent entry keeps pre-upgrade fields",
          all(old_entry <= set(v) for v in feed["kev_recent"]))
    if feed.get("kev_source") == "live" and (feed["stats"]["kev_total"] or 0) >= 100:
        check("live kev_recent window holds 100 entries",
              len(feed["kev_recent"]) == 100, f"got {len(feed['kev_recent'])}")
    check("kev_recent sorted newest-first in committed feed",
          all(feed["kev_recent"][i]["added"] >= feed["kev_recent"][i + 1]["added"]
              for i in range(len(feed["kev_recent"]) - 1)))
    check("stats.kev_recent_count matches window",
          feed["stats"].get("kev_recent_count") == len(feed["kev_recent"]))

    rss = ET.parse(ROOT / "feed.xml")
    items = rss.getroot().findall("./channel/item")
    check("RSS parses and carries at least 100 items", len(items) >= 100,
          f"got {len(items)}")

    data_js = (ROOT / "data.js").read_text(encoding="utf-8")
    prefix = "window.ZERONT_DATA = "
    check("data.js keeps window.ZERONT_DATA shape", data_js.startswith(prefix))
    embedded = json.loads(data_js[len(prefix):].rstrip().rstrip(";"))
    check("data.js matches feed.json window and timestamp",
          embedded["generated_at"] == feed["generated_at"]
          and len(embedded["kev_recent"]) == len(feed["kev_recent"]))

    print()
    if FAIL:
        print(f"RESULT: {len(FAIL)} FAIL: {', '.join(FAIL)}")
        return 1
    print("RESULT: ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
