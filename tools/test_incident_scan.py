#!/usr/bin/env python3
"""Behavioural tests for tools/incident_scan.py (fixture RSS, no network)."""
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from incident_scan import cluster_incidents, merge_incidents, parse_rss

NOW = datetime(2026, 12, 17, tzinfo=timezone.utc)
TRACKED = {"CVE-2026-142748": {"vendor": "Microsoft", "product": ".NET Framework",
                               "name": "Microsoft .NET Framework Code Injection Vulnerability"}}

def rss(items):
    body = "".join(
        f"<item><title>{t}</title><link>{l}</link><pubDate>{d}</pubDate>"
        f"<description>{x}</description></item>" for t, l, d, x in items)
    return f"<rss><channel>{body}</channel></rss>".encode()

def main():
    worm = rss([
        ("Self-spreading worm exploits CVE-2026-142748 on IIS",
         "https://example.com/worm", "Tue, 15 Dec 2026 10:00:00 +0000", "worm"),
        ("NemesIIS exploitation automated", "https://example.com/b",
         "Tue, 15 Dec 2026 12:00:00 +0000", "uses CVE-2026-142748"),
        ("Unrelated flaw CVE-2026-999999 exploited", "https://example.com/c",
         "Tue, 15 Dec 2026 12:00:00 +0000", "not tracked"),
        ("Old CVE-2026-142748 news", "https://example.com/old",
         "Mon, 01 Dec 2026 12:00:00 +0000", "outside 14d window"),
        ("Breach with no CVE mentioned", "https://example.com/d",
         "Tue, 15 Dec 2026 12:00:00 +0000", "no cve here"),
    ])
    items = parse_rss(worm, "BleepingComputer") + parse_rss(rss([
        ("Worm CVE-2026-142748 research", "https://example.com/eset",
         "Tue, 15 Dec 2026 09:00:00 +0000", "origin")]), "WeLiveSecurity (ESET)")
    inc = cluster_incidents(items, TRACKED, NOW)
    assert len(inc) == 1, f"expected exactly 1 NemesIIS cluster, got {len(inc)}: {inc}"
    one = inc[0]
    assert one["cve"] == "CVE-2026-142748" and one["date"] == "2026-12-15"
    assert one["source_name"] == "WeLiveSecurity (ESET)", "origin source must win"
    assert "BleepingComputer" in one["also_sources"]
    assert "3 report(s)" in one["summary_en"] and "3 tin" in one["summary_vi"]
    assert one["tag_en"] == "Active exploitation"
    assert "example.com/worm" not in str(one["summary_en"]), "no RSS text republished"

    seed = [{"date": "2026-12-04", "title_en": "seed"}]
    merged = merge_incidents(seed, inc)
    assert [m["date"] for m in merged] == ["2026-12-15", "2026-12-04"]
    capped = merge_incidents(seed * 20, inc, cap=12)
    assert len(capped) == 12
    print("test_incident_scan: PASS (1 cluster from 3 worm reports, "
          "untracked/old/no-CVE dropped, seed merged, cap 12)")

if __name__ == "__main__":
    main()
