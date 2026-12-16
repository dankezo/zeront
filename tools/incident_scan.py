#!/usr/bin/env python3
"""Automated incident scanning for the Zeront feed.

Scans reputable security-news RSS feeds, keeps only items that mention a
CVE Zeront already tracks (KEV recent + featured), clusters them by CVE
so one event reported by many outlets becomes ONE incident, and renders
short EN/VI summaries from cluster facts only - never republishing RSS
text. Hand-curated seed incidents (data/incidents.json) are merged in by
the caller. Stdlib only; every network failure degrades to "no auto
incidents", never to a failed feed build.
"""
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

FEEDS = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "SecurityAffairs": "https://securityaffairs.com/feed",
    "WeLiveSecurity (ESET)": "https://www.welivesecurity.com/feed/",
    "Krebs on Security": "https://krebsonsecurity.com/feed/",
    "SecurityWeek": "https://www.securityweek.com/feed/",
}
# Prefer the originating research outlet as the cluster's source link.
SOURCE_PRIORITY = ["WeLiveSecurity (ESET)", "Krebs on Security",
                   "BleepingComputer", "The Hacker News",
                   "SecurityAffairs", "SecurityWeek"]
WINDOW_DAYS = 14
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
ESC_RE = re.compile(
    r"\b(worm|self-spreading|mass exploitation|actively exploited|"
    r"ransomware|data breach|breached|zero-day)\b", re.I)
TAG_RE = re.compile(r"<[^>]+>")


def parse_rss(xml_bytes, source):
    """RSS bytes -> [{source,title,link,date(datetime|None),text}]."""
    root = ET.fromstring(xml_bytes)
    items = []
    for it in root.findall(".//item"):
        title = (it.findtext("title") or "").strip()
        desc = TAG_RE.sub(" ", it.findtext("description") or "")
        link = (it.findtext("link") or "").strip()
        raw_date = (it.findtext("pubDate") or "").strip()
        try:
            date = parsedate_to_datetime(raw_date)
            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)
        except Exception:
            date = None
        if title and link:
            items.append({"source": source, "title": title, "link": link,
                          "date": date, "text": title + " " + desc})
    return items


def fetch_items(feeds=FEEDS, opener=None):
    items, stats = [], {}
    for name, url in feeds.items():
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "zeront-incident-scan/1.0"})
            if opener is not None:
                raw = opener(url)
            else:
                with urllib.request.urlopen(req, timeout=20) as r:
                    raw = r.read()
            got = parse_rss(raw, name)
            items.extend(got)
            stats[name] = len(got)
        except Exception as e:  # one dead feed must not kill the build
            stats[name] = f"FAIL {type(e).__name__}"
            print(f"incident scan: {name} failed ({e})", file=sys.stderr)
    return items, stats


def cluster_incidents(items, tracked, now, window_days=WINDOW_DAYS):
    """tracked: {CVE: {vendor, product, name}}. Returns incident dicts in
    the data/incidents.json schema, newest first, one per CVE cluster."""
    cutoff = now - timedelta(days=window_days)
    clusters = {}
    for it in items:
        if it["date"] is None or it["date"] < cutoff or it["date"] > now + timedelta(days=1):
            continue
        mentioned = [c.upper() for c in CVE_RE.findall(it["text"])]
        matched = [c for c in dict.fromkeys(mentioned) if c in tracked]
        if not matched:
            continue
        # Primary CVE: first tracked CVE named in the title, else first
        # tracked CVE mentioned anywhere.
        in_title = [c.upper() for c in CVE_RE.findall(it["title"])]
        primary = next((c for c in in_title if c in tracked), matched[0])
        clusters.setdefault(primary, []).append(it)

    incidents = []
    for cve, group in clusters.items():
        group.sort(key=lambda x: x["date"])
        rep = min(group, key=lambda x: (
            SOURCE_PRIORITY.index(x["source"])
            if x["source"] in SOURCE_PRIORITY else len(SOURCE_PRIORITY),
            0 if ESC_RE.search(x["title"]) else 1,
            x["date"]))
        sources = sorted({g["source"] for g in group})
        latest = max(g["date"] for g in group)
        escalation = any(ESC_RE.search(g["title"]) for g in group)
        info = tracked.get(cve, {})
        product = " ".join(x for x in (info.get("vendor", ""),
                                       info.get("product", "")) if x) or cve
        if len(product) > 64:
            product = product[:61].rsplit(" ", 1)[0] + "..."
        n = len(group)
        incidents.append({
            "date": latest.strftime("%Y-%m-%d"),
            "source_name": rep["source"],
            "source_url": rep["link"],
            "also_sources": [s for s in sources if s != rep["source"]],
            "cve": cve,
            "auto": True,
            "tag_en": "Active exploitation" if escalation else "Exploitation reported",
            "tag_vi": "Đang bị khai thác" if escalation else "Có báo cáo khai thác",
            "title_en": f"{product} ({cve}): exploitation in the wild reported",
            "title_vi": f"{product} ({cve}): có báo cáo đang bị khai thác ngoài thực tế",
            "summary_en": (
                f"{n} report(s) from {len(sources)} security outlet(s) in the "
                f"last {window_days} days link {cve} ({info.get('name', product)}) "
                f"to real-world exploitation. Zeront tracks this flaw in its "
                f"KEV radar; patch or mitigate per vendor guidance."),
            "summary_vi": (
                f"{n} tin từ {len(sources)} nguồn báo chí bảo mật trong "
                f"{window_days} ngày qua gắn {cve} ({info.get('name', product)}) "
                f"với khai thác ngoài thực tế. Zeront đang theo dõi lỗ hổng này "
                f"trên radar KEV; hãy vá hoặc giảm thiểu theo hướng dẫn của hãng."),
        })
    incidents.sort(key=lambda x: x["date"], reverse=True)
    return incidents


def scan_incidents(tracked, now=None, feeds=FEEDS, opener=None):
    now = now or datetime.now(timezone.utc)
    items, stats = fetch_items(feeds, opener=opener)
    incidents = cluster_incidents(items, tracked, now)
    print(f"incident scan: {sum(v for v in stats.values() if isinstance(v, int))} "
          f"items from {len(feeds)} feeds, {len(incidents)} CVE cluster(s) kept",
          file=sys.stderr)
    return incidents


def merge_incidents(seed, auto, cap=12):
    """Seed (hand-curated) + auto clusters, newest first, capped. A seed
    item naming the same CVE as an auto cluster wins (human text first)."""
    seed_cves = {s.get("cve") for s in seed if s.get("cve")}
    merged = list(seed) + [a for a in auto if a.get("cve") not in seed_cves]
    merged.sort(key=lambda x: x.get("date", ""), reverse=True)
    return merged[:cap]
