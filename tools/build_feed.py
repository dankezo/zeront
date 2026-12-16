#!/usr/bin/env python3
"""Zeront feed builder.

Pulls the CISA KEV catalog (public), merges SecuScan aggregate scan
figures (data/aggregates.json) and the hand-tracked featured items
(data/featured.json), attaches auto-derived match rules from
tools/coverage-proposal.json (output of tools/gen_coverage.py, from
NVD CPE data) to kev_recent entries and emits the rest as a top-level
match_rules array, and writes:

  feed.json  - machine-readable feed for agents and developers
  feed.xml   - RSS 2.0 feed
  data.js    - window.ZERONT_DATA for the radar page

Data policy: aggregates only. No individual website is ever named.
Run: python3 tools/build_feed.py
"""
import argparse
import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# kev_recent is the newest MAX_RECENT catalog entries by dateAdded.
# No day cutoff: a fixed day window silently shrinks below the promised
# count whenever KEV additions slow down (weekends, holidays).
MAX_RECENT = 100
# With --if-changed (the scheduled workflow), a run whose substantive
# content matches the committed feed rewrites nothing and commits
# nothing, unless the committed feed is at least this old. The heartbeat
# bound keeps generated_at honest for the stale-feed watchdog while
# hourly runs stay commit-free when the catalog has not moved.
HEARTBEAT_HOURS = 20


def fetch_kev():
    req = urllib.request.Request(KEV_URL, headers={"User-Agent": "zeront-feed-builder/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def cve_link(cve):
    return f"https://www.cve.org/CVERecord?id={cve}"


EPSS_URL = "https://api.first.org/data/v1/epss"
CVEAWG_URL = "https://cveawg.mitre.org/api/cve/"


def _get_json(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "zeront-feed-builder/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def fetch_epss(cves):
    """EPSS exploitation probability (FIRST.org) for a list of CVEs.
    Returns {cve: (epss 0..1, percentile 0..100)}. Empty dict on failure."""
    if not cves:
        return {}
    out = {}
    # Chunked: 100 CVEs in one query string is needlessly close to URL
    # and API batch limits; one failed chunk must not lose the rest.
    for i in range(0, len(cves), 50):
        chunk = cves[i:i + 50]
        try:
            data = _get_json(f"{EPSS_URL}?cve={','.join(chunk)}&envelope=false")
        except Exception as e:
            print(f"EPSS fetch failed ({e}); continuing without EPSS for {len(chunk)} CVEs", file=sys.stderr)
            continue
        for row in data if isinstance(data, list) else []:
            out[row["cve"]] = (round(float(row["epss"]), 4), round(float(row["percentile"]) * 100, 1))
    return out


def fetch_watchlist(kev_ids, limit=6):
    """High-EPSS CVEs that are NOT in CISA KEV yet: flaws the world is
    likely to exploit soon but CISA has not confirmed. Details verified
    against the CVE.org record (CVE Services API)."""
    try:
        data = _get_json(f"{EPSS_URL}?epss-gt=0.90&limit=60&envelope=false")
    except Exception as e:
        print(f"EPSS top fetch failed ({e}); watchlist empty", file=sys.stderr)
        return []
    cands = [r for r in (data if isinstance(data, list) else []) if r["cve"] not in kev_ids]
    cands.sort(key=lambda r: float(r["epss"]), reverse=True)
    out = []
    for r in cands:
        if len(out) >= limit:
            break
        cve = r["cve"]
        try:
            rec = _get_json(CVEAWG_URL + cve)
            cna = rec.get("containers", {}).get("cna", {})
            title = cna.get("title") or ""
            descs = [d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "en").startswith("en")]
            desc = (descs[0] if descs else "")[:220]
            aff = cna.get("affected") or [{}]
            vendor = aff[0].get("vendor", "") if aff else ""
            product = aff[0].get("product", "") if aff else ""
            published = (rec.get("cveMetadata", {}).get("datePublished") or "")[:10]
        except Exception:
            continue  # unverifiable record: skip rather than publish blind
        out.append({
            "cve": cve, "title": title, "desc": desc,
            "vendor": vendor, "product": product, "published": published,
            "epss": round(float(r["epss"]), 4),
            "epss_pct": round(float(r["percentile"]) * 100, 1),
            "link": cve_link(cve),
        })
    return out


# Deterministic impact tagger: maps vulnerability-name keywords to a short,
# plain-language consequence label (vi + en). Order matters - first match wins.
IMPACT_RULES = [
    (("deserialization",), ("Chiếm quyền chạy mã từ xa", "Remote code execution")),
    (("remote code execution", "execute arbitrary code", "code execution",
      "command injection", "os command", "use-after-free", "out-of-bounds write",
      "buffer overflow", "memory corruption"),
     ("Chiếm quyền chạy mã từ xa", "Remote code execution")),
    (("authentication bypass", "improper authentication", "missing authentication",
      "improper restriction of authentication attempts"),
     ("Vượt qua đăng nhập", "Authentication bypass")),
    (("hard-coded credential", "hardcoded credential", "use of hard-coded"),
     ("Mật khẩu cài sẵn trong sản phẩm", "Hard-coded credentials")),
    (("privilege escalation", "improper privilege"),
     ("Leo thang đặc quyền", "Privilege escalation")),
    (("sql injection", "data query logic", "query logic"),
     ("Chèn mã vào truy vấn dữ liệu", "Query injection")),
    (("cross-site scripting", "cross site scripting", " xss"),
     ("Chèn mã độc vào trang web", "Cross-site scripting")),
    (("path traversal", "directory traversal", "pathname to a restricted directory",
      "improper limitation of a pathname"),
     ("Đọc file ngoài ý muốn", "Path traversal")),
    (("improper encoding or escaping of output", "output encoding"),
     ("Chèn nội dung độc hại vào đầu ra", "Improper output encoding")),
    (("server-side request forgery", "ssrf"),
     ("Lừa máy chủ gọi vào mạng nội bộ", "Server-side request forgery")),
    (("information disclosure", "exposure of sensitive information", "sensitive information"),
     ("Lộ thông tin nhạy cảm", "Information disclosure")),
    (("improper access control", "missing authorization", "broken access control",
      "improper authorization"),
     ("Truy cập trái phép dữ liệu/tính năng", "Broken access control")),
]
IMPACT_FALLBACK = ("Đang bị khai thác thật", "Actively exploited")


def impact_of(name, desc=""):
    hay = (" " + (name or "") + " " + (desc or "")).lower()
    for keys, label in IMPACT_RULES:
        if any(k in hay for k in keys):
            return label
    return IMPACT_FALLBACK


def select_recent(vulns, limit=MAX_RECENT):
    """Newest `limit` catalog entries by dateAdded (CVE id breaks ties
    so the window is deterministic between runs)."""
    return sorted(vulns, key=lambda v: (v.get("dateAdded", ""), v.get("cveID", "")),
                  reverse=True)[:limit]


def substantive_fingerprint(feed):
    """Hash of the feed content that justifies a commit. Deliberately
    excludes generated_at, due_in_days and EPSS values, which drift on
    every run even when nothing new was exploited; those refresh on the
    next real change or on the heartbeat bound."""
    core = {
        "kev_source": feed.get("kev_source"),
        "kev_catalog_released": feed.get("kev_catalog_released"),
        "stats": {k: feed.get("stats", {}).get(k) for k in
                  ("sites_tracked_vn", "warnings_sent", "replies_received",
                   "kev_total", "kev_new_this_week", "aggregates_updated")},
        "featured": feed.get("featured"),
        "kev_recent": [(v.get("cve"), v.get("added"), v.get("due"),
                        v.get("ransomware")) for v in feed.get("kev_recent", [])],
        "incidents": [(i.get("date"), i.get("title_en")) for i in feed.get("incidents", [])],
        "match_rules": feed.get("match_rules"),
        "kev_match_attached": [(v.get("cve"), v.get("match"))
                               for v in feed.get("kev_recent", []) if v.get("match")],
        "watchlist": [w.get("cve") for w in feed.get("watchlist", [])],
    }
    blob = json.dumps(core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true",
                    help="exit non-zero if the live KEV catalog cannot be "
                         "fetched, instead of falling back to the seed")
    ap.add_argument("--no-incident-scan", action="store_true",
                    help="skip the automated RSS incident scan "
                         "(seed incidents only; offline runs)")
    ap.add_argument("--if-changed", action="store_true",
                    help="write outputs only when substantive content "
                         "changed or the committed feed is older than "
                         f"{HEARTBEAT_HOURS}h (scheduled runs)")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    aggregates = json.loads((ROOT / "data" / "aggregates.json").read_text(encoding="utf-8"))
    featured = json.loads((ROOT / "data" / "featured.json").read_text(encoding="utf-8"))
    plain_path = ROOT / "data" / "plain_vi.json"
    plain = json.loads(plain_path.read_text(encoding="utf-8")) if plain_path.exists() else {}

    try:
        kev = fetch_kev()
        kev_source = "live"
    except Exception as e:  # fall back to the committed seed so the page never breaks
        if args.strict:
            # Scheduled runs must fail loudly: a seed fallback commits a
            # fresh generated_at over stale data and hides the outage.
            print(f"ERROR: KEV fetch failed ({e}); --strict, not publishing seed data", file=sys.stderr)
            return 1
        print(f"KEV fetch failed ({e}); falling back to data/kev_seed.json", file=sys.stderr)
        kev = None
        kev_source = "seed"

    kev_recent = []
    kev_total = None
    kev_released = None
    if kev:
        vulns = kev.get("vulnerabilities", [])
        kev_total = len(vulns)
        kev_released = kev.get("dateReleased")
        for v in select_recent(vulns):
            imp_vi, imp_en = impact_of(v.get("vulnerabilityName", ""), v.get("shortDescription", ""))
            pv = plain.get(v["cveID"], {})
            try:
                due_in = (datetime.strptime(v.get("dueDate", ""), "%Y-%m-%d").date() - now.date()).days
            except Exception:
                due_in = None
            kev_recent.append({
                "cve": v["cveID"],
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "name": v.get("vulnerabilityName", ""),
                "added": v.get("dateAdded", ""),
                "due": v.get("dueDate", ""),
                "due_in_days": due_in,
                "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                "desc": (v.get("shortDescription", "") or "")[:240],
                "impact_vi": pv.get("impact_vi") or imp_vi,
                "impact_en": imp_en,
                "plain_vi": pv.get("plain_vi"),
                "link": cve_link(v["cveID"]),
            })
    else:
        seed = json.loads((ROOT / "data" / "kev_seed.json").read_text(encoding="utf-8"))
        for v in seed:
            imp_vi, imp_en = impact_of(v["name"], v["desc"])
            pv = plain.get(v["cve"], {})
            try:
                due_in = (datetime.strptime(v["due"], "%Y-%m-%d").date() - now.date()).days
            except Exception:
                due_in = None
            kev_recent.append({
                "cve": v["cve"], "vendor": v["vendor"], "product": v["product"],
                "name": v["name"], "added": v["added"], "due": v["due"],
                "due_in_days": due_in,
                "ransomware": v["ransomware"], "desc": v["desc"][:240],
                "impact_vi": pv.get("impact_vi") or imp_vi,
                "impact_en": imp_en,
                "plain_vi": pv.get("plain_vi"),
                "link": cve_link(v["cve"]),
            })

    # Global exploitation probability (EPSS) for every listed flaw.
    epss_map = fetch_epss([v["cve"] for v in kev_recent])
    for v in kev_recent:
        e = epss_map.get(v["cve"])
        v["epss"] = e[0] if e else None
        v["epss_pct"] = e[1] if e else None

    # Auto-derived match rules (tools/gen_coverage.py, from NVD CPE
    # data). Hand-written featured rules stay authoritative: a generated
    # rule is never used for a CVE a featured item already covers.
    # Generated rules carry no vn_affected - scan aggregates do not
    # exist per product/version, so the field is omitted, not estimated.
    proposal_path = ROOT / "tools" / "coverage-proposal.json"
    gen_rules = {}
    if proposal_path.exists():
        proposal = json.loads(proposal_path.read_text(encoding="utf-8"))
        gen_rules = {r["cve"]: r["match"] for r in proposal.get("rules", [])}
    featured_cves = {c for f in featured for c in f.get("cves", [])}
    attached = set()
    for v in kev_recent:
        m = gen_rules.get(v["cve"])
        if m and v["cve"] not in featured_cves:
            v["match"] = m
            attached.add(v["cve"])
    match_rules = [
        {"cve": cve, "match": gen_rules[cve]}
        for cve in sorted(gen_rules)
        if cve not in attached and cve not in featured_cves
    ]

    kev_ids = set()
    if kev:
        kev_ids = {v.get("cveID") for v in kev.get("vulnerabilities", [])}
    else:
        kev_ids = {v["cve"] for v in kev_recent}
    watchlist = fetch_watchlist(kev_ids)

    # Major incidents & breaches: hand-curated seed (data/incidents.json)
    # merged with automated clusters from security-news RSS
    # (tools/incident_scan.py) - only items naming a tracked CVE, deduped
    # by CVE cluster, 14-day window, EN/VI template summaries. A scan
    # failure degrades to seed-only, never to a failed build.
    incidents_path = ROOT / "data" / "incidents.json"
    seed_incidents = []
    if incidents_path.exists():
        seed_incidents = json.loads(incidents_path.read_text(encoding="utf-8"))
    auto_incidents = []
    if not args.no_incident_scan:
        try:
            sys.path.insert(0, str(ROOT / "tools"))
            from incident_scan import merge_incidents, scan_incidents
            tracked = {v["cve"]: {"vendor": v.get("vendor", ""),
                                  "product": v.get("product", ""),
                                  "name": v.get("name", "")}
                       for v in kev_recent}
            for f in featured:
                for c in f.get("cves", []):
                    tracked.setdefault(c, {"vendor": "", "product": "",
                                           "name": f.get("title_en", c)})
            auto_incidents = scan_incidents(tracked, now=now)
            incidents = merge_incidents(seed_incidents, auto_incidents, cap=12)
        except Exception as e:
            print(f"incident scan failed ({e}); seed incidents only",
                  file=sys.stderr)
            incidents = sorted(seed_incidents,
                               key=lambda x: x.get("date", ""), reverse=True)[:12]
    else:
        incidents = sorted(seed_incidents,
                           key=lambda x: x.get("date", ""), reverse=True)[:12]

    week_cutoff = (now - timedelta(days=7)).strftime("%Y-%m-%d")
    if kev:
        kev_new_week = sum(1 for v in kev.get("vulnerabilities", [])
                           if v.get("dateAdded", "") >= week_cutoff)
    else:
        kev_new_week = sum(1 for v in kev_recent if v["added"] >= week_cutoff)

    feed = {
        "schema": "zeront-feed/2",
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": "zeront (by SecuScan)",
        "kev_source": kev_source,
        "kev_catalog_released": kev_released,
        "data_policy": "Aggregates only. Individual websites are never named or scored in public data.",
        "stats": {
            "sites_tracked_vn": aggregates["sites_tracked"],
            "warnings_sent": aggregates["warnings_sent"],
            "replies_received": aggregates["replies_received"],
            "kev_total": kev_total,
            "kev_new_this_week": kev_new_week,
            "kev_recent_count": len(kev_recent),
            "kev_recent_newest_added": kev_recent[0]["added"] if kev_recent else None,
            "kev_recent_oldest_added": kev_recent[-1]["added"] if kev_recent else None,
            "aggregates_updated": aggregates["updated"],
        },
        "featured": featured,
        "kev_recent": kev_recent,
        "incidents": incidents,
        "match_rules": match_rules,
        "watchlist": watchlist,
        "sources": [
            {"name": "CISA Known Exploited Vulnerabilities Catalog", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
            {"name": "NVD - National Vulnerability Database", "url": "https://nvd.nist.gov/"},
            {"name": "FIRST EPSS - global exploitation probability", "url": "https://www.first.org/epss/"},
            {"name": "SecuScan aggregate scan figures (Vietnam)", "url": "https://secuscan.dannyphan.me/"},
            {"name": "Security press RSS (incident clusters for tracked CVEs)", "url": "https://www.bleepingcomputer.com/"},
        ],
    }

    if args.if_changed:
        existing_path = ROOT / "feed.json"
        if existing_path.exists():
            try:
                existing = json.loads(existing_path.read_text(encoding="utf-8"))
                gen = datetime.strptime(existing["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                age_h = (now - gen).total_seconds() / 3600
            except Exception:
                existing, age_h = None, None
            if (existing is not None and age_h is not None
                    and age_h < HEARTBEAT_HOURS
                    and substantive_fingerprint(existing) == substantive_fingerprint(feed)):
                print(f"NO-OP: catalog unchanged, committed feed is {age_h:.1f}h old "
                      f"(heartbeat at {HEARTBEAT_HOURS}h); outputs untouched")
                return 0

    # Markdown rendering of the whole radar (feed.md) - for agents and
    # humans who prefer plain markdown over JSON.
    md = []
    md.append("# Zeront - Vulnerability Radar (by SecuScan)")
    md.append("")
    md.append(f"Updated: {feed['generated_at']} (UTC). Sources: CISA KEV, FIRST EPSS, SecuScan Vietnam scan aggregates.")
    md.append(f"Websites tracked in Vietnam: {feed['stats']['sites_tracked_vn']}. KEV catalog total: {feed['stats']['kev_total']}. New KEV this week: {feed['stats']['kev_new_this_week']}. Warnings sent: {feed['stats']['warnings_sent']}.")
    md.append("")
    md.append("## Tracked in Vietnam (verified affected counts)")
    md.append("")
    for f in featured:
        md.append(f"### {f['title_en']} ({', '.join(f['cves'])})")
        md.append(f"- Affected in Vietnam (verified, aggregate): {f['vn_affected']} sites")
        md.append(f"- {f['affected_en']}")
        md.append(f"- {f['status_en']}")
        md.append(f"- Fix: {f['fix_en']}")
        md.append("")
    md.append(f"## Newest {len(kev_recent)} in CISA KEV"
              + (f" (added {kev_recent[-1]['added']} to {kev_recent[0]['added']})" if kev_recent else ""))
    md.append("")
    md.append("| CVE | Flaw | Impact | CISA due | EPSS |")
    md.append("|---|---|---|---|---|")
    for v in kev_recent:
        epss = f"{round(v['epss'] * 100)}%" if v.get("epss") is not None else "-"
        md.append(f"| [{v['cve']}]({v['link']}) | {v['vendor']} {v['product']} - {v['name']} | {v['impact_en']} | {v['due']} | {epss} |")
    md.append("")
    if match_rules:
        md.append("## Auto-derived match rules (from NVD data)")
        md.append("")
        md.append(f"{len(match_rules)} more KEV flaws carry machine match rules derived from NVD CPE data; rules for CVEs inside the recent window above are attached inline to those kev_recent entries instead. A version inside a rule's range fits the affected range - it is not by itself proof the flaw is exploitable. These rules carry no Vietnam affected count.")
        md.append("")
        md.append("| CVE | Product | Affected range |")
        md.append("|---|---|---|")
        for r in match_rules:
            rng = r["match"].get("affected_range")
            rng_s = "; ".join(rng) if isinstance(rng, list) else (rng or "-")
            md.append(f"| {r['cve']} | {r['match'].get('product', '')} | {rng_s} |")
        md.append("")
    if watchlist:
        md.append("## Watchlist - high exploitation probability, not in KEV yet")
        md.append("")
        md.append("| CVE | Flaw | EPSS (30-day exploitation probability) |")
        md.append("|---|---|---|")
        for w in watchlist:
            md.append(f"| [{w['cve']}]({w['link']}) | {w['vendor']} {w['product']} - {w['title']} | {round(w['epss'] * 100)}% |")
        md.append("")
    if incidents:
        md.append("## Notable incidents & breaches (curated)")
        md.append("")
        md.append("Major public security incidents - breaches, supply-chain compromises and platform incidents. These are not CVEs and carry no Vietnam affected count.")
        md.append("")
        for it in incidents:
            md.append(f"### {it['date']} - {it['title_en']}")
            md.append(f"- {it['summary_en']}")
            md.append(f"- Source: [{it['source_name']}]({it['source_url']})")
            md.append("")
    md.append("Data policy: aggregates only; individual websites are never named. License: MIT. Machine-readable: feed.json (schema zeront-feed/2), feed.xml (RSS), llms.txt.")
    (ROOT / "feed.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    (ROOT / "feed.json").write_text(json.dumps(feed, ensure_ascii=False, indent=1), encoding="utf-8")
    (ROOT / "data.js").write_text("window.ZERONT_DATA = " + json.dumps(feed, ensure_ascii=False) + ";\n", encoding="utf-8")

    # RSS 2.0
    items = []
    for f in featured:
        for cve in f["cves"]:
            items.append({
                "title": f"[Tracked in Vietnam] {cve} - {f['title_en']}",
                "link": cve_link(cve),
                "desc": f"{f['affected_en']} Fix: {f['fix_en']} Confirmed affected sites in Vietnam (aggregate): {f['vn_affected']}.",
                "date": f["tracked_since"],
            })
    for v in kev_recent:
        items.append({
            "title": f"{v['cve']} - {v['vendor']} {v['product']}: {v['name']}",
            "link": v["link"],
            "desc": (v["plain_vi"] + " " if v.get("plain_vi") else "") + v["desc"],
            "date": v["added"],
        })
    for it in incidents:
        items.append({
            "title": f"[Incident] {it['title_en']}",
            "link": it["source_url"],
            "desc": it["summary_en"],
            "date": it["date"],
        })
    rss_items = []
    for it in items:
        try:
            dt = datetime.strptime(it["date"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            pub = format_datetime(dt)
        except Exception:
            pub = format_datetime(now)
        rss_items.append(
            "  <item>\n"
            f"   <title>{escape(it['title'])}</title>\n"
            f"   <link>{escape(it['link'])}</link>\n"
            f"   <guid>{escape(it['link'])}</guid>\n"
            f"   <pubDate>{pub}</pubDate>\n"
            f"   <description>{escape(it['desc'])}</description>\n"
            "  </item>"
        )
    rss = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0"><channel>\n'
        " <title>Zeront - Vulnerability Radar by SecuScan</title>\n"
        " <link>https://secuscan.dannyphan.me/radar/</link>\n"
        " <description>New exploited vulnerabilities (CISA KEV), tracked flaws in Vietnam with aggregate impact figures, and fixes. Aggregates only - individual websites are never named.</description>\n"
        " <language>vi</language>\n"
        f" <lastBuildDate>{format_datetime(now)}</lastBuildDate>\n"
        + "\n".join(rss_items)
        + "\n</channel></rss>\n"
    )
    (ROOT / "feed.xml").write_text(rss, encoding="utf-8")
    print(f"OK: featured={len(featured)} kev_recent={len(kev_recent)} kev_total={kev_total} source={kev_source} match_attached={len(attached)} match_rules={len(match_rules)} incidents={len(incidents)} rss_items={len(rss_items)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
