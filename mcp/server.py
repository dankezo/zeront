#!/usr/bin/env python3
"""Zeront MCP server - vulnerability radar for AI agents.

Exposes the Zeront feed (CISA KEV + FIRST EPSS + SecuScan Vietnam scan
aggregates) as MCP tools over stdio. Pure Python standard library, no
dependencies. Data source: the public feed.json (override with
ZERONT_FEED_URL or ZERONT_FEED_FILE).

Tools:
  zeront_summary          - headline numbers of the radar
  zeront_tracked_vietnam  - flaws tracked in Vietnam with verified counts
  zeront_kev_recent       - newest CISA KEV entries (filters: days, ransomware)
  zeront_watchlist        - high-EPSS flaws not in KEV yet
  zeront_search           - search all sections by keyword / CVE id
  zeront_check_site       - match a site fingerprint against tracked flaws
                            (featured rule matches + auto-derived NVD
                            rules on kev_recent entries and in
                            match_rules + kev_recent product-name
                            matches, labelled by certainty)
  zeront_request_scan     - queue a real scan on the Zeront gateway
                            (SecuScan engines; quota per source network.
                            'passive' needs no ownership verification;
                            'deep' and 'tier-r' require the target
                            domain to be verified first - an unverified
                            request returns the gateway's
                            verification_required payload as-is)
  zeront_scan_result      - poll a queued scan job by id
  zeront_verify_request   - start ownership verification for a domain
                            (returns the token + DNS/file instructions)
  zeront_verify_check     - check whether the proof is live yet;
                            verified domains stay valid for 90 days

Run: python3 server.py   (then speak MCP JSON-RPC over stdin/stdout)
Gateway base URL: env ZERONT_GATEWAY_URL
(default https://gateway.secuscan.dannyphan.me - the Cloudflare Worker
gateway; the local gateway/gateway.py on 127.0.0.1:8791 remains the
dev override).
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request

GATEWAY_URL = os.environ.get(
    "ZERONT_GATEWAY_URL",
    "https://gateway.secuscan.dannyphan.me").rstrip("/")

FEED_URLS = [
    os.environ.get("ZERONT_FEED_URL", ""),
    # Canonical site first (direct 200). The secuscan radar URL is a
    # 302 redirect to the GitHub Pages mirror; keep both as fallbacks.
    "https://zeront.dannyphan.me/feed.json",
    "https://secuscan.dannyphan.me/radar/feed.json",
    "https://dankezo.github.io/zeront/feed.json",
]
_cache = {}


def load_feed():
    if "feed" in _cache:
        return _cache["feed"]
    path = os.environ.get("ZERONT_FEED_FILE", "")
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            _cache["feed"] = json.load(f)
        return _cache["feed"]
    last_err = None
    for url in [u for u in FEED_URLS if u]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "zeront-mcp/1.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                _cache["feed"] = json.load(r)
            return _cache["feed"]
        except Exception as e:  # try the next mirror
            last_err = e
    raise RuntimeError(f"could not load the Zeront feed: {last_err}")


def t_summary(_args):
    f = load_feed()
    s = f["stats"]
    return {
        "schema": f.get("schema"),
        "generated_at": f["generated_at"],
        # Vietnam aggregates refresh per scan round, not daily - surface
        # their date so agents do not present them as today's numbers.
        "aggregates_updated": s.get("aggregates_updated"),
        "websites_tracked_vietnam": s["sites_tracked_vn"],
        "kev_total_worldwide": s["kev_total"],
        "kev_new_this_week": s["kev_new_this_week"],
        "warnings_sent_to_owners": s["warnings_sent"],
        "tracked_flaws_vietnam": [
            {"id": x["id"], "title": x["title_en"], "cves": x["cves"], "vn_affected": x["vn_affected"]}
            for x in f["featured"]
        ],
        "watchlist_count": len(f.get("watchlist", [])),
        "data_policy": f["data_policy"],
    }


def t_tracked(_args):
    f = load_feed()
    return {"tracked": f["featured"], "generated_at": f["generated_at"]}


def t_kev(args):
    f = load_feed()
    days = args.get("days")
    rw_only = args.get("ransomware_only", False)
    out = []
    from datetime import datetime, timedelta, timezone
    cutoff = None
    if days:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).strftime("%Y-%m-%d")
    for v in f["kev_recent"]:
        if cutoff and v["added"] < cutoff:
            continue
        if rw_only and v.get("ransomware") != "Known":
            continue
        out.append(v)
    return {"count": len(out), "kev_recent": out, "generated_at": f["generated_at"]}


def t_watchlist(_args):
    f = load_feed()
    return {"count": len(f.get("watchlist", [])), "watchlist": f.get("watchlist", []), "generated_at": f["generated_at"]}


def t_search(args):
    q = (args.get("query") or "").lower().strip()
    if not q:
        return {"error": "query is required"}
    f = load_feed()
    hits = {"featured": [], "kev_recent": [], "watchlist": []}
    for x in f["featured"]:
        hay = (x["title_en"] + " " + x["title_vi"] + " " + " ".join(x["cves"])).lower()
        if q in hay:
            hits["featured"].append(x)
    for v in f["kev_recent"]:
        hay = (v["cve"] + " " + v["vendor"] + " " + v["product"] + " " + v["name"]).lower()
        if q in hay:
            hits["kev_recent"].append(v)
    for w in f.get("watchlist", []):
        hay = (w["cve"] + " " + w.get("vendor", "") + " " + w.get("product", "") + " " + w.get("title", "")).lower()
        if q in hay:
            hits["watchlist"].append(w)
    return hits


def _ver_tuple(s):
    parts = re.findall(r"\d+", s or "")
    return tuple(int(p) for p in parts[:3]) + (0,) * max(0, 3 - len(parts))


def _in_range(version, range_expr):
    """Evaluate simple '>=a <=b' / '>=a <b' comparator chains.
    range_expr may also be a list of such chains (disjoint per-branch
    ranges from NVD data): OR semantics - any one chain matching is
    a hit."""
    if isinstance(range_expr, (list, tuple)):
        return any(_in_range(version, r) for r in range_expr)
    vt = _ver_tuple(version)
    ok = True
    for token in (range_expr or "").split():
        m = re.match(r"(>=|<=|>|<|=)?\s*([\d.]+)", token)
        if not m:
            continue
        op, vs = m.group(1) or "=", m.group(2)
        ct = _ver_tuple(vs)
        if op == ">=":
            ok &= vt >= ct
        elif op == "<=":
            ok &= vt <= ct
        elif op == ">":
            ok &= vt > ct
        elif op == "<":
            ok &= vt < ct
        else:
            ok &= vt == ct
    return ok


def _norm_text(s):
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


GENERIC_WORDS = {
    "server", "manager", "series", "system", "software", "portal",
    "platform", "service", "services", "core", "enterprise", "cloud",
    "suite", "center", "centre", "gateway", "client", "agent", "console",
    "control", "network", "security", "global", "smart", "data", "web",
    "app", "pro",
}


def _kev_recent_matcher(entry):
    """Usable matcher keys for a kev_recent entry, or None.

    kev_recent entries carry vendor/product/name but no structured match
    rules and no affected version range. The only honest matcher is the
    product name itself: the full product phrase, plus its longest word
    when that word is distinctive (5+ chars and not a generic term like
    'server' or 'manager'). Anything weaker (vendor alone, short or
    generic words) is not usable - the entry is skipped rather than
    guessed at."""
    product = _norm_text(entry.get("product"))
    if not product:
        return None
    words = product.split()
    keys = []
    if not (len(words) == 1 and (len(words[0]) < 5 or words[0] in GENERIC_WORDS)):
        keys.append(product)
    longest = max(words, key=len)
    if len(longest) >= 5 and longest not in GENERIC_WORDS and longest != product:
        keys.append(longest)
    return keys or None


def _range_text(range_expr):
    if isinstance(range_expr, (list, tuple)):
        return "; ".join(range_expr)
    return str(range_expr or "")


def _eval_auto_rule(cve, m, server, generator, signals):
    """Evaluate one auto-derived match rule (from NVD CPE data) against
    the fingerprint. Returns a result dict or None. Mirrors the
    extension matcher: the Server banner by default, the generator tag
    when the rule says banner "generator", page signals for signal
    rules. A known patched version is not a finding."""
    if m.get("type") == "server-version":
        if m.get("banner") == "generator":
            src, pat = generator, r"\s+([\d.]+)"
        else:
            src, pat = server, r"/([\d.]+)"
        if not src:
            return None
        mm = re.search(re.escape(m["product"]) + pat, src, re.I)
        if not mm:
            return None
        v = mm.group(1)
        if v in (m.get("patched_versions") or []):
            return None
        if not _in_range(v, m.get("affected_range", "")):
            return None
        return {
            "flaw": cve, "cves": [cve], "matched": True,
            "certainty": m.get("certainty", "version-match"),
            "evidence": f"{m['product']} {v} inside affected range {_range_text(m.get('affected_range'))}",
            "note": m.get("note_en") or m.get("note_vi", ""),
            "source_nvd": m.get("source_nvd"),
        }
    if m.get("type") == "page-signal":
        hits = [s for s in (m.get("signals") or []) if any(s.lower() in sig for sig in signals)]
        if hits:
            return {
                "flaw": cve, "cves": [cve], "matched": True,
                "certainty": m.get("certainty", "signal-match"),
                "evidence": "page signals matched: " + ", ".join(hits),
                "note": m.get("note_en") or m.get("note_vi", ""),
                "source_nvd": m.get("source_nvd"),
            }
    return None


def _kev_recent_matches(f, server, signals, generator=""):
    """Product-name matches against kev_recent. Lower certainty than the
    featured rule matches: no version range exists to test, so a match
    only says the site appears to run the product. Entries carrying a
    structured match rule are evaluated by the rule path instead and
    are not counted here."""
    haystacks = []
    if server:
        haystacks.append(("server banner", _norm_text(server)))
    if generator:
        haystacks.append(("generator tag", _norm_text(generator)))
    for sig in signals:
        haystacks.append(("page signals", _norm_text(sig)))
    if not haystacks:
        return [], 0, 0
    out, usable, skipped = [], 0, 0
    featured_cves = {c for x in f["featured"] for c in x.get("cves", [])}
    for v in f.get("kev_recent", []):
        if v.get("match"):
            continue  # structured rule: evaluated in t_check_site
        keys = _kev_recent_matcher(v)
        if keys is None:
            skipped += 1
            continue
        usable += 1
        if v["cve"] in featured_cves:
            continue  # already covered by the featured rule match
        for where, hay in haystacks:
            hit = next((k for k in keys if k in hay), None)
            if hit:
                out.append({
                    "flaw": v["cve"], "cves": [v["cve"]], "matched": True,
                    "source": "kev_recent",
                    "certainty": "recent-list-match",
                    "evidence": f"product '{v.get('product')}' matched '{hit}' in {where}",
                    "name": v.get("name", ""), "added": v.get("added"),
                    "due": v.get("due"),
                    "note": "Lower certainty: this KEV entry has no version "
                            "range Zeront can test, so the match is on the "
                            "product name only. It means the site appears "
                            "to run this product - not that the vulnerable "
                            "version is present or that the flaw is "
                            "exploitable there. Verify the exact version "
                            "against the vendor advisory.",
                })
                break
    return out, usable, skipped


def t_check_site(args):
    """Fingerprint matching against tracked flaws. Inputs are observations
    the caller made (server banner, page signals) - Zeront never fetches
    the site itself. A match means the fingerprint fits a tracked flaw's
    pattern; it is not proof of exploitability."""
    f = load_feed()
    server = (args.get("server_header") or "").strip()
    generator = (args.get("generator") or "").strip()
    signals = [s.lower() for s in (args.get("page_signals") or [])]
    results = []
    for x in f["featured"]:
        m = x.get("match") or {}
        if m.get("type") == "server-version":
            mm = re.search(re.escape(m["product"]) + r"/([\d.]+)", server, re.I)
            if mm and _in_range(mm.group(1), m.get("affected_range", "")):
                results.append({
                    "flaw": x["id"], "cves": x["cves"], "matched": True,
                    "source": "featured",
                    "certainty": m.get("certainty", "version-match"),
                    "evidence": f"{m['product']} {mm.group(1)} inside affected range {m.get('affected_range')}",
                    "fix_en": x["fix_en"], "note": m.get("note_en") or m.get("note_vi", ""),
                })
        elif m.get("type") == "page-signal":
            hits = [s for s in (m.get("signals") or []) if any(s.lower() in sig for sig in signals)]
            if hits:
                results.append({
                    "flaw": x["id"], "cves": x["cves"], "matched": True,
                    "source": "featured",
                    "certainty": m.get("certainty", "signal-match"),
                    "evidence": "page signals matched: " + ", ".join(hits),
                    "fix_en": x["fix_en"], "note": m.get("note_en") or m.get("note_vi", ""),
                })
    # Auto-derived rules (from NVD data): structured match rules
    # attached to kev_recent entries, then the top-level match_rules
    # array. Featured rules stay authoritative - a CVE a featured item
    # covers is never re-reported through an auto rule.
    featured_cves = {c for x in f["featured"] for c in x.get("cves", [])}
    auto_checked = 0
    for v in f.get("kev_recent", []):
        m = v.get("match")
        if not m or v["cve"] in featured_cves:
            continue
        auto_checked += 1
        r = _eval_auto_rule(v["cve"], m, server, generator, signals)
        if r:
            r["source"] = "kev_recent"
            r["name"] = v.get("name", "")
            r["added"] = v.get("added")
            r["due"] = v.get("due")
            results.append(r)
    for entry in f.get("match_rules", []):
        m = entry.get("match") or {}
        if entry["cve"] in featured_cves:
            continue
        auto_checked += 1
        r = _eval_auto_rule(entry["cve"], m, server, generator, signals)
        if r:
            r["source"] = "match_rules"
            results.append(r)
    recent, usable, skipped = _kev_recent_matches(f, server, signals, generator)
    results.extend(recent)
    return {"matches": results, "checked_against": [x["id"] for x in f["featured"]],
            "auto_rules_checked": auto_checked,
            "kev_recent_checked": usable, "kev_recent_skipped_no_matcher": skipped,
            "generated_at": f["generated_at"]}


def _gateway_call(method, path, body=None):
    """One call to the Zeront scan gateway. Returns (status, parsed_json).
    Connection failures raise - the caller must not see a fake success."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        GATEWAY_URL + path, data=data, method=method,
        headers={"Content-Type": "application/json",
                 "User-Agent": "zeront-mcp/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {"error": f"gateway HTTP {e.code}"}


def t_request_scan(args):
    """Queue a real scan on the Zeront gateway (SecuScan engines).
    Quota: 10 deep + 10 tier-r per source network per rolling 7 days,
    20 passive per day. A quota rejection is returned as the gateway's
    own error - never dressed up as a queued job. Deep and tier-r
    require ownership verification: for an unverified domain the
    gateway answers 403 verification_required with the token and the
    DNS/file instructions, and that payload is returned verbatim so
    the caller can act on it (see zeront_verify_request /
    zeront_verify_check)."""
    scan_type = args.get("type")
    target = (args.get("target") or "").strip()
    if scan_type not in ("deep", "tier-r", "passive"):
        return {"error": "type must be 'deep', 'tier-r' or 'passive'"}
    if not target:
        return {"error": "target is required"}
    status, out = _gateway_call("POST", "/scan-request",
                                {"type": scan_type, "target": target})
    if status == 202:
        return {"job_id": out["id"], "status": out["status"],
                "type": out["type"], "target": out["target"],
                "quota": out.get("quota"),
                "next": "Poll zeront_scan_result with this job_id. "
                        "Deep scans take about a minute; Tier R can "
                        "take several minutes."}
    out = dict(out)
    out["gateway_status"] = status
    return out


def t_verify_request(args):
    """Start (or read) ownership verification for a domain. Returns
    the gateway payload: a token plus the two proof methods - a DNS
    TXT record _secuscan.<domain> with value secuscan-verify=<token>,
    or a file at https://<domain>/.well-known/secuscan-verify.txt
    containing the token."""
    target = (args.get("target") or "").strip()
    if not target:
        return {"error": "target is required"}
    status, out = _gateway_call("POST", "/verify-request",
                                {"target": target})
    out = dict(out)
    if status != 200:
        out["gateway_status"] = status
    return out


def t_verify_check(args):
    """Check whether a domain's ownership proof is live yet (DNS TXT
    via DNS-over-HTTPS, or the well-known file). On success the
    gateway marks the domain verified for 90 days and deep / tier-r
    scans stop returning verification_required."""
    target = (args.get("target") or "").strip()
    if not target:
        return {"error": "target is required"}
    status, out = _gateway_call("POST", "/verify-check",
                                {"target": target})
    out = dict(out)
    if status != 200:
        out["gateway_status"] = status
    return out


def t_scan_result(args):
    job_id = (args.get("job_id") or "").strip()
    if not job_id:
        return {"error": "job_id is required"}
    status, out = _gateway_call("GET", "/scan-result/" + job_id)
    if status == 200:
        return out
    out = dict(out)
    out["gateway_status"] = status
    return out


TOOLS = [
    {"name": "zeront_summary", "description": "Headline numbers of the Zeront vulnerability radar: sites tracked in Vietnam, CISA KEV totals, warnings sent, tracked flaws and watchlist size.", "inputSchema": {"type": "object", "properties": {}}, "fn": t_summary},
    {"name": "zeront_tracked_vietnam", "description": "Flaws actively tracked in Vietnam with verified aggregate affected-site counts, affected ranges and fixes.", "inputSchema": {"type": "object", "properties": {}}, "fn": t_tracked},
    {"name": "zeront_kev_recent", "description": "Newest CISA KEV entries (already exploited in the wild) with plain-language summaries, impact labels, CISA due dates and EPSS scores. Optional filters: days (int), ransomware_only (bool).", "inputSchema": {"type": "object", "properties": {"days": {"type": "integer"}, "ransomware_only": {"type": "boolean"}}}, "fn": t_kev},
    {"name": "zeront_watchlist", "description": "Flaws NOT in CISA KEV yet but with the highest global exploitation probability (EPSS > 0.90), verified against CVE.org records.", "inputSchema": {"type": "object", "properties": {}}, "fn": t_watchlist},
    {"name": "zeront_search", "description": "Search tracked flaws, KEV entries and the watchlist by CVE id, vendor, product or keyword.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}, "fn": t_search},
    {"name": "zeront_check_site", "description": "Match a website fingerprint against the flaws Zeront tracks. Provide observations you collected: server_header (e.g. 'nginx/1.24.0'), generator (the page's generator meta tag, e.g. 'WordPress 6.7.2') and/or page_signals (strings found in the page HTML/URLs). Featured flaws match by version range or page signal; auto-derived rules from NVD data (attached to kev_recent entries and in the feed's match_rules) match by version range - read from the generator tag when the rule says so - or page signal; remaining kev_recent entries match by product name only and are labelled certainty 'recent-list-match' (lower certainty, no version range to test). A match is a fingerprint fit, not proof of exploitability.", "inputSchema": {"type": "object", "properties": {"server_header": {"type": "string"}, "generator": {"type": "string"}, "page_signals": {"type": "array", "items": {"type": "string"}}}}, "fn": t_check_site},
    {"name": "zeront_request_scan", "description": "Queue a real read-only scan of a public domain on the Zeront gateway, using the SecuScan engines. type 'deep' = the standard SecuScan check suite (cert, TLS, headers, sensitive files, CORS, CVE cross-check); type 'tier-r' = Tier R deep recon; type 'passive' = light public-surface subset (homepage, headers, cookies, CORS, TLS basics, SPF/DKIM/DMARC) that needs NO ownership verification. Deep and tier-r require the target domain to be ownership-verified: an unverified request returns the gateway's verification_required payload (token + DNS/file instructions) verbatim - use zeront_verify_request and zeront_verify_check to complete verification. Quota: 10 deep + 10 tier-r per source network per rolling 7 days, 20 passive per day; a rejection returns the gateway error as-is. Returns a job_id to poll with zeront_scan_result.", "inputSchema": {"type": "object", "properties": {"type": {"type": "string", "enum": ["deep", "tier-r", "passive"]}, "target": {"type": "string"}}, "required": ["type", "target"]}, "fn": t_request_scan},
    {"name": "zeront_scan_result", "description": "Get the status and compact result of a scan job queued with zeront_request_scan: status (queued, running, done, error), severity counts and top findings when done.", "inputSchema": {"type": "object", "properties": {"job_id": {"type": "string"}}, "required": ["job_id"]}, "fn": t_scan_result},
    {"name": "zeront_verify_request", "description": "Start ownership verification for a domain so it can receive deep / tier-r scans: returns a token and the two proof methods (DNS TXT record _secuscan.<domain> = secuscan-verify=<token>, or a file at https://<domain>/.well-known/secuscan-verify.txt containing the token). If the domain is already verified, returns verified: true.", "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, "fn": t_verify_request},
    {"name": "zeront_verify_check", "description": "Check whether a domain's ownership proof (from zeront_verify_request) is live yet: the gateway looks up the DNS TXT record and/or fetches the well-known file. On success the domain is marked verified for 90 days. Returns verified: false (not an error) when the proof is not visible yet.", "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}, "fn": t_verify_check},
]


def handle(req):
    method = req.get("method", "")
    rid = req.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": req.get("params", {}).get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "zeront", "version": "1.1.0"},
        }}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{k: t[k] for k in ("name", "description", "inputSchema")} for t in TOOLS]}}
    if method == "tools/call":
        name = req.get("params", {}).get("name", "")
        args = req.get("params", {}).get("arguments") or {}
        tool = next((t for t in TOOLS if t["name"] == name), None)
        if not tool:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"unknown tool {name}"}}
        try:
            out = tool["fn"](args)
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=1)}]}}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}}
    if rid is not None:
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"method not found: {method}"}}
    return None


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        resp = handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
