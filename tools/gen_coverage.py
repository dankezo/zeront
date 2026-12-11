#!/usr/bin/env python3
"""Zeront match-coverage generator (PROPOSAL tooling - not wired into the feed).

Derives machine match rules for CISA KEV entries from NVD CPE data, in the
feed's existing match format (see data/featured.json / feed.json):

  server-version : {type, product, affected_range, certainty, note_vi, note_en}
  page-signal    : {type, product, signals, affected_range?, certainty, note*}

One minimal format extension is proposed and documented in
COVERAGE-REPORT.md:
  - affected_range may be a LIST of range strings (OR semantics) when NVD
    gives disjoint per-branch ranges that one comparator chain cannot
    express;
  - a rule may carry "banner": "generator" when the version is read from
    the page generator tag instead of the Server header (default "server").

Conservatism rules (hard):
  - A rule is emitted only when NVD CPE data gives an unambiguous product
    (present in the curated banner/generator maps below) AND bounded,
    dotted-numeric version ranges. Anything else is recorded as no-rule
    with a reason. Version bounds are copied from NVD, never invented.
  - Page-signal rules are NOT derived from CPE data (CPE says nothing
    about externally observable page signals); they come only from the
    small curated SIGNAL_MAP, mirroring the hand-written RSC rule.
  - A match means "version inside the affected range", never
    "exploitable" or "hacked". Preconditions stated verbatim by the NVD
    description are quoted into the note; nothing is paraphrase-invented.

Data sources (all public, no API key; responses cached under tools/cache/):
  - CISA KEV catalog JSON (same source as tools/build_feed.py)
  - NVD API 2.0: per-CVE lookups for the feed's featured + kev_recent
    sets, and bulk KEV-date windows for the full catalog. No-key rate
    limit is 5 requests / 30 s; this script sleeps 6.5 s between calls.

Run: python3 tools/gen_coverage.py [--scope recent|all] [--offline]
Output: tools/coverage-proposal.json + a summary on stdout.
"""
import argparse
import json
import re
import sys
import time
import urllib.request
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / "tools" / "cache"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
UA = {"User-Agent": "zeront-coverage-generator/1.0"}
SLEEP_S = 6.5  # NVD no-key limit: 5 requests per rolling 30 s

# ---------------------------------------------------------------------------
# Curated maps. A CPE product becomes a rule ONLY through one of these.
# Rationale: the matchers (extension/src/match.js, mcp/server.py) can only
# test (a) "token/version" inside the Server banner, (b) "token version"
# inside the generator meta tag, or (c) the fixed set of page signals the
# fingerprinter can observe. A product whose version is not exposed in
# one of those shapes cannot be matched honestly, so it is not listed.
# ---------------------------------------------------------------------------

# (cpe vendor, cpe product) -> banner token as it literally appears in the
# Server header, e.g. "nginx/1.24.0", "Apache/2.4.58", "Microsoft-IIS/10.0".
BANNER_MAP = {
    ("f5", "nginx_open_source"): "nginx",
    ("nginx", "nginx"): "nginx",
    ("apache", "http_server"): "Apache",
    ("microsoft", "internet_information_services"): "Microsoft-IIS",
    ("openbsd", "openssh"): "OpenSSH",
    ("litespeedtech", "litespeed_web_server"): "LiteSpeed",
    ("lighttpd", "lighttpd"): "lighttpd",
}

# (cpe vendor, cpe product) -> token as it appears in the generator meta
# tag, e.g. "WordPress 6.7.2", "Drupal 10.3.1". Emitted with
# "banner": "generator" (the proposed minimal format extension).
GENERATOR_MAP = {
    ("wordpress", "wordpress"): "WordPress",
    ("drupal", "drupal"): "Drupal",
}

# Page-signal rules: keyed by a substring of the (lowercased) KEV/feed
# product+name text. Signals are restricted to what
# zFingerprintFromHtml can actually observe today.
SIGNAL_MAP = [
    ("react server components",
     ["/_next/", "react-server-dom", "__next_f"],
     "React Server Components"),
]

NOTE_SV_EN = ("Auto-derived from NVD CPE data. A banner version inside "
              "this range fits the affected range - it does not by itself "
              "prove the flaw is exploitable on this site; check the "
              "vendor advisory for preconditions and the fixed release.")
NOTE_SV_VI = ("Tự suy ra từ dữ liệu CPE của NVD. Phiên bản trên banner nằm "
              "trong dải này chỉ có nghĩa là khớp dải bị ảnh hưởng - chưa "
              "đủ kết luận lỗi khai thác được tại trang này; cần đối chiếu "
              "thông báo của hãng về điều kiện kèm theo và bản vá.")
NOTE_GEN_EN = ("Auto-derived from NVD CPE data. Version read from the page "
               "generator tag; a version inside this range fits the "
               "affected range - it does not by itself prove the flaw is "
               "exploitable on this site; check the vendor advisory.")
NOTE_GEN_VI = ("Tự suy ra từ dữ liệu CPE của NVD. Phiên bản đọc từ thẻ "
               "generator của trang; nằm trong dải này chỉ có nghĩa là "
               "khớp dải bị ảnh hưởng - chưa đủ kết luận lỗi khai thác "
               "được tại trang này; cần đối chiếu thông báo của hãng.")
NOTE_SIG_EN = ("Only the use of this technology is detectable from "
               "outside; the exact package version must be checked in "
               "the project source.")
NOTE_SIG_VI = ("Chỉ phát hiện được dấu hiệu dùng công nghệ này từ bên "
               "ngoài; phiên bản gói cụ thể phải kiểm tra trong mã nguồn "
               "dự án.")

# ---------------------------------------------------------------------------
# Fetching (cached)
# ---------------------------------------------------------------------------

def _get_json(url, cache_file, offline, refresh=False):
    """Cached GET. With refresh=True the cache is bypassed (and then
    overwritten): the KEV catalog and the current NVD window change
    under a fixed cache filename, so serving them from cache forever
    froze the examined set at whatever the first run saw. A failed
    refresh falls back to the cached copy with a loud warning rather
    than blocking the whole feed update on one source."""
    if cache_file.exists() and not refresh:
        return json.loads(cache_file.read_text())
    if offline:
        return json.loads(cache_file.read_text()) if cache_file.exists() else None
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=90) as r:
            data = json.load(r)
    except Exception as e:
        if cache_file.exists():
            print(f"WARNING: refresh of {cache_file.name} failed ({e}); "
                  "using cached copy", file=sys.stderr)
            return json.loads(cache_file.read_text())
        raise
    CACHE.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(json.dumps(data))
    time.sleep(SLEEP_S)
    return data


def fetch_kev_catalog(offline):
    return _get_json(KEV_URL, CACHE / "kev-catalog.json", offline, refresh=True)


def fetch_cve(cve, offline):
    data = _get_json(f"{NVD_URL}?cveId={cve}", CACHE / f"nvd-{cve}.json", offline)
    if not data or not data.get("vulnerabilities"):
        return None
    return data["vulnerabilities"][0]["cve"]


def fetch_kev_windows(offline):
    """Bulk-fetch every KEV CVE's NVD record via kevStartDate windows
    (NVD caps date ranges at 120 days). Returns {cve_id: cve record}."""
    out = {}
    start = date(2021, 11, 1)
    end_all = date.today() + timedelta(days=1)
    while start < end_all:
        end = min(start + timedelta(days=119), end_all)
        name = f"nvd-kevwin-{start.isoformat()}.json"
        url = (f"{NVD_URL}?kevStartDate={start.isoformat()}T00:00:00.000"
               f"&kevEndDate={end.isoformat()}T23:59:59.999&resultsPerPage=2000")
        # The window containing today keeps growing under the same
        # filename; closed windows are immutable and stay cached.
        data = _get_json(url, CACHE / name, offline, refresh=end >= date.today())
        if data:
            for v in data.get("vulnerabilities", []):
                out[v["cve"]["id"]] = v["cve"]
        start = end + timedelta(days=1)
    return out

# ---------------------------------------------------------------------------
# CPE parsing and interval math
# ---------------------------------------------------------------------------

NUMVER = re.compile(r"^\d+(\.\d+)*$")


def parse_cpe23(uri):
    """Split a CPE 2.3 URI on unescaped colons."""
    parts, cur, esc = [], "", False
    for ch in uri:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts  # [cpe, 2.3, part, vendor, product, version, update, ...]


def ver_key(v):
    return tuple(int(x) for x in v.split(".")) + (0,) * 8


def match_interval(m):
    """One cpeMatch -> (lo, lo_incl, hi, hi_incl) or a reason string.

    Bounds are copied verbatim from NVD. Returns ('unbounded',) if the
    match covers all versions, ('non-numeric', detail) if a bound is not
    dotted-numeric and so cannot be expressed in the feed range format.
    """
    lo = hi = None
    lo_i = hi_i = True
    if "versionStartIncluding" in m:
        lo, lo_i = m["versionStartIncluding"], True
    if "versionStartExcluding" in m:
        lo, lo_i = m["versionStartExcluding"], False
    if "versionEndIncluding" in m:
        hi, hi_i = m["versionEndIncluding"], True
    if "versionEndExcluding" in m:
        hi, hi_i = m["versionEndExcluding"], False
    if lo is None and hi is None:
        parts = parse_cpe23(m["criteria"])
        ver = parts[5] if len(parts) > 5 else "*"
        if ver in ("*", "-"):
            return ("unbounded",)
        if not NUMVER.match(ver):
            return ("non-numeric", ver)
        return (ver, True, ver, True)
    for b in (lo, hi):
        if b is not None and not NUMVER.match(b):
            return ("non-numeric", b)
    return (lo, lo_i, hi, hi_i)


def merge_intervals(intervals):
    """Merge overlapping/touching intervals; keep disjoint ones apart."""
    ivs = sorted(intervals, key=lambda t: (t[0] is not None, ver_key(t[0]) if t[0] else (0,)))
    out = []
    for lo, lo_i, hi, hi_i in ivs:
        if out:
            plo, plo_i, phi, phi_i = out[-1]
            # overlap or touch: next.lo <= cur.hi, or equal boundary with
            # at least one inclusive side
            if phi is None or lo is None:
                touch = True
            else:
                c = (ver_key(lo) > ver_key(phi)) - (ver_key(lo) < ver_key(phi))
                touch = c < 0 or (c == 0 and (phi_i or lo_i))
            if touch:
                if phi is not None:
                    if hi is None or ver_key(hi) > ver_key(phi) or (ver_key(hi) == ver_key(phi) and hi_i):
                        out[-1] = (plo, plo_i, hi, hi_i)
                continue
        out.append((lo, lo_i, hi, hi_i))
    return out


def render_range(iv):
    lo, lo_i, hi, hi_i = iv
    if lo is not None and lo == hi and lo_i and hi_i:
        return f"={lo}"
    toks = []
    if lo is not None:
        toks.append((">=" if lo_i else ">") + lo)
    if hi is not None:
        toks.append(("<=" if hi_i else "<") + hi)
    return " ".join(toks)


def walk_nodes(nodes, negated=False):
    """Yield (cpeMatch, node_operator) for every match in the tree."""
    for node in nodes or []:
        neg = negated or bool(node.get("negate"))
        if neg:
            continue
        op = node.get("operator", "OR")
        for m in node.get("cpeMatch", []):
            yield m, op
        yield from walk_nodes(node.get("children"), neg)

# ---------------------------------------------------------------------------
# Precondition extraction: verbatim clauses only, clearly attributed.
# ---------------------------------------------------------------------------

# Clause characters: letters/digits/slash/space/dash, plus a dot only when
# followed by a digit (version numbers like "TLS 1.2") - a plain dot ends
# the clause, so extraction cannot run across a sentence boundary.
# Group 1 of each pattern is the full clause to quote.
_BODY = r"(?:[A-Za-z0-9/ _-]|\.(?=\d)){3,60}"
PRECOND_PATTERNS = [
    re.compile(r"(configurations that use " + _BODY + r")", re.I),
    re.compile(r"(configured to use " + _BODY + r")", re.I),
    re.compile(r"(when " + _BODY + r"? (?:is |are )?(?:enabled|configured)"
               r"(?: to use " + _BODY + r")?)", re.I),
]


def precondition_note(desc):
    for pat in PRECOND_PATTERNS:
        m = pat.search(desc or "")
        if m:
            clause = m.group(1).strip().rstrip(",")
            if len(clause) >= 60 and " " in clause:
                clause = clause.rsplit(" ", 1)[0]  # do not cut mid-word
                while clause.rsplit(" ", 1)[-1].lower() in ("to", "and", "the", "a", "for", "with"):
                    clause = clause.rsplit(" ", 1)[0]  # nor end on a dangling function word
            return (f' NVD description states a precondition: "{clause}".',
                    clause)
    return ("", None)

# ---------------------------------------------------------------------------
# Rule derivation for one CVE
# ---------------------------------------------------------------------------

def derive(cve_id, record, kev_meta, name_hint=""):
    """Returns (rule_dict_or_None, reason_or_None, derivation_dict)."""
    deriv = {"cpe_products_seen": [], "dropped": []}
    if record is None:
        return None, ("no-nvd-record", "NVD API returned no record"), deriv
    desc = ""
    for d in record.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    deriv["nvd_description_excerpt"] = desc[:300]
    configs = record.get("configurations") or []

    # Gather candidate intervals per (vendor, product).
    per_product = {}   # (vendor, product) -> {intervals, fixed_from, matches}
    seen_products = set()
    seen_all_parts = set()
    ambiguous = set()
    for cfg in configs:
        for m, op in walk_nodes(cfg.get("nodes")):
            if not m.get("vulnerable", True):
                continue
            parts = parse_cpe23(m["criteria"])
            if len(parts) < 6:
                continue
            seen_all_parts.add(f"{parts[2]}:{parts[3].lower()}:{parts[4].lower()}")
            if parts[2] != "a":
                continue
            key = (parts[3].lower(), parts[4].lower())
            seen_products.add(key)
            per_product.setdefault(key, []).append((m, op))
    deriv["cpe_products_seen"] = sorted(f"{v}:{p}" for v, p in seen_products)
    deriv["cpe_products_seen_all_parts"] = sorted(seen_all_parts)

    # AND-node ambiguity guard: an AND node naming several distinct app
    # products means "all required together" - matching one alone would
    # over-claim, so those products are excluded for this CVE.
    for cfg in configs:
        for node in cfg.get("nodes") or []:
            if node.get("operator") == "AND":
                prods = set()
                for m, _op in walk_nodes([node]):
                    if not m.get("vulnerable", True):
                        continue
                    p = parse_cpe23(m["criteria"])
                    if len(p) >= 6 and p[2] == "a":
                        prods.add((p[3].lower(), p[4].lower()))
                if len(prods) > 1:
                    ambiguous |= prods
    if ambiguous:
        deriv["dropped"].append(
            "AND-group with multiple app products excluded: "
            + ", ".join(sorted(f"{v}:{p}" for v, p in ambiguous)))

    mapped = [k for k in per_product
              if (k in BANNER_MAP or k in GENERATOR_MAP) and k not in ambiguous]
    if not configs:
        # No CPE configurations at all: try the curated signal map on the
        # KEV/feed name text (the React RSC pattern - NVD carries the
        # affected range in prose only).
        hay = f"{kev_meta.get('product','')} {kev_meta.get('name','')} {name_hint}".lower()
        for needle, signals, label in SIGNAL_MAP:
            if needle in hay:
                _pre, _clause = precondition_note(desc)
                return ({
                    "type": "page-signal",
                    "product": label,
                    "signals": signals,
                    "certainty": "signal-only",
                    "note_vi": NOTE_SIG_VI,
                    "note_en": NOTE_SIG_EN,
                    "source_nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                }, None, deriv)
        return None, ("no-configurations",
                      "NVD record has no CPE configurations (range, if any, is prose-only)"), deriv
    if not seen_products and seen_all_parts:
        return None, ("no-application-cpe",
                      "CPEs are OS/hardware parts only, no application CPE: "
                      + ", ".join(sorted(seen_all_parts)[:6])), deriv
    if not mapped:
        return None, ("no-banner-product",
                      "CPE products present but none are banner/generator visible: "
                      + ", ".join(deriv["cpe_products_seen"][:6])), deriv

    # If several mapped products exist, prefer the one with the most
    # usable intervals (deterministic tie-break: map order).
    best = None
    reasons = []
    for key in mapped:
        intervals, fixed_from, dropped = [], set(), []
        for m, _op in per_product[key]:
            iv = match_interval(m)
            if iv[0] == "unbounded":
                dropped.append("unbounded CPE match (all versions)")
            elif iv[0] == "non-numeric":
                dropped.append(f"non-numeric version bound: {iv[1]}")
            else:
                intervals.append(iv)
                if "versionEndExcluding" in m:
                    fixed_from.add(m["versionEndExcluding"])
        if not intervals:
            kind = "unbounded-range" if any("unbounded" in d for d in dropped) else "non-numeric-version"
            reasons.append((kind, f"{key[0]}:{key[1]}: " + "; ".join(sorted(set(dropped)))))
            continue
        merged = merge_intervals(intervals)
        score = (len(merged), len(intervals))
        if best is None or score > best[0]:
            best = (score, key, merged, sorted(fixed_from), dropped)
    if best is None:
        kind, detail = reasons[0]
        return None, (kind, detail), deriv

    _score, key, merged, fixed_from, dropped = best
    deriv["dropped"].extend(dropped)
    # A versionEndExcluding value that itself falls inside the final
    # ranges (possible when NVD also lists that exact version as
    # vulnerable, e.g. OpenSSH 10.6) is not a clean "fixed from" -
    # drop it from the metadata rather than contradict the rule.
    def _inside(v):
        for lo, lo_i, hi, hi_i in merged:
            if lo is not None and (ver_key(v) < ver_key(lo) or (ver_key(v) == ver_key(lo) and not lo_i)):
                continue
            if hi is not None and (ver_key(v) > ver_key(hi) or (ver_key(v) == ver_key(hi) and not hi_i)):
                continue
            return True
        return False
    deriv["fixed_from_nvd"] = [v for v in fixed_from if not _inside(v)]
    ranges = [render_range(iv) for iv in merged]
    pre_en, clause = precondition_note(desc)
    if clause:
        deriv["precondition_clause_verbatim"] = clause
    if key in GENERATOR_MAP:
        rule = {
            "type": "server-version",
            "product": GENERATOR_MAP[key],
            "banner": "generator",
            "affected_range": ranges[0] if len(ranges) == 1 else ranges,
            "certainty": "version-match",
            "note_vi": NOTE_GEN_VI,
            "note_en": NOTE_GEN_EN + pre_en,
            "source_nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        }
    else:
        rule = {
            "type": "server-version",
            "product": BANNER_MAP[key],
            "affected_range": ranges[0] if len(ranges) == 1 else ranges,
            "certainty": "version-match",
            "note_vi": NOTE_SV_VI,
            "note_en": NOTE_SV_EN + pre_en,
            "source_nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        }
    deriv["cpe_product_used"] = f"{key[0]}:{key[1]}"
    return rule, None, deriv

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scope", choices=["recent", "all"], default="all")
    ap.add_argument("--offline", action="store_true",
                    help="use only what is already in tools/cache/")
    args = ap.parse_args()

    feed = json.loads((ROOT / "feed.json").read_text())
    kev = fetch_kev_catalog(args.offline)
    kev_meta = {}
    if kev:
        for v in kev["vulnerabilities"]:
            kev_meta[v["cveID"]] = {
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "name": v.get("vulnerabilityName", ""),
                "added": v.get("dateAdded", ""),
            }

    # Scope sets ------------------------------------------------------------
    featured_items = feed.get("featured", [])
    featured_cves = [c for f in featured_items for c in f.get("cves", [])]
    featured_hint = {}
    for f in featured_items:
        for c in f.get("cves", []):
            featured_hint[c] = f.get("title_en", "")
    recent = feed.get("kev_recent", [])
    recent_cves = [e["cve"] for e in recent]
    for e in recent:
        kev_meta.setdefault(e["cve"], {
            "vendor": e.get("vendor", ""), "product": e.get("product", ""),
            "name": e.get("name", ""), "added": e.get("added", ""),
        })

    records = {}
    for cve in dict.fromkeys(featured_cves + recent_cves):
        rec = fetch_cve(cve, args.offline)
        if rec:
            records[cve] = rec
    if args.scope == "all":
        for cve, rec in fetch_kev_windows(args.offline).items():
            records.setdefault(cve, rec)
        examined = sorted(set(records) | set(kev_meta))
    else:
        examined = sorted(set(featured_cves + recent_cves))

    rules, no_rule = [], []
    for cve in examined:
        meta = kev_meta.get(cve, {"vendor": "", "product": "", "name": "", "added": ""})
        rule, reason, deriv = derive(cve, records.get(cve), meta, featured_hint.get(cve, ""))
        entry = {"cve": cve, "kev": meta, "derivation": deriv}
        if rule:
            entry["match"] = rule
            rules.append(entry)
        else:
            entry["reason"] = reason[0]
            entry["reason_detail"] = reason[1]
            no_rule.append(entry)

    out = {
        "schema": "zeront-coverage-proposal/1",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generator": "tools/gen_coverage.py (NVD CPE -> feed match rules)",
        "scope": args.scope,
        "examined": len(examined),
        "rules_generated": len(rules),
        "rules": rules,
        "no_rule": no_rule,
    }
    dest = ROOT / "tools" / "coverage-proposal.json"
    dest.write_text(json.dumps(out, indent=1, ensure_ascii=False))
    print(f"examined={len(examined)} rules={len(rules)} no_rule={len(no_rule)}")
    print(f"wrote {dest}")


if __name__ == "__main__":
    main()
