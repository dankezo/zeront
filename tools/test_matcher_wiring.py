#!/usr/bin/env python3
"""End-to-end wiring tests for the coverage expansion.

Feeds synthetic fingerprints for generated (auto-derived) rules through
BOTH real matchers - the extension matcher (extension/src/match.js
under node, via zFeedItems + zEvalFingerprint) and the MCP matcher
(mcp/server.py t_check_site) - against the regenerated feed.json, and
checks match / no-match at boundary versions, including fixed-version
exclusions. Also regression-checks the hand-written featured rules
through both matchers.

Cases cover: a Drupal generator-banner list rule (attached to a
kev_recent entry), a WordPress generator-banner list rule, an IIS
two-component server rule, an OpenSSH two-component server rule, an
Apache exact-version list rule, and the featured nginx rule.

Run: python3 tools/test_matcher_wiring.py   (exit 0 = all pass)
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mcp"))
os.environ["ZERONT_FEED_FILE"] = str(ROOT / "feed.json")
import server as mcp  # noqa: E402

FAIL = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" - {detail}" if detail else ""))
    if not ok:
        FAIL.append(name)


# Each case: (cve, fingerprint, expect_match)
# fingerprint keys feed both matchers: server -> Server banner,
# generator -> generator meta tag.
CASES = [
    # CVE-2026-132165 Drupal, generator banner, list ranges
    # ['<10.6.22', '>=11.0.0 <11.3.22', '>=11.4.0 <11.4.13']
    ("CVE-2026-132165", {"generator": "Drupal 10.6.21"}, True),
    ("CVE-2026-132165", {"generator": "Drupal 10.6.22"}, False),  # fixed boundary
    ("CVE-2026-132165", {"generator": "Drupal 11.3.21"}, True),
    ("CVE-2026-132165", {"generator": "Drupal 11.3.22"}, False),  # fixed boundary
    ("CVE-2026-132165", {"generator": "Drupal 11.4.12"}, True),
    ("CVE-2026-132165", {"generator": "Drupal 11.4.13"}, False),  # fixed version
    # CVE-2017-7269 Microsoft-IIS, server banner, exact '=6.0' (2-component)
    ("CVE-2017-7269", {"server": "Microsoft-IIS/6.0"}, True),
    ("CVE-2017-7269", {"server": "Microsoft-IIS/7.5"}, False),
    # CVE-2026-123158 OpenSSH, server banner, '<=10.6' (2-component)
    ("CVE-2026-123158", {"server": "OpenSSH/10.5"}, True),
    ("CVE-2026-123158", {"server": "OpenSSH/10.6"}, True),
    ("CVE-2026-123158", {"server": "OpenSSH/10.7"}, False),
    # CVE-2026-87902 WordPress, generator banner, 25-branch list
    ("CVE-2026-87902", {"generator": "WordPress 4.8.31"}, True),
    ("CVE-2026-87902", {"generator": "WordPress 4.8.32"}, False),  # fixed version
    ("CVE-2026-87902", {"generator": "WordPress 7.1.1"}, True),
    ("CVE-2026-87902", {"generator": "WordPress 7.1.2"}, False),   # fixed version
    # CVE-2021-42013 Apache httpd, server banner, exact list ['=2.4.49', '=2.4.50']
    ("CVE-2021-42013", {"server": "Apache/2.4.49"}, True),
    ("CVE-2021-42013", {"server": "Apache/2.4.50"}, True),
    ("CVE-2021-42013", {"server": "Apache/2.4.51"}, False),
    # CVE-2026-119977 WordPress, generator banner, list ranges
    ("CVE-2026-119977", {"generator": "WordPress 4.7.38"}, True),
    ("CVE-2026-119977", {"generator": "WordPress 4.7.39"}, False),  # fixed boundary
    ("CVE-2026-119977", {"generator": "WordPress 7.1.3"}, True),
    ("CVE-2026-119977", {"generator": "WordPress 7.1.4"}, False),   # fixed boundary
    # Featured regression (hand-written nginx2root rule)
    ("CVE-2026-123007", {"server": "nginx/1.24.0"}, True),
    ("CVE-2026-123007", {"server": "nginx/1.32.0"}, False),
]

JS_HARNESS = """
const fs = require('fs');
eval(fs.readFileSync(process.argv[2], 'utf8'));
const feed = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const cases = JSON.parse(fs.readFileSync(process.argv[4], 'utf8'));
const items = zFeedItems(feed);
const out = [];
for (const c of cases) {
  const fp = { server: c.fp.server || null, generator: c.fp.generator || null,
               signals: [], next: false, wp: false };
  const ev = zEvalFingerprint(fp, items);
  const mine = ev.filter(e => (e.item.cves || []).includes(c.cve));
  out.push({ cve: c.cve, fp: c.fp,
             matched: mine.some(e => e.verdict === 'match' || e.verdict === 'signal'),
             verdicts: mine.map(e => e.verdict) });
}
// featured patched-version behaviour (extension-only semantics)
const fpP = { server: 'nginx/1.30.7', generator: null, signals: [], next: false, wp: false };
const evP = zEvalFingerprint(fpP, items).filter(e => e.item.id === 'nginx2root');
out.push({ cve: 'PATCHED-CHECK', fp: { server: 'nginx/1.30.7' },
           matched: false, verdicts: evP.map(e => e.verdict) });
console.log(JSON.stringify({ itemCount: items.length, results: out }));
"""


def main():
    feed = json.loads((ROOT / "feed.json").read_text())
    check("feed carries match_rules", len(feed.get("match_rules", [])) > 0,
          f"{len(feed.get('match_rules', []))} rules")
    attached = [v["cve"] for v in feed["kev_recent"] if "match" in v]
    check("feed carries kev_recent match attachments", len(attached) > 0, ", ".join(attached))

    m1 = (ROOT / "extension" / "src" / "match.js").read_text()
    m2 = (ROOT / "extension-v02" / "src" / "match.js").read_text()
    check("extension-v02 match.js identical to extension match.js", m1 == m2)

    cases = [{"cve": cve, "fp": fp, "expect": exp} for cve, fp, exp in CASES]
    tmp = ROOT / "tools" / "cache"
    tmp.mkdir(exist_ok=True)
    harness = tmp / "_wiring_harness.js"
    cases_file = tmp / "_wiring_cases.json"
    harness.write_text(JS_HARNESS)
    cases_file.write_text(json.dumps(cases))
    res = subprocess.run(
        ["node", str(harness), str(ROOT / "extension" / "src" / "match.js"),
         str(ROOT / "feed.json"), str(cases_file)],
        capture_output=True, text=True)
    if res.returncode != 0:
        check("extension matcher harness ran", False, res.stderr[:400])
        js_results = []
        item_count = 0
    else:
        parsed = json.loads(res.stdout.strip().splitlines()[-1])
        js_results = parsed["results"]
        item_count = parsed["itemCount"]
    expected_items = (len(feed["featured"])
                      + len([v for v in feed["kev_recent"] if "match" in v])
                      + len(feed.get("match_rules", [])))
    check("zFeedItems combines featured + attached + match_rules",
          item_count == expected_items, f"{item_count} items (expected {expected_items})")

    js_by_key = {(r["cve"], json.dumps(r["fp"], sort_keys=True)): r for r in js_results}
    for c in cases:
        key = (c["cve"], json.dumps(c["fp"], sort_keys=True))
        fp_desc = c["fp"].get("server") or c["fp"].get("generator")
        r = js_by_key.get(key)
        check(f"extension: {c['cve']} @ {fp_desc} -> match={c['expect']}",
              r is not None and r["matched"] == c["expect"],
              f"verdicts={r['verdicts'] if r else 'harness-missing'}")
        out = mcp.t_check_site({
            "server_header": c["fp"].get("server", ""),
            "generator": c["fp"].get("generator", ""),
            "page_signals": [],
        })
        mcp_hit = any(c["cve"] in m["cves"] and m["matched"] for m in out["matches"])
        check(f"mcp:       {c['cve']} @ {fp_desc} -> match={c['expect']}",
              mcp_hit == c["expect"],
              f"sources={[m.get('source') for m in out['matches'] if c['cve'] in m['cves']]}")

    patched = js_by_key.get(("PATCHED-CHECK", json.dumps({"server": "nginx/1.30.7"}, sort_keys=True)))
    check("extension: nginx/1.30.7 verdict stays 'patched' (featured behaviour unchanged)",
          patched is not None and patched["verdicts"] == ["patched"],
          f"verdicts={patched['verdicts'] if patched else 'missing'}")

    print()
    print("RESULT:", "ALL PASS" if not FAIL else f"{len(FAIL)} FAILURES: {FAIL}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
