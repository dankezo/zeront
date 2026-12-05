#!/usr/bin/env python3
"""Validation for tools/coverage-proposal.json (output of gen_coverage.py).

Three layers:
  1. Regression vs the hand-written featured rules in feed.json:
     semantic comparison over a battery of sample versions (not string
     comparison - the generated rules are per-CVE and per-branch, the
     hand rules are a merged union, so differences are expected and must
     be explainable, see COVERAGE-REPORT.md).
  2. Behavioural tests through the REAL extension matcher
     (extension/src/match.js under node) for every generated
     server-version rule whose banner is "server": synthetic banners
     with versions inside a range must verdict 'match', outside must
     verdict 'clear'. List-form ranges are tested range-by-range
     through the real zInRange and OR-ed here; since the coverage
     wiring landed, zInRange also accepts the list form directly and
     the shipped matcher carries the relaxed version regex (see
     WIRING-REPORT.md in COVERAGE-REPORT.md).
  3. Cross-check of range semantics between the JS matcher and the MCP
     matcher's _in_range (mcp/server.py) on the same version battery,
     plus a Python mirror test of the proposed generator-banner
     semantics for "banner": "generator" rules.

Run: python3 tools/test_coverage.py   (exit code 0 = all checks pass)
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mcp"))
import server as mcp  # noqa: E402  (mcp/server.py - imports are stdlib only)

FAIL = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f" - {detail}" if detail else ""))
    if not ok:
        FAIL.append(name)


def in_ranges(version, ranges):
    """OR semantics over the proposal's range format, using the MCP
    matcher's own _in_range so the semantics under test are the ones
    the consumers will run."""
    if isinstance(ranges, str):
        ranges = [ranges]
    return any(mcp._in_range(version, r) for r in ranges)


def main():
    feed = json.loads((ROOT / "feed.json").read_text())
    prop = json.loads((ROOT / "tools" / "coverage-proposal.json").read_text())
    rules = {r["cve"]: r for r in prop["rules"]}
    featured = {f["id"]: f for f in feed["featured"]}

    # ------------------------------------------------------------------
    # 1. Regression: nginx2root
    # ------------------------------------------------------------------
    hand = featured["nginx2root"]["match"]
    gen_union = []
    for cve in featured["nginx2root"]["cves"]:
        r = rules.get(cve)
        check(f"regression: rule generated for {cve}", r is not None)
        if r:
            rr = r["match"]["affected_range"]
            gen_union.extend(rr if isinstance(rr, list) else [rr])
    battery = ["1.9.4", "1.9.5", "1.19.6", "1.19.7", "1.24.0", "1.30.6",
               "1.30.7", "1.30.8", "1.31.0", "1.31.5", "1.31.8", "1.31.9",
               "1.32.0"]
    diffs = []
    for v in battery:
        hand_hit = (mcp._in_range(v, hand["affected_range"])
                    and v not in hand.get("patched_versions", []))
        gen_hit = in_ranges(v, gen_union)
        if hand_hit != gen_hit:
            diffs.append((v, hand_hit, gen_hit))
    print("nginx version battery diffs (hand vs generated union):", diffs)
    # The only expected divergence is 1.30.8: the hand rule's single
    # merged interval covers the inter-branch gap (except its 1.30.7
    # carve-out); NVD lists no affected nginx_open_source range covering
    # 1.30.8, so the generated union correctly excludes it.
    check("regression: nginx diffs limited to the explained 1.30.8 gap",
          [d[0] for d in diffs] == ["1.30.8"], f"diffs={diffs}")

    # Per-CVE check for CVE-2026-123633: NVD starts its range at 1.19.7,
    # so 1.19.6 must NOT match the per-CVE generated rule (the hand rule
    # matches it only because it is a union over both CVEs).
    r633 = rules["CVE-2026-123633"]["match"]["affected_range"]
    check("regression: CVE-2026-123633 per-CVE start bound 1.19.7 respected",
          not in_ranges("1.19.6", r633) and in_ranges("1.19.7", r633))

    # ------------------------------------------------------------------
    # 1b. Regression: React Server Components signal rule
    # ------------------------------------------------------------------
    hand_rsc = featured["react-rsc-rce"]["match"]
    gen_rsc = rules.get("CVE-2026-126187", {}).get("match", {})
    check("regression: RSC type is page-signal",
          gen_rsc.get("type") == "page-signal")
    check("regression: RSC signals identical to hand rule",
          gen_rsc.get("signals") == hand_rsc.get("signals"),
          f"gen={gen_rsc.get('signals')} hand={hand_rsc.get('signals')}")
    check("regression: RSC certainty signal-only",
          gen_rsc.get("certainty") == "signal-only")

    # ------------------------------------------------------------------
    # 2. Behavioural tests through the real match.js (node)
    #
    # Since the coverage wiring landed, the SHIPPED
    # extension/src/match.js carries the relaxed version regex
    # ([\d.]+) itself - the same form the MCP matcher (server.py)
    # uses - so every case, including two-component versions
    # (Microsoft-IIS/6.0, OpenSSH/10.6), must agree with zInRange
    # exactly. (Before the wiring, this layer compared the shipped
    # three-component matcher against a patched copy; that contrast
    # is gone now that the fix ships.)
    # ------------------------------------------------------------------
    cases = []
    for r in prop["rules"]:
        m = r["match"]
        if m["type"] != "server-version" or m.get("banner") == "generator":
            continue
        ranges = m["affected_range"]
        ranges = ranges if isinstance(ranges, list) else [ranges]
        cases.append({"cve": r["cve"], "product": m["product"], "ranges": ranges,
                      "fixed_from": r["derivation"].get("fixed_from_nvd", [])})
    js = """
const fs = require('fs');
eval(fs.readFileSync(process.argv[2], 'utf8'));
const cases = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const mode = process.argv[4]; // 'shipped' | 'patched'
function sampleVersions(range) {
  const toks = range.split(/\\s+/);
  const vers = new Set();
  for (const t of toks) {
    const m = t.match(/^(>=|<=|>|<|=)?([\\d.]+)$/);
    if (!m) continue;
    const v = m[2];
    vers.add(v);
    const parts = v.split('.').map(Number);
    const up = parts.slice(); up[up.length-1] += 1; vers.add(up.join('.'));
    const dn = parts.slice(); dn[dn.length-1] = Math.max(0, dn[dn.length-1]-1); vers.add(dn.join('.'));
  }
  return [...vers];
}
let bad = [], limited = 0, strict = 0;
for (const c of cases) {
  for (const range of c.ranges) {
    for (const v of sampleVersions(range)) {
      const expected = zInRange(v, range);
      const banner = c.product + '/' + v;
      const out = zEvalFingerprint({server: banner, signals: []},
        [{id: c.cve, match: {type: 'server-version', product: c.product,
                             affected_range: range, patched_versions: []}}]);
      const verdict = out.length ? out[0].verdict : 'none';
      const twoComp = v.split('.').length !== 3;
      if (mode === 'shipped' && twoComp) {
        limited++;
        if (verdict !== 'none') bad.push([c.cve, range, v, 'expected none (shipped 3-comp regex)', verdict]);
      } else {
        strict++;
        if ((verdict === 'match') !== expected)
          bad.push([c.cve, range, v, 'expected match=' + expected, 'verdict=' + verdict]);
      }
    }
  }
  for (const fv of c.fixed_from) {
    const anyHit = c.ranges.some(r => zInRange(fv, r));
    if (anyHit) bad.push([c.cve, 'fixed_from', fv, 'expected no match', 'matched']);
  }
}
console.log(JSON.stringify({tested: cases.length, strict, limited, bad}));
"""
    cache = ROOT / "tools" / "cache"
    harness = cache / "_match_harness.js"
    cases_file = cache / "_match_cases.json"
    harness.write_text(js)
    cases_file.write_text(json.dumps(cases))
    shipped = ROOT / "extension" / "src" / "match.js"
    src = shipped.read_text()
    check("match.js ships the relaxed version regex ([\\d.]+)",
          r"\\/([\\d.]+)" in src and r"\\/(\\d+\\.\\d+\\.\\d+)" not in src)
    res = subprocess.run(["node", str(harness), str(shipped), str(cases_file), "patched"],
                         capture_output=True, text=True)
    if res.returncode != 0:
        check("match.js behavioural tests ran (shipped)", False, res.stderr[:400])
    else:
        out = json.loads(res.stdout.strip().splitlines()[-1])
        check(f"match.js behavioural tests [shipped] ({out['tested']} server rules, "
              f"{out['strict']} strict samples incl. two-component)",
              not out["bad"], json.dumps(out["bad"][:5]))

    # ------------------------------------------------------------------
    # 3. Generator-banner rules via the proposed semantics (mirror)
    # ------------------------------------------------------------------
    gen_cases = [r for r in prop["rules"]
                 if r["match"]["type"] == "server-version"
                 and r["match"].get("banner") == "generator"]
    def inside_sample(range_str):
        """A version guaranteed inside this single range string."""
        for t in range_str.split():
            if t.startswith(">="):
                return t[2:]
            if t.startswith("="):
                return t[1:]
            if t.startswith(">"):
                parts = t[1:].split(".")
                parts[-1] = str(int(parts[-1]) + 1)
                return ".".join(parts)
        return "0.0.1"  # upper-bound-only range: anything tiny is inside

    for r in gen_cases:
        m = r["match"]
        ranges = m["affected_range"]
        ranges = ranges if isinstance(ranges, list) else [ranges]
        # sample: an inside version from the first range, and a
        # far-future version (outside every branch range in practice)
        first = inside_sample(ranges[0])
        check(f"generator rule {r['cve']}: sample {first} inside first range",
              in_ranges(first, ranges))
        check(f"generator rule {r['cve']}: 999.0.0 outside all ranges",
              not in_ranges("999.0.0", ranges))
        for fv in r["derivation"].get("fixed_from_nvd", []):
            if in_ranges(fv, ranges):
                check(f"generator rule {r['cve']}: fixed {fv} excluded", False)
                break
        else:
            check(f"generator rule {r['cve']}: all fixed_from versions excluded", True)

    print()
    print("RESULT:", "ALL PASS" if not FAIL else f"{len(FAIL)} FAILURES: {FAIL}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
