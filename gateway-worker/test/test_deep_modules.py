#!/usr/bin/env python3
"""Unit tests for the deep-scan extras in runner/runner.py: the TLS
module (testssl.sh) mapping and the Nuclei mapping + dedupe, fed
with canned tool outputs. No network, no sandbox.

House laws under test:
  - TLS 1.0/1.1 offered is an ADVISORY, never a counted error, and is
    deduped when probe2 already reported it.
  - A named vulnerability testssl.sh reports as really VULNERABLE
    (Heartbleed) IS a finding; a hedged "potentially VULNERABLE"
    (BREACH) is only an advisory.
  - A Nuclei missing-header match is an advisory on its own and is
    DEDUPED when the base suite already reported missing headers.
  - A Nuclei hit duplicating a base-confirmed exposed file is
    deduped; an exposed .env whose extracted content is secret-shaped
    IS a finding - and the secret value itself never lands in the
    report text.
  - Merged counts only ever count real findings (the Worker scores
    from `counts`).

Run: python3 test_deep_modules.py
"""
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "runner", os.path.join(HERE, "..", "runner", "runner.py"))
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)

failures = 0


def ok(cond, label, extra=""):
    global failures
    if cond:
        print("ok -", label)
    else:
        failures += 1
        print("FAIL -", label, str(extra)[:300])


# ------------------------------------------------------------ TLS parsing
entries = [
    {"id": "TLS1", "severity": "LOW", "finding": "offered"},
    {"id": "TLS1_1", "severity": "LOW", "finding": "offered"},
    {"id": "heartbleed", "severity": "CRITICAL",
     "finding": "VULNERABLE, heartbeat extension used"},
    {"id": "BREACH", "severity": "MEDIUM",
     "finding": "potentially VULNERABLE, br gzip HTTP compression "
                "detected - only supplied '/' tested"},
    {"id": "ROBOT", "severity": "OK", "finding": "not vulnerable"},
    {"id": "OCSP_stapling <hostCert#1>", "severity": "INFO",
     "finding": "not offered"},
    {"id": "cert_expirationStatus <hostCert#1>", "severity": "OK",
     "finding": "certificate valid"},
]
items = R.parse_testssl(entries)
by_check = {i["check"]: i for i in items}
ok(by_check["protocol:TLS1"]["status"] == "weak",
   "tls: TLS1 offered -> weak item")
ok(by_check["heartbleed"]["status"] == "vulnerable",
   "tls: heartbleed VULNERABLE -> vulnerable item")
ok(by_check["BREACH"]["status"] == "potentially",
   "tls: BREACH hedged -> potentially item")
ok(by_check["ocsp-stapling"]["status"] == "weak",
   "tls: OCSP stapling not offered -> weak item")
ok(not any(i["check"].startswith("cert") for i in items),
   "tls: cert entries skipped (probe2 owns certs)")

# probe2 already reported TLS 1.0 but not 1.1
reports, stats = R.tls_items_to_reports(items, {"1.0"})
tls_findings = [r for r in reports if not r.get("advisory")]
tls_advisories = [r for r in reports if r.get("advisory")]
ok(len(tls_findings) == 1 and tls_findings[0]["severity"] == "critical"
   and "Heartbleed" in tls_findings[0]["title"]
   and tls_findings[0]["source"] == "tls",
   "tls: heartbleed becomes a critical finding with source tls",
   tls_findings)
ok(all(r["severity"] == "info" for r in tls_advisories),
   "tls: advisories are severity info (never counted)")
ok(any("TLS 1.1" in r["title"] for r in tls_advisories),
   "tls: TLS 1.1 (not in probe2 facts) becomes an advisory")
ok(not any("TLS 1.0" in r["title"] for r in tls_advisories),
   "tls: TLS 1.0 deduped against probe2 report")
ok(stats["deduped"] == 1 and stats["findings"] == 1,
   "tls: stats findings=1 deduped=1", stats)
ok(any("BREACH" in r["title"] for r in tls_advisories),
   "tls: hedged BREACH is advisory only, not a finding")
ok(any("OCSP" in r["title"] for r in tls_advisories),
   "tls: missing OCSP stapling is an advisory")

# --------------------------------------------------------- nuclei mapping
def hit(tid, name, sev, path_url, tpath, extracted=None, cves=None,
        response=""):
    return {"template_id": tid, "name": name, "severity": sev,
            "tags": [], "cve_ids": cves or [], "matched_at": path_url,
            "template_path": tpath, "matcher_name": None,
            "extracted": extracted or [], "response": response}


base_ctx = {"header_finding": True, "dir_finding": False,
            "exposed_paths": {"/.git/HEAD"}}
hits = [
    # duplicate of a base-confirmed exposed file -> deduped
    hit("git-config", "Git Config Disclosure", "medium",
        "https://x.test/.git/HEAD", "/tpl/http/exposures/configs/git.yaml"),
    # missing headers, base already reported -> deduped
    hit("http-missing-security-headers", "Missing Security Headers",
        "info", "https://x.test/",
        "/tpl/http/misconfiguration/http-missing-security-headers.yaml"),
    # exposed .env with a secret-shaped extracted value -> finding,
    # and the value must NOT be copied into the report
    hit("env-file", "Env File Disclosure", "high",
        "https://x.test/.env", "/tpl/http/exposures/configs/env.yaml",
        extracted=["DB_PASSWORD=sup3rsecretvalue99"]),
    # exposure without sensitive evidence -> advisory
    hit("robots-txt", "Robots.txt Disclosure", "info",
        "https://x.test/robots.txt",
        "/tpl/http/exposures/files/robots.yaml"),
    # CVE template match -> advisory (match is not proof)
    hit("CVE-2024-9999", "Example CVE", "critical",
        "https://x.test/wp-login.php", "/tpl/http/cves/2024/CVE-2024.yaml",
        cves=["CVE-2024-9999"]),
    # plain misconfiguration -> advisory
    hit("cookie-no-secure", "Cookie Without Secure Flag", "info",
        "https://x.test/", "/tpl/http/misconfiguration/cookie.yaml"),
]
reports, stats = R.nuclei_hits_to_reports(hits, base_ctx)
nuc_findings = [r for r in reports if not r.get("advisory")]
nuc_advisories = [r for r in reports if r.get("advisory")]
ok(stats["deduped"] == 2, "nuclei: base duplicates deduped (2)", stats)
ok(len(nuc_findings) == 1 and nuc_findings[0]["severity"] == "high"
   and nuc_findings[0]["source"] == "nuclei",
   "nuclei: secret-shaped .env exposure is a high finding",
   nuc_findings)
ok("sup3rsecretvalue99" not in json.dumps(reports, ensure_ascii=False),
   "nuclei: secret value never copied into the report")
ok(len(nuc_advisories) == 3 and
   all(r["severity"] == "info" for r in nuc_advisories),
   "nuclei: robots/CVE/misconfig hits are advisories", nuc_advisories)

# missing headers WITHOUT a base header finding -> advisory, not dedupe
ctx2 = {"header_finding": False, "dir_finding": False,
        "exposed_paths": set()}
reports2, stats2 = R.nuclei_hits_to_reports([hits[1]], ctx2)
ok(stats2["deduped"] == 0 and stats2["advisories"] == 1,
   "nuclei: missing-header hit alone is an advisory", stats2)

# -------------------------------------------- testssl honesty guard
# A dead run (missing sandbox tool) writes only a FATAL scanProblem
# entry - it must raise, never read as a clean zero-check result.
try:
    R._testssl_entries_or_raise(
        [{"id": "scanProblem", "severity": "FATAL",
          "finding": "Neither 'dig', 'host', 'drill' nor 'nslookup' "
                     "is present"},
         {"id": "scanTime", "severity": "WARN",
          "finding": "Scan interrupted"}])
    ok(False, "tls guard: FATAL scanProblem raises")
except RuntimeError as e:
    ok("dig" in str(e), "tls guard: FATAL scanProblem raises", e)
try:
    R._testssl_entries_or_raise(
        [{"id": "service", "severity": "INFO", "finding": "HTTP"}])
    ok(True, "tls guard: real scan output passes")
except RuntimeError as e:
    ok(False, "tls guard: real scan output passes", e)
try:
    R._testssl_entries_or_raise([])
    ok(False, "tls guard: empty output raises")
except RuntimeError:
    ok(True, "tls guard: empty output raises")

# ------------------------------------------------------------- merge+pack
facts = {"server": "cloudflare", "tls": {"1.0": True},
         "cert_not_after": "Dec  5 12:00:00 2027 GMT",
         "files": {}, "snips": {}, "ctypes": {},
         "headers": {"strict-transport-security": False,
                     "x-frame-options": False,
                     "x-content-type-options": False,
                     "referrer-policy": False,
                     "content-security-policy": False},
         "cors": {}, "wp_detected": False}
base_findings, cats_bad, extra = R._deep_findings(facts, {"findings": []})
extras = {
    "tls": {"items": items, "seconds": 12.0, "note": None},
    "nuclei": {"hits": hits, "templates": 1546, "seconds": 30.0,
               "note": None, "unreliable": False},
}
merged, sources, notes = R.merge_deep_extras(
    list(base_findings), facts, extras)
out = R.pack(merged, cats_bad, total_categories=9,
             engine="secuscan-deep", extra=extra)
# base contributes two low findings (TLS 1.0 + missing headers);
# extras contribute exactly one critical (heartbleed) + one high
# (nuclei .env); advisories must not move `counts` at all.
ok(out["counts"] == {"critical": 1, "high": 1, "medium": 0, "low": 2},
   "merge: counts hold only real findings (1 crit, 1 high, 2 base low)",
   out["counts"])
ok(out["info_count"] >= 4, "merge: advisories counted as info only",
   out["info_count"])
# In the merge context the base facts confirm no exposed file, so only
# the header hit dedupes here (the direct-mapping test above covers
# the exposed-file dedupe with a base-confirmed path).
ok(sources["tls"]["findings"] == 1 and sources["nuclei"]["findings"] == 1
   and sources["nuclei"]["deduped"] == 1
   and sources["nuclei"]["templates"] == 1546,
   "merge: per-source breakdown is consistent", sources)
ok(all("source" in f for f in out["top_findings"]),
   "merge: every top finding carries a source")
ok(not notes, "merge: no partial notes on a clean run", notes)

# module failure degrades to a note, never to a failed scan
merged2, sources2, notes2 = R.merge_deep_extras(
    list(base_findings), facts,
    {"tls": {"error": "boom", "items": []},
     "nuclei": {"error": "bang", "hits": []}})
ok(sources2["tls"]["status"] == "error" and len(notes2) == 2,
   "merge: module errors surface as partial notes", notes2)

print("DEEP MODULES TEST " + ("OK" if failures == 0
                              else f"FAILED ({failures})"))
sys.exit(1 if failures else 0)
