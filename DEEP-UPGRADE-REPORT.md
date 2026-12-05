# Zeront/SecuScan Deep-Tier Upgrade - TLS module + Nuclei

Date: 2026-12-05 (Asia/Bangkok). Order: Danny via main chat (approved
both modules). Scope: deepen ONLY the deep tier of the scan gateway.
Passive tier untouched; tier-r untouched; worker.js untouched (the
result JSON gains fields, the Worker's scoring reads `counts` only,
and dedupe keeps those counts honest).

**Headline: code complete, all suites green, real sandbox end-to-end
proven three times. Deploy is DEPLOY-PENDING-CREDS: neither CF_TOKEN
nor E2B_API_KEY was present in this agent's environment, so the
Worker re-upload did not run. One command ships it when the main
agent supplies the creds (see Deploy). Production still runs the
previous runner and is healthy; nothing was broken.**

## Design

All new code lives in the canonical sandbox runner
(`gateway-worker/runner/runner.py`, 60,283 bytes, re-embedded into
`src/engines.js` by `build-engines.mjs`; total embedded payload
99,355 bytes, still far under the 1 MB Worker limit). `run_deep`
now:

1. Starts the TLS module thread immediately (independent).
2. Runs probe2, then starts the Nuclei thread (it needs probe2's
   WordPress signal), then secuscan_checks.
3. Merges both modules' results into the base findings list and
   packs ONCE, so `counts` (what the Worker scores from) can never
   double-count a duplicate.
4. Adds `sources` (per-source breakdown), `partial_notes` (when a
   module degraded) and `scan_seconds` to the result JSON. Every
   finding/advisory item carries `source`: "secuscan" | "tls" |
   "nuclei".

Modules run in parallel with the base engines against a shared
235 s extras deadline (sandbox TTL is 300 s). Each phase's budget
shrinks to the time left before the deadline, so completed phases
are always returned. Any module failure degrades to a partial note,
never to a failed scan. Set `ZG_DEEP_EXTRAS` - not implemented; the
kill switch is the Worker redeploy of the previous engines.js.

## Part 1 - TLS module (testssl.sh)

- Fetched at sandbox runtime, never embedded: testssl.sh **3.2.1**
  tarball from testssl.sh, sha256 pinned in the runner
  (`b10fcd6f...b176e`; the project publishes no checksum file, so
  the hash was computed from the official-site download and is
  verified in-sandbox on every run - the sandbox e2e logs confirm
  the in-sandbox download hashes to the same value).
- Bounded flag set: `-p -U` (protocols + the full named-vuln set:
  Heartbleed, CCS, ROBOT, Ticketbleed, POODLE, DROWN, FREAK, LOGJAM,
  SWEET32, BEAST, CRIME, BREACH, LUCKY13). `-S`/`-f` were measured
  and dropped: full set 157 s locally vs 74 s for `-p -U`.
- Sandbox reality found by measurement: the E2B base image has
  NEITHER `hexdump` (bsdextrautils) NOR any DNS utility (dig/host/
  drill/nslookup), and testssl.sh hard-dies on both, one after the
  other. The runner now best-effort installs `bsdextrautils
  dnsutils` in one apt run before starting (same pattern as the
  existing ensure_dig for Tier R).
- Honesty guard: a dead run still writes a small JSON whose only
  entries are a FATAL `scanProblem` plus `scanTime`. The first
  sandbox run read exactly that as a clean "ok, 0 checks". The
  runner now raises on any FATAL/scanProblem entry and on output
  with no recognizable scan data, so a broken TLS run reports an
  honest module error instead of a false clean.
- JSON entries are normalized to {check, status, evidence} with
  status vulnerable / potentially / weak / ok. Hedged wording is
  load-bearing: testssl says "potentially VULNERABLE" for BREACH and
  "potentially vulnerable" for LUCKY13 - both parse as
  `potentially`, never as vulnerable.

Mapping (house law):
- Named check reported VULNERABLE with no hedge -> finding
  (Heartbleed critical; CCS, ROBOT high; Ticketbleed, POODLE, DROWN,
  FREAK, LOGJAM, SWEET32 medium; BEAST, CRIME, LUCKY13, BREACH low),
  evidence quoted from the tool.
- "Potentially" results -> advisory.
- TLS 1.0/1.1 or SSLv2/SSLv3 offered -> advisory; TLS 1.0/1.1 are
  deduped when probe2 already reported them (probe2's own low
  finding stands, as before).
- Missing OCSP stapling, RC4 support -> advisory.
- Cert expiry/validity stays probe2's (unchanged).

## Part 2 - Nuclei

- Pinned artifacts, sha256-verified in-sandbox on every run:
  nuclei **v3.11.1** linux_amd64 zip (`ea63d4ae...35ab6`, matches
  the official release checksums file) and nuclei-templates
  **v10.5.4** tar.gz (`403b5f3f...88e2`, also matches the official
  checksums file; the release's own asset links 404, the codeload
  tarball of the tag is byte-identical to the checksummed file).
- Selection rule (the grind fleet's guarded set,
  `e2b-grind/stack/runners/deepscan_runner.py`): template packs
  `http/exposures/configs` (221), `http/exposures/files` (159),
  `http/exposures/backups` (11), `http/exposures/logs` (73),
  `http/misconfiguration` (1009), `http/takeovers` (73) =
  **1546 templates**. WordPress targets add `http/cves` +
  `http/vulnerabilities` filtered with `-tags wordpress` in a
  SEPARATE run (deviation from the fleet's single command, on
  purpose: nuclei applies `-tags` across the whole run, which
  would silently shrink the base packs). Tags `dos,intrusive,
  fuzzing` always excluded; interactsh disabled (`-ni`); rate
  limited (`-rl 25 -c 25`, retries 0, 5 s request timeout - the
  fleet's rl 5 guarded a shared outreach egress; this path scans
  owner-verified domains from per-job sandboxes).
- Run order is budgeted in phases so the high-value packs finish
  first: phase A exposures + takeovers (537 templates, 90 s),
  phase B misconfiguration (1009, 100 s), phase WP (60 s). A phase
  that hits its budget contributes its partial JSONL plus an honest
  note. Measured in the sandbox: phase B completes; phase A still
  times out against a Cloudflare-fronted target (about 7
  templates/s effective) - partial results are used, never hidden.
- Anti-burn rules carried over from the fleet: a pre-flight
  reachability probe (skip + note if the target is already not
  answering) and a post-flight probe (if the target stopped
  answering mid-run, every would-be Nuclei finding is demoted to an
  advisory and the note says why).
- Dedupe (mandatory, against the base suite): same exposed file the
  base suite already confirmed -> deduped; missing-header templates
  -> deduped when the base suite reported missing headers, advisory
  otherwise; directory listing -> deduped when the base suite
  reported one, finding (medium) only with "Index of /" in the
  response, else advisory; duplicate (template, URL) hits inside
  the run itself -> deduped.
- Mapping: a hit becomes a finding ONLY with concrete sensitive
  evidence - extracted content matching secret shapes (private-key
  headers, AKIA keys, ghp_ tokens, JWTs, KEY=value secret patterns)
  -> high, or a known sensitive path whose response matches the
  base suite's own `file_signature` -> high. The secret VALUE is
  never copied into the report; the detail describes the pattern
  class only. CVE/vulnerability template matches -> advisory
  (a match is not a proven exploit path). Takeover fingerprints ->
  advisory (one HTTP fingerprint cannot prove claimability; Tier R
  does the DNS side). Everything else (misconfiguration pack) ->
  advisory. Merged Nuclei advisories are capped at 15 items;
  `sources.nuclei.advisories` counts all, `advisories_merged` the
  capped number.

## Result shape (additive)

```json
"sources": {
  "tls":    {"tool": "testssl.sh 3.2.1", "status": "ok|partial|error",
             "seconds": 132.8, "checks": 13, "findings": 0,
             "advisories": 2, "deduped": 0, "note": null},
  "nuclei": {"tool": "nuclei 3.11.1 + templates 10.5.4",
             "status": "partial", "seconds": 142.6, "templates": 1546,
             "hits": 6, "findings": 0, "advisories": 4, "deduped": 2,
             "advisories_merged": 4, "note": "..."}
},
"partial_notes": ["Nuclei: ..."],
"scan_seconds": 144.5
```

## Test evidence

- New unit suite `gateway-worker/test/test_deep_modules.py`:
  **27/27 PASS** - TLS 1.0 offered -> advisory + dedupe vs probe2;
  Heartbleed VULNERABLE -> critical finding; BREACH hedged ->
  advisory; OCSP missing -> advisory; Nuclei missing-header ->
  advisory alone / deduped with base; Nuclei .env with secret-shaped
  extraction -> high finding AND the secret value absent from the
  report JSON; CVE match -> advisory; merge accounting (counts hold
  only real findings; per-source breakdown consistent); FATAL-guard
  cases; module-error degradation.
- Regression: gateway unit **12/12 OK**; Worker miniflare
  **63/63 (WORKER TEST OK)**; gaps **35/35 (GAP TEST OK)**; MCP
  end-to-end through the Worker with the real upgraded runner
  (exec-mode fake E2B) **MCP WORKER TEST OK** (deep scan of
  dannyphan.me completed inside the test's 420 s poll deadline).
- Real sandbox end-to-end (direct api.e2b.app wire, the production
  path; driver `test/run_deep_upgrade_e2e.py` pattern run on
  vm-ai-harness because the Super-API wrapper's /run endpoint
  currently hangs - see limits): deep scan of dannyphan.me, third
  (final-code) run:
  - total **scan_seconds 144.5** (budget: <= 240 s target, 300 s TTL)
  - base suite: 9/9 checks passed, 0 findings, DKIM advisory
  - TLS: status ok, **132.8 s** (fetch + apt deps + run), 13 checks
    normalized, 0 findings, **2 advisories** (BREACH potentially,
    LUCKY13 potentially - exactly the hedged pair the local run
    produced; TLS 1.0/1.1 not offered by Cloudflare, no dedupe)
  - Nuclei: **142.6 s**, 1546 templates, **6 hits, 0 findings,
    4 advisories merged, 2 deduped**; phase A (exposures) partial
    at 90 s with the note recorded in `partial_notes`, phase B
    completed
  - counts stayed all-zero: no advisory leaked into scoring.

## Deploy: DEPLOY-PENDING-CREDS

- `CF_TOKEN` and `E2B_API_KEY` were not set in this agent's
  environment, so `gateway-worker/deploy-api.sh` could not run.
  `src/engines.js` is rebuilt with the new runner; the moment the
  main agent runs the script with both env vars, production gets
  this upgrade (and the still-pending gap-close Worker changes,
  which ride in the same worker.js).
- Post-deploy smoke still owed: one verified deep scan of
  dannyphan.me through the live gateway, checking the result JSON
  carries `sources.tls` + `sources.nuclei`.

## Limits, stated honestly

- Nuclei phase A does not yet complete against Cloudflare-fronted
  targets inside its budget (measured ~7 templates/s effective in
  the sandbox). Results are partial-by-note, hits still merge. A
  small-business host without a CDN in front is expected to run
  much faster, but that is not measured yet.
- TLS module wall time is dominated by sandbox apt (installing
  bsdextrautils + dnsutils) plus testssl's own probing: 133 s
  measured. It fits because it runs in parallel; on a slow-apt day
  the deadline logic turns it into a partial note instead of a
  failed scan.
- The Super-API sandbox wrapper (localhost:8000 on vm-ai-harness)
  currently hangs on /run (even `echo hi` exceeded 150 s during
  this work). The e2e therefore used the direct E2B API wire from
  the same box - the exact wire worker.js speaks in production.
  The wrapper hang predates this change and is out of scope here.
- WordPress phase is implemented and unit-covered for mapping, but
  no live WordPress target was scanned in this round (dannyphan.me
  is not WordPress); its first live run will be a client scan.
- testssl.sh's pinned sha256 is self-computed from the official
  download (the project publishes no checksum file); nuclei and
  templates hashes match ProjectDiscovery's published checksums.
