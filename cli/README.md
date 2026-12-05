# SecuScan Lite

A passive security check for **your own site** that runs on your own
machine. One small Python file, standard library only, no pip
installs, nothing uploaded anywhere.

It makes a handful of read-only requests to the target (homepage
over HTTPS and HTTP, TLS handshakes) and pure DNS lookups for mail
authentication:

- HTTPS reachability, negotiated TLS version, TLS 1.0 / 1.1 still on
- Certificate validity and days left
- Security headers, cookie flags, HTTP to HTTPS redirect
- CORS: reflected origins with credentials, wildcard origins
- SPF, DMARC (policy included) and DKIM on common selectors

## Run it

```bash
python3 secuscan_lite.py example.com
python3 secuscan_lite.py example.com --json
```

Exit codes, for scripts and CI:

| Code | Meaning |
|---|---|
| 0 | No error-level findings |
| 1 | Error-level findings exist (expired cert, CORS reflecting any origin with credentials, ...) |
| 2 | Bad input, or the site is unreachable over HTTPS |

Findings marked **advisory** (mail auth, missing headers, cookie
flags, old TLS versions) are hardening suggestions. They are printed
and included in the JSON, but they never change the exit code -
a suggestion is not an emergency. DKIM wording stays honest: the
tool probes 8 common selectors, so a miss reads "not detected on
common selectors", never "no DKIM".

## GitHub Action

Run it in your own CI against your own site:

```yaml
jobs:
  secuscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dankezo/zeront/cli@main
        with:
          target: example.com
```

Inputs: `target` (required), `fail-on-error` (default `true`).
Output: `report` - path to the JSON report. The scan identifies
itself with the User-Agent
`SecuScan/1.0 (+https://secuscan.dannyphan.me/scanner)`.

## Why a local tier at all

Public scanners can only check what a domain owner has agreed to.
SecuScan's public gateway therefore runs deep scans only on
ownership-verified domains; everything else gets a light passive
scan. This CLI is the third tier: the same passive checks, on your
machine, for your site - no account, no quota, no third party
involved. Details: https://secuscan.dannyphan.me/scanner
