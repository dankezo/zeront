# SecuScan Scan Gateway API

The Zeront scan gateway is the public API of the SecuScan scan engine.
It runs as a Cloudflare Worker in front of a one-sandbox-per-job E2B
fleet: every accepted scan runs the standard SecuScan check suite in a
fresh, short-lived sandbox (hard 300 second cap) and the result is
posted back to the gateway.

- Base URL: `https://gateway.secuscan.dannyphan.me`
- Format: JSON request and response bodies, UTF-8.
- Auth: none for the public tiers below. Rate limits are per source
  IP and per domain, and deep scans require proof that you own the
  target domain.
- Scanner identity: engines send the user agent
  `SecuScan/1.0 (+https://secuscan.dannyphan.me/scanner)`. See the
  ethics and opt-out section at the end.

## Scan types

| Type      | What it does                                                        | Verification | Quota (per source IP)     |
|-----------|---------------------------------------------------------------------|--------------|---------------------------|
| `passive` | Public-surface checks only: TLS and certificate, headers, cookies, HTTP to HTTPS, one CORS probe, SPF/DKIM/DMARC | Not required | 20 per rolling 24 hours  |
| `deep`    | The standard SecuScan check suite (the same engine as the daily SecuScan scans), read-only | Required     | 10 per rolling 7 days     |
| `tier-r`  | Deep read-only reconnaissance (Tier R)                              | Required     | 10 per rolling 7 days     |

On top of the per-IP quotas, each domain accepts at most **1 scan per
10 minutes** across all types and all sources (see
`domain_cooldown` below).

Deep scans are the standard check suite only. They are not Tier A
(authorized penetration testing), which is never exposed through
this API.

## POST /scan-request

Queue a scan.

```bash
curl -s -X POST https://gateway.secuscan.dannyphan.me/scan-request \
  -H "Content-Type: application/json" \
  -d '{"type": "passive", "target": "example.com"}'
```

Response `202`:

```json
{
  "id": "0123456789abcdef",
  "status": "queued",
  "type": "passive",
  "target": "example.com",
  "quota": { "limit": 20, "used": 1, "remaining": 19 },
  "report_url": "https://gateway.secuscan.dannyphan.me/report/example.com"
}
```

For `deep` and `tier-r`, the target domain must be verified first
(see Ownership verification). An unverified request returns `403`
with error `verification_required` and the verification payload, and
burns no quota.

## GET /scan-result/<id>

Poll a job. `status` is one of `queued`, `running`, `done`, `error`.

```bash
curl -s https://gateway.secuscan.dannyphan.me/scan-result/0123456789abcdef
```

Response `200`:

```json
{
  "id": "0123456789abcdef",
  "type": "passive",
  "target": "example.com",
  "status": "done",
  "created_at": 1796445017.6,
  "finished_at": 1796445023.2,
  "result": {
    "engine": "secuscan-passive",
    "counts": { "critical": 0, "high": 0, "medium": 0, "low": 0 },
    "info_count": 1,
    "top_findings": []
  },
  "error": null
}
```

`result` is a compact summary: severity counts plus up to 8 top
findings. Findings flagged `advisory: true` (for example SPF, DKIM
and DMARC suggestions) are hardening advice, not vulnerabilities;
they are counted under `info_count`, never in the severity counts.

## Ownership verification

Deep and Tier R scans only run against domains whose ownership the
requester has proven. Verification is per domain and stays valid for
**90 days**. Two proof methods are supported; either one works:

1. **DNS TXT**: add a TXT record at `_secuscan.<domain>` with the
   value `secuscan-verify=<token>`.
2. **Well-known file**: serve the token as the content of
   `https://<domain>/.well-known/secuscan-verify.txt`.

### POST /verify-request

Start (or resume) verification for a domain. Repeated calls return
the same pending token.

```bash
curl -s -X POST https://gateway.secuscan.dannyphan.me/verify-request \
  -H "Content-Type: application/json" \
  -d '{"target": "example.com"}'
```

Response `200`:

```json
{
  "target": "example.com",
  "verified": false,
  "status": "pending",
  "verify": {
    "token": "<32 hex chars>",
    "dns": {
      "name": "_secuscan.example.com",
      "type": "TXT",
      "value": "secuscan-verify=<token>"
    },
    "file": {
      "url": "https://example.com/.well-known/secuscan-verify.txt",
      "content": "<token>"
    }
  }
}
```

If the domain is already verified, the response is
`{"target": "example.com", "verified": true}`.

### POST /verify-check

Check whether the proof is visible yet. DNS can take a few minutes
to propagate; a not-yet-visible proof returns `200` with
`"verified": false`, which is not an error.

```bash
curl -s -X POST https://gateway.secuscan.dannyphan.me/verify-check \
  -H "Content-Type: application/json" \
  -d '{"target": "example.com"}'
```

Response on success: `{"target": "example.com", "verified": true, "method": "dns"}`
(`method` is `dns` or `file`). Calling this without a prior
`/verify-request` returns `404` with error `no_verification_pending`.

## GET /report/<domain>

Every finished scan stores a shareable report snapshot for its
domain (latest scan only, overwritten by the next one).

- HTML page: `GET /report/example.com`
- JSON snapshot: `GET /report/example.com.json` or
  `GET /report/example.com?format=json`

```bash
curl -s https://gateway.secuscan.dannyphan.me/report/example.com.json
```

The snapshot carries the scan type, finish time, severity counts,
the top findings, a 0-100 score and a letter grade, and, when a
previous snapshot existed, a `last_change` object with the counts
diff plus the titles of new and resolved findings.

Score and grade mapping (the SecuScan health logic): start at 100,
deduct 10 per severe finding (critical or high), 4 per medium, 2 per
low, floor at 0. Advisories never deduct. Grades: 95 and up `A+`,
90 and up `A`, 80 and up `B`, 70 and up `C`, 55 and up `D`, below
55 `F`.

If the domain has never been scanned, the HTML form returns a
friendly page explaining how to request a scan, and the JSON form
returns `404` with error `no_report`.

Verified domains are re-scanned automatically once a week (passive
type, Mondays 03:00 UTC) and their report page shows the change
against the previous scan. Verification collects no contact
information, so change notifications exist only on the report page;
there are no email alerts.

## Error codes

| HTTP | `error`                  | Meaning                                                                 |
|------|--------------------------|-------------------------------------------------------------------------|
| 400  | `bad_json`               | Request body is not valid JSON.                                          |
| 400  | `bad_type: ...`          | `type` is not `deep`, `tier-r` or `passive`.                             |
| 400  | `invalid_target: ...`    | Target is not a public domain name (IPs, localhost, reserved names).     |
| 403  | `verification_required`  | Deep or Tier R scan of an unverified domain. Body carries the `verify` payload. |
| 403  | `opted_out`              | The domain owner opted out of scanning. No scan type is accepted.        |
| 404  | `not_found`              | Unknown job id or route.                                                 |
| 404  | `no_verification_pending`| `/verify-check` called before `/verify-request`.                         |
| 404  | `no_report`              | No finished scan exists for the domain (JSON report form only).          |
| 429  | `quota_exceeded`         | Per-IP quota for the scan type is exhausted. Body carries `retry_after_seconds`. |
| 429  | `domain_cooldown`        | The domain was scanned less than 10 minutes ago. Body carries `retry_after_seconds`. |

Targets are validated twice: syntactically at the gateway, and again
inside the sandbox with real DNS resolution. A name that resolves to
a private or reserved address fails the job with an honest error
instead of being scanned.

## Ethics and opt-out

SecuScan scans are read-only checks of the public surface. The
public passive tier exists so anyone can check a domain's exposed
configuration; anything deeper requires proof of ownership, which is
the line the wider scanner community (Mozilla Observatory,
SecurityHeaders, SSL Labs) draws as well.

Domain owners who do not want their domain scanned at all can opt
out by emailing **dannyphan190@gmail.com**. Opted-out domains are
stored as a blocklist entry in the gateway and refused for every
scan type, including passive. The scanner policy page is
https://secuscan.dannyphan.me/scanner.

## Clients

- Browser extension and MCP server: see the repository root
  (`extension-v02/`, `mcp/`).
- CLI and GitHub Action: see `cli/` in this repository
  (`secuscan_lite.py` runs the passive check set locally, on your
  own machine, with no gateway involved).
