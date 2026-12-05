# Zeront MCP server

Model Context Protocol server that exposes the Zeront vulnerability
radar as tools for any MCP-capable agent (Claude Code, Cursor, Windsurf,
and other MCP clients). Pure Python 3 standard library - no pip installs.

## Tools

| Tool | What it returns |
|---|---|
| `zeront_summary` | Headline numbers: sites tracked in Vietnam, KEV totals, warnings sent |
| `zeront_tracked_vietnam` | Flaws tracked in Vietnam with verified aggregate affected counts + fixes |
| `zeront_kev_recent` | Newest CISA KEV entries; filters `days`, `ransomware_only` |
| `zeront_watchlist` | High-EPSS (over 0.90) flaws not in KEV yet, verified via CVE.org |
| `zeront_search` | Search everything by CVE id, vendor, product or keyword |
| `zeront_check_site` | Match a site fingerprint (`server_header`, `generator`, `page_signals`) against tracked flaws, auto-derived NVD rules (on `kev_recent` entries and in `match_rules`) and recent KEV entries |
| `zeront_request_scan` | Queue a real read-only scan (`deep`, `tier-r` or `passive`) of a public domain on the Zeront gateway |
| `zeront_scan_result` | Poll a queued scan job: status, severity counts, top findings |
| `zeront_verify_request` | Start ownership verification for a domain (token + DNS/file instructions) |
| `zeront_verify_check` | Check whether the ownership proof is live; verified domains stay valid 90 days |

Data comes from the public feed
(`https://secuscan.dannyphan.me/radar/feed.json`, mirrored at
`https://dankezo.github.io/zeront/feed.json`). Override with the
`ZERONT_FEED_URL` or `ZERONT_FEED_FILE` environment variables.

## Scan gateway

`zeront_request_scan` and `zeront_scan_result` talk to the Zeront scan
gateway, which runs the SecuScan engines: `deep` is
the standard SecuScan check suite, `tier-r` is Tier R read-only recon,
`passive` is a light public-surface subset (homepage, headers,
cookies, CORS, TLS basics, SPF/DKIM/DMARC). Production is the
Cloudflare Worker gateway (see `../gateway-worker/`);
`../gateway/` is the local dev edition. Set the gateway base URL with
`ZERONT_GATEWAY_URL` (default
`https://gateway.secuscan.dannyphan.me`). Quota: 10 deep + 10 tier-r scans per source
network per rolling 7 days, 20 passive per day. When the quota is spent, the tool returns
the gateway's `quota_exceeded` error unchanged - it never fakes a
queued job. Deep and tier-r scans require ownership verification of
the target domain: an unverified request returns the gateway's
`verification_required` payload (token + instructions) unchanged;
`zeront_verify_request` / `zeront_verify_check` complete the proof
(DNS TXT record or a well-known file; valid 90 days).

## Setup

Claude Code:

```bash
claude mcp add zeront -- python3 /path/to/zeront/mcp/server.py
```

Generic MCP client configuration (JSON):

```json
{
  "mcpServers": {
    "zeront": {
      "command": "python3",
      "args": ["/path/to/zeront/mcp/server.py"]
    }
  }
}
```

## Honesty rules baked into the data

- Vietnam figures are aggregates from real scans; individual websites
  are never named.
- A `zeront_check_site` match means the fingerprint fits a tracked
  flaw's pattern (version range or page signal). It is not proof the
  site can be exploited - the tool returns the certainty level and the
  conditions so the agent can say exactly that.
- Matches against `kev_recent` entries are weaker still: they carry
  certainty `recent-list-match` because KEV entries have no version
  range to test - the match is on the product name only. Entries with
  no usable matcher data are skipped, never guessed.
