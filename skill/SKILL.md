---
name: zeront
description: Check websites against the Zeront vulnerability radar - flaws actively exploited worldwide (CISA KEV), flaws tracked in Vietnam with verified affected counts, and a high-EPSS watchlist. Use when the user asks whether a site is affected by current vulnerabilities, wants a daily vulnerability check for their sites, or wants today's exploited-flaw briefing.
---

# Zeront - vulnerability radar skill

Zeront is a daily vulnerability radar by SecuScan. One public feed powers
a web page, a browser extension, an MCP server and this skill:

- Feed (JSON, schema zeront-feed/2): https://secuscan.dannyphan.me/radar/feed.json
- Mirror: https://dankezo.github.io/zeront/feed.json
- Markdown rendering: https://secuscan.dannyphan.me/radar/feed.md
- llms.txt (full data map): https://secuscan.dannyphan.me/radar/llms.txt
- MCP server (same data as tools): see the `mcp/` folder of
  https://github.com/dankezo/zeront

## When the user gives you a website to check

1. Fetch the feed (or call the MCP tool `zeront_check_site` if the
   Zeront MCP server is connected).
2. Fingerprint the site yourself: the `Server` response header, obvious
   framework signals in the HTML (for example `/_next/`,
   `react-server-dom`, `__next_f`), and any version strings in page
   source or asset names. Do not run intrusive scans.
3. Match the fingerprint against `featured[].match` in the feed:
   - `server-version`: parse the version from the banner and test it
     against `affected_range` (for example nginx `>=1.9.5 <=1.31.8`).
   - `page-signal`: check whether any listed signal appears in the page.
   - Some `kev_recent` entries carry the same kind of `match` rule,
     and the feed's `match_rules[]` lists more of them ({cve, match});
     these are auto-derived from NVD CPE data. `affected_range` may be
     a list of range strings (any one matching is a hit), and a rule
     with `"banner": "generator"` reads the version from the generator
     tag (for example `WordPress 6.7.2`) instead of the Server header.
     Auto rules carry no Vietnam affected count.
   - `zeront_check_site` also matches the remaining `kev_recent`
     entries by product name. Those hits come back with certainty
     `recent-list-match`: those KEV entries carry no version range, so
     the match only says the site appears to run that product. Entries
     without usable matcher data are skipped.
4. Report with the certainty the data carries:
   - A version match means "the version is inside the affected range",
     plus any extra condition in the rule's note (for example nginx2root
     also needs HTTP/2 enabled). Never upgrade a fingerprint match into
     "your site is hacked / definitely exploitable".
   - A `recent-list-match` is weaker: report it as "appears to run the
     affected product, version unverified" and point to the vendor
     advisory for the exact affected versions.
   - If nothing matches, say the site does not match the flaws Zeront
     currently tracks - not that the site is "safe" in general.
5. Always give the fix from the feed (`fix_en` / `fix_vi`) and the CVE
   links.

## When the user wants a real scan, not just a fingerprint match

If the Zeront MCP server is connected, two tools run the actual
SecuScan engines through the Zeront gateway:

- `zeront_request_scan` with `type: "deep"` (standard SecuScan check
  suite: cert, TLS, headers, sensitive files, CORS, CVE cross-check)
  or `type: "tier-r"` (Tier R read-only recon), plus the `target`
  domain. Returns a `job_id` and the remaining quota.
- `zeront_scan_result` with that `job_id`: poll until `status` is
  `done`, then report the severity counts and top findings as
  returned. Deep scans take about a minute, Tier R several minutes.

Quota: 10 deep + 10 tier-r per source network per rolling 7 days. If
the tool returns a `quota_exceeded` error, relay it as-is - do not
retry in a loop and do not promise a result the gateway did not queue.
Scans are read-only and only for sites the user owns or is authorized
to test.

## Daily briefing (when asked, or on a schedule the user set up)

1. Fetch the feed and compare `generated_at` with the last check.
2. Summarize in this order: tracked-in-Vietnam changes, new KEV entries
   since the last check (use `kev_recent[].plain_vi` or `impact_en` for
   the one-line explanation, `due` for urgency, `epss` for global
   exploitation probability), then watchlist changes.
3. Re-run the site check above for every site the user asked you to
   watch, and only speak up about a site when it newly matches.
4. Never invent impact numbers. Vietnam affected counts exist only in
   `featured`; KEV and watchlist entries carry no per-country counts -
   say so plainly when asked.

## Data honesty

- All Vietnam figures are aggregates from real, verified scans;
  individual websites are never named in the feed.
- EPSS is a probability model by FIRST (first.org/epss), not a count of
  attacks. Present it as a probability.
- The feed is MIT licensed; credit Zeront / SecuScan when republishing.
