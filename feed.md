# Zeront - Vulnerability Radar (by SecuScan)

Updated: 2026-11-29T08:49:51Z (UTC). Sources: CISA KEV, FIRST EPSS, SecuScan Vietnam scan aggregates.
Websites tracked in Vietnam: 61169. KEV catalog total: 1808. New KEV this week: 18. Warnings sent: 808.

## Tracked in Vietnam (verified affected counts)

### nginx HTTP/2 - 'nginx2root' privilege escalation (CVE-2026-123007, CVE-2026-123633)
- Affected in Vietnam (verified, aggregate): 830 sites
- nginx 1.9.5 through 1.31.8 with HTTP/2 enabled, except stable 1.30.x from 1.30.7 onward.
- Every case was verified before outreach; warnings have been sent to the affected site owners.
- Fix: Upgrade nginx on your release branch: stable 1.30.7 or later, mainline 1.31.9 or later. If you cannot upgrade yet, temporarily disable HTTP/2.

### React Server Components - unauthenticated remote code execution (CVE-2026-126187)
- Affected in Vietnam (verified, aggregate): 10 sites
- react-server-dom-webpack / parcel / turbopack on React 19.0.0 before fixes 19.0.9, 19.1.10, 19.2.9, 19.3.1
- Recorded in the 23 Nov 2026 morning scan. Exploitation conditions are narrow (only specific React Server Components data patterns) - each site needs individual checking.
- Fix: Upgrade the react-server-dom-* packages to the fixed release for your React branch.

## New in CISA KEV (last 21 days)

| CVE | Flaw | Impact | CISA due | EPSS |
|---|---|---|---|---|
| [CVE-2026-120705](https://www.cve.org/CVERecord?id=CVE-2026-120705) | OSGeo GeoServer - OSGeo GeoServer XML Injection Vulnerability | Remote code execution | 2026-11-30 | - |
| [CVE-2026-129243](https://www.cve.org/CVERecord?id=CVE-2026-129243) | OSGeo GeoServer - OSGeo GeoServer Incorrect Authorization Vulnerability | Remote code execution | 2026-11-30 | - |
| [CVE-2026-136716](https://www.cve.org/CVERecord?id=CVE-2026-136716) | Drupal Core - Drupal Core Improper Check for Unusual or Exceptional Conditions Vulnerability | Actively exploited | 2026-11-30 | 5% |
| [CVE-2026-103406](https://www.cve.org/CVERecord?id=CVE-2026-103406) | Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router - Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router OS Command Injection Vulnerability | Remote code execution | 2026-11-28 | 2% |
| [CVE-2026-133469](https://www.cve.org/CVERecord?id=CVE-2026-133469) | Vates Xen Orchestra - Vates Xen Orchestra Improper Validation of Specified Type of Input Vulnerability | Actively exploited | 2026-11-28 | 33% |
| [CVE-2025-41450](https://www.cve.org/CVERecord?id=CVE-2025-41450) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Improper Authentication Vulnerability | Authentication bypass | 2026-12-09 | 5% |
| [CVE-2023-25914](https://www.cve.org/CVERecord?id=CVE-2023-25914) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Path Traversal Vulnerability | Path traversal | 2026-11-28 | 2% |
| [CVE-2023-25915](https://www.cve.org/CVERecord?id=CVE-2023-25915) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Improper Input Validation Vulnerability | Actively exploited | 2026-11-28 | 3% |
| [CVE-2026-133324](https://www.cve.org/CVERecord?id=CVE-2026-133324) | Mitel MiCollab - Mitel MiCollab Not Failing Securely Vulnerability | Actively exploited | 2026-11-28 | 1% |
| [CVE-2026-133275](https://www.cve.org/CVERecord?id=CVE-2026-133275) | Mitel MiCollab - Mitel MiCollab Unrestricted Upload of File with Dangerous Type Vulnerability | Actively exploited | 2026-11-28 | 1% |
| [CVE-2026-133311](https://www.cve.org/CVERecord?id=CVE-2026-133311) | Mitel MiCollab - Mitel MiCollab Weak Authentication Vulnerability | Information disclosure | 2026-12-09 | 1% |
| [CVE-2026-133303](https://www.cve.org/CVERecord?id=CVE-2026-133303) | Mitel MiCollab - Mitel MiCollab XML Injection Vulnerability | Actively exploited | 2026-11-28 | 2% |
| [CVE-2026-133323](https://www.cve.org/CVERecord?id=CVE-2026-133323) | Mitel MiCollab - Mitel MiCollab OS Command Injection Vulnerability | Remote code execution | 2026-11-28 | 7% |
| [CVE-2026-132224](https://www.cve.org/CVERecord?id=CVE-2026-132224) | Optimizely Web Experimentation - Optimizely Web Experimentation External Control of Critical State Data Vulnerability | Actively exploited | 2026-11-27 | 1% |
| [CVE-2026-131914](https://www.cve.org/CVERecord?id=CVE-2026-131914) | Idunno AntiCsrf - Idunno AntiCsrf Deserialization of Untrusted Data Vulnerability | Remote code execution | 2026-11-27 | 4% |
| [CVE-2026-132165](https://www.cve.org/CVERecord?id=CVE-2026-132165) | Drupal Core - Drupal Core Remote Code Execution Vulnerability | Remote code execution | 2026-11-27 | 14% |
| [CVE-2026-133968](https://www.cve.org/CVERecord?id=CVE-2026-133968) | Project MONAI MONAI Label - Project MONAI MONAI Label Path Traversal Vulnerability | Remote code execution | 2026-11-26 | 63% |
| [CVE-2026-134624](https://www.cve.org/CVERecord?id=CVE-2026-134624) | N-able MailAssure - N-able MailAssure (SpamExperts) Server-Side Request Forgery (SSRF) Vulnerability | Server-side request forgery | 2026-11-26 | 2% |
| [CVE-2026-129448](https://www.cve.org/CVERecord?id=CVE-2026-129448) | Apache Roller - Apache Roller Deserialization of Untrusted Data Vulnerability | Remote code execution | 2026-11-23 | 24% |
| [CVE-2026-123890](https://www.cve.org/CVERecord?id=CVE-2026-123890) | Broadcom VMware vCenter - VMWare vCenter Authentication Bypass Using an Alternate Path or Channel Vulnerability | Authentication bypass | 2026-11-23 | 5% |
| [CVE-2025-42884](https://www.cve.org/CVERecord?id=CVE-2025-42884) | SAP NetWeaver - SAP NetWeaver Improper Neutralization of Special Elements in Data Query Logic Vulnerability | Query injection | 2026-11-23 | 1% |
| [CVE-2026-76466](https://www.cve.org/CVERecord?id=CVE-2026-76466) | Cisco Expressway Series - Cisco Expressway Series Use of Hard-coded Credentials Vulnerability | Hard-coded credentials | 2026-11-23 | 1% |
| [CVE-2024-10441](https://www.cve.org/CVERecord?id=CVE-2024-10441) | Synology DiskStation Manager (DSM) - Synology DiskStation Manager (DSM) Improper Encoding or Escaping of Output Vulnerability | Remote code execution | 2026-11-21 | 3% |
| [CVE-2026-40217](https://www.cve.org/CVERecord?id=CVE-2026-40217) | BerriAI LiteLLM - BerriAI LiteLLM Unprotected Alternate Channel Vulnerability | Remote code execution | 2026-12-02 | 21% |
| [CVE-2026-90817](https://www.cve.org/CVERecord?id=CVE-2026-90817) | Vanderbilt University Research Electronic Data Capture (REDCap) - Vanderbilt University Research Electronic Data Capture (REDCap) Code Injection Vulnerability | Remote code execution | 2026-11-21 | 38% |

## Watchlist - high exploitation probability, not in KEV yet

| CVE | Flaw | EPSS (30-day exploitation probability) |
|---|---|---|
| [CVE-2021-45105](https://www.cve.org/CVERecord?id=CVE-2021-45105) | Apache Software Foundation Apache Log4j2 - Apache Log4j2 does not always protect from infinite recursion in lookup evaluation | 100% |
| [CVE-2023-50387](https://www.cve.org/CVERecord?id=CVE-2023-50387) | n/a n/a -  | 100% |
| [CVE-2022-21661](https://www.cve.org/CVERecord?id=CVE-2022-21661) | WordPress wordpress-develop - SQL injection in WordPress | 98% |
| [CVE-2022-37061](https://www.cve.org/CVERecord?id=CVE-2022-37061) | n/a n/a -  | 96% |
| [CVE-2022-42889](https://www.cve.org/CVERecord?id=CVE-2022-42889) | Apache Software Foundation Apache Commons Text - Apache Commons Text prior to 1.10.0 allows RCE when applied to untrusted input due to insecure interpolation defaults | 95% |
| [CVE-2021-46422](https://www.cve.org/CVERecord?id=CVE-2021-46422) | n/a n/a -  | 94% |

Data policy: aggregates only; individual websites are never named. License: MIT. Machine-readable: feed.json (schema zeront-feed/2), feed.xml (RSS), llms.txt.
