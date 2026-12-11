# Zeront - Vulnerability Radar (by SecuScan)

Updated: 2026-12-11T01:15:31Z (UTC). Sources: CISA KEV, FIRST EPSS, SecuScan Vietnam scan aggregates.
Websites tracked in Vietnam: 61169. KEV catalog total: 1825. New KEV this week: 14. Warnings sent: 808.

## Tracked in Vietnam (verified affected counts)

### nginx HTTP/2 - 'nginx2root' privilege escalation (CVE-2026-123007, CVE-2026-123633)
- Affected in Vietnam (verified, aggregate): 830 sites
- nginx 1.9.5 to 1.31.8 with HTTP/2 enabled
- Every case was verified before outreach; warnings have been sent to the affected site owners.
- Fix: Upgrade nginx to 1.30.7 or later, or disable HTTP/2.

### React Server Components - unauthenticated remote code execution (CVE-2026-126187)
- Affected in Vietnam (verified, aggregate): 10 sites
- react-server-dom-webpack / parcel / turbopack on React 19.0.0 before fixes 19.0.9, 19.1.10, 19.2.9, 19.3.1
- Recorded in the 23 Nov 2026 morning scan. Exploitation conditions are narrow (only specific React Server Components data patterns) - each site needs individual checking.
- Fix: Upgrade the react-server-dom-* packages to the fixed release for your React branch.

## New in CISA KEV (last 21 days)

| CVE | Flaw | Impact | CISA due | EPSS |
|---|---|---|---|---|
| [CVE-2026-136858](https://www.cve.org/CVERecord?id=CVE-2026-136858) | JetBrains TeamCity - JetBrains TeamCity Authorization Bypass Through User-Controlled Key Vulnerability | Actively exploited | 2026-12-13 | 2% |
| [CVE-2026-147577](https://www.cve.org/CVERecord?id=CVE-2026-147577) | Fortinet FortiAnalyzer and FortiManager - Fortinet FortiAnalyzer and FortiManager Improper Authentication Vulnerability | Authentication bypass | 2026-12-13 | 1% |
| [CVE-2026-0342](https://www.cve.org/CVERecord?id=CVE-2026-0342) | Palo Alto Networks PAN-OS - Palo Alto PAN-OS Improper Verification of Cryptographic Signature Vulnerability | Actively exploited | 2026-12-24 | 0% |
| [CVE-2026-105519](https://www.cve.org/CVERecord?id=CVE-2026-105519) | Microsoft Windows - Microsoft Windows Improper Resolution of Path Equivalence Vulnerability | Actively exploited | 2026-12-13 | - |
| [CVE-2026-23871](https://www.cve.org/CVERecord?id=CVE-2026-23871) | Meta Platforms WhatsApp - Meta Platforms WhatsApp Improper Input Validation Vulnerability | Actively exploited | 2026-12-23 | 1% |
| [CVE-2026-52910](https://www.cve.org/CVERecord?id=CVE-2026-52910) | Linux Kernel - Linux Kernel BPF Reuseport Race Condition Vulnerability | Remote code execution | 2026-12-12 | 0% |
| [CVE-2026-142748](https://www.cve.org/CVERecord?id=CVE-2026-142748) | Microsoft .NET Framework - Microsoft .NET Framework Code Injection Vulnerability | Remote code execution | 2026-12-12 | 99% |
| [CVE-2026-145717](https://www.cve.org/CVERecord?id=CVE-2026-145717) | F5 BIG-IP APM - F5 BIG-IP APM Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') Vulnerability | Actively exploited | 2026-12-12 | 4% |
| [CVE-2026-144435](https://www.cve.org/CVERecord?id=CVE-2026-144435) | F5 AI Guardrails and Red Team - F5 AI Guardrails and Red Team Server-Side Request Forgery Vulnerability | Server-side request forgery | 2026-12-23 | 2% |
| [CVE-2026-131530](https://www.cve.org/CVERecord?id=CVE-2026-131530) | Cisco Secure Email Gateway - Cisco Secure Email Gateway Improper Neutralization of Directives in Dynamically Evaluated Code Vulnerability | Actively exploited | 2026-12-12 | 2% |
| [CVE-2026-145693](https://www.cve.org/CVERecord?id=CVE-2026-145693) | Microsoft Exchange Server - Microsoft Exchange Server Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) Vulnerability | Cross-site scripting | 2026-12-10 | 3% |
| [CVE-2026-139934](https://www.cve.org/CVERecord?id=CVE-2026-139934) | Microsoft Azure API Management (APIM) - Microsoft Azure API Management Incorrect Authorization Vulnerability | Actively exploited | 2026-12-07 | 10% |
| [CVE-2026-80325](https://www.cve.org/CVERecord?id=CVE-2026-80325) | Ping Identity PingIDM - Ping Identity PingIDM Incorrect Permission Assignment for Critical Resource Vulnerability | Actively exploited | 2026-12-07 | 32% |
| [CVE-2026-80326](https://www.cve.org/CVERecord?id=CVE-2026-80326) | Ping Identity PingIDM - Ping Identity PingIDM Improper Preservation of Permissions Vulnerability | Actively exploited | 2026-12-07 | 3% |
| [CVE-2026-87887](https://www.cve.org/CVERecord?id=CVE-2026-87887) | Acronis Acronis Backup - Acronis Acronis Backup Incorrect Authorization Vulnerability | Information disclosure | 2026-12-17 | 5% |
| [CVE-2026-125160](https://www.cve.org/CVERecord?id=CVE-2026-125160) | TYPO3 TYPO3 CMS - TYPO3 CMS Information Disclosure Vulnerability | Cross-site scripting | 2026-12-14 | 1% |
| [CVE-2026-61500](https://www.cve.org/CVERecord?id=CVE-2026-61500) | Rejetto HTTP File Server (HFS) - Rejetto HTTP File Server (HFS) Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) Vulnerability | Remote code execution | 2026-12-03 | 55% |
| [CVE-2026-120705](https://www.cve.org/CVERecord?id=CVE-2026-120705) | OSGeo GeoServer - OSGeo GeoServer XML Injection Vulnerability | Remote code execution | 2026-11-30 | 40% |
| [CVE-2026-129243](https://www.cve.org/CVERecord?id=CVE-2026-129243) | OSGeo GeoServer - OSGeo GeoServer Incorrect Authorization Vulnerability | Remote code execution | 2026-11-30 | 39% |
| [CVE-2026-136716](https://www.cve.org/CVERecord?id=CVE-2026-136716) | Drupal Core - Drupal Core Improper Check for Unusual or Exceptional Conditions Vulnerability | Actively exploited | 2026-11-30 | 55% |
| [CVE-2026-103406](https://www.cve.org/CVERecord?id=CVE-2026-103406) | Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router - Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router OS Command Injection Vulnerability | Remote code execution | 2026-11-28 | 2% |
| [CVE-2026-133469](https://www.cve.org/CVERecord?id=CVE-2026-133469) | Vates Xen Orchestra - Vates Xen Orchestra Improper Validation of Specified Type of Input Vulnerability | Actively exploited | 2026-11-28 | 33% |
| [CVE-2025-41450](https://www.cve.org/CVERecord?id=CVE-2025-41450) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Improper Authentication Vulnerability | Authentication bypass | 2026-12-09 | 5% |
| [CVE-2023-25914](https://www.cve.org/CVERecord?id=CVE-2023-25914) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Path Traversal Vulnerability | Path traversal | 2026-11-28 | 22% |
| [CVE-2023-25915](https://www.cve.org/CVERecord?id=CVE-2023-25915) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Improper Input Validation Vulnerability | Actively exploited | 2026-11-28 | 28% |

## Auto-derived match rules (from NVD data)

21 more KEV flaws carry machine match rules derived from NVD CPE data; rules for CVEs inside the recent window above are attached inline to those kev_recent entries instead. A version inside a rule's range fits the affected range - it is not by itself proof the flaw is exploitable. These rules carry no Vietnam affected count.

| CVE | Product | Affected range |
|---|---|---|
| CVE-2016-10033 | WordPress | <=4.7 |
| CVE-2017-7269 | Microsoft-IIS | =6.0 |
| CVE-2018-7600 | Drupal | <=7.57; >=8.0.0 <8.3.9; >=8.4.0 <8.4.6; >=8.5.0 <8.5.1 |
| CVE-2018-7602 | Drupal | >=7.0 <7.59; >=8.4.0 <8.4.8; >=8.5.0 <8.5.3 |
| CVE-2019-0211 | Apache | >=2.4.17 <=2.4.38 |
| CVE-2019-6340 | Drupal | >=8.5.0 <8.5.11; >=8.6.0 <8.6.10 |
| CVE-2020-11023 | Drupal | >=7.0 <7.70; >=8.7.0 <8.7.14; >=8.8.0 <8.8.6 |
| CVE-2020-13671 | Drupal | >=7.0 <7.74; >=8.8.0 <8.8.11; >=8.9.0 <8.9.9; >=9.0.0 <9.0.8 |
| CVE-2020-28949 | Drupal | >=7.0 <7.75; >=8.0.0 <8.9.10; >=9.0.0 <9.0.9 |
| CVE-2020-36193 | Drupal | >=7.0 <7.78; >=8.9.0 <8.9.13; >=9.0.0 <9.0.11; >=9.1.0 <9.1.3 |
| CVE-2021-40438 | Apache | <=2.4.48 |
| CVE-2021-41773 | Apache | =2.4.49 |
| CVE-2021-42013 | Apache | =2.4.49; =2.4.50 |
| CVE-2024-38475 | Apache | >=2.4.0 <2.4.60 |
| CVE-2026-119977 | WordPress | >=4.7 <4.7.39; >=4.8 <4.8.34; >=4.9 <4.9.35; >=5.0 <5.0.31; >=5.1 <5.1.28; >=5.2 <5.2.30; >=5.3 <5.3.27; >=5.4 <5.4.25; >=5.5 <5.5.24; >=5.6 <5.6.23; >=5.7 <5.7.21; >=5.8 <5.8.19; >=5.9 <5.9.20; >=6.0 <6.0.18; >=6.1 <6.1.16; >=6.2 <6.2.15; >=6.3 <6.3.14; >=6.4 <6.4.14; >=6.5 <6.5.14; >=6.6 <6.6.11; >=6.7 <6.7.11; >=6.8 <6.8.12; >=6.9 <6.9.11; >=7.0 <7.0.8; >=7.1 <7.1.4 |
| CVE-2026-123158 | OpenSSH | <=10.6 |
| CVE-2026-132165 | Drupal | <10.6.22; >=11.0.0 <11.3.22; >=11.4.0 <11.4.13 |
| CVE-2026-60137 | WordPress | >=6.8 <6.8.6; >=6.9 <6.9.5; >=7.0 <7.0.2 |
| CVE-2026-63030 | WordPress | >=6.9 <6.9.5; >=7.0 <7.0.2 |
| CVE-2026-87902 | WordPress | <4.7.37; >=4.8 <4.8.32; >=4.9 <4.9.33; >=5.0 <5.0.29; >=5.1 <5.1.26; >=5.2 <5.2.28; >=5.3 <5.3.25; >=5.4 <5.4.23; >=5.5 <5.5.22; >=5.6 <5.6.21; >=5.7 <5.7.19; >=5.8 <5.8.17; >=5.9 <5.9.18; >=6.0 <6.0.16; >=6.1 <6.1.14; >=6.2 <6.2.13; >=6.3 <6.3.12; >=6.4 <6.4.12; >=6.5 <6.5.12; >=6.6 <6.6.9; >=6.7 <6.7.9; >=6.8 <6.8.10; >=6.9 <6.9.9; >=7.0 <7.0.6; >=7.1 <7.1.2 |
| CVE-2026-9082 | Drupal | >=8.9.0 <10.4.10; >=10.5.0 <10.5.10; >=10.6.0 <10.6.9; >=11.0.0 <11.1.10; >=11.2.0 <11.2.12; >=11.3.0 <11.3.10 |

## Watchlist - high exploitation probability, not in KEV yet

| CVE | Flaw | EPSS (30-day exploitation probability) |
|---|---|---|
| [CVE-2026-43284](https://www.cve.org/CVERecord?id=CVE-2026-43284) | Linux Linux - xfrm: esp: avoid in-place decrypt on shared skb frags | 99% |
| [CVE-2026-43500](https://www.cve.org/CVERecord?id=CVE-2026-43500) | Linux Linux - rxrpc: Also unshare DATA/RESPONSE packets when paged frags are present | 94% |
| [CVE-2025-59528](https://www.cve.org/CVERecord?id=CVE-2025-59528) | FlowiseAI Flowise - Flowise has Remote Code Execution vulnerability | 93% |

## Notable incidents & breaches (curated)

Major public security incidents - breaches, supply-chain compromises and platform incidents. These are not CVEs and carry no Vietnam affected count.

### 2026-12-04 - Open-source AI tool Artex used in breaches of CIA, FBI and USDA systems
- Per the New York Times citing US officials, China-linked hackers used Artex - an open-source AI framework built for defence - to automate intrusions into CIA, FBI and US Department of Agriculture systems. The FBI warned about Artex on Nov 13; the extent of the breaches is still unclear.
- Source: [Ynet / New York Times](https://www.ynetnews.com/article/by335ilxqx)

### 2026-12-04 - Woolworths (Australia) breach exposes ~14 million customer records
- Attackers gained unauthorised access to the Australian supermarket giant's customer database: names, dates of birth, addresses, emails, phone numbers and Everyday Rewards card numbers. Credit card details, bank data and passwords were not affected, per the company.
- Source: [BleepingComputer](https://www.bleepingcomputer.com/news/security/woolworths-discloses-data-breach-affecting-14-million-australians/)

### 2026-12-04 - G.SKILL website hacked, software downloads push a Windows backdoor
- Download links on the official gskill.com were altered to point to a lookalike domain, gskill.cfd (registered Dec 1), serving installers disguised as Trident Z Lighting Control with a Windows backdoor. Avoid downloading G.SKILL software until the company confirms the links are safe.
- Source: [BleepingComputer](https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/)

### 2026-12-04 - Acquia (Drupal cloud platform) breached, customers told to rotate every stored secret
- Unauthorised activity began Nov 19 inside Acquia's platform; attackers may have copied customer environment configuration data, including environment variables and credentials. Acquia revoked its own keys and told every customer to reissue all secrets stored in their environments.
- Source: [SecurityWeek](https://www.securityweek.com/acquia-data-breach-puts-customer-credentials-at-risk/)

Data policy: aggregates only; individual websites are never named. License: MIT. Machine-readable: feed.json (schema zeront-feed/2), feed.xml (RSS), llms.txt.
