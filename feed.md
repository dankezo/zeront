# Zeront - Vulnerability Radar (by SecuScan)

Updated: 2026-12-18T00:51:39Z (UTC). Sources: CISA KEV, FIRST EPSS, SecuScan Vietnam scan aggregates.
Websites tracked in Vietnam: 61169. KEV catalog total: 1853. New KEV this week: 28. Warnings sent: 808.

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

## Newest 100 in CISA KEV (added 2026-10-20 to 2026-12-17)

| CVE | Flaw | Impact | CISA due | EPSS |
|---|---|---|---|---|
| [CVE-2026-154269](https://www.cve.org/CVERecord?id=CVE-2026-154269) | Drupal Core - Drupal Core Missing Authorization Vulnerability | Broken access control | 2026-12-20 | - |
| [CVE-2026-151754](https://www.cve.org/CVERecord?id=CVE-2026-151754) | Barracuda Networks Email Security Gateway (ESG) - Barracuda Email Security Gateway OS Command Injection Vulnerability | Remote code execution | 2026-12-20 | 1% |
| [CVE-2026-133146](https://www.cve.org/CVERecord?id=CVE-2026-133146) | Ping Identity PingAM - Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerability | Actively exploited | 2026-12-20 | - |
| [CVE-2026-86934](https://www.cve.org/CVERecord?id=CVE-2026-86934) | Claris FileMaker Server - Claris FileMaker Server Authorization Bypass Through User-Controlled Key Vulnerability | Actively exploited | 2026-12-19 | 1% |
| [CVE-2026-58073](https://www.cve.org/CVERecord?id=CVE-2026-58073) | Veeam Service Provider Console - Veeam Service Provider Console Authentication Bypass Using an Alternate Path or Channel Vulnerability | Authentication bypass | 2026-12-19 | 2% |
| [CVE-2026-58072](https://www.cve.org/CVERecord?id=CVE-2026-58072) | Veeam Service Provider Console - Veeam Service Provider Console Path Traversal Vulnerability | Remote code execution | 2026-12-19 | 1% |
| [CVE-2026-41225](https://www.cve.org/CVERecord?id=CVE-2026-41225) | F5 BIG-IP - F5 BIG-IP Incorrect Use of Privileged APIs Vulnerability | Actively exploited | 2026-12-19 | 1% |
| [CVE-2026-145705](https://www.cve.org/CVERecord?id=CVE-2026-145705) | Microsoft Windows - Microsoft Windows Out-of-bounds Read Vulnerability | Actively exploited | 2026-12-19 | 75% |
| [CVE-2026-142383](https://www.cve.org/CVERecord?id=CVE-2026-142383) | Fortinet FortiWeb - Fortinet FortiWeb Path Traversal Vulnerability | Path traversal | 2026-12-19 | 5% |
| [CVE-2026-131524](https://www.cve.org/CVERecord?id=CVE-2026-131524) | Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software - Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software Heap-based Buffer Overflow Vulnerability | Remote code execution | 2026-12-19 | 9% |
| [CVE-2026-120017](https://www.cve.org/CVERecord?id=CVE-2026-120017) | SAP NetWeaver AS ABAP and ABAP Platform - SAP NetWeaver AS ABAP and ABAP Platform Improper Verification of Cryptographic Signature Vulnerability | Actively exploited | 2026-12-19 | 1% |
| [CVE-2025-54249](https://www.cve.org/CVERecord?id=CVE-2025-54249) | Adobe Experience Manager - Adobe Experience Manager Server-Side Request Forgery Vulnerability | Server-side request forgery | 2026-12-30 | 25% |
| [CVE-2025-46337](https://www.cve.org/CVERecord?id=CVE-2025-46337) | ADOdb ADOdb - ADOdb SQL Injection Vulnerability | Query injection | 2026-12-19 | 1% |
| [CVE-2025-4576](https://www.cve.org/CVERecord?id=CVE-2025-4576) | Liferay Portal and DXP - Liferay Portal and DXP Cross-Site Scripting Vulnerability | Cross-site scripting | 2026-12-19 | 4% |
| [CVE-2025-4388](https://www.cve.org/CVERecord?id=CVE-2025-4388) | Liferay Portal and DXP - Liferay Portal and DXP Cross-Site Scripting Vulnerability | Cross-site scripting | 2026-12-19 | 17% |
| [CVE-2025-4123](https://www.cve.org/CVERecord?id=CVE-2025-4123) | Grafana Grafana - Grafana Cross-Site Scripting and Open Redirect Vulnerability | Cross-site scripting | 2026-12-30 | 99% |
| [CVE-2025-29927](https://www.cve.org/CVERecord?id=CVE-2025-29927) | Vercel Next.js - Vercel Next.js Improper Authorization Vulnerability | Broken access control | 2026-12-19 | 99% |
| [CVE-2024-38474](https://www.cve.org/CVERecord?id=CVE-2024-38474) | Apache HTTP Server - Apache HTTP Server Improper Encoding or Escaping of Output Vulnerability | Improper output encoding | 2026-12-19 | 4% |
| [CVE-2024-37152](https://www.cve.org/CVERecord?id=CVE-2024-37152) | Argo Project Argo CD - Argo Project Argo CD Improper Authentication Vulnerability | Authentication bypass | 2026-12-19 | 19% |
| [CVE-2024-3157](https://www.cve.org/CVERecord?id=CVE-2024-3157) | Google Chromium - Google Chromium Out-of-Bounds Write Vulnerability | Remote code execution | 2026-12-30 | 2% |
| [CVE-2024-25608](https://www.cve.org/CVERecord?id=CVE-2024-25608) | Liferay Portal and DXP - Liferay Portal and DXP Open Redirect Vulnerability | Actively exploited | 2026-12-30 | 2% |
| [CVE-2023-45648](https://www.cve.org/CVERecord?id=CVE-2023-45648) | Apache Tomcat - Apache Tomcat Improper Input Validation Vulnerability | Actively exploited | 2026-12-19 | 25% |
| [CVE-2022-32793](https://www.cve.org/CVERecord?id=CVE-2022-32793) | Apple Multiple Products - Apple Multiple Products Out-of-Bounds Write Vulnerability | Remote code execution | 2026-12-19 | 2% |
| [CVE-2022-26771](https://www.cve.org/CVERecord?id=CVE-2022-26771) | Apple Multiple Products - Apple Multiple Products Out-of-Bounds Write Vulnerability | Remote code execution | 2026-12-19 | 2% |
| [CVE-2022-0342](https://www.cve.org/CVERecord?id=CVE-2022-0342) | Zyxel Multiple Firewalls - Zyxel Multiple Firewalls Improper Authentication Vulnerability | Authentication bypass | 2026-12-19 | 100% |
| [CVE-2026-142119](https://www.cve.org/CVERecord?id=CVE-2026-142119) | ONLYOFFICE Workspace - ONLYOFFICE Workspace Insufficient Verification of Data Authenticity Vulnerability | Actively exploited | 2026-12-18 | 28% |
| [CVE-2026-123903](https://www.cve.org/CVERecord?id=CVE-2026-123903) | Broadcom VMware vCenter Server - Broadcom VMware vCenter Server Improper Authentication Vulnerability | Authentication bypass | 2026-12-18 | 86% |
| [CVE-2026-140097](https://www.cve.org/CVERecord?id=CVE-2026-140097) | Vite Vite - Vite Improper Encoding or Escaping of Output Vulnerability | Remote code execution | 2026-12-14 | 59% |
| [CVE-2026-147577](https://www.cve.org/CVERecord?id=CVE-2026-147577) | Fortinet FortiAnalyzer and FortiManager - Fortinet FortiAnalyzer and FortiManager Improper Authentication Vulnerability | Authentication bypass | 2026-12-13 | 4% |
| [CVE-2026-136858](https://www.cve.org/CVERecord?id=CVE-2026-136858) | JetBrains TeamCity - JetBrains TeamCity Authorization Bypass Through User-Controlled Key Vulnerability | Actively exploited | 2026-12-13 | 68% |
| [CVE-2026-105519](https://www.cve.org/CVERecord?id=CVE-2026-105519) | Microsoft Windows - Microsoft Windows Improper Resolution of Path Equivalence Vulnerability | Actively exploited | 2026-12-13 | 99% |
| [CVE-2026-0342](https://www.cve.org/CVERecord?id=CVE-2026-0342) | Palo Alto Networks PAN-OS - Palo Alto PAN-OS Improper Verification of Cryptographic Signature Vulnerability | Actively exploited | 2026-12-24 | 4% |
| [CVE-2026-52910](https://www.cve.org/CVERecord?id=CVE-2026-52910) | Linux Kernel - Linux Kernel BPF Reuseport Race Condition Vulnerability | Remote code execution | 2026-12-12 | 1% |
| [CVE-2026-23871](https://www.cve.org/CVERecord?id=CVE-2026-23871) | Meta Platforms WhatsApp - Meta Platforms WhatsApp Improper Input Validation Vulnerability | Actively exploited | 2026-12-23 | 3% |
| [CVE-2026-145717](https://www.cve.org/CVERecord?id=CVE-2026-145717) | F5 BIG-IP APM - F5 BIG-IP APM Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') Vulnerability | Actively exploited | 2026-12-12 | 12% |
| [CVE-2026-144435](https://www.cve.org/CVERecord?id=CVE-2026-144435) | F5 AI Guardrails and Red Team - F5 AI Guardrails and Red Team Server-Side Request Forgery Vulnerability | Server-side request forgery | 2026-12-23 | 5% |
| [CVE-2026-142748](https://www.cve.org/CVERecord?id=CVE-2026-142748) | Microsoft .NET Framework - Microsoft .NET Framework Code Injection Vulnerability | Remote code execution | 2026-12-12 | 100% |
| [CVE-2026-131530](https://www.cve.org/CVERecord?id=CVE-2026-131530) | Cisco Secure Email Gateway - Cisco Secure Email Gateway Improper Neutralization of Directives in Dynamically Evaluated Code Vulnerability | Actively exploited | 2026-12-12 | 10% |
| [CVE-2026-145693](https://www.cve.org/CVERecord?id=CVE-2026-145693) | Microsoft Exchange Server - Microsoft Exchange Server Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) Vulnerability | Cross-site scripting | 2026-12-10 | 30% |
| [CVE-2026-80326](https://www.cve.org/CVERecord?id=CVE-2026-80326) | Ping Identity PingIDM - Ping Identity PingIDM Improper Preservation of Permissions Vulnerability | Actively exploited | 2026-12-07 | 3% |
| [CVE-2026-80325](https://www.cve.org/CVERecord?id=CVE-2026-80325) | Ping Identity PingIDM - Ping Identity PingIDM Incorrect Permission Assignment for Critical Resource Vulnerability | Actively exploited | 2026-12-07 | 37% |
| [CVE-2026-139934](https://www.cve.org/CVERecord?id=CVE-2026-139934) | Microsoft Azure API Management (APIM) - Microsoft Azure API Management Incorrect Authorization Vulnerability | Actively exploited | 2026-12-07 | 12% |
| [CVE-2026-87887](https://www.cve.org/CVERecord?id=CVE-2026-87887) | Acronis Acronis Backup - Acronis Acronis Backup Incorrect Authorization Vulnerability | Information disclosure | 2026-12-17 | 5% |
| [CVE-2026-61500](https://www.cve.org/CVERecord?id=CVE-2026-61500) | Rejetto HTTP File Server (HFS) - Rejetto HTTP File Server (HFS) Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) Vulnerability | Remote code execution | 2026-12-03 | 56% |
| [CVE-2026-125160](https://www.cve.org/CVERecord?id=CVE-2026-125160) | TYPO3 TYPO3 CMS - TYPO3 CMS Information Disclosure Vulnerability | Cross-site scripting | 2026-12-14 | 1% |
| [CVE-2026-136716](https://www.cve.org/CVERecord?id=CVE-2026-136716) | Drupal Core - Drupal Core Improper Check for Unusual or Exceptional Conditions Vulnerability | Actively exploited | 2026-11-30 | 55% |
| [CVE-2026-129243](https://www.cve.org/CVERecord?id=CVE-2026-129243) | OSGeo GeoServer - OSGeo GeoServer Incorrect Authorization Vulnerability | Remote code execution | 2026-11-30 | 40% |
| [CVE-2026-120705](https://www.cve.org/CVERecord?id=CVE-2026-120705) | OSGeo GeoServer - OSGeo GeoServer XML Injection Vulnerability | Remote code execution | 2026-11-30 | 40% |
| [CVE-2026-133469](https://www.cve.org/CVERecord?id=CVE-2026-133469) | Vates Xen Orchestra - Vates Xen Orchestra Improper Validation of Specified Type of Input Vulnerability | Actively exploited | 2026-11-28 | 33% |
| [CVE-2026-133324](https://www.cve.org/CVERecord?id=CVE-2026-133324) | Mitel MiCollab - Mitel MiCollab Not Failing Securely Vulnerability | Actively exploited | 2026-11-28 | 1% |
| [CVE-2026-133323](https://www.cve.org/CVERecord?id=CVE-2026-133323) | Mitel MiCollab - Mitel MiCollab OS Command Injection Vulnerability | Remote code execution | 2026-11-28 | 12% |
| [CVE-2026-133311](https://www.cve.org/CVERecord?id=CVE-2026-133311) | Mitel MiCollab - Mitel MiCollab Weak Authentication Vulnerability | Information disclosure | 2026-12-09 | 1% |
| [CVE-2026-133303](https://www.cve.org/CVERecord?id=CVE-2026-133303) | Mitel MiCollab - Mitel MiCollab XML Injection Vulnerability | Actively exploited | 2026-11-28 | 2% |
| [CVE-2026-133275](https://www.cve.org/CVERecord?id=CVE-2026-133275) | Mitel MiCollab - Mitel MiCollab Unrestricted Upload of File with Dangerous Type Vulnerability | Actively exploited | 2026-11-28 | 1% |
| [CVE-2026-103406](https://www.cve.org/CVERecord?id=CVE-2026-103406) | Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router - Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router OS Command Injection Vulnerability | Remote code execution | 2026-11-28 | 2% |
| [CVE-2025-41450](https://www.cve.org/CVERecord?id=CVE-2025-41450) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Improper Authentication Vulnerability | Authentication bypass | 2026-12-09 | 5% |
| [CVE-2023-25915](https://www.cve.org/CVERecord?id=CVE-2023-25915) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Improper Input Validation Vulnerability | Actively exploited | 2026-11-28 | 28% |
| [CVE-2023-25914](https://www.cve.org/CVERecord?id=CVE-2023-25914) | Danfoss AK-SM 800A Series - Danfoss AK-SM 800A Series Path Traversal Vulnerability | Path traversal | 2026-11-28 | 22% |
| [CVE-2026-132224](https://www.cve.org/CVERecord?id=CVE-2026-132224) | Optimizely Web Experimentation - Optimizely Web Experimentation External Control of Critical State Data Vulnerability | Actively exploited | 2026-11-27 | 1% |
| [CVE-2026-132165](https://www.cve.org/CVERecord?id=CVE-2026-132165) | Drupal Core - Drupal Core Remote Code Execution Vulnerability | Remote code execution | 2026-11-27 | 77% |
| [CVE-2026-131914](https://www.cve.org/CVERecord?id=CVE-2026-131914) | Idunno AntiCsrf - Idunno AntiCsrf Deserialization of Untrusted Data Vulnerability | Remote code execution | 2026-11-27 | 4% |
| [CVE-2026-134624](https://www.cve.org/CVERecord?id=CVE-2026-134624) | N-able MailAssure - N-able MailAssure (SpamExperts) Server-Side Request Forgery (SSRF) Vulnerability | Server-side request forgery | 2026-11-26 | 2% |
| [CVE-2026-133968](https://www.cve.org/CVERecord?id=CVE-2026-133968) | Project MONAI MONAI Label - Project MONAI MONAI Label Path Traversal Vulnerability | Remote code execution | 2026-11-26 | 78% |
| [CVE-2026-76466](https://www.cve.org/CVERecord?id=CVE-2026-76466) | Cisco Expressway Series - Cisco Expressway Series Use of Hard-coded Credentials Vulnerability | Hard-coded credentials | 2026-11-23 | 3% |
| [CVE-2026-129448](https://www.cve.org/CVERecord?id=CVE-2026-129448) | Apache Roller - Apache Roller Deserialization of Untrusted Data Vulnerability | Remote code execution | 2026-11-23 | 52% |
| [CVE-2026-123890](https://www.cve.org/CVERecord?id=CVE-2026-123890) | Broadcom VMware vCenter - VMWare vCenter Authentication Bypass Using an Alternate Path or Channel Vulnerability | Authentication bypass | 2026-11-23 | 14% |
| [CVE-2025-42884](https://www.cve.org/CVERecord?id=CVE-2025-42884) | SAP NetWeaver - SAP NetWeaver Improper Neutralization of Special Elements in Data Query Logic Vulnerability | Query injection | 2026-11-23 | 1% |
| [CVE-2026-90817](https://www.cve.org/CVERecord?id=CVE-2026-90817) | Vanderbilt University Research Electronic Data Capture (REDCap) - Vanderbilt University Research Electronic Data Capture (REDCap) Code Injection Vulnerability | Remote code execution | 2026-11-21 | 38% |
| [CVE-2026-90436](https://www.cve.org/CVERecord?id=CVE-2026-90436) | Apache Axis - Apache Axis Unsafe Reflection Vulnerability | Remote code execution | 2026-11-21 | 72% |
| [CVE-2026-40217](https://www.cve.org/CVERecord?id=CVE-2026-40217) | BerriAI LiteLLM - BerriAI LiteLLM Unprotected Alternate Channel Vulnerability | Remote code execution | 2026-12-02 | 84% |
| [CVE-2024-10441](https://www.cve.org/CVERecord?id=CVE-2024-10441) | Synology DiskStation Manager (DSM) - Synology DiskStation Manager (DSM) Improper Encoding or Escaping of Output Vulnerability | Remote code execution | 2026-11-21 | 3% |
| [CVE-2026-115731](https://www.cve.org/CVERecord?id=CVE-2026-115731) | Perforce Puppet Enterprise - Perforce Puppet Enterprise Deserialization of Untrusted Data Vulnerability | Remote code execution | 2026-12-01 | 12% |
| [CVE-2026-123039](https://www.cve.org/CVERecord?id=CVE-2026-123039) | Check Point Multiple Products - Check Point Multiple Products Incorrect Permission Assignment for Critical Resource Vulnerability | Actively exploited | 2026-11-16 | 3% |
| [CVE-2026-114713](https://www.cve.org/CVERecord?id=CVE-2026-114713) | UnrealIRCd UnrealIRCd - UnrealIRCd Improper Neutralization of Delimiters Vulnerability | Actively exploited | 2026-11-16 | 10% |
| [CVE-2026-20320](https://www.cve.org/CVERecord?id=CVE-2026-20320) | Cisco BroadWorks - Cisco BroadWorks Improper Restriction of XML External Entity Reference Vulnerability | Actively exploited | 2026-11-24 | 3% |
| [CVE-2026-125350](https://www.cve.org/CVERecord?id=CVE-2026-125350) | Google Chromium - Google Chromium Use-After-Free Vulnerability | Remote code execution | 2026-11-24 | 7% |
| [CVE-2026-124194](https://www.cve.org/CVERecord?id=CVE-2026-124194) | Microsoft Office - Microsoft Office Outlook Missing User Interaction for Potentially Unsafe Action Vulnerability | Actively exploited | 2026-11-24 | 25% |
| [CVE-2026-116606](https://www.cve.org/CVERecord?id=CVE-2026-116606) | Barracuda Networks Barracuda Email Security Gateway (ESG) - Barracuda Networks Email Security Gateway (ESG) Authentication Bypass Using an Alternate Path or Channel Vulnerability | Authentication bypass | 2026-11-13 | 77% |
| [CVE-2026-111793](https://www.cve.org/CVERecord?id=CVE-2026-111793) | Openwave Messaging Limited Webtop Media Transcoder - Openwave Messaging Limited Webtop Media Transcoder Incorrect Resource Transfer Between Spheres Vulnerability | Actively exploited | 2026-11-24 | 1% |
| [CVE-2026-111560](https://www.cve.org/CVERecord?id=CVE-2026-111560) | Barracuda Networks Multiple Products - Barracuda Networks Multiple Products OS Command Injection Vulnerability | Remote code execution | 2026-11-13 | 66% |
| [CVE-2026-123218](https://www.cve.org/CVERecord?id=CVE-2026-123218) | IBM Aspera Faspex - IBM Aspera Faspex Incorrect Authorization Vulnerability | Privilege escalation | 2026-11-12 | 1% |
| [CVE-2026-123158](https://www.cve.org/CVERecord?id=CVE-2026-123158) | OpenBSD OpenSSH - OpenBSD OpenSSH Unexpected Status Code or Return Value Vulnerability | Authentication bypass | 2026-11-12 | 90% |
| [CVE-2026-116779](https://www.cve.org/CVERecord?id=CVE-2026-116779) | SignalWire FreeSwitch - SignalWire FreeSwitch Code Injection Vulnerability | Actively exploited | 2026-11-12 | 44% |
| [CVE-2026-102895](https://www.cve.org/CVERecord?id=CVE-2026-102895) | GPUStack GPUStack - GPUStack Improper Authentication Vulnerability | Remote code execution | 2026-11-12 | 20% |
| [CVE-2026-19868](https://www.cve.org/CVERecord?id=CVE-2026-19868) | SonicWall SonicOS SSLVPN - SonicWall SonicOS SSLVPN Use of Single-factor Authentication Vulnerability | Actively exploited | 2026-11-20 | 8% |
| [CVE-2024-27834](https://www.cve.org/CVERecord?id=CVE-2024-27834) | Apple Multiple Products - Apple Multiple Products Improper Authentication Vulnerability | Authentication bypass | 2026-11-18 | 1% |
| [CVE-2026-119977](https://www.cve.org/CVERecord?id=CVE-2026-119977) | WordPress WordPress Core - WordPress WordPress Core Time-of-check Time-of-use (TOCTOU) Race Condition Vulnerability | Actively exploited | 2026-11-06 | 57% |
| [CVE-2026-118527](https://www.cve.org/CVERecord?id=CVE-2026-118527) | Ivanti Connect Secure - Ivanti Connect Secure Generation of Predictable Numbers or Identifiers Vulnerability | Actively exploited | 2026-11-13 | 8% |
| [CVE-2026-111357](https://www.cve.org/CVERecord?id=CVE-2026-111357) | Ivanti Connect Secure - Ivanti Connect Secure Missing Authentication for Critical Function Vulnerability | Authentication bypass | 2026-11-02 | 1% |
| [CVE-2026-97229](https://www.cve.org/CVERecord?id=CVE-2026-97229) | GitLab Community Edition and Enterprise Edition - GitLab Community Edition and Enterprise Edition Integer Overflow or Wraparound Vulnerability | Remote code execution | 2026-11-01 | 76% |
| [CVE-2026-76418](https://www.cve.org/CVERecord?id=CVE-2026-76418) | Cisco Secure Firewall ASA Software and Cisco Secure FTD Software - Cisco Secure Firewall ASA Software and Cisco Secure FTD Software Unchecked Return Value to NULL Pointer Dereference Vulnerability | Actively exploited | 2026-11-01 | 9% |
| [CVE-2026-46300](https://www.cve.org/CVERecord?id=CVE-2026-46300) | Linux Kernel - Linux Kernel Missing Initialization of a Variable Vulnerability | Actively exploited | 2026-10-31 | 24% |
| [CVE-2026-41709](https://www.cve.org/CVERecord?id=CVE-2026-41709) | Broadcom VMware ESX - Broadcom VMWare ESX Insufficient Logging Vulnerability | Actively exploited | 2026-11-11 | 1% |
| [CVE-2026-48356](https://www.cve.org/CVERecord?id=CVE-2026-48356) | Adobe Commerce and Magento - Adobe Commerce and Magento Unrestricted Upload of File with Dangerous Type Vulnerability | Remote code execution | 2026-11-10 | 76% |
| [CVE-2026-111497](https://www.cve.org/CVERecord?id=CVE-2026-111497) | Google Brotli - Google Brotli Unchecked Return Value Vulnerability | Remote code execution | 2026-11-10 | 100% |
| [CVE-2026-109619](https://www.cve.org/CVERecord?id=CVE-2026-109619) | PHP Group PHP - PHP Stale Internal Request-State Vulnerability | Remote code execution | 2026-10-29 | 100% |
| [CVE-2026-109618](https://www.cve.org/CVERecord?id=CVE-2026-109618) | PHP Group PHP - PHP Memory Corruption Vulnerability | Remote code execution | 2026-10-29 | 100% |
| [CVE-2026-114625](https://www.cve.org/CVERecord?id=CVE-2026-114625) | Arista VeloCloud Orchestrator - Arista VeloCloud Orchestrator SQL Injection Vulnerability | Query injection | 2026-10-26 | 9% |
| [CVE-2026-110447](https://www.cve.org/CVERecord?id=CVE-2026-110447) | Collabora Collabora Online – Built-in CODE Server - Collabora Online – Built-in CODE Server OS Command Injection Vulnerability | Remote code execution | 2026-10-26 | 77% |
| [CVE-2026-96656](https://www.cve.org/CVERecord?id=CVE-2026-96656) | Plex Media Server - Plex Media Server External Control of File Name or Path Vulnerability | Actively exploited | 2026-10-23 | 30% |

## Auto-derived match rules (from NVD data)

18 more KEV flaws carry machine match rules derived from NVD CPE data; rules for CVEs inside the recent window above are attached inline to those kev_recent entries instead. A version inside a rule's range fits the affected range - it is not by itself proof the flaw is exploitable. These rules carry no Vietnam affected count.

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
| CVE-2026-60137 | WordPress | >=6.8 <6.8.6; >=6.9 <6.9.5; >=7.0 <7.0.2 |
| CVE-2026-63030 | WordPress | >=6.9 <6.9.5; >=7.0 <7.0.2 |
| CVE-2026-87902 | WordPress | <4.7.37; >=4.8 <4.8.32; >=4.9 <4.9.33; >=5.0 <5.0.29; >=5.1 <5.1.26; >=5.2 <5.2.28; >=5.3 <5.3.25; >=5.4 <5.4.23; >=5.5 <5.5.22; >=5.6 <5.6.21; >=5.7 <5.7.19; >=5.8 <5.8.17; >=5.9 <5.9.18; >=6.0 <6.0.16; >=6.1 <6.1.14; >=6.2 <6.2.13; >=6.3 <6.3.12; >=6.4 <6.4.12; >=6.5 <6.5.12; >=6.6 <6.6.9; >=6.7 <6.7.9; >=6.8 <6.8.10; >=6.9 <6.9.9; >=7.0 <7.0.6; >=7.1 <7.1.2 |
| CVE-2026-9082 | Drupal | >=8.9.0 <10.4.10; >=10.5.0 <10.5.10; >=10.6.0 <10.6.9; >=11.0.0 <11.1.10; >=11.2.0 <11.2.12; >=11.3.0 <11.3.10 |

## Watchlist - high exploitation probability, not in KEV yet

| CVE | Flaw | EPSS (30-day exploitation probability) |
|---|---|---|
| [CVE-2026-43284](https://www.cve.org/CVERecord?id=CVE-2026-43284) | Linux Linux - xfrm: esp: avoid in-place decrypt on shared skb frags | 99% |
| [CVE-2026-43500](https://www.cve.org/CVERecord?id=CVE-2026-43500) | Linux Linux - rxrpc: Also unshare DATA/RESPONSE packets when paged frags are present | 94% |
| [CVE-2025-59528](https://www.cve.org/CVERecord?id=CVE-2025-59528) | FlowiseAI Flowise - Flowise has Remote Code Execution vulnerability | 94% |

## Notable incidents & breaches (curated)

Major public security incidents - breaches, supply-chain compromises and platform incidents. These are not CVEs and carry no Vietnam affected count.

### 2026-12-17 - Fortinet FortiWeb (CVE-2026-142383): exploitation in the wild reported
- 2 report(s) from 2 security outlet(s) in the last 14 days link CVE-2026-142383 (Fortinet FortiWeb Path Traversal Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [The Hacker News](https://thehackernews.com/2026/12/hackers-exploit-critical-fortiweb-flaw.html)

### 2026-12-17 - Cisco Secure Firewall Adaptive Security Appliance (ASA)... (CVE-2026-131524): exploitation in the wild reported
- 2 report(s) from 2 security outlet(s) in the last 14 days link CVE-2026-131524 (Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software Heap-based Buffer Overflow Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [The Hacker News](https://thehackernews.com/2026/12/cisco-discloses-actively-exploited-cvss.html)

### 2026-12-17 - Ping Identity PingAM (CVE-2026-133146): exploitation in the wild reported
- 1 report(s) from 1 security outlet(s) in the last 14 days link CVE-2026-133146 (Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [SecurityAffairs](https://securityaffairs.com/205827/hacking/u-s-cisa-adds-barracuda-drupal-and-ping-identity-pingam-flaws-to-its-known-exploited-vulnerabilities-catalog.html)

### 2026-12-17 - Zyxel Multiple Firewalls (CVE-2022-0342): exploitation in the wild reported
- 1 report(s) from 1 security outlet(s) in the last 14 days link CVE-2022-0342 (Zyxel Multiple Firewalls Improper Authentication Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [SecurityAffairs](https://securityaffairs.com/205774/security/u-s-cisa-adds-a-record-breaking-22-vulnerabilities-to-its-known-exploited-vulnerabilities-catalog.html)

### 2026-12-17 - Microsoft Windows (CVE-2026-145705): exploitation in the wild reported
- 1 report(s) from 1 security outlet(s) in the last 14 days link CVE-2026-145705 (Microsoft Windows Out-of-bounds Read Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [SecurityWeek](https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/)

### 2026-12-16 - SAP NetWeaver AS ABAP and ABAP Platform (CVE-2026-120017): exploitation in the wild reported
- 2 report(s) from 2 security outlet(s) in the last 14 days link CVE-2026-120017 (SAP NetWeaver AS ABAP and ABAP Platform Improper Verification of Cryptographic Signature Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [The Hacker News](https://thehackernews.com/2026/12/hackers-exploit-cvss-100-sap-netweaver.html)

### 2026-12-16 - Broadcom VMware vCenter Server (CVE-2026-123903): exploitation in the wild reported
- 2 report(s) from 2 security outlet(s) in the last 14 days link CVE-2026-123903 (Broadcom VMware vCenter Server Improper Authentication Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [The Hacker News](https://thehackernews.com/2026/12/cisa-flags-critical-vmware-vcenter-and.html)

### 2026-12-16 - Microsoft .NET Framework (CVE-2026-142748): exploitation in the wild reported
- 3 report(s) from 2 security outlet(s) in the last 14 days link CVE-2026-142748 (Microsoft .NET Framework Code Injection Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [The Hacker News](https://thehackernews.com/2026/12/self-spreading-worm-exploits-critical.html)

### 2026-12-14 - Vite Vite (CVE-2026-140097): exploitation in the wild reported
- 1 report(s) from 1 security outlet(s) in the last 14 days link CVE-2026-140097 (Vite Improper Encoding or Escaping of Output Vulnerability) to real-world exploitation. Zeront tracks this flaw in its KEV radar; patch or mitigate per vendor guidance.
- Source: [The Hacker News](https://thehackernews.com/2026/12/attackers-exploit-critical-vite-bug-to.html)

### 2026-12-04 - Open-source AI tool Artex used in breaches of CIA, FBI and USDA systems
- Per the New York Times citing US officials, China-linked hackers used Artex - an open-source AI framework built for defence - to automate intrusions into CIA, FBI and US Department of Agriculture systems. The FBI warned about Artex on Nov 13; the extent of the breaches is still unclear.
- Source: [Ynet / New York Times](https://www.ynetnews.com/article/by335ilxqx)

### 2026-12-04 - Woolworths (Australia) breach exposes ~14 million customer records
- Attackers gained unauthorised access to the Australian supermarket giant's customer database: names, dates of birth, addresses, emails, phone numbers and Everyday Rewards card numbers. Credit card details, bank data and passwords were not affected, per the company.
- Source: [BleepingComputer](https://www.bleepingcomputer.com/news/security/woolworths-discloses-data-breach-affecting-14-million-australians/)

### 2026-12-04 - G.SKILL website hacked, software downloads push a Windows backdoor
- Download links on the official gskill.com were altered to point to a lookalike domain, gskill.cfd (registered Dec 1), serving installers disguised as Trident Z Lighting Control with a Windows backdoor. Avoid downloading G.SKILL software until the company confirms the links are safe.
- Source: [BleepingComputer](https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/)

Data policy: aggregates only; individual websites are never named. License: MIT. Machine-readable: feed.json (schema zeront-feed/2), feed.xml (RSS), llms.txt.
