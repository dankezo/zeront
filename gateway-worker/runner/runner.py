#!/usr/bin/env python3
"""Zeront scan runner - runs INSIDE one E2B sandbox per job.

Started by the Cloudflare Worker gateway (gateway-worker/src/worker.js)
after the Worker uploads this file, the three engine files and job.json
into /home/user/zg/. The runner:

  1. reads job.json {type, target, callback_url, callback_token},
  2. re-validates the target with REAL DNS resolution (the Worker can
     only validate syntactically): the name must resolve and no resolved
     address may be private / loopback / link-local / CGNAT / reserved,
  3. runs the same SecuScan engines the local gateway worker runs -
     deep   = probe2.py + secuscan_checks.py, summarised with the
              nightly suite's thresholds,
     tier-r = deepdive_runner.py (Tier R read-only recon),
     passive = light subset, no ownership verification required:
              homepage + headers/cookies/CORS/TLS basics + the
              mail-auth DNS checks from secuscan_checks (imported,
              not copied) + server version signals; a handful of
              requests to the target,
     deep extras (deep tier ONLY, added 05/12/2026): two extra modules
              run in parallel with the base engines - a TLS module
              (testssl.sh, pinned + sha256-verified at runtime) and
              Nuclei with the grind fleet's guarded template packs
              (also pinned + verified). Their results merge into the
              deep result with a per-source breakdown and house
              mapping: unproven weaknesses are advisories, never
              errors; only proven exploitable results are findings.
              Each module is budget-bounded and failure-isolated - a
              module that cannot finish degrades to a partial note,
              never to a failed scan,
  4. POSTs the compact result to the Worker's callback URL with the
     per-job token (header X-Callback-Token), and also writes it to
     result.json next to this script for evidence.

The summarise/validate code below is copied verbatim from
gateway/worker.py and gateway/gateway.py (one technology source: the
same thresholds, the same signatures, the same blocked ranges). The
only deliberate differences are operational: engine paths are siblings
of this file, subprocess timeouts are bounded so the whole run fits
the sandbox TTL (300 s), and Tier R first makes a best-effort attempt
to install dnsutils (deepdive shells out to dig; it degrades to empty
DNS answers without it, it does not crash).

Read-only only. No Tier A active/auth tests anywhere in this path.
"""
import datetime
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE2 = os.path.join(HERE, "probe2.py")
SECUSCAN_CHECKS = os.path.join(HERE, "secuscan_checks.py")
DEEPDIVE = os.path.join(HERE, "deepdive_runner.py")

# Bounded for the 300 s sandbox TTL: bootstrap + validation + engines +
# callback must fit. Deep scans measured ~40 s; Tier R is capped by the
# runner, and deepdive's own 600 s timebox never gets to bite.
TIMEOUT_PROBE2 = 120
TIMEOUT_CHECKS = 90
TIMEOUT_DEEPDIVE = 240
TIMEOUT_DIG_INSTALL = 60


# ------------------------------------------------------- validation (from
# gateway/gateway.py, verbatim logic; resolution happens here for real)
BLOCKED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
    "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10",
    "ff00::/8")]


def ip_is_blocked(ip):
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return True
    return any(ip in net for net in BLOCKED_NETS if ip.version == net.version)


def resolves_public(domain):
    """True only if the domain resolves and no resolved address is in a
    blocked (non-public) range."""
    try:
        infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
    except Exception:
        return False
    ips = set()
    for info in infos:
        try:
            ips.add(ipaddress.ip_address(info[4][0]))
        except ValueError:
            return False
    if not ips:
        return False
    return not any(ip_is_blocked(ip) for ip in ips)


# ------------------------------------------------- summarising (verbatim
# from gateway/worker.py: same thresholds, same signature rules)
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_KEYS = ("critical", "high", "medium", "low")


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def run_json(cmd, timeout):
    """Run a command, parse the last JSON document printed on stdout."""
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = (r.stdout or "").strip()
    if not out:
        raise RuntimeError("engine produced no output: " + (r.stderr or "")[-200:])
    try:
        return json.loads(out)
    except Exception:
        lines = [l for l in out.splitlines() if l.strip().startswith("{")]
        if not lines:
            raise RuntimeError("engine output is not JSON")
        return json.loads(lines[-1])


def vtuple(v):
    return tuple(int(x) for x in v.split("."))


def file_signature(path, snip, ctype):
    if not snip:
        return False
    low = snip.lower().lstrip()
    if low.startswith("<!doctype") or low.startswith("<html"):
        return False
    if path == "/.env":
        return bool(re.search(r"[A-Z][A-Z0-9_]{1,}=", snip))
    if path == "/.git/HEAD":
        return "ref:" in snip
    if path == "/backup.zip":
        return snip[:2] == "PK" or "zip" in ctype or "octet-stream" in ctype
    if path == "/db.sql":
        return "create table" in low or "insert into" in low
    if path == "/phpinfo.php":
        return "phpinfo" in low or "php version" in low
    if path == "/.DS_Store":
        return "Bud1" in snip[:16]
    return False


def finding(sev, title, detail, cat=None):
    return {"severity": sev, "title": title,
            "detail": (detail or "")[:240], "_cat": cat}


def _deep_findings(facts, checks_out):
    """The base deep suite's findings list (before packing). Split out
    of summarize_deep so run_deep can merge the TLS/Nuclei extras into
    the same list and pack once - one counting pass, no double count."""
    findings = []
    cats_bad = set()

    def add(sev, title, detail, cat):
        findings.append(finding(sev, title, detail, cat))
        cats_bad.add(cat)

    server = facts.get("server", "") or ""
    m = re.search(r"nginx/(\d+\.\d+\.\d+)", server)
    if m:
        v = m.group(1)
        try:
            in_range = (1, 9, 5) <= vtuple(v) <= (1, 31, 8)
        except Exception:
            in_range = False
        if in_range and facts.get("http_version") == "2":
            add("critical",
                f"nginx {v} dính lỗi nginx2root (CVE-2026-123007)",
                "Phiên bản nginx nằm trong dải lỗi và đang bật HTTP/2 - "
                "khớp điều kiện khai thác công khai. Nâng nginx lên 1.30.7 "
                "hoặc tắt tạm HTTP/2.", "cve")
        elif in_range:
            add("medium",
                f"nginx {v} nằm trong dải lỗi nginx2root",
                "HTTP/2 đang tắt nên chưa khai thác được theo đường này - "
                "vẫn nên nâng cấp sớm.", "cve")

    if facts.get("cert_not_after"):
        try:
            exp = datetime.datetime.strptime(
                facts["cert_not_after"], "%b %d %H:%M:%S %Y %Z").date()
            days = (exp - datetime.date.today()).days
        except Exception:
            days = None
        if days is not None and days <= 0:
            add("high", "Chứng chỉ HTTPS đã hết hạn",
                f"Hết hạn ngày {exp.strftime('%d/%m/%Y')} - trình duyệt "
                "đang cảnh báo khách truy cập.", "cert")
        elif days is not None and days <= 30:
            add("medium", "Chứng chỉ HTTPS sắp hết hạn",
                f"Còn {days} ngày (tới {exp.strftime('%d/%m/%Y')}) - "
                "nên gia hạn ngay tuần này.", "cert")
    else:
        add("high", "Không kết nối được HTTPS an toàn",
            (facts.get("cert_error") or "Lỗi chứng chỉ/TLS không rõ."), "cert")

    tls = facts.get("tls", {}) or {}
    old_on = [k for k in ("1.0", "1.1") if tls.get(k)]
    if old_on:
        add("low", "Còn bật TLS " + " và ".join(old_on),
            "Chuẩn mã hóa cũ đã bị coi là không an toàn - nên tắt, "
            "chưa phải lỗi khai thác được.", "tls")

    exposed = [p for p, c in (facts.get("files") or {}).items()
               if c == "200" and file_signature(
                   p, (facts.get("snips") or {}).get(p, ""),
                   (facts.get("ctypes") or {}).get(p, ""))]
    if exposed:
        add("high", "File nhạy cảm đang lộ công khai",
            "Tải được từ internet: " + ", ".join(exposed) +
            ". File kiểu này thường chứa mật khẩu và khóa hệ thống.", "files")

    cors = facts.get("cors", {}) or {}
    acao, acac = cors.get("acao", ""), cors.get("acac", "")
    if acao == "https://evil-example.com":
        add("high" if acac == "true" else "medium",
            "CORS phản chiếu mọi trang lạ",
            "Máy chủ phản chiếu Origin bất kỳ" +
            (" kèm quyền đọc dữ liệu đăng nhập." if acac == "true"
             else " - trang lạ có thể đọc nội dung qua trình duyệt khách."),
            "cors")
    elif acao == "*" and acac == "true":
        add("medium", "CORS mở toàn bộ kèm thông tin đăng nhập",
            "Access-Control-Allow-Origin: * kèm Allow-Credentials: true.",
            "cors")

    names = {"strict-transport-security": "HSTS",
             "x-frame-options": "X-Frame-Options",
             "x-content-type-options": "X-Content-Type-Options",
             "referrer-policy": "Referrer-Policy",
             "content-security-policy": "Content-Security-Policy"}
    hdrs = facts.get("headers", {}) or {}
    missing = [names[k] for k, v in hdrs.items() if not v and k in names]
    if missing:
        add("low", "Thiếu header bảo vệ: " + ", ".join(missing),
            "Nên bổ sung để trình duyệt bảo vệ khách tốt hơn - "
            "chưa nguy hiểm ngay.", "headers")

    if facts.get("dir_listing"):
        add("medium", "Thư mục đang liệt kê file công khai",
            "/assets/ hiện danh sách file (Index of /) cho bất kỳ ai xem.",
            "dir")

    for f in (checks_out or {}).get("findings", []):
        cls = f.get("class")
        if f.get("advisory") or cls == "mail_auth":
            # Advisory (dashboard convention): shown as a suggestion,
            # severity info - never counted as an error, never marks
            # a category bad.
            nf = finding("info",
                         f.get("title") or "Xác thực thư (SPF/DKIM/DMARC)",
                         f.get("detail", ""))
            nf["advisory"] = True
            findings.append(nf)
        elif cls == "exposure_confirmed":
            if exposed:
                continue
            add("high", "File nhạy cảm lộ công khai (kiểm chứng chữ ký)",
                f.get("detail", ""), "files")
        elif cls == "cookie_session_no_secure":
            add("low", "Cookie phiên thiếu cờ Secure",
                f.get("detail", ""), "headers")
        elif cls == "observation" and "plain HTTP" in f.get("detail", ""):
            add("medium", "Trang chưa chuyển HTTP sang HTTPS",
                f.get("detail", ""), "tls")

    extra = {"server": server or None,
             "tls_negotiated": facts.get("tls_negotiated"),
             "wordpress": bool(facts.get("wp_detected"))}
    return findings, cats_bad, extra


def summarize_deep(facts, checks_out):
    findings, cats_bad, extra = _deep_findings(facts, checks_out)
    return pack(findings, cats_bad, total_categories=9,
                engine="secuscan-deep", extra=extra)


TIERR_TITLES = {
    "takeover_candidate": ("high", "Tên miền phụ có nguy cơ bị chiếm"),
    "exposure_candidate": ("medium", "File nhạy cảm từng công khai (lưu trữ Wayback)"),
    "cve_match_needs_lab": ("medium", "Khớp phiên bản có CVE - cần kiểm chứng thêm"),
    "observation": ("info", "Quan sát"),
}


def summarize_tierr(env):
    findings = []
    for f in env.get("findings", []):
        cls = f.get("class", "")
        if cls.startswith("secret"):
            sev, title = "high", "Dấu hiệu khóa bí mật lộ trong mã JS"
        elif cls in TIERR_TITLES:
            sev, title = TIERR_TITLES[cls]
        else:
            sev, title = "low", cls
        detail = (f.get("detail", "") + " " + (f.get("url", "") or "")).strip()
        findings.append(finding(sev, title, detail))
    return pack(findings, set(), total_categories=None, engine="tier-r",
                extra={"requests_used": env.get("requests_used"),
                       "engine_status": env.get("status")})


def pack(findings, cats_bad, total_categories, engine, extra):
    counts = {k: 0 for k in SEV_KEYS}
    info = 0
    for f in findings:
        if f["severity"] in counts:
            counts[f["severity"]] += 1
        else:
            info += 1
    top = sorted(findings, key=lambda x: SEV_ORDER[x["severity"]])[:8]
    for t in top:
        t.pop("_cat", None)
    out = {"engine": engine, "generated_at": now_iso(), "counts": counts,
           "info_count": info, "top_findings": top}
    if total_categories:
        out["checks_passed"] = total_categories - len(cats_bad)
        out["checks_total"] = total_categories
    out.update(extra or {})
    return out


# ------------------------------------------------------------- deep extras
# TLS deep module (testssl.sh) + Nuclei guarded packs. DEEP TIER ONLY.
# Both tools are fetched into the sandbox at runtime from pinned
# releases and sha256-verified before use; nothing is embedded in
# engines.js (Worker size limit) and nothing is cached across
# sandboxes. Each module is budget-bounded and failure-isolated: a
# module that cannot run or cannot finish degrades to a partial note
# in the result, never to a failed scan.
#
# House mapping law (Danny): a weakness that is not proven exploitable
# (old TLS versions offered, weak ciphers, missing OCSP stapling, a
# Nuclei template match without concrete sensitive evidence) is an
# ADVISORY - severity info, advisory:true, never counted in `counts`,
# never scored. Only a check with a real, named exploitable result
# (testssl.sh reporting the host VULNERABLE to a named attack without
# hedging, or a Nuclei hit carrying concrete secret-shaped evidence)
# becomes a finding. When in doubt: advisory.

DEEPX_DIR = os.path.join(HERE, "deepx")
TIMEOUT_FETCH = 75        # per artifact: download + verify + extract
TIMEOUT_TLS_RUN = 150     # testssl.sh subprocess budget
TIMEOUT_NUCLEI_RUN_A = 90   # priority packs (exposures + takeovers)
TIMEOUT_NUCLEI_RUN_B = 100  # misconfiguration pack (the big one)
TIMEOUT_NUCLEI_RUN_WP = 60  # wordpress CVE/vuln pack budget
EXTRAS_DEADLINE = 235     # s from deep start; modules still running
                          # past this are reported as partial

TESTSSL_VERSION = "3.2.1"
TESTSSL_URL = "https://testssl.sh/testssl.sh-3.2.1.tar.gz"
TESTSSL_SHA256 = ("b10fcd6fc25ba3832858ac529bfe391d701b68f12"
                  "b631482a19be98a9efb176e")
NUCLEI_VERSION = "3.11.1"
NUCLEI_URL = ("https://github.com/projectdiscovery/nuclei/releases/"
              "download/v3.11.1/nuclei_3.11.1_linux_amd64.zip")
NUCLEI_SHA256 = ("ea63d4ae232808cd7c6bc00d0142428e231fab59dae010422"
                 "46097d195835ab6")
TEMPLATES_VERSION = "10.5.4"
TEMPLATES_URL = ("https://codeload.github.com/projectdiscovery/"
                 "nuclei-templates/tar.gz/refs/tags/v10.5.4")
TEMPLATES_SHA256 = ("403b5f3f23386ff59f044f374206125f75d8f777af844"
                    "c53af12e498a8dc88e2")

# The grind fleet's guarded selection (stack/runners/deepscan_runner.py):
# read-only exposure / misconfiguration / takeover packs, interactsh
# off, dos+intrusive+fuzzing tags always excluded. WordPress targets
# add the CVE + vulnerability packs filtered to wordpress-tagged
# templates (second run, so the tag filter cannot shrink the base
# packs - nuclei applies -tags across the whole run).
NUCLEI_PACKS = ("http/exposures/configs", "http/exposures/files",
                "http/exposures/backups", "http/exposures/logs",
                "http/misconfiguration", "http/takeovers")
# Run order: the exposure + takeover packs (highest value, 537 of
# 1546 templates) get their own budget first so they always finish;
# the 1009-template misconfiguration pack runs second with its own
# budget and degrades to an honest partial note when it cannot
# finish (measured in the sandbox 05/12/2026: the full set does not
# complete inside a shared 150 s budget).
NUCLEI_PACKS_A = ("http/exposures/configs", "http/exposures/files",
                  "http/exposures/backups", "http/exposures/logs",
                  "http/takeovers")
NUCLEI_PACKS_B = ("http/misconfiguration",)
NUCLEI_WP_PACKS = ("http/cves", "http/vulnerabilities")
NUCLEI_EXCLUDE_TAGS = "dos,intrusive,fuzzing"
NUCLEI_ADVISORY_CAP = 15  # merged advisory items per scan (rest counted)


def _fetch_pinned(url, sha256, dest, timeout=TIMEOUT_FETCH):
    """Download one pinned artifact and verify its sha256 before use."""
    req = urllib.request.Request(
        url, headers={"User-Agent": "zeront-runner/0.3"})
    h = hashlib.sha256()
    with urllib.request.urlopen(req, timeout=timeout) as r, \
            open(dest, "wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            f.write(chunk)
    if h.hexdigest() != sha256:
        raise RuntimeError("sha256 mismatch: " + url.rsplit("/", 1)[-1])


# ---------------------------------------------------------------- TLS module
# testssl.sh JSON ids for the classic named-vulnerability checks:
# id -> (display name, severity when the host is really vulnerable).
TLS_VULN_CHECKS = {
    "heartbleed": ("Heartbleed (CVE-2014-0160)", "critical"),
    "CCS": ("CCS Injection (CVE-2014-0224)", "high"),
    "ROBOT": ("ROBOT (Bleichenbacher TLS)", "high"),
    "ticketbleed": ("Ticketbleed (CVE-2016-9244)", "medium"),
    "POODLE_SSL": ("POODLE SSLv3 (CVE-2014-3566)", "medium"),
    "DROWN": ("DROWN (CVE-2016-0800)", "medium"),
    "FREAK": ("FREAK (CVE-2015-0204)", "medium"),
    "LOGJAM": ("LOGJAM (CVE-2015-4000)", "medium"),
    "SWEET32": ("SWEET32 (CVE-2016-2183)", "medium"),
    "BEAST": ("BEAST (CVE-2011-3389)", "low"),
    "CRIME_TLS": ("CRIME TLS (CVE-2012-4929)", "low"),
    "LUCKY13": ("Lucky13 (CVE-2013-0169)", "low"),
    "BREACH": ("BREACH (CVE-2013-3587)", "low"),
}
TLS_PROTOCOL_IDS = {"SSLv2": "SSL 2.0", "SSLv3": "SSL 3.0",
                    "TLS1": "TLS 1.0", "TLS1_1": "TLS 1.1"}


def _tls_verdict(text):
    low = (text or "").lower()
    if "not vulnerable" in low or "not offered" in low:
        return "ok"
    if "potentially" in low:
        return "potentially"
    if "vulnerable" in low:
        return "vulnerable"
    if "offered" in low:
        return "offered"
    return "info"


def parse_testssl(entries):
    """testssl.sh JSON entries -> normalized items
    [{check, status, evidence}] with status in
    vulnerable / potentially / weak / ok. Only the bounded set the
    house mapping cares about is normalized; cert entries are skipped
    (probe2 owns certificate expiry and validity)."""
    items = []
    seen = set()
    for e in entries or []:
        eid = str(e.get("id") or "")
        base = eid.split(" <", 1)[0].strip()
        text = str(e.get("finding") or "")
        if base in TLS_VULN_CHECKS:
            key = ("vuln", base)
            if key in seen:
                continue
            seen.add(key)
            v = _tls_verdict(text)
            if v in ("vulnerable", "potentially"):
                items.append({"check": base, "status": v,
                              "evidence": text})
            elif v == "ok":
                items.append({"check": base, "status": "ok",
                              "evidence": text})
        elif base in TLS_PROTOCOL_IDS:
            key = ("proto", base)
            if key in seen:
                continue
            seen.add(key)
            if _tls_verdict(text) == "offered":
                items.append({"check": "protocol:" + base,
                              "status": "weak", "evidence": text})
        elif base == "OCSP_stapling":
            if "ocsp" in seen:
                continue
            seen.add("ocsp")
            if "not offered" in text.lower():
                items.append({"check": "ocsp-stapling", "status": "weak",
                              "evidence": text})
        elif base == "RC4":
            if "rc4" in seen:
                continue
            seen.add("rc4")
            if _tls_verdict(text) in ("vulnerable", "potentially"):
                items.append({"check": "cipher:RC4", "status": "weak",
                              "evidence": text})
    return items


def tls_items_to_reports(items, probe_tls_old):
    """Normalized TLS items -> report findings/advisories.
    probe_tls_old is the set of old versions ("1.0"/"1.1") probe2
    already reported, so the module never double-reports them.
    Returns (reports, stats)."""
    reports = []
    stats = {"checks": len(items), "findings": 0, "advisories": 0,
             "deduped": 0}

    def advisory(title, detail):
        nf = finding("info", title, detail)
        nf["advisory"] = True
        nf["source"] = "tls"
        reports.append(nf)
        stats["advisories"] += 1

    for it in items:
        check, status = it["check"], it["status"]
        if check in TLS_VULN_CHECKS:
            name, sev = TLS_VULN_CHECKS[check]
            if status == "vulnerable":
                nf = finding(sev, "Dính " + name,
                             "testssl.sh kiểm chứng trực tiếp: " +
                             it["evidence"])
                nf["source"] = "tls"
                reports.append(nf)
                stats["findings"] += 1
            elif status == "potentially":
                advisory("Nghi dính " + name + " (chưa chắc chắn)",
                         "testssl.sh chỉ báo mức tiềm ẩn, chưa chứng "
                         "minh khai thác được: " + it["evidence"])
        elif check.startswith("protocol:"):
            pid = check.split(":", 1)[1]
            ver = {"TLS1": "1.0", "TLS1_1": "1.1"}.get(pid)
            if ver and ver in probe_tls_old:
                stats["deduped"] += 1
                continue
            advisory("Còn bật giao thức cũ " + TLS_PROTOCOL_IDS[pid],
                     "Máy chủ vẫn chấp nhận " + TLS_PROTOCOL_IDS[pid] +
                     " - nên tắt; chưa phải lỗi khai thác được.")
        elif check == "ocsp-stapling":
            advisory("Chưa bật OCSP stapling",
                     "testssl.sh: " + it["evidence"] +
                     " - bật OCSP stapling giúp trình duyệt kiểm tra "
                     "thu hồi chứng chỉ nhanh hơn.")
        elif check == "cipher:RC4":
            advisory("Còn hỗ trợ mật mã RC4",
                     "RC4 đã bị coi là yếu - nên tắt; chưa phải lỗi "
                     "khai thác được. testssl.sh: " + it["evidence"])
    return reports, stats


def _have(binary):
    return subprocess.run(["which", binary],
                          capture_output=True).returncode == 0


def _ensure_testssl_deps():
    """testssl.sh hard-requires hexdump (bsdextrautils) AND a DNS
    utility (dig/host/drill/nslookup - dnsutils) in the sandbox; the
    E2B base image ships neither (measured 05/12/2026: testssl died
    FATAL on both, one after the other). Best-effort install of both
    packages in one apt run, same pattern as ensure_dig."""
    if _have("hexdump") and _have("dig"):
        return True
    try:
        subprocess.run(
            "sudo -n apt-get update -qq && sudo -n "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "
            "bsdextrautils dnsutils",
            shell=True, capture_output=True, timeout=90)
    except Exception:
        pass
    return _have("hexdump") and _have("dig")


def run_tls_module(domain, workdir, deadline=None):
    """Fetch + verify + run testssl.sh against domain:443.
    Returns {items, seconds, note}. Raises on hard failure; the
    caller converts that into a partial note. `deadline` (absolute
    time) caps the testssl subprocess so the module returns before
    the caller's join deadline instead of being cut mid-flight."""
    t0 = time.time()
    note = None
    d = os.path.join(workdir, "testssl")
    os.makedirs(d, exist_ok=True)
    tarball = os.path.join(d, "testssl.tar.gz")
    _fetch_pinned(TESTSSL_URL, TESTSSL_SHA256, tarball)
    with tarfile.open(tarball) as tf:
        tf.extractall(d, filter="data")
    script = os.path.join(d, "testssl.sh-" + TESTSSL_VERSION, "testssl.sh")
    if not os.path.exists(script):
        raise RuntimeError("testssl.sh missing after extract")
    if not _ensure_testssl_deps():
        raise RuntimeError("thiếu hexdump/dig cho testssl.sh trong "
                           "sandbox (cài bsdextrautils + dnsutils "
                           "không thành công)")
    out_json = os.path.join(d, "tls.json")
    cmd = ["bash", script, "-p", "-U", "--warnings", "off",
           "--color", "0", "--jsonfile", out_json, domain]
    run_budget = TIMEOUT_TLS_RUN
    if deadline:
        run_budget = max(30, min(run_budget,
                                 int(deadline - time.time()) - 5))
    try:
        subprocess.run(cmd, cwd=os.path.dirname(script),
                       capture_output=True, text=True,
                       timeout=run_budget)
    except subprocess.TimeoutExpired:
        note = ("testssl.sh chạy quá ngân sách %ds - kết quả TLS là "
                "một phần" % run_budget)
    if not os.path.exists(out_json):
        raise RuntimeError("testssl.sh produced no JSON output")
    with open(out_json, encoding="utf-8") as f:
        entries = json.load(f)
    _testssl_entries_or_raise(entries)
    return {"items": parse_testssl(entries),
            "seconds": round(time.time() - t0, 1), "note": note}


def _testssl_entries_or_raise(entries):
    """Honesty guard: a dead testssl run still writes a small JSON
    (a FATAL scanProblem entry, e.g. a missing sandbox tool - measured
    live 05/12/2026). Never let that surface as a clean 'ok' with
    zero checks; raise so the module reports an honest error."""
    for e in entries or []:
        if str(e.get("severity") or "") == "FATAL" or \
                str(e.get("id") or "") == "scanProblem":
            raise RuntimeError("testssl.sh lỗi: " +
                               str(e.get("finding") or "?")[:160])
    if not any(str(e.get("id") or "").split(" <", 1)[0].strip() in
               ("service", "TLS1_2", "TLS1_3") for e in entries or []):
        raise RuntimeError("testssl.sh không trả về dữ liệu quét "
                           "nhận diện được")


# ------------------------------------------------------------- nuclei module
SECRET_RES = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
               r"\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"(?i)\b(?:api[_-]?key|secret|passwd|password|token|"
               r"aws_secret_access_key|db_password)\b\s*[:=]\s*"
               r"[\"']?[^\s\"'<]{8,}"),
    re.compile(r"[A-Z][A-Z0-9_]{2,}\s*=\s*[^\s\"'<]{8,}"),
]


def secret_shaped(text):
    return any(r.search(text or "") for r in SECRET_RES)


def parse_nuclei_jsonl(text):
    """Nuclei -jsonl output -> hit dicts (deepscan_runner's parse,
    extended with classification + response head for evidence and
    signature checks)."""
    hits = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        info = item.get("info") or {}
        hits.append({
            "template_id": item.get("template-id"),
            "name": info.get("name"),
            "severity": (info.get("severity") or "info").lower(),
            "tags": info.get("tags") or [],
            "cve_ids": (info.get("classification") or {}).get(
                "cve-id") or [],
            "matched_at": item.get("matched-at"),
            "template_path": item.get("template-path") or
                item.get("template") or "",
            "matcher_name": item.get("matcher-name"),
            "extracted": item.get("extracted-results") or [],
            "response": (item.get("response") or "")[:800],
        })
    return hits


def _hit_path(hit):
    try:
        return urllib.parse.urlparse(hit.get("matched_at") or "").path
    except Exception:
        return ""


def nuclei_hits_to_reports(hits, base_ctx):
    """Nuclei hits -> report findings/advisories with dedupe against
    the base suite. base_ctx: {header_finding, dir_finding,
    exposed_paths}. Returns (reports, stats). Secret VALUES are never
    copied into a report - only the pattern class is described."""
    reports = []
    stats = {"hits": len(hits), "findings": 0, "advisories": 0,
             "deduped": 0}
    seen = set()
    advisories = []

    def add_finding(sev, title, detail):
        nf = finding(sev, title, detail)
        nf["source"] = "nuclei"
        reports.append(nf)
        stats["findings"] += 1

    def add_advisory(title, detail):
        nf = finding("info", title, detail)
        nf["advisory"] = True
        nf["source"] = "nuclei"
        advisories.append(nf)
        stats["advisories"] += 1

    for hit in hits:
        key = (hit.get("template_id"), hit.get("matched_at"))
        if key in seen:
            stats["deduped"] += 1
            continue
        seen.add(key)
        tid = hit.get("template_id") or ""
        name = hit.get("name") or tid
        path = _hit_path(hit)
        tpath = hit.get("template_path") or ""
        where = hit.get("matched_at") or ""

        # 1. Same exposed file the base suite already confirmed.
        if path and path in (base_ctx.get("exposed_paths") or set()):
            stats["deduped"] += 1
            continue
        # 2. Missing security headers (base suite owns this check).
        low_id = (tid + " " + name).lower()
        if "missing" in low_id and "header" in low_id:
            if base_ctx.get("header_finding"):
                stats["deduped"] += 1
            else:
                add_advisory("Thiếu header bảo vệ (Nuclei khớp mẫu)",
                             "Mẫu Nuclei '" + name + "' khớp tại " +
                             where + " - bộ kiểm tra chính chưa ghi "
                             "nhận thiếu các header cốt lõi; coi là đề "
                             "xuất, chưa phải lỗi.")
            continue
        # 3. Directory listing.
        if "directory-listing" in tid or "directory listing" in \
                name.lower():
            if base_ctx.get("dir_finding"):
                stats["deduped"] += 1
            elif "Index of" in (hit.get("response") or ""):
                add_finding("medium",
                            "Thư mục đang liệt kê file công khai",
                            "Nuclei khớp mẫu liệt kê thư mục tại " +
                            where + " (trang Index of /).")
            else:
                add_advisory("Nghi liệt kê thư mục (Nuclei khớp mẫu)",
                             "Mẫu '" + name + "' khớp tại " + where +
                             " nhưng chưa thấy trang Index of / xác "
                             "nhận - coi là đề xuất kiểm tra thêm.")
            continue
        # 4. Exposures: a finding only with concrete secret-shaped
        #    evidence or the base suite's own content signature.
        if "/exposures/" in tpath:
            evidence = "\n".join(str(x) for x in hit.get("extracted")
                                 or [])
            if evidence and secret_shaped(evidence):
                add_finding(
                    "high", "Dữ liệu nhạy cảm lộ công khai (Nuclei)",
                    "Mẫu '" + name + "' tại " + where + " trích được "
                    "nội dung khớp mẫu khóa bí mật/mật khẩu. Giá trị "
                    "thật không được ghi lại - chủ web cần kiểm tra "
                    "và thu hồi ngay.")
            elif path in ("/.env", "/.git/HEAD", "/backup.zip",
                          "/db.sql", "/phpinfo.php", "/.DS_Store") and \
                    file_signature(path, hit.get("response") or "", ""):
                add_finding(
                    "high", "File nhạy cảm đang lộ công khai (Nuclei)",
                    "Mẫu '" + name + "' tại " + where + " - nội dung "
                    "khớp chữ ký file nhạy cảm của bộ kiểm tra chính.")
            else:
                add_advisory("Nuclei khớp mẫu lộ dữ liệu: " + name,
                             "Mẫu khớp tại " + where + " nhưng chưa "
                             "có bằng chứng nội dung nhạy cảm - coi "
                             "là đề xuất, chưa phải lỗi.")
            continue
        # 5. Takeover fingerprints: one HTTP fingerprint cannot prove
        #    the name is claimable - advisory (Tier R does the DNS
        #    side properly).
        if "/takeovers/" in tpath:
            add_advisory("Nghi nguy cơ chiếm tên miền phụ (Nuclei)",
                         "Mẫu '" + name + "' khớp tại " + where +
                         " - cần kiểm chứng DNS thêm trước khi kết "
                         "luận; chưa phải lỗi.")
            continue
        # 6. CVE / vulnerability template matches: a match is not a
        #    proven exploit path - advisory, needs lab verification.
        if hit.get("cve_ids") or "/cves/" in tpath or \
                "/vulnerabilities/" in tpath:
            cves = ", ".join(hit["cve_ids"]) or "CVE"
            add_advisory("Khớp mẫu " + cves + " (Nuclei)",
                         "Mẫu '" + name + "' khớp tại " + where +
                         " theo dấu hiệu phiên bản/phản hồi - khớp "
                         "mẫu chưa chứng minh khai thác được, cần "
                         "kiểm chứng thêm.")
            continue
        # 7. Everything else (misconfiguration pack and friends):
        #    configuration weaknesses are advisories by house law.
        add_advisory("Nuclei khớp mẫu: " + name,
                     "Mẫu khớp tại " + where + " (mức mẫu: " +
                     (hit.get("severity") or "info") + ") - khớp mẫu "
                     "cấu hình chưa chứng minh khai thác được; coi "
                     "là đề xuất, chưa phải lỗi.")

    reports.extend(advisories[:NUCLEI_ADVISORY_CAP])
    stats["advisories_merged"] = min(len(advisories),
                                     NUCLEI_ADVISORY_CAP)
    return reports, stats


def _reachable(domain):
    try:
        _pget(domain, True, "/", timeout=6)
        return True
    except Exception:
        return False


def _nuclei_run(binary, tpl_root, packs, url, timeout, tags=None):
    cmd = [binary, "-u", url, "-ni", "-rl", "25", "-c", "25",
           "-bulk-size", "25", "-timeout", "5", "-retries", "0",
           "-etags", NUCLEI_EXCLUDE_TAGS, "-jsonl", "-silent",
           "-no-color", "-irr", "-duc"]
    for p in packs:
        cmd += ["-t", os.path.join(tpl_root, p)]
    if tags:
        cmd += ["-tags", tags]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
        return r.stdout or "", None
    except subprocess.TimeoutExpired as e:
        out = e.stdout or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return out, ("hết ngân sách %ds - kết quả một phần" % timeout)


def _phase_budget(default, deadline):
    """Shrink a phase budget to the time left before the caller's
    deadline; None means 'skip this phase'."""
    if not deadline:
        return default
    left = int(deadline - time.time()) - 8
    if left < 15:
        return None
    return min(default, left)


def run_nuclei_module(domain, wp_detected, workdir, deadline=None):
    """Fetch + verify nuclei and the guarded template packs, run
    them against the target. Returns {hits, templates, seconds,
    note, unreliable}. Raises on hard failure. Each phase's budget
    shrinks to the caller's deadline so completed phases are always
    returned, never cut mid-flight."""
    t0 = time.time()
    notes = []
    d = os.path.join(workdir, "nuclei")
    os.makedirs(d, exist_ok=True)
    zip_path = os.path.join(d, "nuclei.zip")
    _fetch_pinned(NUCLEI_URL, NUCLEI_SHA256, zip_path)
    with zipfile.ZipFile(zip_path) as zf:
        zf.extract("nuclei", d)
    binary = os.path.join(d, "nuclei")
    os.chmod(binary, 0o755)

    tar_path = os.path.join(d, "templates.tar.gz")
    _fetch_pinned(TEMPLATES_URL, TEMPLATES_SHA256, tar_path)
    root = "nuclei-templates-" + TEMPLATES_VERSION
    want = [root + "/" + p + "/" for p in NUCLEI_PACKS]
    if wp_detected:
        want += [root + "/" + p + "/" for p in NUCLEI_WP_PACKS]
    with tarfile.open(tar_path) as tf:
        members = [m for m in tf.getmembers()
                   if any(m.name.startswith(w) for w in want)]
        tf.extractall(d, members=members, filter="data")
    tpl_root = os.path.join(d, root)
    templates = 0
    for p in NUCLEI_PACKS:
        for _dp, _dn, fn in os.walk(os.path.join(tpl_root, p)):
            templates += sum(1 for x in fn if x.endswith(".yaml"))

    url = "https://" + domain
    pre = _reachable(domain)
    if not pre:
        return {"hits": [], "templates": templates,
                "seconds": round(time.time() - t0, 1),
                "note": "mục tiêu không phản hồi trước lượt Nuclei - "
                        "bỏ qua để tránh đốt IP (luật anti-burn của "
                        "đội grind)",
                "unreliable": False}
    hits = []
    phases = [(NUCLEI_PACKS_A, TIMEOUT_NUCLEI_RUN_A, "gói lộ dữ liệu",
               None),
              (NUCLEI_PACKS_B, TIMEOUT_NUCLEI_RUN_B, "gói cấu hình",
               None)]
    if wp_detected:
        phases.append((NUCLEI_WP_PACKS, TIMEOUT_NUCLEI_RUN_WP,
                       "WordPress", "wordpress"))
    for packs, budget, label, tags in phases:
        eff = _phase_budget(budget, deadline)
        if eff is None:
            notes.append(f"({label}) bỏ qua - hết ngân sách lượt quét")
            continue
        out, partial = _nuclei_run(binary, tpl_root, packs, url, eff,
                                   tags=tags)
        if partial:
            notes.append(f"({label}) " + partial)
        hits += parse_nuclei_jsonl(out)
    unreliable = not _reachable(domain)
    if unreliable:
        notes.append("mục tiêu ngừng phản hồi sau lượt Nuclei - IP "
                     "quét có thể đã bị chặn giữa chừng; mọi khớp "
                     "mẫu Nuclei hạ xuống đề xuất")
    return {"hits": hits, "templates": templates,
            "seconds": round(time.time() - t0, 1),
            "note": "; ".join(notes) or None,
            "unreliable": unreliable}


# ------------------------------------------------------------- extras merge
def merge_deep_extras(findings, facts, extras):
    """Merge TLS + Nuclei module results into the base findings list.
    Returns (merged_findings, sources, partial_notes). Every merged
    item carries its source; base items are tagged "secuscan"."""
    notes = []
    for f in findings:
        f.setdefault("source", "secuscan")
    sources = {}

    header_finding = any((f.get("title") or "").startswith(
        "Thiếu header bảo vệ") for f in findings)
    dir_finding = any("liệt kê file" in (f.get("title") or "")
                      for f in findings)
    exposed_paths = set()
    for p, c in (facts.get("files") or {}).items():
        if c == "200" and file_signature(
                p, (facts.get("snips") or {}).get(p, ""),
                (facts.get("ctypes") or {}).get(p, "")):
            exposed_paths.add(p)
    probe_tls_old = {k for k in ("1.0", "1.1")
                     if (facts.get("tls") or {}).get(k)}

    tls = extras.get("tls")
    if tls is None:
        sources["tls"] = {"tool": "testssl.sh " + TESTSSL_VERSION,
                          "status": "partial", "checks": 0,
                          "findings": 0, "advisories": 0, "deduped": 0,
                          "note": "quá ngân sách thời gian của lượt "
                                  "quét - chưa có kết quả"}
        notes.append("TLS: " + sources["tls"]["note"])
    elif tls.get("error"):
        sources["tls"] = {"tool": "testssl.sh " + TESTSSL_VERSION,
                          "status": "error", "checks": 0, "findings": 0,
                          "advisories": 0, "deduped": 0,
                          "note": tls["error"]}
        notes.append("TLS: " + tls["error"])
    else:
        reports, stats = tls_items_to_reports(tls["items"],
                                              probe_tls_old)
        findings.extend(reports)
        sources["tls"] = {"tool": "testssl.sh " + TESTSSL_VERSION,
                          "status": "partial" if tls.get("note")
                          else "ok",
                          "seconds": tls["seconds"], **stats,
                          "note": tls.get("note")}
        if tls.get("note"):
            notes.append("TLS: " + tls["note"])

    nuc = extras.get("nuclei")
    if nuc is None:
        sources["nuclei"] = {"tool": "nuclei " + NUCLEI_VERSION,
                             "status": "partial", "templates": 0,
                             "hits": 0, "findings": 0, "advisories": 0,
                             "deduped": 0,
                             "note": "quá ngân sách thời gian của "
                                     "lượt quét - chưa có kết quả"}
        notes.append("Nuclei: " + sources["nuclei"]["note"])
    elif nuc.get("error"):
        sources["nuclei"] = {"tool": "nuclei " + NUCLEI_VERSION,
                             "status": "error", "templates": 0,
                             "hits": 0, "findings": 0, "advisories": 0,
                             "deduped": 0, "note": nuc["error"]}
        notes.append("Nuclei: " + nuc["error"])
    else:
        reports, stats = nuclei_hits_to_reports(
            nuc["hits"], {"header_finding": header_finding,
                          "dir_finding": dir_finding,
                          "exposed_paths": exposed_paths})
        if nuc.get("unreliable"):
            # Anti-burn honesty (grind fleet rule): hits from a run
            # the target stopped answering are not reliable - every
            # would-be finding degrades to an advisory.
            for r in reports:
                if not r.get("advisory"):
                    r["severity"] = "info"
                    r["advisory"] = True
                    stats["findings"] -= 1
                    stats["advisories"] += 1
        findings.extend(reports)
        sources["nuclei"] = {
            "tool": "nuclei " + NUCLEI_VERSION + " + templates " +
                    TEMPLATES_VERSION,
            "status": "partial" if nuc.get("note") else "ok",
            "seconds": nuc["seconds"], "templates": nuc["templates"],
            **stats, "note": nuc.get("note")}
        if nuc.get("note"):
            notes.append("Nuclei: " + nuc["note"])
    return findings, sources, notes


# ------------------------------------------------------------------ engines
def run_deep(domain):
    started = time.time()
    extras = {"tls": None, "nuclei": None}
    workdir = DEEPX_DIR
    try:
        os.makedirs(workdir, exist_ok=True)
    except Exception:
        workdir = HERE

    deadline_abs = started + EXTRAS_DEADLINE

    def tls_job():
        try:
            extras["tls"] = run_tls_module(domain, workdir,
                                           deadline=deadline_abs)
        except Exception as e:
            extras["tls"] = {"error": "không chạy được testssl.sh: " +
                             str(e)[:160], "items": []}

    def nuclei_job():
        try:
            extras["nuclei"] = run_nuclei_module(
                domain, bool(facts.get("wp_detected")), workdir,
                deadline=deadline_abs)
        except Exception as e:
            extras["nuclei"] = {"error": "không chạy được Nuclei: " +
                                str(e)[:160], "hits": []}

    # TLS is independent of the engines - start it immediately.
    # Nuclei needs probe2's WordPress signal, so it starts right
    # after probe2 returns; its downloads overlap the checks run.
    t_tls = threading.Thread(target=tls_job, daemon=True)
    t_tls.start()
    cfg = json.dumps({"domain": domain, "subs": [], "hosts": []})
    facts = run_json([sys.executable, PROBE2, cfg], timeout=TIMEOUT_PROBE2)
    t_nuc = threading.Thread(target=nuclei_job, daemon=True)
    t_nuc.start()
    checks_out = run_json([sys.executable, SECUSCAN_CHECKS,
                           "https://" + domain], timeout=TIMEOUT_CHECKS)
    findings, cats_bad, extra = _deep_findings(facts, checks_out)
    for t in (t_tls, t_nuc):
        left = started + EXTRAS_DEADLINE - time.time()
        if left > 0:
            t.join(left)
    findings, sources, notes = merge_deep_extras(findings, facts, extras)
    out = pack(findings, cats_bad, total_categories=9,
               engine="secuscan-deep", extra=extra)
    out["sources"] = sources
    if notes:
        out["partial_notes"] = notes
    out["scan_seconds"] = round(time.time() - started, 1)
    return out


def ensure_dig():
    """deepdive_runner shells out to dig and degrades silently without it.
    Best-effort install (the grind stack does the same); never fatal."""
    if subprocess.run(["which", "dig"], capture_output=True).returncode == 0:
        return
    try:
        subprocess.run(
            "sudo -n apt-get update -qq && sudo -n "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dnsutils",
            shell=True, capture_output=True, timeout=TIMEOUT_DIG_INSTALL)
    except Exception:
        pass


def run_tierr(domain):
    ensure_dig()
    env = run_json([sys.executable, DEEPDIVE, "https://" + domain],
                   timeout=TIMEOUT_DEEPDIVE)
    if env.get("status") not in ("ok",):
        raise RuntimeError("deepdive status: " + str(env.get("status")))
    return summarize_tierr(env)


# ------------------------------------------------------------------ passive
# Light subset for unverified targets: a handful of requests (homepage
# over HTTPS + HTTP, one CORS probe), TLS basics, and the mail-auth
# DNS checks imported from the canonical secuscan_checks module (one
# technology source - the checks themselves are not re-implemented).

PASSIVE_UA = "SecuScan/1.0 (+https://secuscan.dannyphan.me/scanner)"


def _load_checks_module():
    spec = importlib.util.spec_from_file_location(
        "secuscan_checks", SECUSCAN_CHECKS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _pget(host, use_tls, path, headers=None, timeout=8):
    """One raw GET, no redirect following (secuscan_checks transport
    shape, with the SecuScan UA). Returns (status, headers, body)."""
    conn_cls = (http.client.HTTPSConnection if use_tls
                else http.client.HTTPConnection)
    kwargs = {"timeout": timeout}
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        kwargs["context"] = ctx
    conn = conn_cls(host, 443 if use_tls else 80, **kwargs)
    hdrs = {"User-Agent": PASSIVE_UA, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    conn.request("GET", path or "/", headers=hdrs)
    resp = conn.getresponse()
    body = resp.read(65536)
    out = (resp.status, resp.getheaders(), body)
    conn.close()
    return out


def _hdr(headers, name):
    return next((v for k, v in headers if k.lower() == name), "")


def probe_passive(domain, checks):
    facts = {"headers": {}, "tls": {}, "cors": {}}
    # TLS basics: negotiated version + cert, then old-version probes
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=domain) as ss:
                cert = ss.getpeercert()
                facts["cert_not_after"] = cert.get("notAfter")
                facts["tls_negotiated"] = ss.version()
    except Exception as e:
        facts["cert_error"] = str(e)[:80]
    for name, ver in (("1.0", ssl.TLSVersion.TLSv1),
                      ("1.1", ssl.TLSVersion.TLSv1_1)):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.minimum_version = ver
        c.maximum_version = ver
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        try:
            c.set_ciphers("ALL:@SECLEVEL=0")
        except Exception:
            pass
        try:
            with socket.create_connection((domain, 443), timeout=6) as s:
                with c.wrap_socket(s, server_hostname=domain):
                    facts["tls"][name] = True
        except Exception:
            facts["tls"][name] = False

    # Homepage over HTTPS, following same-host redirects; collect
    # headers + cookies on the way.
    cookies = []
    server = powered = ""
    final_headers = []
    cur_host, cur_path, ok = domain, "/", False
    for _hop in range(4):
        try:
            status, headers, _body = _pget(cur_host, True, cur_path)
        except Exception:
            break
        ok = True
        final_headers = headers
        server = _hdr(headers, "server") or server
        powered = _hdr(headers, "x-powered-by") or powered
        for k, v in headers:
            if k.lower() == "set-cookie":
                first = v.split(";", 1)[0]
                nm = first.split("=", 1)[0].strip()
                attrs = {t.strip().lower() for t in v.split(";")[1:]}
                cookies.append((nm, "secure" in attrs))
        if status in (301, 302, 303, 307, 308):
            loc = _hdr(headers, "location")
            nxt = urllib.parse.urlparse(loc)
            if nxt.hostname and nxt.hostname != cur_host:
                break  # left the target host; stop here
            if nxt.hostname:
                cur_host = nxt.hostname
            cur_path = (nxt.path or "/") + (
                "?" + nxt.query if nxt.query else "")
            continue
        break
    if not ok:
        raise RuntimeError("target homepage unreachable over HTTPS")
    facts["server"] = server
    facts["powered_by"] = powered
    for k in ("strict-transport-security", "x-frame-options",
              "x-content-type-options", "referrer-policy",
              "content-security-policy"):
        facts["headers"][k] = bool(_hdr(final_headers, k))
    facts["cookies"] = cookies

    # http -> https redirect observation
    try:
        st, hdrs, _ = _pget(domain, False, "/", timeout=6)
        loc = _hdr(hdrs, "location")
        facts["http_redirects_to_https"] = bool(
            st in (301, 302, 307, 308) and loc.startswith("https://"))
    except Exception:
        facts["http_redirects_to_https"] = None

    # CORS probe (one request, test origin)
    try:
        _st, hdrs, _b = _pget(
            domain, True, "/",
            headers={"Origin": "https://evil-example.com"})
        facts["cors"] = {
            "acao": _hdr(hdrs, "access-control-allow-origin"),
            "acac": _hdr(hdrs, "access-control-allow-credentials")}
    except Exception:
        facts["cors"] = {}

    # Mail authentication - the canonical checks, imported
    mail_findings, mail_facts = checks.mail_auth_checks(domain)
    facts["mail_auth"] = mail_facts
    return facts, mail_findings


def summarize_passive(facts, mail_findings, checks):
    findings = []
    cats_bad = set()

    def add(sev, title, detail, cat):
        findings.append(finding(sev, title, detail, cat))
        cats_bad.add(cat)

    server = facts.get("server", "") or ""
    m = re.search(r"nginx/(\d+\.\d+\.\d+)", server)
    if m:
        v = m.group(1)
        try:
            in_range = (1, 9, 5) <= vtuple(v) <= (1, 31, 8)
        except Exception:
            in_range = False
        if in_range:
            add("medium",
                f"nginx {v} nằm trong dải lỗi nginx2root",
                "Tín hiệu phiên bản từ banner máy chủ - quét thụ động "
                "không kiểm chứng được điều kiện khai thác (HTTP/2). "
                "Nâng nginx lên 1.30.7 để ra khỏi dải lỗi.", "cve")

    if facts.get("cert_not_after"):
        try:
            exp = datetime.datetime.strptime(
                facts["cert_not_after"], "%b %d %H:%M:%S %Y %Z").date()
            days = (exp - datetime.date.today()).days
        except Exception:
            days = None
        if days is not None and days <= 0:
            add("high", "Chứng chỉ HTTPS đã hết hạn",
                f"Hết hạn ngày {exp.strftime('%d/%m/%Y')} - trình duyệt "
                "đang cảnh báo khách truy cập.", "cert")
        elif days is not None and days <= 30:
            add("medium", "Chứng chỉ HTTPS sắp hết hạn",
                f"Còn {days} ngày (tới {exp.strftime('%d/%m/%Y')}) - "
                "nên gia hạn ngay tuần này.", "cert")
    else:
        add("high", "Không kết nối được HTTPS an toàn",
            (facts.get("cert_error") or "Lỗi chứng chỉ/TLS không rõ."),
            "cert")

    old_on = [k for k in ("1.0", "1.1") if (facts.get("tls") or {}).get(k)]
    if old_on:
        add("low", "Còn bật TLS " + " và ".join(old_on),
            "Chuẩn mã hóa cũ đã bị coi là không an toàn - nên tắt, "
            "chưa phải lỗi khai thác được.", "tls")
    if facts.get("http_redirects_to_https") is False:
        add("medium", "Trang chưa chuyển HTTP sang HTTPS",
            "Trang vẫn phục vụ nội dung qua HTTP thường mà không "
            "chuyển sang HTTPS.", "tls")

    cors = facts.get("cors") or {}
    acao, acac = cors.get("acao", ""), cors.get("acac", "")
    if acao == "https://evil-example.com":
        add("high" if acac == "true" else "medium",
            "CORS phản chiếu mọi trang lạ",
            "Máy chủ phản chiếu Origin bất kỳ" +
            (" kèm quyền đọc dữ liệu đăng nhập." if acac == "true"
             else " - trang lạ có thể đọc nội dung qua trình duyệt khách."),
            "cors")
    elif acao == "*" and acac == "true":
        add("medium", "CORS mở toàn bộ kèm thông tin đăng nhập",
            "Access-Control-Allow-Origin: * kèm Allow-Credentials: true.",
            "cors")

    names = {"strict-transport-security": "HSTS",
             "x-frame-options": "X-Frame-Options",
             "x-content-type-options": "X-Content-Type-Options",
             "referrer-policy": "Referrer-Policy",
             "content-security-policy": "Content-Security-Policy"}
    hdrs = facts.get("headers", {}) or {}
    missing = [names[k] for k, v in hdrs.items() if not v and k in names]
    if missing:
        add("low", "Thiếu header bảo vệ: " + ", ".join(missing),
            "Nên bổ sung để trình duyệt bảo vệ khách tốt hơn - "
            "chưa nguy hiểm ngay.", "headers")

    bad_cookies = sorted({nm for nm, secure in facts.get("cookies", [])
                          if checks.is_session_cookie(nm) and not secure})
    if bad_cookies:
        add("low", "Cookie phiên thiếu cờ Secure",
            "Cookie phiên (" + ", ".join(bad_cookies) + ") được đặt "
            "qua HTTPS mà thiếu cờ Secure - trình duyệt sẽ gửi kèm cả "
            "qua HTTP thường. Giá trị cookie không được ghi lại.",
            "cookies")

    for f in mail_findings or []:
        nf = finding("info",
                     f.get("title") or "Xác thực thư (SPF/DKIM/DMARC)",
                     f.get("detail", ""))
        nf["advisory"] = True
        findings.append(nf)

    return pack(findings, cats_bad, total_categories=6,
                engine="secuscan-passive",
                extra={"server": server or None,
                       "tls_negotiated": facts.get("tls_negotiated"),
                       "mail_auth": facts.get("mail_auth")})


def run_passive(domain):
    checks = _load_checks_module()
    facts, mail_findings = probe_passive(domain, checks)
    return summarize_passive(facts, mail_findings, checks)


# ----------------------------------------------------------------- callback
def post_callback(job, payload):
    body = json.dumps(payload, ensure_ascii=False).encode()
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(
                job["callback_url"], data=body, method="POST",
                headers={"Content-Type": "application/json",
                         "X-Callback-Token": job["callback_token"],
                         "User-Agent": "zeront-runner/0.2"})
            with urllib.request.urlopen(req, timeout=30) as r:
                r.read()
            return True
        except Exception as e:  # retry a couple of times, then give up
            last = e
            time.sleep(3 * (attempt + 1))
    print(f"callback failed after retries: {last}", flush=True)
    return False


def main():
    job_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "job.json")
    with open(job_path, encoding="utf-8") as f:
        job = json.load(f)
    payload = None
    try:
        if not resolves_public(job["target"]):
            raise RuntimeError(
                "target does not resolve to a public address")
        if job["type"] == "deep":
            result = run_deep(job["target"])
        elif job["type"] == "tier-r":
            result = run_tierr(job["target"])
        elif job["type"] == "passive":
            result = run_passive(job["target"])
        else:
            raise RuntimeError("unknown scan type: " + str(job["type"]))
        payload = {"status": "done", "result": result}
    except subprocess.TimeoutExpired:
        payload = {"status": "error",
                   "error": "engine timeout inside sandbox"}
    except Exception as e:
        payload = {"status": "error", "error": str(e)[:400]}
    with open(os.path.join(HERE, "result.json"), "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False)
    ok = post_callback(job, payload)
    print(json.dumps({"callback_ok": ok, "status": payload["status"]}),
          flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
