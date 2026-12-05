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
import time
import urllib.parse
import urllib.request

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


def summarize_deep(facts, checks_out):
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

    return pack(findings, cats_bad, total_categories=9, engine="secuscan-deep",
                extra={"server": server or None,
                       "tls_negotiated": facts.get("tls_negotiated"),
                       "wordpress": bool(facts.get("wp_detected"))})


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


# ------------------------------------------------------------------ engines
def run_deep(domain):
    cfg = json.dumps({"domain": domain, "subs": [], "hosts": []})
    facts = run_json([sys.executable, PROBE2, cfg], timeout=TIMEOUT_PROBE2)
    checks_out = run_json([sys.executable, SECUSCAN_CHECKS,
                           "https://" + domain], timeout=TIMEOUT_CHECKS)
    return summarize_deep(facts, checks_out)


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
