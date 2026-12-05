#!/usr/bin/env python3
"""SecuScan Lite - passive security check for your own site.

Runs ON YOUR machine, against a domain you own: a handful of
read-only requests (homepage over HTTPS/HTTP, TLS handshakes) plus
pure DNS lookups for mail authentication (SPF / DKIM / DMARC).
Nothing is sent anywhere; results print locally.

Usage:
    python3 secuscan_lite.py example.com
    python3 secuscan_lite.py example.com --json
    python3 secuscan_lite.py https://example.com/some/page

Exit codes (CI friendly):
    0  no error-level findings (advisories never fail the run)
    1  one or more error-level findings
    2  bad input, or the site is unreachable over HTTPS

Pure Python 3 standard library - no pip installs. The User-Agent
sent is "SecuScan/1.0 (+https://secuscan.dannyphan.me/scanner)".
Findings marked advisory are hardening suggestions (mail auth,
missing headers, cookie flags): worth fixing, not emergencies, and
they never change the exit code.
"""

import argparse
import http.client
import json
import re
import socket
import ssl
import struct
import sys
import urllib.parse
import urllib.request
import warnings
from datetime import datetime, timezone

UA = "SecuScan/1.0 (+https://secuscan.dannyphan.me/scanner)"
DKIM_SELECTORS = ["default", "google", "selector1", "selector2",
                  "mail", "dkim", "s1", "s2"]
SECURITY_HEADERS = ["strict-transport-security", "x-frame-options",
                    "x-content-type-options", "referrer-policy",
                    "content-security-policy"]


# ---------------------------------------------------------------- DNS
def _dns_resolvers():
    out = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" \
                        and "." in parts[1]:
                    out.append(parts[1])
    except Exception:
        pass
    for fb in ("1.1.1.1", "8.8.8.8"):
        if fb not in out:
            out.append(fb)
    return out[:3]


def _dns_query_txt(name, server, timeout=4):
    qid = 0x5ec0
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for lab in name.rstrip(".").split("."):
        qname += bytes([len(lab)]) + lab.encode()
    question = qname + b"\x00" + struct.pack(">HH", 16, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(header + question, (server, 53))
        data, _ = sock.recvfrom(8192)
    finally:
        sock.close()
    if len(data) < 12:
        return []
    _id, _fl, _qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])

    def read_name(off):
        jumped = False
        hops = 0
        while off < len(data) and hops < 20:
            hops += 1
            ln = data[off]
            if ln == 0:
                off += 1
                break
            if ln & 0xC0 == 0xC0:
                off += 2
                jumped = True
                break
            off += 1 + ln
        return off

    off = 12
    for _ in range(_qd):
        off = read_name(off) + 4
    records = []
    for _ in range(an):
        off = read_name(off)
        if off + 10 > len(data):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH",
                                                 data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype != 16:
            continue
        parts, i = [], 0
        while i < len(rdata):
            ln = rdata[i]
            parts.append(rdata[i + 1:i + 1 + ln].decode("latin-1"))
            i += 1 + ln
        records.append("".join(parts))
    return records


def _dns_txt_doh(name):
    url = ("https://cloudflare-dns.com/dns-query?name="
           + urllib.parse.quote(name) + "&type=TXT")
    req = urllib.request.Request(
        url, headers={"Accept": "application/dns-json",
                      "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=8) as r:
        data = json.loads(r.read().decode("utf-8", "replace"))
    out = []
    for a in data.get("Answer") or []:
        if a.get("type") == 16:
            raw = str(a.get("data") or "")
            out.append("".join(re.findall(r'"([^"]*)"', raw))
                       or raw.strip('"'))
    return out


def dns_txt(name):
    """(records, errored) - errored only when every transport failed,
    so 'no record' is never confused with 'could not check'."""
    for server in _dns_resolvers():
        try:
            return _dns_query_txt(name, server), False
        except Exception:
            continue
    try:
        return _dns_txt_doh(name), False
    except Exception:
        return [], True


# ---------------------------------------------------------------- HTTP
def fetch(host, use_tls, path="/", headers=None, timeout=8):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    cls = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
    conn = cls(host, timeout=timeout, context=ctx) if use_tls \
        else cls(host, timeout=timeout)
    hdrs = {"User-Agent": UA, "Accept": "*/*",
            "Connection": "close"}
    hdrs.update(headers or {})
    try:
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        resp.close()  # headers are all this tool needs - skip the body
        return resp.status, resp.getheaders(), b""
    finally:
        conn.close()


def hdr(headers, name):
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def tls_probe(host, min_v, max_v, timeout=6):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        # Probing legacy versions on purpose - the stdlib deprecation
        # notice for TLSv1/TLSv1_1 constants is expected here.
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = min_v
        ctx.maximum_version = max_v
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                return s.version()
    except Exception:
        return None


# ---------------------------------------------------------------- checks
def mail_auth(host, findings, facts):
    def adv(title, detail):
        findings.append({"severity": "info", "advisory": True,
                         "title": title, "detail": detail})

    recs, err = dns_txt(host)
    if err:
        facts["dns_error"] = True
    spf = next((r for r in recs if r.lower().startswith("v=spf1")), None)
    if not err:
        facts["spf"] = {"present": bool(spf)}
    if spf:
        m = re.search(r"\s([+?~-])all\b", spf)
        facts["spf"]["all"] = (m.group(1) + "all") if m else None
        if facts["spf"]["all"] in ("+all", "?all"):
            adv("SPF quá mở",
                f"Bản ghi SPF của {host} kết thúc bằng "
                f"{facts['spf']['all']} - bất kỳ máy nào cũng được chấp "
                "nhận là máy gửi hợp lệ. Nên đổi sang ~all hoặc -all.")
    elif not err:
        adv("Chưa có bản ghi SPF",
            f"Không tìm thấy v=spf1 trong TXT của {host}. Thiếu SPF, "
            "máy nhận không phân biệt được máy gửi thật và máy giả mạo.")

    recs, err = dns_txt("_dmarc." + host)
    if err:
        facts["dns_error"] = True
    dmarc = next((r for r in recs if r.lower().startswith("v=dmarc1")),
                 None)
    if not err:
        facts["dmarc"] = {"present": bool(dmarc)}
    if dmarc:
        m = re.search(r"p\s*=\s*(none|quarantine|reject)", dmarc, re.I)
        facts["dmarc"]["policy"] = m.group(1).lower() if m else None
        if facts["dmarc"]["policy"] == "none":
            adv("DMARC ở chế độ theo dõi (p=none)",
                f"DMARC của {host} có p=none - thư giả mạo không bị "
                "chặn, chỉ được ghi nhận. Nên nâng lên quarantine "
                "hoặc reject.")
    elif not err:
        adv("Chưa có bản ghi DMARC",
            f"Không tìm thấy DMARC tại _dmarc.{host}. Thiếu DMARC, "
            "thư giả mạo tên miền không bị xử lý theo chính sách nào.")

    found, answered = [], 0
    for sel in DKIM_SELECTORS:
        recs, err = dns_txt(f"{sel}._domainkey.{host}")
        if err:
            facts["dns_error"] = True
            continue
        answered += 1
        if any("v=dkim1" in r.lower() or "p=" in r.lower() for r in recs):
            found.append(sel)
    facts["dkim"] = {"selectors_found": found,
                     "selectors_checked": len(DKIM_SELECTORS)}
    if not found and answered:
        adv("Không phát hiện DKIM ở các selector phổ biến",
            f"Đã kiểm tra {answered} selector phổ biến của {host} "
            "và không thấy bản ghi DKIM. DKIM có thể đang dùng "
            "selector khác - đây chỉ là kết quả trên các selector "
            "phổ biến, không phải kết luận tên miền không có DKIM.")


def run(host):
    findings = []
    facts = {"mail_auth": {}}

    def err_f(sev, title, detail):
        findings.append({"severity": sev, "advisory": False,
                         "title": title, "detail": detail})

    def adv_f(title, detail):
        findings.append({"severity": "info", "advisory": True,
                         "title": title, "detail": detail})

    # TLS basics
    negotiated = tls_probe(host, ssl.TLSVersion.TLSv1_2,
                           ssl.TLSVersion.MAXIMUM_SUPPORTED)
    facts["tls_negotiated"] = negotiated
    if negotiated is None:
        return None, facts, "HTTPS handshake failed"
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1),
                       ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        if tls_probe(host, ver, ver):
            adv_f(f"Máy chủ vẫn chấp nhận {label}",
                  f"{label} đã bị các trình duyệt hiện đại tắt từ "
                  "2020. Đây là mục cấu hình nên tắt, không phải lỗ "
                  "hổng khai thác được ngay.")

    # certificate (verifying handshake - the only way getpeercert
    # returns the parsed dates; a validation failure is itself an
    # error-level finding, exactly what a visitor's browser hits)
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert() or {}
        na = cert.get("notAfter")
        if na:
            exp = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z") \
                .replace(tzinfo=timezone.utc)
            days = (exp - datetime.now(timezone.utc)).days
            facts["cert_days_left"] = days
            if days < 0:
                err_f("high", "Chứng chỉ HTTPS đã hết hạn",
                      f"Chứng chỉ của {host} hết hạn cách đây "
                      f"{-days} ngày - trình duyệt sẽ cảnh báo người "
                      "dùng khi truy cập.")
            elif days <= 14:
                err_f("medium", "Chứng chỉ HTTPS sắp hết hạn",
                      f"Còn {days} ngày (tới {exp.date().isoformat()})"
                      " - nên gia hạn ngay.")
    except Exception as e:
        facts["cert_error"] = str(e)[:100]
        err_f("high", "Chứng chỉ HTTPS không qua được kiểm tra",
              f"Trình duyệt sẽ cảnh báo khi truy cập {host}: "
              f"{str(e)[:100]}")

    # HTTPS homepage walk (follows same-host redirects, max 4)
    cur_host, cur_path, ok = host, "/", False
    headers = []
    for _ in range(5):
        try:
            status, headers, _body = fetch(cur_host, True, cur_path)
        except Exception:
            break
        ok = True
        loc = hdr(headers, "location")
        if status in (301, 302, 303, 307, 308) and loc:
            u = urllib.parse.urlparse(loc)
            if u.hostname and u.hostname != cur_host:
                break  # left the site - stop here
            cur_host = u.hostname or cur_host
            cur_path = (u.path or "/") + \
                (("?" + u.query) if u.query else "")
            continue
        break
    if not ok:
        return None, facts, "homepage unreachable over HTTPS"
    facts["http_status"] = status
    server = hdr(headers, "server")
    if server:
        facts["server"] = server

    missing = [h for h in SECURITY_HEADERS if hdr(headers, h) is None]
    if missing:
        names = {"strict-transport-security": "HSTS",
                 "x-frame-options": "X-Frame-Options",
                 "x-content-type-options": "X-Content-Type-Options",
                 "referrer-policy": "Referrer-Policy",
                 "content-security-policy": "Content-Security-Policy"}
        adv_f("Thiếu header bảo vệ: "
              + ", ".join(names[m] for m in missing),
              "Nên bổ sung để trình duyệt bảo vệ khách tốt hơn - "
              "chưa nguy hiểm ngay.")

    cookies = [v for k, v in headers if k.lower() == "set-cookie"]
    facts["cookies"] = len(cookies)
    for c in cookies:
        cl = c.lower()
        name = c.split("=", 1)[0].strip()
        lack = []
        if "secure" not in cl:
            lack.append("Secure")
        if "httponly" not in cl:
            lack.append("HttpOnly")
        if lack:
            adv_f(f"Cookie {name} thiếu cờ {', '.join(lack)}",
                  "Đây là đề xuất tăng cường cấu hình cookie, không "
                  "phải lỗi đã chứng minh khai thác được.")

    # HTTP -> HTTPS
    try:
        status, headers, _ = fetch(host, False, "/")
        loc = hdr(headers, "location") or ""
        facts["http_redirects_to_https"] = bool(
            status in (301, 302, 303, 307, 308)
            and loc.startswith("https://"))
        if not facts["http_redirects_to_https"]:
            adv_f("HTTP chưa chuyển hướng sang HTTPS",
                  "Truy cập bằng http:// không tự động sang "
                  "https:// - người dùng gõ thiếu 's' sẽ thấy bản "
                  "không mã hóa.")
    except Exception:
        facts["http_redirects_to_https"] = None

    # CORS reflection probe
    try:
        _s, headers, _b = fetch(host, True, "/",
                                {"Origin": "https://evil.example"})
        acao = hdr(headers, "access-control-allow-origin")
        acac = (hdr(headers, "access-control-allow-credentials")
                or "").lower()
        if acao == "https://evil.example" and acac == "true":
            err_f("high", "CORS phản chiếu mọi Origin kèm credentials",
                  "Máy chủ phản chiếu bất kỳ Origin nào và cho phép "
                  "credentials - trang web khác có thể đọc dữ liệu "
                  "của người dùng đã đăng nhập.")
        elif acao == "*":
            adv_f("CORS mở cho mọi Origin (*)",
                  "Nếu trang có dữ liệu đăng nhập, nên giới hạn "
                  "Origin rõ ràng thay vì để '*'.")
    except Exception:
        pass

    mail_auth(host, findings, facts["mail_auth"])
    return findings, facts, None


def parse_target(raw):
    raw = raw.strip()
    if "://" in raw:
        host = urllib.parse.urlparse(raw).hostname
    else:
        host = raw.split("/")[0].split(":")[0]
    host = (host or "").lower().strip(".")
    if not host or "." not in host or \
            not re.fullmatch(r"[a-z0-9.-]+", host):
        return None
    return host


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="SecuScan Lite - passive security check for "
                    "your own site (runs locally, read-only).")
    ap.add_argument("target", help="domain or URL, e.g. example.com")
    ap.add_argument("--json", action="store_true",
                    help="print machine-readable JSON")
    args = ap.parse_args(argv)

    host = parse_target(args.target)
    if not host:
        print(f"error: cannot parse a domain from {args.target!r}",
              file=sys.stderr)
        return 2
    findings, facts, error = run(host)
    if error:
        if args.json:
            print(json.dumps({"target": host, "status": "unreachable",
                              "error": error}, ensure_ascii=False))
        else:
            print(f"SecuScan Lite - {host}")
            print(f"Không truy cập được: {error}")
        return 2

    errors = [f for f in findings if not f["advisory"]]
    advisories = [f for f in findings if f["advisory"]]
    if args.json:
        print(json.dumps({
            "target": host, "status": "ok", "tool": "secuscan-lite/1.0",
            "facts": facts, "errors": errors,
            "advisories": advisories,
        }, ensure_ascii=False, indent=1))
    else:
        print(f"SecuScan Lite - {host}")
        cert_txt = (f"chứng chỉ còn {facts['cert_days_left']} ngày"
                    if facts.get("cert_days_left") is not None
                    else "không đọc được hạn chứng chỉ")
        print(f"Trạng thái: HTTP {facts.get('http_status')}, "
              f"TLS {facts.get('tls_negotiated')}, {cert_txt}")
        if errors:
            print(f"\nLỖI ({len(errors)}):")
            for f in errors:
                print(f"  [{f['severity']}] {f['title']}")
                print(f"      {f['detail']}")
        else:
            print("\nKhông có lỗi ở mức lỗi.")
        if advisories:
            print(f"\nĐỀ XUẤT TĂNG CƯỜNG ({len(advisories)}) - "
                  "không tính là lỗi:")
            for f in advisories:
                print(f"  - {f['title']}")
                print(f"      {f['detail']}")
        print("\nChi tiết máy: chạy lại với --json.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
