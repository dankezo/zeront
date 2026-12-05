#!/usr/bin/env python3
"""Live verification of the DIRECT E2B API wire protocol that
gateway-worker/src/worker.js speaks - run ON vm-ai-harness only:

    ssh ... azureuser@13.70.1.153 'python3 -' < verify_direct_api.py

The E2B_API_KEY is read in-process from
/opt/ai-harness/local-ai-harness/.env on that box. It is never printed,
never written anywhere, and never leaves the box; this script prints
only HTTP statuses, response key names, event shapes and hashes.

Steps: create sandbox (template "base", falling back to the team's
observed default template id) -> envd /files upload + download back
(sha256 compare) -> envd process.Process/Start over Connect-JSON
framing (echo + cat the probe file) -> DELETE sandbox -> confirm gone.
Both envd host forms are tried: https://49983-<id>.e2b.app first, then
the shared https://sandbox.e2b.app with E2b-Sandbox-Id/Port headers;
the script reports which form worked so worker.js can match reality.
"""
import hashlib
import json
import os
import struct
import sys
import urllib.error
import urllib.request

ENV_PATH = "/opt/ai-harness/local-ai-harness/.env"
API = "https://api.e2b.app"
PROBE = b"zeront direct-api probe\n"
PROBE_PATH = "/home/user/zg/probe.txt"


def load_key():
    with open(ENV_PATH, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip().strip("\r")
            if line.startswith("E2B_API_KEY="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError("E2B_API_KEY not found in .env")


def http(method, url, key=None, body=None, headers=None, timeout=60):
    h = dict(headers or {})
    if key:
        h["X-API-Key"] = key
    data = body
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def frame(payload, flag=0):
    body = json.dumps(payload).encode()
    return struct.pack(">BI", flag, len(body)) + body


def parse_frames(buf):
    msgs, off = [], 0
    while len(buf) - off >= 5:
        flag, ln = struct.unpack(">BI", buf[off:off + 5])
        if len(buf) - off < 5 + ln:
            break
        payload = buf[off + 5:off + 5 + ln]
        off += 5 + ln
        if flag & 2:
            msgs.append({"_endstream": True})
            continue
        try:
            msgs.append(json.loads(payload))
        except Exception:
            msgs.append({"_unparsed": payload[:80].decode("utf-8", "replace")})
    return msgs


def main():
    key = load_key()
    print("key loaded in-process (value never printed):", bool(key))
    sandbox = None
    for template in ("base", "nlhz8vlwyupq845jsdg9"):
        status, raw = http("POST", API + "/sandboxes", key=key, body={
            "templateID": template, "timeout": 300,
            "metadata": {"zeront_probe": "direct-api-verify"}})
        print(f"create template={template!r} -> HTTP {status}")
        if status in (200, 201):
            sandbox = json.loads(raw)
            print("  response keys:", sorted(sandbox.keys()))
            print("  templateID:", sandbox.get("templateID"),
                  "| envdVersion:", sandbox.get("envdVersion"),
                  "| domain:", sandbox.get("domain"))
            break
        print("  body head:", raw[:200].decode("utf-8", "replace"))
    if not sandbox:
        print("FAIL: could not create a sandbox")
        return 1
    sid = sandbox["sandboxID"]
    token = sandbox.get("envdAccessToken")
    try:
        # ---- envd: try subdomain form, then shared-host form
        forms = [
            ("subdomain", f"https://49983-{sid}.e2b.app", {}),
            ("shared-host", "https://sandbox.e2b.app",
             {"E2b-Sandbox-Id": sid, "E2b-Sandbox-Port": "49983"}),
        ]
        envd = None
        for name, base, extra in forms:
            url = (f"{base}/files?username=user&path="
                   + urllib.request.quote(PROBE_PATH, safe=""))
            status, raw = http("POST", url, body=PROBE, headers={
                "X-Access-Token": token,
                "Content-Type": "application/octet-stream", **extra})
            print(f"envd upload via {name} -> HTTP {status}")
            if status == 200:
                envd = (name, base, extra)
                break
            print("  body head:", raw[:200].decode("utf-8", "replace"))
        if not envd:
            print("FAIL: envd upload failed on both host forms")
            return 1
        name, base, extra = envd
        print("envd host form that works:", name)
        url = (f"{base}/files?username=user&path="
               + urllib.request.quote(PROBE_PATH, safe=""))
        status, raw = http("GET", url, headers={"X-Access-Token": token,
                                                **extra})
        print(f"envd download -> HTTP {status}, sha256 match:",
              hashlib.sha256(raw).hexdigest()
              == hashlib.sha256(PROBE).hexdigest())

        # ---- envd process start over Connect-JSON framing
        start = {"process": {
            "cmd": "/bin/bash",
            "args": ["-l", "-c",
                     "echo hello-direct-api && cat " + PROBE_PATH],
            "envs": {}, "cwd": "/home/user"}, "stdin": False}
        payload = frame(start, 0) + frame({}, 2)
        status, raw = http("POST", base + "/process.Process/Start",
                           body=payload, headers={
                               "X-Access-Token": token,
                               "Content-Type": "application/connect+json",
                               "Connect-Protocol-Version": "1", **extra},
                           timeout=120)
        print(f"envd Process/Start -> HTTP {status}, {len(raw)} bytes")
        events = parse_frames(raw)
        import base64
        stdout = ""
        for ev in events:
            print("  raw event:", json.dumps(ev)[:300])
            inner = ev.get("event") or ev
            data = inner.get("data") or {}
            if data.get("stdout"):
                stdout += base64.b64decode(data["stdout"]).decode(
                    "utf-8", "replace")
            if inner.get("end"):
                print("  end event:", {k: inner["end"].get(k) for k in
                                       ("exitCode", "status", "exited")})
        print("  decoded stdout:", repr(stdout.strip()))
        assert "hello-direct-api" in stdout and "zeront direct-api probe" in stdout
        print("PROCESS START WIRE OK")
    finally:
        status, _ = http("DELETE", f"{API}/sandboxes/{sid}", key=key)
        print(f"DELETE sandbox -> HTTP {status}")
        status, raw = http("GET", API + "/sandboxes", key=key)
        ids = [s.get("sandboxID") for s in json.loads(raw or b"[]")]
        print("sandbox gone from list:", sid not in ids)
    print("DIRECT API VERIFY OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
