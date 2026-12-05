#!/usr/bin/env python3
"""Sandbox runner end-to-end test (task test b).

Launches ONE real E2B sandbox per scan through Danny's Super-API
wrapper (SSH to vm-ai-harness, key read on that box only - the same
access pattern as the e2b-grind orchestrator; nothing is printed or
copied off). Uploads runner.py + the 3 canonical engines + job.json +
a tiny capture server, runs the runner in the sandbox, and downloads
the captured callback payload as evidence.

The callback URL inside the sandbox is http://127.0.0.1:9999/callback
(the capture server), so this test proves the runner half of the
system end to end: re-validation with real DNS, real engines, compact
result, token-headed callback POST. The Worker half (accepting the
callback) is proven by test_worker.mjs and test_mcp_worker.py.

Runs: deep scan of dannyphan.me, then tier-r scan of
dankezo.github.io. Sandbox timeout 300 s (the production cap),
teardown kill. Usage: python3 run_sandbox_e2e.py
"""
import json
import os
import secrets
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SSH = ["ssh", "-i", os.path.expanduser("~/.ssh/id_ed25519"),
       "-o", "UserKnownHostsFile=/home/hatch/.ssh/known_hosts",
       "-o", "ConnectTimeout=20", "azureuser@13.70.1.153"]
KEY = ('K=$(grep -E "^SUPER_API_KEY=" /opt/ai-harness/local-ai-harness/.env '
       "| cut -d= -f2- | tr -d '\\r\"')")
BASE = "http://localhost:8000/v1/sandbox/e2b"

CAP = '''import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        with open("/home/user/zg/callback.json", "wb") as f:
            f.write(body)
        with open("/home/user/zg/callback.headers.json", "w") as f:
            json.dump({"x-callback-token":
                       self.headers.get("X-Callback-Token")}, f)
        out = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


HTTPServer(("127.0.0.1", 9999), H).serve_forever()
'''

FILES = {
    "/home/user/zg/runner.py": os.path.join(HERE, "..", "runner", "runner.py"),
    "/home/user/zg/probe2.py": os.path.expanduser(
        "~/workspace/secuscan-dashboard/pipeline/probe2.py"),
    "/home/user/zg/secuscan_checks.py": os.path.expanduser(
        "~/workspace/e2b-grind/stack/runners/secuscan_checks.py"),
    "/home/user/zg/deepdive_runner.py": os.path.expanduser(
        "~/workspace/e2b-grind/stack/runners/deepdive_runner.py"),
    "/home/user/zg/cap.py": None,  # inline below
}


def wrapper_run(payload, timeout=460):
    body = json.dumps(payload).encode()
    cmd = (f"{KEY}; curl -s -m 420 -X POST {BASE}/run "
           "-H \"Authorization: Bearer $K\" "
           "-H \"Content-Type: application/json\" -d @-")
    r = subprocess.run(SSH + [cmd], input=body, capture_output=True,
                       timeout=timeout)
    raw = r.stdout.decode("utf-8", "replace")
    try:
        return json.loads(raw)
    except Exception:
        raise RuntimeError("wrapper non-JSON: " + raw[:300] +
                           " stderr: " + r.stderr.decode("utf-8", "replace")[:200])


def one_scan(scan_type, target):
    token = secrets.token_hex(16)
    files_in = {}
    for path, src in FILES.items():
        files_in[path] = CAP if src is None else open(src, encoding="utf-8").read()
    files_in["/home/user/zg/job.json"] = json.dumps({
        "type": scan_type, "target": target,
        "callback_url": "http://127.0.0.1:9999/callback",
        "callback_token": token})
    payload = {
        "files_in": files_in,
        "command": ("cd /home/user/zg && "
                    "(nohup python3 cap.py >cap.log 2>&1 &) && sleep 1 && "
                    "python3 runner.py job.json; echo RUNNER_RC=$?"),
        "timeout": 300, "cmd_timeout": 290, "teardown": "kill",
        "download_files": ["/home/user/zg/callback.json",
                           "/home/user/zg/result.json",
                           "/home/user/zg/callback.headers.json"],
    }
    resp = wrapper_run(payload)
    print(f"--- {scan_type} {target}: wrapper ok={resp.get('ok')} "
          f"sandbox={resp.get('sandbox_id')} duration_ms={resp.get('duration_ms')}")
    cr = resp.get("command_result") or {}
    tail = (cr.get("stdout") or "")[-400:]
    print("command stdout tail:", tail.replace("\n", " | ")[:400])
    if not resp.get("ok") or "RUNNER_RC=0" not in (cr.get("stdout") or ""):
        print("DEBUG full command_result:", json.dumps(cr)[:1200])
        print("DEBUG downloaded keys:", list((resp.get("downloaded_files") or {}).keys()))
        print("DEBUG callback.json:", json.dumps(
            (resp.get("downloaded_files") or {}).get(
                "/home/user/zg/callback.json"))[:400])
        print("DEBUG headers.json:", json.dumps(
            (resp.get("downloaded_files") or {}).get(
                "/home/user/zg/callback.headers.json"))[:400])
    dl = resp.get("downloaded_files") or {}

    def as_obj(v):
        # wrapper returns {size_bytes, saved_to, text} per downloaded file
        if isinstance(v, dict) and "text" in v:
            v = v["text"]
        return v if isinstance(v, dict) else json.loads(v or "{}")

    cb_raw = dl.get("/home/user/zg/callback.json")
    assert cb_raw, "no callback.json downloaded: " + json.dumps(resp)[:400]
    cb = as_obj(cb_raw)
    hdrs = as_obj(dl.get("/home/user/zg/callback.headers.json"))
    assert hdrs.get("x-callback-token") == token, (
        f"callback token mismatch: headers={hdrs!r} expected={token!r} "
        f"downloaded={ {k: str(v)[:120] for k, v in dl.items()} }")
    assert cb.get("status") == "done", "callback not done: " + json.dumps(cb)[:300]
    result = cb["result"]
    print("callback result:", json.dumps(result, ensure_ascii=False)[:500])
    return result


def main():
    deep = one_scan("deep", "dannyphan.me")
    assert deep["engine"] == "secuscan-deep" and deep["checks_total"] == 9, deep
    assert set(deep["counts"]) == {"critical", "high", "medium", "low"}
    print("DEEP IN SANDBOX OK")
    tierr = one_scan("tier-r", "dankezo.github.io")
    assert tierr["engine"] == "tier-r" and tierr["engine_status"] == "ok", tierr
    print("TIER-R IN SANDBOX OK")
    print("SANDBOX E2E OK")


if __name__ == "__main__":
    main()
