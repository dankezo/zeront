#!/usr/bin/env python3
"""Deep-upgrade sandbox end-to-end test (05/12/2026).

Same access pattern as run_sandbox_e2e.py: ONE real E2B sandbox via
Danny's Super-API wrapper (SSH to vm-ai-harness, key read on that box
only). Uploads the CURRENT runner.py (with the TLS + Nuclei deep
extras) + the 3 canonical engines + job.json + a callback capture
server, runs a DEEP scan of dannyphan.me, and prints the full result:
per-module timing, sources breakdown, counts, partial notes.

This is the production path minus the Worker: the runner re-validates
with real DNS, fetches testssl.sh + nuclei + templates from their
pinned releases (sha256-verified in-sandbox), and runs everything
inside the 300 s sandbox budget.

Usage: python3 run_deep_upgrade_e2e.py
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
       "| cut -d= -f2- | tr -d '\\\\r\\\"')")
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
        out = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


HTTPServer(("127.0.0.1", 9999), H).serve_forever()
'''

FILES = {
    "/home/user/zg/runner.py": os.path.join(HERE, "..", "runner",
                                            "runner.py"),
    "/home/user/zg/probe2.py": os.path.expanduser(
        "~/workspace/secuscan-dashboard/pipeline/probe2.py"),
    "/home/user/zg/secuscan_checks.py": os.path.expanduser(
        "~/workspace/e2b-grind/stack/runners/secuscan_checks.py"),
    "/home/user/zg/deepdive_runner.py": os.path.expanduser(
        "~/workspace/e2b-grind/stack/runners/deepdive_runner.py"),
    "/home/user/zg/cap.py": None,
}


def main():
    token = secrets.token_hex(16)
    files_in = {}
    for path, src in FILES.items():
        files_in[path] = CAP if src is None else open(
            src, encoding="utf-8").read()
    files_in["/home/user/zg/job.json"] = json.dumps({
        "type": "deep", "target": "dannyphan.me",
        "callback_url": "http://127.0.0.1:9999/callback",
        "callback_token": token})
    payload = {
        "files_in": files_in,
        "command": ("cd /home/user/zg && "
                    "(nohup python3 cap.py >cap.log 2>&1 &) && sleep 1 && "
                    "time python3 runner.py job.json; echo RUNNER_RC=$?"),
        "timeout": 300, "cmd_timeout": 295, "teardown": "kill",
        "download_files": ["/home/user/zg/callback.json",
                           "/home/user/zg/result.json"],
    }
    body = json.dumps(payload).encode()
    cmd = (f"{KEY}; curl -s -m 420 -X POST {BASE}/run "
           "-H \"Authorization: Bearer $K\" "
           "-H \"Content-Type: application/json\" -d @-")
    r = subprocess.run(SSH + [cmd], input=body, capture_output=True,
                       timeout=460)
    raw = r.stdout.decode("utf-8", "replace")
    resp = json.loads(raw)
    print(f"wrapper ok={resp.get('ok')} sandbox={resp.get('sandbox_id')} "
          f"duration_ms={resp.get('duration_ms')}")
    cr = resp.get("command_result") or {}
    print("command stdout tail:",
          (cr.get("stdout") or "")[-300:].replace("\n", " | "))
    dl = resp.get("downloaded_files") or {}
    cb_raw = dl.get("/home/user/zg/callback.json")
    assert cb_raw, "no callback.json: " + json.dumps(resp)[:400]
    cb = cb_raw["text"] if isinstance(cb_raw, dict) else cb_raw
    cb = cb if isinstance(cb, dict) else json.loads(cb)
    assert cb.get("status") == "done", "callback not done: " + \
        json.dumps(cb)[:400]
    result = cb["result"]
    print(json.dumps(result, ensure_ascii=False, indent=1)[:4000])
    assert result["engine"] == "secuscan-deep"
    assert "sources" in result and "tls" in result["sources"]
    assert "nuclei" in result["sources"]
    print("DEEP UPGRADE SANDBOX E2E OK")


if __name__ == "__main__":
    main()
