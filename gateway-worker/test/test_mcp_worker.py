#!/usr/bin/env python3
"""MCP stdio test against the Cloudflare-Worker gateway (local).

Phase 1 (fake E2B in exec mode): serve_worker.mjs runs src/worker.js
under Miniflare; its fake E2B really launches the uploaded runner.py
on this machine, so an MCP-requested deep scan of dannyphan.me runs
the REAL engines and the result travels runner -> Worker callback ->
KV -> MCP poll. Before the scan, the compliance gate is exercised
through MCP: an unverified deep request must come back as the
gateway's verification_required payload (403), then
zeront_verify_request + zeront_verify_check (proof published to the
fake_verify.mjs stand-ins for DoH and the well-known file) verify
the domain and the scan goes through. Also re-checks
zeront_check_site (kev_recent label + featured match).

Phase 2 (fake E2B in canned mode, fresh KV): quota honesty through
the Worker - 10 deep requests accepted via MCP (distinct verified
domains: quota is per-IP, and the per-domain cooldown correctly
blocks repeats of one domain), the 11th must return the Worker's
quota_exceeded body verbatim with gateway_status 429.

Run: python3 test_mcp_worker.py   (phase 1 does a real scan, ~1-2 min)
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
MCP_DIR = os.path.join(HERE, "..", "..", "mcp")
FEED = os.path.expanduser("~/workspace/secuscan-site/radar/feed.json")
PY = sys.executable


class Serve:
    def __init__(self, mode, port):
        self.p = subprocess.Popen(
            ["node", os.path.join(HERE, "serve_worker.mjs"),
             "--mode", mode, "--port", str(port)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        line = self.p.stdout.readline()
        self.info = json.loads(line)
        assert self.info["workerUrl"].rstrip("/").endswith(str(port)), self.info

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


class Mcp:
    def __init__(self, env):
        self.p = subprocess.Popen(
            [PY, os.path.join(MCP_DIR, "server.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, env=env)
        self.n = 0

    def rpc(self, method, params=None):
        self.n += 1
        rid = self.n
        self.p.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "id": rid, "method": method,
             "params": params or {}}) + "\n")
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("MCP server closed stdout")
            msg = json.loads(line)
            if msg.get("id") == rid:
                return msg

    def notify(self, method):
        self.p.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "method": method}) + "\n")
        self.p.stdin.flush()

    def call(self, tool, args):
        msg = self.rpc("tools/call", {"name": tool, "arguments": args})
        text = msg["result"]["content"][0]["text"]
        return json.loads(text)

    def close(self):
        self.p.terminate()


def mcp_env(port):
    return {**os.environ,
            "ZERONT_GATEWAY_URL": f"http://127.0.0.1:{port}",
            "ZERONT_FEED_FILE": FEED}


def prime(verify_url, domain, token, via="dns"):
    req = urllib.request.Request(
        verify_url + "/__prime", method="POST",
        data=json.dumps({"domain": domain, "token": token,
                         "via": via}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        r.read()


def verify_via_mcp(mcp, verify_url, domain):
    """Drive the gateway's ownership verification through the MCP
    tools, publishing the proof to the fake verify endpoints."""
    r = mcp.call("zeront_verify_request", {"target": domain})
    if r.get("verified"):
        return r
    token = r["verify"]["token"]
    prime(verify_url, domain, token, "dns")
    chk = mcp.call("zeront_verify_check", {"target": domain})
    assert chk.get("verified") is True, chk
    return chk


def main():
    out = {}
    # ---------------- phase 1: real scan through Worker + fake-exec E2B
    serve = Serve("exec", 18795)
    try:
        mcp = Mcp(mcp_env(18795))
        try:
            init = mcp.rpc("initialize", {"protocolVersion": "2024-11-05"})
            out["server_info"] = init["result"]["serverInfo"]
            mcp.notify("notifications/initialized")
            tools = mcp.rpc("tools/list")["result"]["tools"]
            out["tools"] = [t["name"] for t in tools]
            assert len(out["tools"]) == 10, out["tools"]

            # Compliance gate first: unverified deep is refused with
            # the gateway's own instructions payload.
            gate = mcp.call("zeront_request_scan",
                            {"type": "deep", "target": "dannyphan.me"})
            out["gate_before_verify"] = gate
            assert gate.get("error") == "verification_required", gate
            assert gate.get("gateway_status") == 403, gate
            assert gate["verify"]["dns"]["name"] == "_secuscan.dannyphan.me", gate
            out["verify_flow"] = verify_via_mcp(
                mcp, serve.info["verifyUrl"], "dannyphan.me")

            job = mcp.call("zeront_request_scan",
                           {"type": "deep", "target": "dannyphan.me"})
            out["request_scan"] = job
            assert job.get("job_id"), job
            deadline = time.time() + 420
            final = None
            while time.time() < deadline:
                res = mcp.call("zeront_scan_result",
                               {"job_id": job["job_id"]})
                if res.get("status") in ("done", "error"):
                    final = res
                    break
                time.sleep(5)
            out["scan_result"] = final
            assert final and final["status"] == "done", final
            assert final["result"]["engine"] == "secuscan-deep", final
            assert final["result"]["checks_total"] == 9, final

            feed = json.load(open(FEED))
            featured_cves = {c for x in feed["featured"]
                             for c in x.get("cves", [])}
            pick = next(v for v in feed["kev_recent"]
                        if v["cve"] not in featured_cves
                        and v["product"].lower().startswith("typo3"))
            chk = mcp.call("zeront_check_site",
                           {"server_header": "TYPO3 CMS/12.4.0",
                            "page_signals": []})
            recent_hits = [m for m in chk["matches"]
                           if m.get("source") == "kev_recent"]
            out["check_site_kev_recent"] = {
                "picked_cve": pick["cve"],
                "hit": any(m["flaw"] == pick["cve"]
                           and m["certainty"] == "recent-list-match"
                           for m in recent_hits)}
            assert out["check_site_kev_recent"]["hit"], recent_hits
            chk2 = mcp.call("zeront_check_site",
                            {"server_header": "nginx/1.24.0",
                             "page_signals": []})
            feat = [m for m in chk2["matches"] if m.get("source") == "featured"]
            assert feat and feat[0]["certainty"] == "version-match", feat
            out["check_site_featured"] = "version-match ok"

            # Passive scan: no verification needed, light engine.
            pjob = mcp.call("zeront_request_scan",
                            {"type": "passive",
                             "target": "dankezo.github.io"})
            out["passive_request"] = pjob
            assert pjob.get("job_id"), pjob
            deadline = time.time() + 300
            pfinal = None
            while time.time() < deadline:
                res = mcp.call("zeront_scan_result",
                               {"job_id": pjob["job_id"]})
                if res.get("status") in ("done", "error"):
                    pfinal = res
                    break
                time.sleep(5)
            out["passive_result"] = pfinal
            assert pfinal and pfinal["status"] == "done", pfinal
            assert pfinal["result"]["engine"] == "secuscan-passive", pfinal
            assert "mail_auth" in pfinal["result"], pfinal
        finally:
            mcp.close()
    finally:
        serve.stop()

    # ---------------- phase 2: quota honesty through the Worker
    serve = Serve("canned", 18796)
    try:
        mcp = Mcp(mcp_env(18796))
        try:
            mcp.rpc("initialize", {"protocolVersion": "2024-11-05"})
            mcp.notify("notifications/initialized")
            accepted, rejection = 0, None
            for i in range(12):
                domain = f"flood{i}.mcp-quota.net"
                verify_via_mcp(mcp, serve.info["verifyUrl"], domain)
                r = mcp.call("zeront_request_scan",
                             {"type": "deep", "target": domain})
                if r.get("job_id"):
                    accepted += 1
                else:
                    rejection = r
                    break
            out["quota_flood"] = {"accepted": accepted,
                                  "rejection": rejection}
            assert accepted == 10, out["quota_flood"]
            assert rejection and rejection.get("error") == "quota_exceeded", rejection
            assert rejection.get("gateway_status") == 429, rejection
        finally:
            mcp.close()
    finally:
        serve.stop()

    out["verdict"] = "MCP WORKER TEST OK"
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
