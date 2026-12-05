#!/usr/bin/env python3
"""MCP stdio test: real JSON-RPC against server.py + real gateway + worker.

Flow:
  1. Start the scan gateway (temp state) and the worker in loop mode.
  2. Start server.py over stdio with ZERONT_GATEWAY_URL pointing at the
     gateway and ZERONT_FEED_FILE at a local feed snapshot.
  3. initialize + tools/list: expect 10 tools including the scan pair
     and the ownership-verification pair.
  4. zeront_request_scan (deep, dannyphan.me) -> job id; poll
     zeront_scan_result until done; show the compact result.
  5. zeront_check_site with a fingerprint that hits a kev_recent entry:
     expect a match labelled certainty 'recent-list-match', source
     'kev_recent'. And with an nginx banner: the featured version match
     must still work.
  6. Quota honesty: stop the worker, fire deep requests until the
     gateway's 10/week quota is hit; the tool must return the gateway's
     quota_exceeded error, not a job id.

Run: python3 test_mcp.py   (a few minutes; the deep scan is real)
"""
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
GW_DIR = os.path.join(HERE, "..", "gateway")
FEED = os.path.expanduser("~/workspace/secuscan-site/radar/feed.json")
PORT = 18793
PY = sys.executable


class Mcp:
    def __init__(self, env):
        self.p = subprocess.Popen(
            [PY, os.path.join(HERE, "server.py")],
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


def main():
    tmp = tempfile.mkdtemp(prefix="zg-mcp-")
    state = os.path.join(tmp, "gw.sqlite3")
    gw_env = {**os.environ, "ZG_STATE": state, "ZG_HOST": "127.0.0.1",
              "ZG_PORT": str(PORT)}
    gw = subprocess.Popen([PY, os.path.join(GW_DIR, "gateway.py")],
                          env=gw_env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)
    worker = subprocess.Popen([PY, os.path.join(GW_DIR, "worker.py"),
                               "--loop", "--poll", "2"],
                              env=gw_env, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    out = {}
    try:
        time.sleep(1.5)
        mcp_env = {**os.environ,
                   "ZERONT_GATEWAY_URL": f"http://127.0.0.1:{PORT}",
                   "ZERONT_FEED_FILE": FEED}
        mcp = Mcp(mcp_env)
        try:
            init = mcp.rpc("initialize",
                           {"protocolVersion": "2024-11-05"})
            out["server_info"] = init["result"]["serverInfo"]
            mcp.notify("notifications/initialized")
            tools = mcp.rpc("tools/list")["result"]["tools"]
            out["tools"] = [t["name"] for t in tools]
            assert "zeront_request_scan" in out["tools"]
            assert "zeront_scan_result" in out["tools"]
            assert "zeront_verify_request" in out["tools"]
            assert "zeront_verify_check" in out["tools"]
            assert len(out["tools"]) == 10, out["tools"]

            job = mcp.call("zeront_request_scan",
                           {"type": "deep", "target": "dannyphan.me"})
            out["request_scan"] = job
            assert job.get("job_id"), job
            deadline = time.time() + 300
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
                "picked_cve": pick["cve"], "product": pick["product"],
                "matches": recent_hits,
                "kev_recent_checked": chk["kev_recent_checked"],
                "kev_recent_skipped_no_matcher":
                    chk["kev_recent_skipped_no_matcher"]}
            assert any(m["flaw"] == pick["cve"]
                       and m["certainty"] == "recent-list-match"
                       for m in recent_hits), recent_hits

            chk2 = mcp.call("zeront_check_site",
                            {"server_header": "nginx/1.24.0",
                             "page_signals": []})
            feat_hits = [m for m in chk2["matches"]
                         if m.get("source") == "featured"]
            out["check_site_featured"] = feat_hits
            assert feat_hits and feat_hits[0]["certainty"] == "version-match"

            # Quota honesty: worker stopped so jobs stay queued; the one
            # deep job above already used 1 of 10 from this source IP.
            worker.terminate()
            accepted = 0
            rejection = None
            for _ in range(12):
                r = mcp.call("zeront_request_scan",
                             {"type": "deep", "target": "dannyphan.me"})
                if r.get("job_id"):
                    accepted += 1
                else:
                    rejection = r
                    break
            out["quota_flood"] = {"accepted_after_first": accepted,
                                  "rejection": rejection}
            assert accepted == 9, out["quota_flood"]
            assert rejection and rejection.get("error") == "quota_exceeded", rejection
            assert rejection.get("gateway_status") == 429
        finally:
            mcp.close()
    finally:
        worker.terminate()
        gw.terminate()
    out["verdict"] = "MCP TEST OK"
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
