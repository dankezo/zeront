/* Zeront scan gateway - Cloudflare Worker edition.
 *
 * Same API contract as the local gateway (gateway/gateway.py), rebuilt
 * for the architecture Danny approved 05/12/2026: NO always-on server,
 * NO Azure/vm-ai-harness, NO SuperAPI. The Worker is the front door;
 * the muscle is one E2B sandbox per job, created through the DIRECT
 * E2B API (https://api.e2b.app) with E2B_API_KEY held as a Worker
 * secret. The sandbox runs the exact SecuScan engines (embedded in
 * engines.js, byte-identical to the canonical files) via runner.py
 * and POSTs the compact result back to /scan-result-callback/<id>
 * with a per-job token. Sandbox TTL is a hard 300 s; the Worker also
 * deletes the sandbox when the callback lands.
 *
 * Endpoints:
 *   POST /scan-request  {"type": "deep"|"tier-r"|"passive", "target": domain}
 *       -> 202 {id, status, type, target, quota{limit, used, remaining}}
 *       -> 400 invalid, 403 verification_required / opted_out,
 *          429 quota_exceeded / domain_cooldown
 *   GET  /scan-result/<id>          -> job record or 404
 *   POST /scan-result-callback/<id> -> runner only, X-Callback-Token
 *   POST /verify-request {"target"} -> ownership-verification token +
 *          instructions (DNS TXT or well-known file), 90-day validity
 *   POST /verify-check   {"target"} -> checks DNS (DoH) and/or the
 *          well-known file; marks the domain verified on success
 *   GET  /report/<domain>       -> shareable HTML report of the latest
 *          finished scan (score + A-F grade); ?format=json or the
 *          /report/<domain>.json form returns the snapshot JSON
 *   GET  /health                    -> {"ok": true}
 *
 * Scheduled (Cron Trigger, weekly - see wrangler.toml [triggers]):
 *   re-runs a PASSIVE scan for every verified domain (cap 50/run),
 *   through the same launch path as HTTP scans. Each completion
 *   refreshes the report snapshot and records the diff against the
 *   previous snapshot as last_change. No quota is consumed and no
 *   contact is collected at verification time, so v1 surfaces changes
 *   only on the report page - there are no email alerts.
 *
 * State: Workers KV (binding SCAN_KV).
 *   q:<ip>:<type>     JSON array of unix-second timestamps (rolling)
 *   job:<id>          job record incl. callback token + sandbox id
 *   verify:<domain>   pending verification {token, created_at}
 *   verified:<domain> verified marker (TTL 90 days), domain-level
 *   cool:<domain>     last accepted scan stamp (cooldown 10 min)
 *   optout:<domain>   opt-out blocklist entry (set by ops in KV)
 *   report:<domain>   latest finished-scan snapshot (overwritten)
 *
 * Quota: per source IP (CF-Connecting-IP): 10 deep + 10 tier-r per
 * rolling 7 days (Danny 05/12/2026), 20 passive per rolling day.
 * Deep and tier-r REQUIRE ownership verification of the target
 * domain (scanner-compliance upgrade 05/12/2026); passive does not.
 * KV is eventually consistent, so the counter is best-effort under
 * parallel bursts from one IP - the same honesty class as the local
 * gateway behind a proxy.
 *
 * Validation: Workers cannot resolve DNS like the local gateway, so
 * this layer validates syntactically (public domain shapes only;
 * literal IPs, localhost and private/reserved suffixes rejected).
 * The sandbox runner re-validates with REAL resolution before any
 * scan and fails the job honestly if the name resolves private.
 *
 * Env (wrangler vars): PUBLIC_BASE_URL (this Worker's public origin,
 * used to build the callback URL), E2B_TEMPLATE_ID (default "base"),
 * E2B_API_BASE (default https://api.e2b.app; test override only),
 * E2B_ENVD_BASE (test override only: use as the envd base URL instead
 * of https://49983-<sandboxID>.<domain>),
 * VERIFY_DOH_URL (default https://cloudflare-dns.com/dns-query; test
 * override only), VERIFY_FILE_BASE (test override only: fetch the
 * well-known verification file from this base instead of
 * https://<domain>, sending X-Verify-Target).
 * Secret: E2B_API_KEY (wrangler secret put; never in code).
 */
import { ENGINE_FILES } from './engines.js';

const WINDOW = 7 * 24 * 3600;
const QUOTA = {
  deep: { limit: 10, window: WINDOW },
  'tier-r': { limit: 10, window: WINDOW },
  passive: { limit: 20, window: 24 * 3600 },
};
const QUOTA_NOTES = {
  deep: 'Mỗi mạng được 10 lượt quét sâu và 10 lượt quét R mỗi 7 ngày.',
  'tier-r': 'Mỗi mạng được 10 lượt quét sâu và 10 lượt quét R mỗi 7 ngày.',
  passive: 'Mỗi mạng được 20 lượt quét thụ động mỗi ngày.',
};
const SANDBOX_TTL = 300; // seconds, hard cap per job (Danny's guardrail)
const JOB_TTL = 30 * 24 * 3600;
const COOLDOWN = 600; // per-domain: max 1 accepted scan per 10 minutes
const VERIFIED_TTL = 90 * 24 * 3600; // verified domains stay valid 90 days
const PENDING_TTL = 7 * 24 * 3600;
const SANDBOX_DIR = '/home/user/zg';

const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const BAD_TLDS = new Set(['localhost', 'local', 'internal', 'lan', 'home',
  'corp', 'invalid', 'test', 'example', 'onion', 'alt', 'intranet']);

// ------------------------------------------------------------ validation
function cleanDomain(raw) {
  if (!raw || typeof raw !== 'string') return null;
  let s = raw.trim().toLowerCase();
  if (s.includes('://')) s = s.split('://', 2)[1];
  s = s.split('/')[0].split('?')[0].split('#')[0];
  s = s.split(':')[0].replace(/\.+$/, '');
  if (!s || s.length > 253 || !s.includes('.')) return null;
  // literal IPs are not accepted; domains only (v4 and v6 shapes)
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s) || s.includes(':') ||
      /^[0-9a-f]*:[0-9a-f:]*$/.test(s)) return null;
  const labels = s.split('.');
  if (labels.length < 2) return null;
  for (const lab of labels) if (!LABEL_RE.test(lab)) return null;
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || !/^[a-z]+$/.test(tld) || BAD_TLDS.has(tld)) return null;
  if (s === 'localhost' || s.endsWith('.localhost')) return null;
  return s;
}

// ------------------------------------------------------------------ util
function jsonResp(status, obj) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

function hex(bytes) {
  const b = new Uint8Array(bytes);
  let out = '';
  for (const x of b) out += x.toString(16).padStart(2, '0');
  return out;
}

function b64decode(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function clientIp(request) {
  const cf = request.headers.get('CF-Connecting-IP');
  if (cf) return cf.trim();
  const xff = request.headers.get('X-Forwarded-For');
  if (xff) return xff.split(',', 1)[0].trim();
  return 'unknown';
}

// ------------------------------------------------------------- KV + jobs
async function quotaConsume(kv, ip, type, now) {
  const key = `q:${ip}:${type}`;
  const { limit, window } = QUOTA[type];
  let stamps = [];
  try { stamps = JSON.parse((await kv.get(key)) || '[]'); } catch (e) { stamps = []; }
  stamps = stamps.filter((t) => t > now - window);
  if (stamps.length >= limit) {
    const retry = Math.floor(stamps[0] + window - now) + 1;
    return { ok: false, used: stamps.length, limit, retry };
  }
  stamps.push(now);
  await kv.put(key, JSON.stringify(stamps), { expirationTtl: window + 3600 });
  return { ok: true, used: stamps.length, limit };
}

// ------------------------------------------- ownership verification gate
async function kvJson(kv, key) {
  try { return JSON.parse((await kv.get(key)) || 'null'); }
  catch (e) { return null; }
}

async function isVerified(kv, domain) {
  return (await kv.get(`verified:${domain}`)) !== null;
}

async function isOptedOut(kv, domain) {
  return (await kv.get(`optout:${domain}`)) !== null;
}

function verifyPayload(domain, token) {
  return {
    token,
    dns: {
      name: `_secuscan.${domain}`,
      type: 'TXT',
      value: `secuscan-verify=${token}`,
    },
    file: {
      url: `https://${domain}/.well-known/secuscan-verify.txt`,
      content: token,
    },
  };
}

async function getOrCreatePending(kv, domain, now) {
  const existing = await kvJson(kv, `verify:${domain}`);
  if (existing && existing.token) return existing.token;
  const token = hex(crypto.getRandomValues(new Uint8Array(16)));
  await kv.put(`verify:${domain}`,
    JSON.stringify({ token, created_at: now }),
    { expirationTtl: PENDING_TTL });
  return token;
}

async function checkDnsTxt(env, domain, token) {
  const base = env.VERIFY_DOH_URL || 'https://cloudflare-dns.com/dns-query';
  const url = `${base}?name=${encodeURIComponent('_secuscan.' + domain)}&type=TXT`;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10000);
    let j;
    try {
      const r = await fetch(url, {
        headers: { Accept: 'application/dns-json' }, signal: ctrl.signal,
      });
      if (!r.ok) return false;
      j = await r.json();
    } finally { clearTimeout(timer); }
    for (const a of (j && j.Answer) || []) {
      if (a.type !== 16) continue; // TXT
      // dns-json quotes each string chunk: "\"a\" \"b\"". Compare with
      // quotes and whitespace stripped so chunked records still match.
      const flat = String(a.data || '').replace(/["\s]/g, '');
      if (flat.includes(`secuscan-verify=${token}`) || flat === token) {
        return true;
      }
    }
  } catch (e) { /* resolver trouble is not a verification */ }
  return false;
}

async function checkVerifyFile(env, domain, token) {
  const base = (env.VERIFY_FILE_BASE || '').replace(/\/+$/, '');
  const url = base
    ? `${base}/.well-known/secuscan-verify.txt`
    : `https://${domain}/.well-known/secuscan-verify.txt`;
  const headers = base ? { 'X-Verify-Target': domain } : {};
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10000);
    let text;
    try {
      const r = await fetch(url, { headers, redirect: 'follow', signal: ctrl.signal });
      if (!r.ok) return false;
      text = await r.text();
    } finally { clearTimeout(timer); }
    text = text.slice(0, 4096);
    return text.trim() === token || text.includes(token);
  } catch (e) { return false; }
}

async function cooldownLeft(kv, domain, now) {
  const raw = await kv.get(`cool:${domain}`);
  if (!raw) return 0;
  const left = COOLDOWN - (now - parseFloat(raw));
  return left > 0 ? Math.ceil(left) : 0;
}

async function cooldownSet(kv, domain, now) {
  await kv.put(`cool:${domain}`, String(now),
    { expirationTtl: COOLDOWN + 60 });
}

async function saveJob(kv, job) {
  await kv.put(`job:${job.id}`, JSON.stringify(job), { expirationTtl: JOB_TTL });
}

async function loadJob(kv, id) {
  try { return JSON.parse((await kv.get(`job:${id}`)) || 'null'); }
  catch (e) { return null; }
}

// ------------------------------------------------- report snapshots
/* Score and grade for a finished scan, mirroring the SecuScan health
 * logic the dashboard uses: start at 100 and deduct per real finding -
 * severe (the runner's "critical" and "high" buckets) -10, medium -4,
 * low -2, floored at 0. Advisory findings never deduct: the runner
 * routes them to severity "info" with advisory:true and never counts
 * them in `counts`, so scoreOf only ever sees real findings.
 * Grade bands: 95+ A+, 90+ A, 80+ B, 70+ C, 55+ D, below 55 F. */
function scoreOf(counts) {
  const c = counts || {};
  const s = 100
    - 10 * ((c.critical || 0) + (c.high || 0))
    - 4 * (c.medium || 0)
    - 2 * (c.low || 0);
  return Math.max(0, s);
}

function gradeOf(score) {
  if (score >= 95) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

/* Titles of the real (counted, non-advisory) findings in a snapshot.
 * The snapshot carries the scan's top findings (up to 8, the same list
 * /scan-result returns), so diffs are computed over that list. */
function realTitles(snap) {
  const out = new Set();
  for (const f of (snap && snap.findings) || []) {
    if (f && SEV_RANK[f.severity] !== undefined && !f.advisory && f.title) {
      out.add(String(f.title));
    }
  }
  return out;
}

function diffSnapshots(prev, next) {
  const countsDiff = {};
  for (const k of ['critical', 'high', 'medium', 'low']) {
    countsDiff[k] = (next.counts[k] || 0) - (prev.counts[k] || 0);
  }
  const before = realTitles(prev);
  const after = realTitles(next);
  return {
    at: next.scanned_at,
    previous_scanned_at: prev.scanned_at || null,
    previous_score: (typeof prev.score === 'number') ? prev.score : null,
    counts_diff: countsDiff,
    new_findings: [...after].filter((t) => !before.has(t)),
    resolved_findings: [...before].filter((t) => !after.has(t)),
  };
}

/* Store the latest finished scan of a domain as its public report
 * snapshot (key report:<domain>, overwritten on every completion).
 * When a previous snapshot exists, the change against it is recorded
 * as last_change - this is what the weekly rescan surfaces. */
async function saveSnapshot(kv, job) {
  const result = job.result || {};
  const counts = { critical: 0, high: 0, medium: 0, low: 0, ...(result.counts || {}) };
  const score = scoreOf(counts);
  const snap = {
    domain: job.target,
    type: job.type,
    job_id: job.id,
    scanned_at: job.finished_at || Date.now() / 1000,
    engine: result.engine || null,
    generated_at: result.generated_at || null,
    score,
    grade: gradeOf(score),
    counts,
    info_count: result.info_count || 0,
    findings: Array.isArray(result.top_findings) ? result.top_findings : [],
    result,
    last_change: null,
  };
  const prev = await kvJson(kv, `report:${job.target}`);
  if (prev && prev.domain === job.target) {
    try { snap.last_change = diffSnapshots(prev, snap); } catch (e) { snap.last_change = null; }
  }
  await kv.put(`report:${job.target}`, JSON.stringify(snap));
  return snap;
}

function reportUrl(env, domain) {
  const base = (env.PUBLIC_BASE_URL || '').replace(/\/+$/, '');
  return `${base}/report/${domain}`;
}

// -------------------------------------------------------------- E2B wire
function e2bApiBase(env) {
  return (env.E2B_API_BASE || 'https://api.e2b.app').replace(/\/+$/, '');
}

function envdBase(env, sandbox) {
  if (env.E2B_ENVD_BASE) return env.E2B_ENVD_BASE.replace(/\/+$/, '');
  const domain = sandbox.domain || 'e2b.app';
  return `https://49983-${sandbox.sandboxID}.${domain}`;
}

async function e2bCreateSandbox(env, jobId) {
  const r = await fetch(`${e2bApiBase(env)}/sandboxes`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': env.E2B_API_KEY },
    body: JSON.stringify({
      templateID: env.E2B_TEMPLATE_ID || 'base',
      timeout: SANDBOX_TTL,
      metadata: { zeront_job: jobId },
    }),
  });
  if (!r.ok) throw new Error(`e2b create failed: HTTP ${r.status} ${(await r.text()).slice(0, 200)}`);
  return r.json();
}

async function e2bKillSandbox(env, sandboxID) {
  try {
    await fetch(`${e2bApiBase(env)}/sandboxes/${sandboxID}`, {
      method: 'DELETE', headers: { 'X-API-Key': env.E2B_API_KEY },
    });
  } catch (e) { /* TTL is the backstop; never fail the request over cleanup */ }
}

async function envdUpload(env, sandbox, path, bytes) {
  const url = `${envdBase(env, sandbox)}/files?username=user&path=${encodeURIComponent(path)}`;
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'X-Access-Token': sandbox.envdAccessToken, 'Content-Type': 'application/octet-stream' },
    body: bytes,
  });
  if (!r.ok) throw new Error(`envd upload ${path} failed: HTTP ${r.status} ${(await r.text()).slice(0, 200)}`);
}

/* Connect protocol (application/connect+json) framing for envd's
 * process.Process/Start: each message is a 5-byte envelope header
 * (1 flag byte + uint32 big-endian length) followed by the JSON
 * payload; the request ends with an end-stream envelope (flag 0x02,
 * empty object payload). */
function frame(payload, flag = 0) {
  const body = new TextEncoder().encode(JSON.stringify(payload));
  const out = new Uint8Array(5 + body.length);
  out[0] = flag;
  new DataView(out.buffer).setUint32(1, body.length);
  out.set(body, 5);
  return out;
}

async function envdStartProcess(env, sandbox, cmd) {
  const url = `${envdBase(env, sandbox)}/process.Process/Start`;
  const start = {
    process: { cmd: '/bin/bash', args: ['-l', '-c', cmd], envs: {}, cwd: '/home/user' },
    stdin: false,
  };
  const p1 = frame(start, 0);
  const p2 = frame({}, 2);
  const body = new Uint8Array(p1.length + p2.length);
  body.set(p1, 0); body.set(p2, p1.length);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 60000);
  let sawEvent = false;
  try {
    const r = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/connect+json',
        'Connect-Protocol-Version': '1',
        'X-Access-Token': sandbox.envdAccessToken,
      },
      body, signal: ctrl.signal,
    });
    if (!r.ok || !r.body) throw new Error(`envd start failed: HTTP ${r.status}`);
    const reader = r.body.getReader();
    let buf = new Uint8Array(0);
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const merged = new Uint8Array(buf.length + value.length);
      merged.set(buf, 0); merged.set(value, buf.length);
      buf = merged;
      while (buf.length >= 5) {
        const flag = buf[0];
        const len = new DataView(buf.buffer, buf.byteOffset).getUint32(1);
        if (buf.length < 5 + len) break;
        const payload = buf.slice(5, 5 + len);
        buf = buf.slice(5 + len);
        if (flag & 2) { // end-stream envelope
          let endObj = {};
          try { endObj = JSON.parse(new TextDecoder().decode(payload)); } catch (e) {}
          if (endObj.error) throw new Error('envd start stream error: ' + JSON.stringify(endObj.error).slice(0, 200));
          return; // process finished while we listened (fast bootstrap)
        }
        let ev = {};
        try { ev = JSON.parse(new TextDecoder().decode(payload)); } catch (e) { continue; }
        // envd wraps each ProcessEvent: {"event": {"start"|"data"|"end": ...}}
        // (verified live against api.e2b.app / envd 0.12.1, see report).
        const inner = ev.event || ev;
        if (inner.start || inner.data) sawEvent = true;
        if (inner.end) {
          // proto3 JSON omits exitCode when it is 0
          if (inner.end.exitCode && inner.end.exitCode !== 0) {
            throw new Error(`sandbox bootstrap exited ${inner.end.exitCode}`);
          }
          return;
        }
      }
    }
  } catch (e) {
    if (e.name === 'AbortError' && sawEvent) return; // started; stream just long-lived
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------- launch
async function launch(job, env) {
  const kv = env.SCAN_KV;
  try {
    const sandbox = await e2bCreateSandbox(env, job.id);
    job.sandbox_id = sandbox.sandboxID;
    job.status = 'running';
    job.started_at = Date.now() / 1000;
    await saveJob(kv, job);

    const jobJson = JSON.stringify({
      type: job.type,
      target: job.target,
      callback_url: `${(env.PUBLIC_BASE_URL || '').replace(/\/+$/, '')}/scan-result-callback/${job.id}`,
      callback_token: job.cb,
    });
    for (const f of ENGINE_FILES) {
      await envdUpload(env, sandbox, `${SANDBOX_DIR}/${f.name}`, b64decode(f.b64));
    }
    await envdUpload(env, sandbox, `${SANDBOX_DIR}/job.json`,
      new TextEncoder().encode(jobJson));

    const cmd = `mkdir -p ${SANDBOX_DIR} && cd ${SANDBOX_DIR} && ` +
      `nohup python3 ${SANDBOX_DIR}/runner.py ${SANDBOX_DIR}/job.json ` +
      `> ${SANDBOX_DIR}/runner.log 2>&1 & echo launched`;
    await envdStartProcess(env, sandbox, cmd);
  } catch (e) {
    job.status = 'error';
    job.error = String(e && e.message || e).slice(0, 400);
    job.finished_at = Date.now() / 1000;
    try { await saveJob(kv, job); } catch (e2) {}
    if (job.sandbox_id) await e2bKillSandbox(env, job.sandbox_id);
  }
}

// ------------------------------------------------------- report page
function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function htmlResp(status, html) {
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

function fmtTime(ts) {
  if (!ts) return '';
  try {
    return new Intl.DateTimeFormat('vi-VN', {
      timeZone: 'Asia/Bangkok', dateStyle: 'medium', timeStyle: 'short',
    }).format(new Date(ts * 1000));
  } catch (e) { return new Date(ts * 1000).toISOString(); }
}

const TYPE_LABELS = {
  passive: 'Quét thụ động (passive)',
  deep: 'Quét sâu (deep)',
  'tier-r': 'Quét R (tier-r)',
};
const SEV_META = {
  critical: { vi: 'Nghiêm trọng', color: '#ff7a7a' },
  high: { vi: 'Cao', color: '#ffa94d' },
  medium: { vi: 'Trung bình', color: '#ffd43b' },
  low: { vi: 'Thấp', color: '#8ce99a' },
  info: { vi: 'Thông tin', color: '#7d9b88' },
};
const GRADE_COLORS = { 'A+': '#51cf66', A: '#8ce99a', B: '#ffd43b', C: '#ffa94d', D: '#ff8787', F: '#ff6b6b' };

const PAGE_CSS = `
  * { box-sizing: border-box; }
  body { margin: 0; background: #07120d; color: #e8f5ec;
    font-family: "Be Vietnam Pro", "Segoe UI", Arial, sans-serif; }
  .wrap { max-width: 860px; margin: 0 auto; padding: 28px 18px 48px; }
  .brand { color: #7d9b88; font-size: 13px; letter-spacing: 2px;
    text-transform: uppercase; margin-bottom: 14px; }
  .brand b { color: #e8f5ec; }
  .panel { background: #0d1d15; border: 1px solid #1f3a2b;
    border-radius: 12px; padding: 22px; margin-bottom: 16px; }
  .hero { display: flex; gap: 20px; justify-content: space-between;
    align-items: center; flex-wrap: wrap; }
  .domain { font-size: 30px; font-weight: 700; word-break: break-all; }
  .meta { color: #7d9b88; font-size: 14px; margin-top: 8px; line-height: 1.6; }
  .chips { margin-top: 12px; display: flex; gap: 8px; flex-wrap: wrap; }
  .chip { border: 1px solid #1f3a2b; border-radius: 999px;
    padding: 4px 12px; font-size: 13px; color: #e8f5ec; }
  .chip b { margin-left: 4px; }
  .gradebox { text-align: center; min-width: 130px; }
  .grade { font-size: 64px; font-weight: 800; line-height: 1; }
  .score { color: #7d9b88; font-size: 14px; margin-top: 6px; }
  h2 { font-size: 18px; margin: 0 0 14px; }
  .finding { border-top: 1px solid #1f3a2b; padding: 12px 0; }
  .finding:first-of-type { border-top: none; }
  .sev { display: inline-block; font-size: 12px; font-weight: 700;
    border-radius: 6px; padding: 2px 8px; margin-right: 8px;
    background: #07120d; border: 1px solid #1f3a2b; }
  .ftitle { font-weight: 600; }
  .fdetail { color: #7d9b88; font-size: 14px; margin-top: 5px; line-height: 1.55; }
  details.panel summary { cursor: pointer; font-size: 18px; font-weight: 700; }
  details.panel .finding:first-of-type { margin-top: 8px; }
  .change li, .plain { line-height: 1.6; }
  .dim { color: #7d9b88; }
  a { color: #8ce99a; }
  .btn { display: inline-block; margin-top: 14px; background: #1f3a2b;
    color: #e8f5ec; text-decoration: none; padding: 10px 18px;
    border-radius: 8px; font-weight: 600; }
  .foot { color: #7d9b88; font-size: 13px; line-height: 1.6; margin-top: 20px; }
  ul { margin: 8px 0 0; padding-left: 20px; }
`;

function pageShell(title, bodyHtml) {
  return '<!DOCTYPE html>\n<html lang="vi">\n<head>\n<meta charset="utf-8">\n' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n' +
    '<meta name="robots" content="noindex">\n' +
    `<title>${esc(title)}</title>\n<style>${PAGE_CSS}</style>\n</head>\n<body>\n` +
    `<div class="wrap">\n<div class="brand"><b>SecuScan</b> - Zeront</div>\n${bodyHtml}\n` +
    '<div class="foot">Báo cáo do SecuScan tạo tự động. ' +
    'Mỗi lần quét mới sẽ thay thế ảnh chụp này.<br>' +
    'Trang chủ: <a href="https://secuscan.dannyphan.me">secuscan.dannyphan.me</a></div>\n' +
    '</div>\n</body>\n</html>';
}

function findingHtml(f) {
  const meta = SEV_META[f.severity] || SEV_META.info;
  return '<div class="finding">' +
    `<span class="sev" style="color:${meta.color}">${esc(meta.vi)}</span>` +
    `<span class="ftitle">${esc(f.title || '')}</span>` +
    (f.detail ? `<div class="fdetail">${esc(f.detail)}</div>` : '') +
    '</div>';
}

function reportPage(snap) {
  const findings = Array.isArray(snap.findings) ? snap.findings : [];
  const real = findings.filter((f) => f && SEV_RANK[f.severity] !== undefined && !f.advisory);
  const advisories = findings.filter((f) => f && (f.advisory || SEV_RANK[f.severity] === undefined));
  const c = snap.counts || {};
  const chip = (sev) => {
    const meta = SEV_META[sev];
    return `<span class="chip" style="color:${meta.color}">${esc(meta.vi)}<b>${c[sev] || 0}</b></span>`;
  };
  let html = '<div class="panel hero"><div>' +
    `<div class="domain">${esc(snap.domain)}</div>` +
    `<div class="meta">Loại quét: ${esc(TYPE_LABELS[snap.type] || snap.type)}<br>` +
    `Thời gian quét: ${esc(fmtTime(snap.scanned_at))} (giờ Việt Nam)</div>` +
    `<div class="chips">${chip('critical')}${chip('high')}${chip('medium')}${chip('low')}</div>` +
    '</div>' +
    `<div class="gradebox"><div class="grade" style="color:${GRADE_COLORS[snap.grade] || '#e8f5ec'}">${esc(snap.grade)}</div>` +
    `<div class="score">${esc(snap.score)}/100 điểm</div></div></div>`;

  const lc = snap.last_change;
  if (lc) {
    const d = lc.counts_diff || {};
    const parts = ['critical', 'high', 'medium', 'low']
      .filter((k) => (d[k] || 0) !== 0)
      .map((k) => `${SEV_META[k].vi}: ${d[k] > 0 ? '+' : ''}${d[k]}`);
    let inner = '';
    if (parts.length) inner += `<div class="plain">Thay đổi số lượng: ${esc(parts.join(' - '))}</div>`;
    if (typeof lc.previous_score === 'number') {
      inner += `<div class="plain">Điểm lần trước: ${esc(lc.previous_score)}/100 - điểm hiện tại: ${esc(snap.score)}/100</div>`;
    }
    if ((lc.new_findings || []).length) {
      inner += '<div class="plain" style="margin-top:8px">Phát hiện mới:</div><ul>' +
        lc.new_findings.map((t) => `<li>${esc(t)}</li>`).join('') + '</ul>';
    }
    if ((lc.resolved_findings || []).length) {
      inner += '<div class="plain" style="margin-top:8px">Đã hết so với lần trước:</div><ul>' +
        lc.resolved_findings.map((t) => `<li>${esc(t)}</li>`).join('') + '</ul>';
    }
    if (!inner) inner = '<div class="plain">Không có thay đổi so với lần quét trước.</div>';
    html += `<div class="panel change"><h2>Thay đổi so với lần quét trước</h2>${inner}</div>`;
  }

  html += '<div class="panel"><h2>Phát hiện</h2>';
  html += real.length
    ? real.map(findingHtml).join('')
    : '<div class="plain">Không phát hiện lỗi nào trong lần quét này.</div>';
  html += '</div>';

  if (advisories.length) {
    html += '<details class="panel"><summary>Đề xuất tăng cường (không tính là lỗi)</summary>' +
      advisories.map(findingHtml).join('') + '</details>';
  }

  html += '<div class="foot">Đây là kết quả của lần quét gần nhất cho tên miền này. ' +
    'Chủ sở hữu đã xác minh được quét lại tự động mỗi tuần bằng quét thụ động, ' +
    'và trang này sẽ cập nhật theo.<br>' +
    'Muốn quét website của bạn? <a href="https://secuscan.dannyphan.me/scanner">secuscan.dannyphan.me/scanner</a></div>';
  return pageShell(`Báo cáo quét bảo mật - ${snap.domain}`, html);
}

function noReportPage(domain) {
  const html = '<div class="panel">' +
    `<div class="domain" style="font-size:24px">${esc(domain)}</div>` +
    '<p class="plain">Chưa có kết quả quét cho tên miền này.</p>' +
    '<p class="dim" style="line-height:1.6">Tên miền này chưa được quét lần nào, ' +
    'nên chưa có báo cáo để hiển thị. Bạn có thể yêu cầu quét miễn phí tại trang ' +
    'scanner của SecuScan: quét thụ động không cần xác minh, quét sâu và quét R ' +
    'cần xác minh quyền sở hữu tên miền.</p>' +
    '<a class="btn" href="https://secuscan.dannyphan.me/scanner">Yêu cầu quét miễn phí</a>' +
    '</div>';
  return pageShell(`Chưa có kết quả quét - ${domain}`, html);
}

async function handleReport(rawPart, url, env) {
  let part = String(rawPart || '').replace(/\//g, '');
  let wantJson = url.searchParams.get('format') === 'json';
  if (part.endsWith('.json')) {
    wantJson = true;
    part = part.slice(0, part.length - '.json'.length);
  }
  const domain = cleanDomain(part);
  if (!domain) {
    return wantJson
      ? jsonResp(404, { error: 'not_found' })
      : htmlResp(404, noReportPage(part || ''));
  }
  const snap = await kvJson(env.SCAN_KV, `report:${domain}`);
  if (!snap) {
    if (wantJson) {
      return jsonResp(404, {
        error: 'no_report', domain,
        note: 'Tên miền này chưa có kết quả quét.',
        scanner_url: 'https://secuscan.dannyphan.me/scanner',
      });
    }
    return htmlResp(200, noReportPage(domain));
  }
  if (wantJson) return jsonResp(200, snap);
  return htmlResp(200, reportPage(snap));
}

// ------------------------------------------- weekly rescan (cron)
/* Weekly Cron Trigger handler: re-scan every verified domain with a
 * PASSIVE scan (cheap, public-surface only). Expired verified markers
 * are gone from KV by TTL, so a plain prefix list is exactly the set
 * of still-verified domains. Jobs go through the same launch() path
 * as HTTP scans but consume no per-IP quota and stamp no per-domain
 * cooldown. Completion lands in handleCallback, which refreshes the
 * report snapshot and records last_change. Capped at 50 domains per
 * run to stay inside subrequest and CPU limits. */
const RESCAN_CAP = 50;

async function runWeeklyRescan(env) {
  const kv = env.SCAN_KV;
  const domains = [];
  let cursor;
  do {
    const page = await kv.list({ prefix: 'verified:', cursor, limit: 100 });
    for (const k of page.keys) {
      const d = k.name.slice('verified:'.length);
      if (d) domains.push(d);
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor && domains.length < RESCAN_CAP);
  let started = 0;
  for (const domain of domains.slice(0, RESCAN_CAP)) {
    if (await isOptedOut(kv, domain)) continue;
    const job = {
      id: hex(crypto.getRandomValues(new Uint8Array(8))),
      type: 'passive', target: domain, status: 'queued',
      created_at: Date.now() / 1000, started_at: null, finished_at: null,
      result: null, error: null,
      cb: hex(crypto.getRandomValues(new Uint8Array(16))),
      sandbox_id: null, origin: 'weekly-rescan',
    };
    await saveJob(kv, job);
    await launch(job, env);
    started++;
  }
  return started;
}

// ---------------------------------------------------------------- routes
async function handleScanRequest(request, env, ctx) {
  let body;
  try { body = await request.json(); } catch (e) {
    return jsonResp(400, { error: 'bad_json' });
  }
  const type = body && body.type;
  if (!QUOTA[type]) {
    return jsonResp(400, { error: "bad_type: use 'deep', 'tier-r' or 'passive'" });
  }
  const target = cleanDomain(body && body.target);
  if (!target) {
    return jsonResp(400, { error: 'invalid_target: send a public domain name, e.g. example.com' });
  }
  const kv = env.SCAN_KV;
  const now = Date.now() / 1000;

  // Opt-out blocklist first: a blocked domain is never scanned again.
  if (await isOptedOut(kv, target)) {
    return jsonResp(403, {
      error: 'opted_out', target,
      note: 'Tên miền này đã từ chối quét (opt-out) - SecuScan không quét lại.',
    });
  }
  // Per-domain cooldown: max 1 accepted scan per 10 minutes, any type,
  // any source. Checked before quota so a cooldown hit burns no quota.
  const cool = await cooldownLeft(kv, target, now);
  if (cool > 0) {
    return jsonResp(429, {
      error: 'domain_cooldown', target, retry_after_seconds: cool,
      note: 'Tên miền này vừa được quét - mỗi tên miền tối đa 1 lượt quét mỗi 10 phút.',
    });
  }
  // Ownership gate: deep and tier-r need a verified domain. Passive
  // scans are public-surface only and need no verification.
  if (type !== 'passive' && !(await isVerified(kv, target))) {
    const token = await getOrCreatePending(kv, target, now);
    return jsonResp(403, {
      error: 'verification_required', target,
      verify: verifyPayload(target, token),
      note: 'Quét sâu và quét R cần xác minh quyền sở hữu tên miền. ' +
            'Thêm bản ghi DNS TXT hoặc đặt file theo hướng dẫn, rồi gọi /verify-check.',
    });
  }
  const q = await quotaConsume(kv, clientIp(request), type, now);
  if (!q.ok) {
    return jsonResp(429, {
      error: 'quota_exceeded', type, limit: q.limit, used: q.used,
      retry_after_seconds: q.retry,
      note: QUOTA_NOTES[type],
    });
  }
  const id = hex(crypto.getRandomValues(new Uint8Array(8)));
  const job = {
    id, type, target, status: 'queued',
    created_at: now, started_at: null, finished_at: null,
    result: null, error: null,
    cb: hex(crypto.getRandomValues(new Uint8Array(16))),
    sandbox_id: null,
  };
  await saveJob(kv, job);
  await cooldownSet(kv, target, now);
  ctx.waitUntil(launch(job, env));
  return jsonResp(202, {
    id, status: 'queued', type, target,
    quota: { limit: q.limit, used: q.used, remaining: Math.max(0, q.limit - q.used) },
    report_url: reportUrl(env, target),
  });
}

async function handleVerifyRequest(request, env) {
  let body;
  try { body = await request.json(); } catch (e) {
    return jsonResp(400, { error: 'bad_json' });
  }
  const target = cleanDomain(body && body.target);
  if (!target) {
    return jsonResp(400, { error: 'invalid_target: send a public domain name, e.g. example.com' });
  }
  const kv = env.SCAN_KV;
  if (await isOptedOut(kv, target)) {
    return jsonResp(403, { error: 'opted_out', target });
  }
  if (await isVerified(kv, target)) {
    return jsonResp(200, { target, verified: true });
  }
  const token = await getOrCreatePending(kv, target, Date.now() / 1000);
  return jsonResp(200, {
    target, verified: false, status: 'pending',
    verify: verifyPayload(target, token),
    check: 'POST /verify-check {"target": "' + target + '"} sau khi đã thêm bản ghi hoặc file.',
  });
}

async function handleVerifyCheck(request, env) {
  let body;
  try { body = await request.json(); } catch (e) {
    return jsonResp(400, { error: 'bad_json' });
  }
  const target = cleanDomain(body && body.target);
  if (!target) {
    return jsonResp(400, { error: 'invalid_target: send a public domain name, e.g. example.com' });
  }
  const kv = env.SCAN_KV;
  if (await isVerified(kv, target)) {
    return jsonResp(200, { target, verified: true });
  }
  const pending = await kvJson(kv, `verify:${target}`);
  if (!pending || !pending.token) {
    return jsonResp(404, { error: 'no_verification_pending', target });
  }
  let method = null;
  if (await checkDnsTxt(env, target, pending.token)) method = 'dns';
  else if (await checkVerifyFile(env, target, pending.token)) method = 'file';
  if (!method) {
    return jsonResp(200, {
      target, verified: false, method: null,
      note: 'Chưa thấy bản ghi DNS TXT hoặc file xác minh. DNS có thể cần vài phút để cập nhật - thử lại sau.',
    });
  }
  await kv.put(`verified:${target}`,
    JSON.stringify({ verified_at: Date.now() / 1000, method }),
    { expirationTtl: VERIFIED_TTL });
  await kv.delete(`verify:${target}`);
  return jsonResp(200, { target, verified: true, method });
}

async function handleScanResult(id, env) {
  if (!/^[a-f0-9]{16}$/.test(id || '')) return jsonResp(404, { error: 'not_found' });
  const job = await loadJob(env.SCAN_KV, id);
  if (!job) return jsonResp(404, { error: 'not_found' });
  return jsonResp(200, {
    id: job.id, type: job.type, target: job.target, status: job.status,
    created_at: job.created_at, finished_at: job.finished_at,
    result: job.result, error: job.error,
  });
}

async function handleCallback(id, request, env, ctx) {
  if (!/^[a-f0-9]{16}$/.test(id || '')) return jsonResp(404, { error: 'not_found' });
  const job = await loadJob(env.SCAN_KV, id);
  if (!job) return jsonResp(404, { error: 'not_found' });
  if ((request.headers.get('X-Callback-Token') || '') !== job.cb) {
    return jsonResp(403, { error: 'forbidden' });
  }
  let body;
  try { body = await request.json(); } catch (e) {
    return jsonResp(400, { error: 'bad_json' });
  }
  if (body.status === 'done') {
    job.status = 'done';
    job.result = body.result || null;
    job.error = null;
  } else {
    job.status = 'error';
    job.error = String(body.error || 'engine error').slice(0, 400);
  }
  job.finished_at = Date.now() / 1000;
  await saveJob(env.SCAN_KV, job);
  if (job.status === 'done' && job.result) {
    // Refresh the shareable report snapshot. Best-effort: the job
    // record stays the source of truth if the snapshot write fails.
    try { await saveSnapshot(env.SCAN_KV, job); } catch (e) { /* ignore */ }
  }
  if (job.sandbox_id) ctx.waitUntil(e2bKillSandbox(env, job.sandbox_id));
  return jsonResp(200, { ok: true });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, X-Callback-Token',
          'Content-Length': '0',
        },
      });
    }
    if (request.method === 'GET' && path === '/health') return jsonResp(200, { ok: true });
    if (request.method === 'POST' && path === '/scan-request') {
      return handleScanRequest(request, env, ctx);
    }
    if (request.method === 'POST' && path === '/verify-request') {
      return handleVerifyRequest(request, env);
    }
    if (request.method === 'POST' && path === '/verify-check') {
      return handleVerifyCheck(request, env);
    }
    if (request.method === 'GET' && path.startsWith('/scan-result/')) {
      return handleScanResult(path.slice('/scan-result/'.length).replace(/\//g, ''), env);
    }
    if (request.method === 'POST' && path.startsWith('/scan-result-callback/')) {
      return handleCallback(path.slice('/scan-result-callback/'.length).replace(/\//g, ''), request, env, ctx);
    }
    if (request.method === 'GET' && path.startsWith('/report/')) {
      return handleReport(path.slice('/report/'.length), url, env);
    }
    return jsonResp(404, { error: 'not_found' });
  },

  /* Cron Trigger (weekly, wrangler.toml [triggers]): passive rescan
   * of verified domains; see runWeeklyRescan. */
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runWeeklyRescan(env));
  },
};

export { scoreOf, gradeOf, diffSnapshots, runWeeklyRescan };
