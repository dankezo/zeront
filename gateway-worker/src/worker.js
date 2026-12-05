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
 *   GET  /health                    -> {"ok": true}
 *
 * State: Workers KV (binding SCAN_KV).
 *   q:<ip>:<type>     JSON array of unix-second timestamps (rolling)
 *   job:<id>          job record incl. callback token + sandbox id
 *   verify:<domain>   pending verification {token, created_at}
 *   verified:<domain> verified marker (TTL 90 days), domain-level
 *   cool:<domain>     last accepted scan stamp (cooldown 10 min)
 *   optout:<domain>   opt-out blocklist entry (set by ops in KV)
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
    return jsonResp(404, { error: 'not_found' });
  },
};
