/* Unit/integration tests for src/worker.js under Miniflare (real
 * Workers runtime + real KV), with the E2B wire replaced by the fake
 * in fake_e2b.mjs (canned mode) and the ownership-verification
 * channels replaced by fake_verify.mjs (mocked DoH + well-known file).
 *
 * Covers: API contract shapes identical to the local gateway, target
 * validation, quota 10+10 per IP per rolling 7 days (11th rejected,
 * per-type and per-IP independence, window pruning), passive quota
 * 20/IP/day, the launch wire (create with TTL 300, engine uploads
 * byte-identical by sha256, framed process Start), the callback flow
 * (token gate, result visible, sandbox deleted), and the compliance
 * upgrade (05/12/2026): ownership-verification gate for deep/tier-r
 * (403 verification_required, DNS-TXT and file methods via
 * /verify-request + /verify-check, 90-day verified marker), passive
 * scans without verification, the opt-out blocklist, and the
 * per-domain 10-minute cooldown.
 *
 * Run: node test/test_worker.mjs
 */
import { Miniflare } from 'miniflare';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ENGINE_MANIFEST } from '../src/engines.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');
let failures = 0;
function ok(cond, label, extra) {
  if (cond) { console.log('ok -', label); }
  else { failures++; console.log('FAIL -', label, extra ? JSON.stringify(extra).slice(0, 300) : ''); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function startProc(script, key, extraArgs) {
  const child = spawn('node', [join(HERE, script), '--port', '0', ...(extraArgs || [])],
    { stdio: ['ignore', 'pipe', 'inherit'] });
  const url = await new Promise((resolve, reject) => {
    let buf = '';
    child.stdout.on('data', (d) => {
      buf += d;
      const m = buf.match(new RegExp(`\\{"${key}":\\s*"([^"]+)"\\}`));
      if (m) resolve(m[1]);
    });
    child.on('exit', () => reject(new Error(script + ' exited early')));
    setTimeout(() => reject(new Error(script + ' start timeout')), 15000);
  });
  return { child, url };
}

async function fakeState(url) {
  const r = await fetch(url + '/__state');
  return r.json();
}

async function waitFor(fn, timeoutMs, label) {
  const t0 = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t0 > timeoutMs) throw new Error('waitFor timeout: ' + label);
    await sleep(150);
  }
}

const fake = await startProc('fake_e2b.mjs', 'fakeUrl', ['--mode', 'canned']);
const verify = await startProc('fake_verify.mjs', 'verifyUrl');
const mf = new Miniflare({
  modules: [
    { type: 'ESModule', path: join(ROOT, 'src/worker.js') },
    { type: 'ESModule', path: join(ROOT, 'src/engines.js') },
  ],
  kvNamespaces: ['SCAN_KV'],
  bindings: {
    E2B_API_KEY: 'test-key-not-real',
    E2B_API_BASE: fake.url,
    E2B_ENVD_BASE: fake.url,
    E2B_TEMPLATE_ID: 'base',
    PUBLIC_BASE_URL: 'http://worker.test',
    VERIFY_DOH_URL: verify.url + '/dns-query',
    VERIFY_FILE_BASE: verify.url,
  },
});
await mf.ready;
const W = 'http://worker.test';
const post = (path, body, ip) => mf.dispatchFetch(W + path, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', ...(ip ? { 'CF-Connecting-IP': ip } : {}) },
  body: typeof body === 'string' ? body : JSON.stringify(body),
});
const get = (path, ip) => mf.dispatchFetch(W + path, {
  headers: ip ? { 'CF-Connecting-IP': ip } : {},
});
const prime = (domain, token, via) => fetch(verify.url + '/__prime', {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ domain, token, via: via || 'both' }),
});
const kv = await mf.getKVNamespace('SCAN_KV');
const seedVerified = (domain) => kv.put(`verified:${domain}`,
  JSON.stringify({ verified_at: Date.now() / 1000, method: 'dns' }),
  { expirationTtl: 90 * 24 * 3600 });

try {
  // ---- health + routing
  let r = await get('/health');
  ok(r.status === 200 && (await r.json()).ok === true, 'GET /health');
  r = await get('/nope');
  ok(r.status === 404, 'unknown route 404');

  // ---- bad inputs
  r = await post('/scan-request', 'this is not json', '1.1.1.1');
  ok(r.status === 400 && (await r.json()).error === 'bad_json', 'bad json -> 400 bad_json');
  r = await post('/scan-request', { type: 'deepish', target: 'example.com' }, '1.1.1.1');
  ok(r.status === 400, 'bad type -> 400');
  const badTargets = ['127.0.0.1', 'localhost', 'foo.local', 'example', 'a.b',
    'http://192.168.1.1/x', '-bad-.com', 'site.onion', 'foo.internal',
    'nodot', '10.0.0.5', '::1', 'a..com', 'foo.lan'];
  for (const t of badTargets) {
    r = await post('/scan-request', { type: 'deep', target: t }, '1.1.1.1');
    const b = await r.json();
    ok(r.status === 400 && String(b.error).startsWith('invalid_target'),
      `reject target ${t}`, { status: r.status, b });
  }

  // ---- compliance: the verification gate
  r = await post('/scan-request', { type: 'deep', target: 'gate1.test-domains.net' }, '2.2.2.2');
  let b = await r.json();
  ok(r.status === 403 && b.error === 'verification_required' &&
     b.verify && b.verify.dns.name === '_secuscan.gate1.test-domains.net' &&
     b.verify.dns.type === 'TXT' &&
     b.verify.dns.value === 'secuscan-verify=' + b.verify.token &&
     b.verify.file.url === 'https://gate1.test-domains.net/.well-known/secuscan-verify.txt' &&
     b.verify.file.content === b.verify.token,
     'unverified deep -> 403 verification_required + instructions', b);
  r = await post('/scan-request', { type: 'tier-r', target: 'gate2.test-domains.net' }, '2.2.2.2');
  b = await r.json();
  ok(r.status === 403 && b.error === 'verification_required',
     'unverified tier-r -> 403 verification_required', b);
  // the 403 burned no quota: verify gate1 out of band, first deep counts 1
  await seedVerified('gate1.test-domains.net');
  r = await post('/scan-request', { type: 'deep', target: 'gate1.test-domains.net' }, '2.2.2.2');
  b = await r.json();
  ok(r.status === 202 && b.quota.used === 1,
     'gate rejection burned no quota (first accepted deep has used=1)', b);

  // ---- compliance: passive needs no verification
  r = await post('/scan-request', { type: 'passive', target: 'gate3.test-domains.net' }, '2.2.2.3');
  b = await r.json();
  ok(r.status === 202 && b.type === 'passive' && b.quota.limit === 20 && b.quota.used === 1,
     'passive without verification -> 202, quota limit 20/day', b);

  // ---- verify flow: DNS TXT method (mocked DoH), dannyphan.me
  r = await post('/verify-request', { target: 'dannyphan.me' }, '3.3.3.3');
  b = await r.json();
  ok(r.status === 200 && b.verified === false && b.status === 'pending' &&
     b.verify && /^[a-f0-9]{32}$/.test(b.verify.token),
     'verify-request -> pending + token', b);
  const dpToken = b.verify.token;
  r = await post('/verify-check', { target: 'dannyphan.me' }, '3.3.3.3');
  b = await r.json();
  ok(r.status === 200 && b.verified === false,
     'verify-check before publishing -> verified false', b);
  await prime('dannyphan.me', dpToken, 'dns');
  r = await post('/verify-check', { target: 'dannyphan.me' }, '3.3.3.3');
  b = await r.json();
  ok(r.status === 200 && b.verified === true && b.method === 'dns',
     'verify-check with mocked DoH TXT -> verified via dns', b);
  r = await post('/verify-request', { target: 'dannyphan.me' }, '3.3.3.3');
  b = await r.json();
  ok(r.status === 200 && b.verified === true,
     'verify-request after success -> verified true', b);

  // ---- verify flow: file method
  r = await post('/verify-request', { target: 'file.test-domains.net' }, '3.3.3.4');
  const fileToken = (await r.json()).verify.token;
  await prime('file.test-domains.net', fileToken, 'file');
  r = await post('/verify-check', { target: 'file.test-domains.net' }, '3.3.3.4');
  b = await r.json();
  ok(r.status === 200 && b.verified === true && b.method === 'file',
     'verify-check via well-known file -> verified via file', b);
  r = await post('/scan-request', { type: 'deep', target: 'file.test-domains.net' }, '3.3.3.4');
  ok(r.status === 202, 'deep accepted after file verification');

  // ---- verify flow: wrong token fails, right token then passes
  r = await post('/verify-request', { target: 'fail.test-domains.net' }, '3.3.3.5');
  const failToken = (await r.json()).verify.token;
  await prime('fail.test-domains.net', 'deadbeefdeadbeefdeadbeefdeadbeef', 'dns');
  r = await post('/verify-check', { target: 'fail.test-domains.net' }, '3.3.3.5');
  b = await r.json();
  ok(r.status === 200 && b.verified === false, 'wrong TXT token -> verified false', b);
  await prime('fail.test-domains.net', failToken, 'dns');
  r = await post('/verify-check', { target: 'fail.test-domains.net' }, '3.3.3.5');
  b = await r.json();
  ok(r.status === 200 && b.verified === true, 'corrected TXT token -> verified', b);
  r = await post('/verify-check', { target: 'never.test-domains.net' }, '3.3.3.5');
  b = await r.json();
  ok(r.status === 404 && b.error === 'no_verification_pending',
     'verify-check with no pending request -> 404', b);

  // ---- compliance: opt-out blocklist
  await kv.put('optout:gone.test-domains.net', 'test');
  r = await post('/scan-request', { type: 'deep', target: 'gone.test-domains.net' }, '4.4.4.4');
  b = await r.json();
  ok(r.status === 403 && b.error === 'opted_out', 'blocklisted deep -> 403 opted_out', b);
  r = await post('/scan-request', { type: 'passive', target: 'gone.test-domains.net' }, '4.4.4.4');
  b = await r.json();
  ok(r.status === 403 && b.error === 'opted_out', 'blocklisted passive -> 403 opted_out', b);

  // ---- happy path: one deep scan from 1.2.3.4 (dannyphan.me verified above)
  r = await post('/scan-request', { type: 'deep', target: 'dannyphan.me' }, '1.2.3.4');
  const job1 = await r.json();
  ok(r.status === 202 && /^[a-f0-9]{16}$/.test(job1.id) &&
     job1.status === 'queued' && job1.type === 'deep' &&
     job1.target === 'dannyphan.me' &&
     job1.quota.limit === 10 && job1.quota.used === 1 && job1.quota.remaining === 9,
     'POST deep -> 202 contract shape', job1);

  r = await get('/scan-result/' + job1.id);
  const rec1 = await r.json();
  ok(r.status === 200 && rec1.id === job1.id &&
     ['queued', 'running'].includes(rec1.status) &&
     rec1.result === null && rec1.error === null,
     'GET result while running', rec1);
  r = await get('/scan-result/zzzzzzzzzzzzzzzz');
  ok(r.status === 404, 'GET result bad id 404');
  r = await get('/scan-result/0123456789abcdef');
  ok(r.status === 404, 'GET result unknown id 404');

  // ---- compliance: per-domain cooldown (dannyphan.me was just scanned)
  r = await post('/scan-request', { type: 'tier-r', target: 'dannyphan.me' }, '9.9.9.9');
  b = await r.json();
  ok(r.status === 429 && b.error === 'domain_cooldown' &&
     b.retry_after_seconds > 0 && b.retry_after_seconds <= 600,
     'second scan of same domain within 10 min -> 429 domain_cooldown', b);
  r = await post('/scan-request', { type: 'passive', target: 'dannyphan.me' }, '9.9.9.8');
  b = await r.json();
  ok(r.status === 429 && b.error === 'domain_cooldown',
     'cooldown applies to passive too (any type, any source)', b);

  // ---- launch wire reached the fake E2B. job1 is the most recent
  // accepted job (the cooldown probes launched nothing), so the
  // fake's last job.json is job1's - wait for exactly that.
  const st = await waitFor(async () => {
    const s = await fakeState(fake.url);
    return s.jobJson && s.jobJson.callback_url.endsWith('/' + job1.id) &&
      s.starts.length >= 1 ? s : null;
  }, 20000, 'sandbox launch for job1');
  const firstCreate = st.creates[0];
  ok(firstCreate.body.timeout === 300, 'sandbox TTL = 300', firstCreate.body);
  ok(firstCreate.body.templateID === 'base', 'template id passed');
  const dpCreate = st.creates.find((c) => c.body.metadata.zeront_job === job1.id);
  ok(!!dpCreate, 'job id in sandbox metadata');
  const ups = Object.fromEntries(st.uploads.map((u) => [u.path.split('/').pop(), u]));
  for (const e of ENGINE_MANIFEST) {
    ok(ups[e.name] && ups[e.name].sha256 === e.sha256 && ups[e.name].bytes === e.bytes,
      `upload ${e.name} byte-identical (sha256)`, ups[e.name]);
  }
  ok(!!ups['job.json'], 'job.json uploaded');
  ok(st.starts[0].cmd.includes('runner.py'), 'bootstrap starts runner.py', st.starts[0]);
  ok(st.jobJson.target === 'dannyphan.me' &&
     /^[a-f0-9]{32}$/.test(st.jobJson.callback_token),
     'job.json carries callback url + token', st.jobJson);

  // ---- callback flow (job1)
  const cbPath = '/scan-result-callback/' + job1.id;
  r = await mf.dispatchFetch(W + cbPath, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Callback-Token': 'wrong' },
    body: JSON.stringify({ status: 'done', result: {} }),
  });
  ok(r.status === 403, 'callback wrong token -> 403');
  const result = { engine: 'secuscan-deep', counts: { critical: 0, high: 1, medium: 0, low: 2 }, info_count: 0, top_findings: [] };
  r = await mf.dispatchFetch(W + cbPath, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Callback-Token': st.jobJson.callback_token },
    body: JSON.stringify({ status: 'done', result }),
  });
  ok(r.status === 200 && (await r.json()).ok === true, 'callback right token -> 200');
  r = await get('/scan-result/' + job1.id);
  const done = await r.json();
  ok(done.status === 'done' && done.result.counts.high === 1 && done.finished_at > 0,
     'result visible after callback', done);
  const st2 = await waitFor(async () => {
    const s = await fakeState(fake.url);
    return s.deletes.length >= 1 ? s : null;
  }, 10000, 'sandbox delete after callback');
  ok(st2.deletes.includes(dpCreate.id), 'sandbox deleted after callback', st2.deletes);

  // ---- quota: 10 per type per IP, 11th rejected; types independent.
  // Unique verified target per request: quota is per-IP, and the
  // per-domain cooldown would (correctly) block repeats of one domain.
  const ip = '5.6.7.8';
  let last;
  for (let i = 0; i < 10; i++) {
    const d = `d${i}.quota-test.net`;
    await seedVerified(d);
    r = await post('/scan-request', { type: 'deep', target: d }, ip);
    last = await r.json();
    if (r.status !== 202) break;
  }
  ok(r.status === 202 && last.quota.used === 10, '10 deep accepted', last);
  await seedVerified('d10.quota-test.net');
  r = await post('/scan-request', { type: 'deep', target: 'd10.quota-test.net' }, ip);
  const q = await r.json();
  ok(r.status === 429 && q.error === 'quota_exceeded' && q.type === 'deep' &&
     q.limit === 10 && q.used === 10 && q.retry_after_seconds > 0 &&
     typeof q.note === 'string' && q.note.length > 0,
     '11th deep -> 429 quota_exceeded contract', q);
  const r0 = 'r0.quota-test.net';
  await seedVerified(r0);
  r = await post('/scan-request', { type: 'tier-r', target: r0 }, ip);
  ok(r.status === 202, 'tier-r independent of deep quota');
  for (let i = 1; i < 10; i++) {
    const d = `r${i}.quota-test.net`;
    await seedVerified(d);
    r = await post('/scan-request', { type: 'tier-r', target: d }, ip);
    if (r.status !== 202) break;
  }
  await seedVerified('r10.quota-test.net');
  r = await post('/scan-request', { type: 'tier-r', target: 'r10.quota-test.net' }, ip);
  const q2 = await r.json();
  ok(r.status === 429 && q2.error === 'quota_exceeded' && q2.type === 'tier-r',
     '11th tier-r -> 429', q2);
  await seedVerified('other.quota-test.net');
  r = await post('/scan-request', { type: 'deep', target: 'other.quota-test.net' }, '5.6.7.9');
  ok(r.status === 202, 'quota is per-IP');

  // ---- passive quota: 20 per IP per day, 21st rejected
  const pip = '6.6.6.6';
  for (let i = 0; i < 20; i++) {
    r = await post('/scan-request', { type: 'passive', target: `p${i}.passive-test.net` }, pip);
    if (r.status !== 202) break;
  }
  ok(r.status === 202, '20 passive accepted in a day');
  r = await post('/scan-request', { type: 'passive', target: 'p20.passive-test.net' }, pip);
  const pq = await r.json();
  ok(r.status === 429 && pq.error === 'quota_exceeded' && pq.type === 'passive' &&
     pq.limit === 20 && pq.used === 20,
     '21st passive -> 429 quota_exceeded (limit 20/day)', pq);
  r = await post('/scan-request', { type: 'passive', target: 'p20.passive-test.net' }, '6.6.6.7');
  ok(r.status === 202, 'passive quota is per-IP');

  // ---- rolling window: old stamps pruned, fresh stamps block
  const now = Date.now() / 1000;
  await kv.put('q:8.8.8.8:deep', JSON.stringify(
    Array.from({ length: 10 }, (_, i) => now - 8 * 24 * 3600 + i)));
  await seedVerified('w1.quota-test.net');
  r = await post('/scan-request', { type: 'deep', target: 'w1.quota-test.net' }, '8.8.8.8');
  ok(r.status === 202, 'window expiry frees quota');
  await kv.put('q:8.8.4.4:deep', JSON.stringify(
    Array.from({ length: 10 }, (_, i) => now - 3600 + i)));
  await seedVerified('w2.quota-test.net');
  r = await post('/scan-request', { type: 'deep', target: 'w2.quota-test.net' }, '8.8.4.4');
  ok(r.status === 429, 'fresh full window still blocks');
} finally {
  await mf.dispose();
  fake.child.kill();
  verify.child.kill();
}

console.log(failures === 0 ? 'WORKER TEST OK' : `WORKER TEST FAILED (${failures})`);
process.exit(failures === 0 ? 0 : 1);
