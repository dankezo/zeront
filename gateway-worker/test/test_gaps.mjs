/* Gap-closure tests (05/12/2026) for src/worker.js under Miniflare:
 *   GAP 1 - report snapshots: score + A-F grade mapping (unit level,
 *     imported from the worker module), snapshot written when a scan
 *     completes, GET /report/<domain> HTML + JSON, friendly page and
 *     404 JSON before any scan, report_url in the 202 contract, and
 *     last_change diffing when a newer scan overwrites a snapshot.
 *   GAP 4 - weekly scheduled rescan: the Cron Trigger handler starts
 *     a passive job for every seeded verified domain through the fake
 *     E2B launch path, and the completion refreshes the snapshot with
 *     last_change against the seeded previous snapshot.
 *
 * Run: node test/test_gaps.mjs
 */
import { Miniflare } from 'miniflare';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gradeOf, scoreOf } from '../src/worker.js';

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

async function waitFor(fn, timeoutMs, label) {
  const t0 = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t0 > timeoutMs) throw new Error('waitFor timeout: ' + label);
    await sleep(150);
  }
}

// ------------------------------------------------------------ GAP 1 unit
// Grade band boundaries, straight from the mapping in worker.js:
// 95+ A+, 90+ A, 80+ B, 70+ C, 55+ D, else F.
for (const [score, grade] of [[100, 'A+'], [95, 'A+'], [94, 'A'], [90, 'A'],
  [89, 'B'], [80, 'B'], [79, 'C'], [70, 'C'], [69, 'D'], [55, 'D'],
  [54, 'F'], [0, 'F']]) {
  ok(gradeOf(score) === grade, `gradeOf(${score}) = ${grade}`);
}
// Score deductions: severe (critical + high) -10, medium -4, low -2.
ok(scoreOf({}) === 100, 'scoreOf(empty) = 100');
ok(scoreOf({ critical: 1, high: 0, medium: 0, low: 0 }) === 90,
  'scoreOf(1 critical) = 90');
ok(scoreOf({ critical: 0, high: 1, medium: 0, low: 0 }) === 90,
  'scoreOf(1 high) = 90 (high is the severe tier)');
ok(scoreOf({ critical: 1, high: 0, medium: 1, low: 0 }) === 86,
  'scoreOf(1 critical + 1 medium) = 86');
ok(scoreOf({ critical: 0, high: 2, medium: 0, low: 3 }) === 74,
  'scoreOf(2 high + 3 low) = 74');
ok(scoreOf({ critical: 50, high: 0, medium: 0, low: 0 }) === 0,
  'scoreOf floors at 0');
ok(gradeOf(scoreOf({ critical: 1, high: 0, medium: 0, low: 0 })) === 'A',
  'a scan with one critical finding grades A (90)');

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
const kv = await mf.getKVNamespace('SCAN_KV');

async function fireCallback(jobId, result) {
  const rec = JSON.parse(await kv.get('job:' + jobId));
  const r = await mf.dispatchFetch(W + '/scan-result-callback/' + jobId, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Callback-Token': rec.cb },
    body: JSON.stringify({ status: 'done', result }),
  });
  return r;
}

try {
  // ------------------------------------------ GAP 1: before any scan
  let r = await get('/report/never.example.net');
  let html = await r.text();
  ok(r.status === 200 && html.includes('Chưa có kết quả quét') &&
     html.includes('secuscan.dannyphan.me/scanner'),
     'report page before scan -> friendly no-scan page', { status: r.status });
  r = await get('/report/never.example.net.json');
  let b = await r.json();
  ok(r.status === 404 && b.error === 'no_report',
     'report .json before scan -> 404 no_report', b);
  r = await get('/report/never.example.net?format=json');
  b = await r.json();
  ok(r.status === 404 && b.error === 'no_report',
     'report ?format=json before scan -> 404 no_report', b);

  // --------------------------------- GAP 1: a scan completes, snapshot
  r = await post('/scan-request', { type: 'passive', target: 'report1.example.net' }, '7.7.7.1');
  const job1 = await r.json();
  ok(r.status === 202 && job1.report_url === 'http://worker.test/report/report1.example.net',
     'scan-request 202 carries report_url', job1);
  const result1 = {
    engine: 'secuscan-passive', generated_at: '2026-12-05T00:00:00Z',
    counts: { critical: 1, high: 0, medium: 1, low: 0 }, info_count: 1,
    top_findings: [
      { severity: 'critical', title: 'Lỗi kiểm chứng nghiêm trọng', detail: 'chi tiết lỗi' },
      { severity: 'medium', title: 'Lỗi kiểm chứng trung bình', detail: '' },
      { severity: 'info', title: 'Chưa phát hiện DKIM', detail: 'gợi ý', advisory: true },
    ],
  };
  r = await fireCallback(job1.id, result1);
  ok(r.status === 200, 'callback for report job accepted');

  r = await get('/report/report1.example.net.json');
  const snap = await r.json();
  ok(r.status === 200 && snap.domain === 'report1.example.net' &&
     snap.score === 86 && snap.grade === 'B' &&
     snap.counts.critical === 1 && snap.counts.medium === 1 &&
     snap.last_change === null && snap.type === 'passive',
     'snapshot JSON: score 86, grade B, no last_change on first scan', snap);

  r = await get('/report/report1.example.net');
  html = await r.text();
  const advIdx = html.indexOf('Chưa phát hiện DKIM');
  const detailsIdx = html.indexOf('<details');
  ok(r.status === 200 && html.includes('report1.example.net') &&
     html.includes('>B<') && html.includes('86/100') &&
     html.includes('Lỗi kiểm chứng nghiêm trọng') &&
     detailsIdx >= 0 && advIdx > detailsIdx &&
     html.includes('Đề xuất tăng cường'),
     'report HTML: grade B + score, findings, advisory collapsed in details',
     { status: r.status });
  ok(!html.includes('—') && !html.includes('–'),
     'report HTML contains no em dash or en dash');

  // --------------------------- GAP 1: overwrite records last_change
  await kv.delete('cool:report1.example.net'); // bypass the 10-min cooldown
  r = await post('/scan-request', { type: 'passive', target: 'report1.example.net' }, '7.7.7.2');
  const job2 = await r.json();
  ok(r.status === 202, 'second scan of same domain accepted after cooldown cleared');
  const result2 = {
    engine: 'secuscan-passive', generated_at: '2026-12-05T01:00:00Z',
    counts: { critical: 0, high: 0, medium: 1, low: 0 }, info_count: 0,
    top_findings: [
      { severity: 'medium', title: 'Lỗi kiểm chứng trung bình', detail: '' },
    ],
  };
  r = await fireCallback(job2.id, result2);
  ok(r.status === 200, 'second callback accepted');
  r = await get('/report/report1.example.net.json');
  const snap2 = await r.json();
  ok(snap2.score === 96 && snap2.grade === 'A+' && snap2.last_change &&
     snap2.last_change.counts_diff.critical === -1 &&
     snap2.last_change.previous_score === 86 &&
     snap2.last_change.resolved_findings.includes('Lỗi kiểm chứng nghiêm trọng') &&
     snap2.last_change.new_findings.length === 0,
     'overwrite: score 96 A+, last_change diff vs previous snapshot', snap2);
  r = await get('/report/report1.example.net');
  html = await r.text();
  ok(html.includes('Thay đổi so với lần quét trước') &&
     html.includes('Lỗi kiểm chứng nghiêm trọng'),
     'report HTML shows the last_change section', {});

  // --------------------------- GAP 4: weekly scheduled rescan
  const seedVerified = (domain) => kv.put(`verified:${domain}`,
    JSON.stringify({ verified_at: Date.now() / 1000, method: 'dns' }),
    { expirationTtl: 90 * 24 * 3600 });
  await seedVerified('weekly1.example.net');
  await seedVerified('weekly2.example.net');
  await kv.put('report:weekly1.example.net', JSON.stringify({
    domain: 'weekly1.example.net', type: 'passive', job_id: 'seed',
    scanned_at: Date.now() / 1000 - 7 * 24 * 3600, engine: 'secuscan-passive',
    generated_at: null, score: 96, grade: 'A+',
    counts: { critical: 0, high: 0, medium: 0, low: 2 }, info_count: 0,
    findings: [{ severity: 'low', title: 'Lỗi cũ weekly', detail: '' }],
    result: null, last_change: null,
  }));

  const worker = await mf.getWorker();
  await worker.scheduled({ cron: '0 3 * * 1', scheduledTime: Date.now() });

  const rescanJobs = await waitFor(async () => {
    const listed = await kv.list({ prefix: 'job:' });
    const jobs = [];
    for (const k of listed.keys) {
      const j = JSON.parse(await kv.get(k.name));
      if (j && j.origin === 'weekly-rescan') jobs.push(j);
    }
    return jobs.length >= 2 ? jobs : null;
  }, 20000, 'weekly rescan jobs created');
  const targets = rescanJobs.map((j) => j.target).sort();
  ok(targets.includes('weekly1.example.net') && targets.includes('weekly2.example.net') &&
     rescanJobs.every((j) => j.type === 'passive'),
     'scheduled handler started passive jobs for both verified domains', targets);

  const w1 = rescanJobs.find((j) => j.target === 'weekly1.example.net');
  r = await fireCallback(w1.id, {
    engine: 'secuscan-passive', generated_at: '2026-12-05T03:00:00Z',
    counts: { critical: 0, high: 0, medium: 0, low: 1 }, info_count: 0,
    top_findings: [{ severity: 'low', title: 'Lỗi cũ weekly', detail: '' }],
  });
  ok(r.status === 200, 'weekly rescan callback accepted');
  r = await get('/report/weekly1.example.net.json');
  const wSnap = await r.json();
  ok(wSnap.score === 98 && wSnap.last_change &&
     wSnap.last_change.counts_diff.low === -1 &&
     wSnap.last_change.previous_score === 96 &&
     wSnap.last_change.new_findings.length === 0 &&
     wSnap.last_change.resolved_findings.length === 0,
     'weekly rescan snapshot carries last_change vs seeded snapshot', wSnap);

  const w2 = rescanJobs.find((j) => j.target === 'weekly2.example.net');
  r = await fireCallback(w2.id, {
    engine: 'secuscan-passive', generated_at: '2026-12-05T03:00:00Z',
    counts: { critical: 0, high: 0, medium: 0, low: 0 }, info_count: 0,
    top_findings: [],
  });
  r = await get('/report/weekly2.example.net.json');
  const w2Snap = await r.json();
  ok(r.status === 200 && w2Snap.score === 100 && w2Snap.grade === 'A+' &&
     w2Snap.last_change === null,
     'first weekly snapshot for a domain has no last_change', w2Snap);
} finally {
  await mf.dispose();
  fake.child.kill();
  verify.child.kill();
}

console.log(failures === 0 ? 'GAP TEST OK' : `GAP TEST FAILED (${failures})`);
process.exit(failures === 0 ? 0 : 1);
