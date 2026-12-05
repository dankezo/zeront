#!/usr/bin/env node
/* Headless checks for the radar page's inline matcher (index.html).
 *
 * Serves the repo root locally, loads index.html in Chromium, and:
 *  - snapshots / compares the featured cards HTML (featured rendering
 *    must stay byte-identical; snapshot with --baseline first),
 *  - checks the page matcher (zFeedItems + zEvalFingerprint, the same
 *    semantics as extension/src/match.js) against boundary fingerprints
 *    for generated rules (Drupal generator list rule, Apache exact
 *    list, IIS two-component) and the featured rules,
 *  - drives the on-page self-check widget with synthetic fingerprints
 *    and asserts the verdicts surface in the DOM.
 *
 * Run: node tools/test_radar_page_matcher.js [--baseline]
 * Exit 0 = all pass.
 */
const fs = require('fs');
const path = require('path');
const http = require('http');
const { chromium } = require('/home/hatch/workspace/self-learning/tools/node_modules/playwright-core');

const ROOT = path.resolve(__dirname, '..');
const BASELINE = path.join(__dirname, 'cache', '_radar_cards_baseline.html');
const PORT = 8791;
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };

let failures = [];
function check(name, ok, detail) {
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' - ' + detail : ''));
  if (!ok) failures.push(name);
}

function serve() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      let p = decodeURIComponent(req.url.split('?')[0]);
      if (p === '/') p = '/index.html';
      const file = path.join(ROOT, p);
      fs.readFile(file, (err, buf) => {
        if (err) { res.writeHead(404); res.end('nf'); return; }
        res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
        res.end(buf);
      });
    });
    srv.listen(PORT, '127.0.0.1', () => resolve(srv));
  });
}

/* Boundary cases mirrored from tools/test_matcher_wiring.py:
   (cve, fingerprint, expect matched verdict match|signal) */
const CASES = [
  ['CVE-2026-132165', { generator: 'Drupal 10.6.21' }, true],
  ['CVE-2026-132165', { generator: 'Drupal 10.6.22' }, false],
  ['CVE-2026-132165', { generator: 'Drupal 11.4.12' }, true],
  ['CVE-2026-132165', { generator: 'Drupal 11.4.13' }, false],
  ['CVE-2017-7269', { server: 'Microsoft-IIS/6.0' }, true],
  ['CVE-2017-7269', { server: 'Microsoft-IIS/7.5' }, false],
  ['CVE-2021-42013', { server: 'Apache/2.4.49' }, true],
  ['CVE-2021-42013', { server: 'Apache/2.4.50' }, true],
  ['CVE-2021-42013', { server: 'Apache/2.4.51' }, false],
  ['CVE-2026-123007', { server: 'nginx/1.24.0' }, true],
  ['CVE-2026-123007', { server: 'nginx/1.32.0' }, false],
];

async function main() {
  const baselineMode = process.argv.includes('--baseline');
  const srv = await serve();
  const browser = await chromium.launch({
    executablePath: '/home/hatch/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome',
    args: ['--no-sandbox'],
  });
  const page = await browser.newPage();
  page.on('pageerror', (e) => check('no page JS errors', false, String(e).slice(0, 200)));
  await page.goto(`http://127.0.0.1:${PORT}/index.html`, { waitUntil: 'domcontentloaded' });
  await page.waitForSelector('#cards .trow', { timeout: 15000 });

  const cardsHtml = await page.evaluate(() => document.getElementById('cards').innerHTML);
  const cardCount = await page.evaluate(() => document.querySelectorAll('#cards .trow').length);
  check('featured cards render (2)', cardCount === 2, `${cardCount} cards`);
  check('featured card 1 is nginx2root', cardsHtml.includes('CVE-2026-123007'));
  check('featured card 2 is react-rsc-rce', cardsHtml.includes('CVE-2026-126187'));
  if (baselineMode) {
    fs.mkdirSync(path.dirname(BASELINE), { recursive: true });
    fs.writeFileSync(BASELINE, cardsHtml);
    console.log('BASELINE saved:', BASELINE);
  } else if (fs.existsSync(BASELINE)) {
    check('featured cards HTML identical to baseline', cardsHtml === fs.readFileSync(BASELINE, 'utf8'));
  }

  const hasMatcher = await page.evaluate(() => typeof window.zFeedItems === 'function' && typeof window.zEvalFingerprint === 'function');
  check('page exposes inline matcher (zFeedItems/zEvalFingerprint)', hasMatcher);
  if (hasMatcher) {
    const counts = await page.evaluate(() => ({
      items: zFeedItems(window.ZERONT_DATA).length,
      expected: window.ZERONT_DATA.featured.length
        + window.ZERONT_DATA.kev_recent.filter((v) => v.match).length
        + (window.ZERONT_DATA.match_rules || []).length,
    }));
    check('zFeedItems combines featured + attached + match_rules', counts.items === counts.expected, `${counts.items} items (expected ${counts.expected})`);

    const results = await page.evaluate((cases) => {
      const items = zFeedItems(window.ZERONT_DATA);
      return cases.map(([cve, fp]) => {
        const full = { server: fp.server || null, generator: fp.generator || null, signals: [], next: false, wp: false };
        const ev = zEvalFingerprint(full, items).filter((e) => (e.item.cves || []).includes(cve));
        return { cve, fp, matched: ev.some((e) => e.verdict === 'match' || e.verdict === 'signal'), verdicts: ev.map((e) => e.verdict) };
      });
    }, CASES);
    for (let i = 0; i < CASES.length; i++) {
      const [cve, fp, expect] = CASES[i];
      const r = results[i];
      check(`page matcher: ${cve} @ ${fp.server || fp.generator} -> match=${expect}`, r.matched === expect, `verdicts=${JSON.stringify(r.verdicts)}`);
    }
    const patched = await page.evaluate(() => {
      const items = zFeedItems(window.ZERONT_DATA);
      const ev = zEvalFingerprint({ server: 'nginx/1.30.7', generator: null, signals: [], next: false, wp: false }, items)
        .filter((e) => e.item.id === 'nginx2root');
      return ev.map((e) => e.verdict);
    });
    check("page matcher: nginx/1.30.7 verdict stays 'patched'", JSON.stringify(patched) === '["patched"]', JSON.stringify(patched));
  }

  /* Widget drive: synthetic fingerprints through the real UI. */
  const hasWidget = await page.evaluate(() => !!document.getElementById('scBtn'));
  check('self-check widget present', hasWidget);
  if (hasWidget) {
    async function runCheck({ server = '', generator = '', rsc = false }) {
      await page.fill('#scServer', server);
      await page.fill('#scGen', generator);
      const checked = await page.isChecked('#scRsc');
      if (checked !== rsc) await page.click('#scRsc');
      await page.click('#scBtn');
      return page.evaluate(() => document.getElementById('scResults').textContent);
    }
    async function hitText() {
      return page.evaluate(() => Array.from(document.querySelectorAll('#scResults .scv.match, #scResults .scv.signal')).map((e) => e.textContent).join(' '));
    }
    let txt = await runCheck({ server: 'nginx/1.24.0' });
    check('widget: nginx/1.24.0 surfaces featured match', txt.includes('CVE-2026-123007') && txt.includes('Trong dải phiên bản dính lỗi đang theo dõi'), txt.slice(0, 120));
    txt = await runCheck({ server: 'nginx/1.32.0' });
    check('widget: nginx/1.32.0 (outside range) shows no-hit line', txt.includes('Chưa thấy dấu hiệu dính các lỗi đang theo dõi'), txt.slice(0, 120));
    txt = await runCheck({ generator: 'Drupal 10.6.21' });
    check('widget: Drupal 10.6.21 surfaces auto-rule match (generator, list range)', txt.includes('CVE-2026-132165') && txt.includes('Trong dải phiên bản dính lỗi đang theo dõi'), txt.slice(0, 120));
    /* Drupal 10.6.22 is the fixed boundary of CVE-2026-132165 (must NOT
       hit it) but sits inside CVE-2026-136716's <10.6.23 branch, so a
       hit for the sibling rule is the correct outcome. */
    await runCheck({ generator: 'Drupal 10.6.22' });
    txt = await hitText();
    check('widget: Drupal 10.6.22 excluded from fixed CVE-2026-132165', !txt.includes('CVE-2026-132165'), txt.slice(0, 120));
    check('widget: Drupal 10.6.22 still hits sibling rule CVE-2026-136716 (<10.6.23)', txt.includes('CVE-2026-136716'), txt.slice(0, 120));
    txt = await runCheck({ server: 'Apache/2.4.49' });
    check('widget: Apache/2.4.49 surfaces list-range match', txt.includes('CVE-2021-42013'), txt.slice(0, 120));
    /* Apache 2.4.51 is outside CVE-2021-42013's exact list but inside
       CVE-2024-38475 (>=2.4.0 <2.4.60): target excluded, sibling hits. */
    await runCheck({ server: 'Apache/2.4.51' });
    txt = await hitText();
    check('widget: Apache/2.4.51 excluded from exact-list CVE-2021-42013', !txt.includes('CVE-2021-42013'), txt.slice(0, 120));
    check('widget: Apache/2.4.51 still hits sibling rule CVE-2024-38475', txt.includes('CVE-2024-38475'), txt.slice(0, 120));
    txt = await runCheck({ server: 'Microsoft-IIS/6.0' });
    check('widget: Microsoft-IIS/6.0 surfaces two-component match', txt.includes('CVE-2017-7269'), txt.slice(0, 120));
    txt = await runCheck({ rsc: true });
    check('widget: RSC signal surfaces featured signal verdict', txt.includes('CVE-2026-126187') && txt.includes('Có dấu hiệu công nghệ dính lỗi - cần kiểm tra phiên bản'), txt.slice(0, 120));
    txt = await runCheck({});
    check('widget: empty input asks for a fingerprint', txt.includes('Nhập ít nhất một dấu vết'), txt.slice(0, 120));
  }

  await browser.close();
  srv.close();
  console.log('');
  console.log('RESULT:', failures.length ? `${failures.length} FAILURES: ${failures.join('; ')}` : 'ALL PASS');
  process.exit(failures.length ? 1 : 0);
}

main().catch((e) => { console.error('ERROR', e); process.exit(2); });
