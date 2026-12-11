/* Behavior tests for the Zeront extension. Run: node --test 'tests/*.test.js'
   Mocks chrome APIs + fetch; loads the real src files in a vm context.
   These must FAIL when the logic breaks - no static-only checks. */
'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = path.join(__dirname, '..', 'src');
const read = (f) => fs.readFileSync(path.join(SRC, f), 'utf8');

function loadMatch() {
  const ctx = vm.createContext({ console, setTimeout, clearTimeout, fetch: async () => { throw new Error('no net'); } });
  vm.runInContext(read('match.js'), ctx);
  return ctx;
}

const FEED = (featured) => ({
  generated_at: '2026-12-11T00:00:00Z',
  featured,
  kev_recent: [],
  match_rules: [],
});
const NGINX_ITEM = {
  id: 'nginx-x', cves: ['CVE-2026-0001'], title_vi: 'Loi nginx',
  match: { type: 'server-version', product: 'nginx', affected_range: '>=1.20 <1.25', patched_versions: ['1.25.0'], note_vi: 'nang cap' },
};

function jsonRes(body, ok = true) {
  return { ok, status: ok ? 200 : 500, json: async () => body, text: async () => '', headers: { get: () => null } };
}
function htmlRes(html, server) {
  return { ok: true, status: 200, json: async () => ({}), text: async () => html, headers: { get: (h) => (h === 'server' ? server : null) } };
}

function loadBackground({ storage = {}, fetchImpl, permission = true }) {
  const rec = { notifications: [], badge: [], alarmsCreated: [] };
  const store = JSON.parse(JSON.stringify(storage));
  const listeners = {};
  const chrome = {
    runtime: {
      onInstalled: { addListener: (fn) => { listeners.installed = fn; } },
      onStartup: { addListener: (fn) => { listeners.startup = fn; } },
      onMessage: { addListener: (fn) => { listeners.message = fn; } },
      getURL: (p) => 'chrome-extension://test/' + p,
    },
    alarms: {
      get: async () => rec.alarm || null,
      create: (name, opts) => { rec.alarm = { name, ...opts }; rec.alarmsCreated.push(name); },
      onAlarm: { addListener: (fn) => { listeners.alarm = fn; } },
    },
    storage: { local: {
      get: async (keys) => { const o = {}; keys.forEach((k) => { if (k in store) o[k] = store[k]; }); return o; },
      set: async (obj) => { Object.assign(store, obj); },
    } },
    notifications: { create: (id, opts) => rec.notifications.push({ id, ...opts }) },
    action: {
      setBadgeText: (o) => rec.badge.push(o.text),
      setBadgeBackgroundColor: () => {},
    },
    permissions: { contains: async () => permission },
  };
  const ctx = vm.createContext({
    console, setTimeout, clearTimeout, AbortController, chrome,
    fetch: fetchImpl,
    importScripts: (f) => vm.runInContext(read(f), ctx),
  });
  vm.runInContext(read('background.js'), ctx);
  return { ctx, rec, store, listeners };
}

/* ---------- match.js ---------- */

test('empty affected_range never matches (was: matched every version)', () => {
  const m = loadMatch();
  assert.strictEqual(m.zInRange('1.24.0', ''), false);
  assert.strictEqual(m.zInRange('1.24.0', null), false);
  assert.strictEqual(m.zInRange('1.24.0', []), false);
  assert.strictEqual(m.zInRange('1.24.0', '>=1.20 <1.25'), true);
  assert.strictEqual(m.zInRange('1.25.0', '>=1.20 <1.25'), false);
  assert.strictEqual(m.zInRange('6.7.2', ['<6.0', '>=6.7 <6.8']), true);
});

test('product name is regex-escaped (ASP.NET must not match ASPXNET)', () => {
  const m = loadMatch();
  const item = { id: 'x', cves: ['CVE-1'], match: { type: 'server-version', product: 'ASP.NET', affected_range: '<5.0' } };
  assert.strictEqual(m.zEvalFingerprint({ server: 'ASPXNET/4.0', signals: [] }, [item]).length, 0);
  assert.strictEqual(m.zEvalFingerprint({ server: 'ASP.NET/4.0', signals: [] }, [item])[0].verdict, 'match');
  const plus = { id: 'y', cves: ['CVE-2'], match: { type: 'server-version', product: 'C++Srv', affected_range: '<2.0' } };
  assert.doesNotThrow(() => m.zEvalFingerprint({ server: 'C++Srv/1.0', signals: [] }, [plus]));
});

test('patched version compare is numeric, not string-exact', () => {
  const m = loadMatch();
  const item = { id: 'x', cves: ['CVE-1'], match: { type: 'server-version', product: 'nginx', affected_range: '<1.26', patched_versions: ['1.25.0'] } };
  assert.strictEqual(m.zEvalFingerprint({ server: 'nginx/1.25.00', signals: [] }, [item])[0].verdict, 'patched');
});

test('generator meta parsed in both attribute orders', () => {
  const m = loadMatch();
  assert.strictEqual(m.zFingerprintFromHtml('<meta name="generator" content="WordPress 6.7.2">', null).generator, 'WordPress 6.7.2');
  assert.strictEqual(m.zFingerprintFromHtml('<meta content="WordPress 6.7.2" name="generator">', null).generator, 'WordPress 6.7.2');
});

test('zFeedItems handles 120-item kev window and dedupes covered CVEs case-insensitively', () => {
  const m = loadMatch();
  const kev = Array.from({ length: 120 }, (_, i) => ({
    cve: 'CVE-2026-' + String(i).padStart(4, '0'),
    match: { type: 'page-signal', signals: ['/_next/'] },
  }));
  kev.push({ cve: 'cve-2026-0001', match: { type: 'page-signal', signals: ['/_next/'] } }); // dup of featured, lower case
  const feed = { featured: [NGINX_ITEM], kev_recent: kev, match_rules: [{ cve: 'CVE-2026-0002', match: { type: 'page-signal', signals: ['/_next/'] } }] };
  const items = m.zFeedItems(feed);
  // featured(1) + kev 120 minus CVE-2026-0001 already covered by featured;
  // the lowercase dup and the match_rules dup are dropped too.
  assert.strictEqual(items.length, 120);
});

test('feed validation and https-only links', () => {
  const m = loadMatch();
  assert.strictEqual(m.zValidFeed(null), false);
  assert.strictEqual(m.zValidFeed([1, 2]), false);
  assert.strictEqual(m.zValidFeed({ error: 'not found' }), false);
  assert.strictEqual(m.zValidFeed({ kev_recent: [] }), true);
  assert.strictEqual(m.zSafeHttpsUrl('javascript:alert(1)'), '#');
  assert.strictEqual(m.zSafeHttpsUrl('http://example.com'), '#');
  assert.strictEqual(m.zSafeHttpsUrl('https://example.com/x'), 'https://example.com/x');
});

/* ---------- background.js ---------- */

test('alarm is re-asserted on wake when missing, not recreated when present', async () => {
  const { rec } = loadBackground({ fetchImpl: async () => { throw new Error('down'); } });
  await new Promise((r) => setTimeout(r, 10));
  assert.deepStrictEqual(rec.alarmsCreated, ['zeront-daily']);
});

test('notification dedupe: first install silent, new item once, rotation does not re-notify', async () => {
  let feed = FEED([NGINX_ITEM]);
  const { ctx, rec } = loadBackground({ fetchImpl: async () => jsonRes(feed) });
  await ctx.zRefreshFeed(true);            // install: silent
  assert.strictEqual(rec.notifications.length, 0);
  await ctx.zRefreshFeed(false);           // same feed: silent
  assert.strictEqual(rec.notifications.length, 0);
  feed = FEED([NGINX_ITEM, { ...NGINX_ITEM, id: 'new-2', cves: ['CVE-2026-0002'] }]);
  await ctx.zRefreshFeed(false);           // one new: notify once
  assert.strictEqual(rec.notifications.length, 1);
  assert.match(rec.notifications[0].message, /CVE-2026-0002/);
  feed = FEED([NGINX_ITEM]);               // rotates out
  await ctx.zRefreshFeed(false);
  feed = FEED([NGINX_ITEM, { ...NGINX_ITEM, id: 'new-2', cves: ['CVE-2026-0002'] }]); // back in
  await ctx.zRefreshFeed(false);
  assert.strictEqual(rec.notifications.length, 1, 'rotation must not re-notify');
});

test('notification message is capped for a large burst', async () => {
  const many = Array.from({ length: 12 }, (_, i) => ({ ...NGINX_ITEM, id: 'n' + i, cves: ['CVE-2026-10' + i] }));
  const { ctx, rec } = loadBackground({
    storage: { seenFeatured: ['seed'] },
    fetchImpl: async () => jsonRes(FEED(many)),
  });
  await ctx.zRefreshFeed(false);
  assert.strictEqual(rec.notifications.length, 1);
  assert.strictEqual(rec.notifications[0].message.split('\n').length, 6); // 5 + summary line
});

test('badge counts site matches; failed site fetch keeps old hits (no false green)', async () => {
  let siteDown = false;
  const fetchImpl = async (url) => {
    if (String(url).includes('feed.json')) return jsonRes(FEED([NGINX_ITEM]));
    if (siteDown) throw new Error('site down');
    return htmlRes('<html>hi</html>', 'nginx/1.24.0');
  };
  const { ctx, rec, store } = loadBackground({
    storage: { sites: [{ domain: 'shop.example.vn', granted: true }] },
    fetchImpl,
  });
  await ctx.zRefreshFeed(false);
  assert.strictEqual(rec.badge[rec.badge.length - 1], '1');
  siteDown = true;
  await ctx.zRefreshFeed(false);
  assert.strictEqual(store.siteResults['shop.example.vn'].error, true);
  assert.strictEqual(store.siteResults['shop.example.vn'].hits.length, 1, 'old hits retained');
  assert.strictEqual(rec.badge[rec.badge.length - 1], '1', 'badge not falsely cleared');
});

test('both mirrors down: sites re-checked against cached feed, no notification', async () => {
  const fetchImpl = async (url) => {
    if (String(url).includes('feed.json')) throw new Error('mirror down');
    return htmlRes('<html>hi</html>', 'nginx/1.24.0');
  };
  const { ctx, rec } = loadBackground({
    storage: {
      feed: FEED([NGINX_ITEM]), seenFeatured: ['nginx-x'],
      sites: [{ domain: 'shop.example.vn', granted: true }],
    },
    fetchImpl,
  });
  await ctx.zRefreshFeed(false);
  assert.strictEqual(rec.notifications.length, 0);
  assert.strictEqual(rec.badge[rec.badge.length - 1], '1');
});

test('invalid feed shape from mirrors is rejected, cache not overwritten', async () => {
  const fetchImpl = async (url) => {
    if (String(url).includes('feed.json')) return jsonRes({ error: 'maintenance' });
    return htmlRes('<html>hi</html>', 'nginx/1.26.0');
  };
  const cached = FEED([NGINX_ITEM]);
  const { ctx, store } = loadBackground({
    storage: { feed: cached, seenFeatured: ['nginx-x'], sites: [{ domain: 'a.example.vn', granted: true }] },
    fetchImpl,
  });
  await ctx.zRefreshFeed(false);
  assert.deepStrictEqual(store.feed, cached);
});

test('revoked permission: site not fetched, error recorded', async () => {
  let siteFetched = false;
  const fetchImpl = async (url) => {
    if (String(url).includes('feed.json')) return jsonRes(FEED([NGINX_ITEM]));
    siteFetched = true;
    return htmlRes('<html>hi</html>', 'nginx/1.24.0');
  };
  const { ctx, store } = loadBackground({
    storage: { sites: [{ domain: 'shop.example.vn', granted: true }] },
    fetchImpl, permission: false,
  });
  await ctx.zRefreshFeed(false);
  assert.strictEqual(siteFetched, false);
  assert.strictEqual(store.siteResults['shop.example.vn'].error, true);
});

/* ---------- scan.js ---------- */

function loadScan() {
  const ctx = vm.createContext({
    console, setTimeout, clearTimeout, AbortController,
    chrome: { storage: { local: { get: async () => ({}), set: async () => {} } } },
    fetch: async () => { throw new Error('no net'); },
  });
  vm.runInContext("function esc(s){return String(s==null?'':s).replace(/[&<>\"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c];});}", ctx);
  vm.runInContext(read('scan.js'), ctx);
  return ctx;
}

test('scan summary escapes gateway-supplied counts and finding text', () => {
  const s = loadScan();
  const html = s.zScanSummaryHtml({
    counts: { critical: '<script>alert(1)</script>' },
    checks_passed: '<b>1</b>', checks_total: 10,
    top_findings: [{ severity: 'high', title: '<img src=x onerror=alert(1)>', detail: 'd' }],
  });
  assert.ok(!html.includes('<script>'), 'count payload escaped');
  assert.ok(!html.includes('<img'), 'title payload escaped');
  assert.ok(!html.includes('<b>1</b>'), 'checks payload escaped');
});

test('verify panel tolerates incomplete gateway payload', () => {
  const s = loadScan();
  assert.doesNotThrow(() => s.zVerifyHtml('example.vn', { dns: { name: 'x', value: 'y' } }));
  assert.doesNotThrow(() => s.zVerifyHtml('example.vn', null));
});

test('canonical feed mirror is tried first and covered by host_permissions', () => {
  const m = loadMatch();
  assert.equal(m.ZERONT_FEEDS[0], 'https://zeront.dannyphan.me/feed.json');
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.json'), 'utf8'));
  for (const feed of m.ZERONT_FEEDS) {
    const origin = new URL(feed).origin + '/*';
    assert.ok(manifest.host_permissions.includes(origin), 'host permission covers ' + origin);
  }
});
