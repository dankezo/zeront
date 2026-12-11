/* Zeront shared matching logic: deterministic, no AI, no network.
   Used by the popup (page context) and the background service worker. */
var ZERONT_FEEDS = [
  'https://zeront.dannyphan.me/feed.json',
  'https://secuscan.dannyphan.me/radar/feed.json',
  'https://dankezo.github.io/zeront/feed.json'
];

function zParseVer(s) {
  return String(s || '').split('.').map(function (x) { var n = parseInt(x, 10); return isNaN(n) ? 0 : n; });
}
function zCmpVer(a, b) {
  var pa = zParseVer(a), pb = zParseVer(b), n = Math.max(pa.length, pb.length);
  for (var i = 0; i < n; i++) {
    var d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}
function zInRange(v, range) {
  /* affected_range may be a list of range strings (disjoint per-branch
     ranges from NVD data): OR semantics - any one range matching is a hit. */
  if (Array.isArray(range)) return range.some(function (r) { return zInRange(v, r); });
  if (!String(range || '').trim()) return false;
  return String(range || '').split(/\s+/).filter(Boolean).every(function (part) {
    var m = part.match(/^(>=|<=|>|<|=)?(\d+(?:\.\d+)*)$/);
    if (!m) return false;
    var op = m[1] || '=', c = zCmpVer(v, m[2]);
    if (op === '>=') return c >= 0;
    if (op === '<=') return c <= 0;
    if (op === '>') return c > 0;
    if (op === '<') return c < 0;
    return c === 0;
  });
}
function zEscapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
/* A feed is only usable if it is an object carrying at least one of the
   known arrays. Anything else (error page parsed as JSON, truncated
   mirror, schema drift) must be rejected, never cached or rendered. */
function zValidFeed(feed) {
  return !!feed && typeof feed === 'object' && !Array.isArray(feed) &&
    (Array.isArray(feed.featured) || Array.isArray(feed.kev_recent) || Array.isArray(feed.match_rules));
}
/* Feed data is remote input: only https links may reach an href. */
function zSafeHttpsUrl(u) {
  return (typeof u === 'string' && /^https:\/\//i.test(u)) ? u : '#';
}
/* fetch with a hard timeout so a hung mirror/site cannot stall the
   daily job or the popup forever. */
function zFetchTimeout(url, opts, ms) {
  var ctl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
  var o = {};
  for (var k in (opts || {})) o[k] = opts[k];
  if (ctl) o.signal = ctl.signal;
  var t = ctl ? setTimeout(function () { ctl.abort(); }, ms || 15000) : null;
  return fetch(url, o).then(function (r) { if (t) clearTimeout(t); return r; },
    function (e) { if (t) clearTimeout(t); throw e; });
}
/* fp: {server, generator, signals:[], next:bool, wp:bool}
   Returns [{item, verdict: 'match'|'signal'|'patched'|'clear', evidence}] */
function zEvalFingerprint(fp, featured) {
  var out = [];
  (featured || []).forEach(function (f) {
    var m = f.match;
    if (!m) return;
    if (m.type === 'server-version' && m.product) {
      /* banner: "generator" rules read the version from the page
         generator tag ("WordPress 6.7.2"); all other server-version
         rules read it from the Server header ("nginx/1.24.0"). The
         version pattern accepts any dotted-numeric version, including
         two-component ones (Microsoft-IIS/6.0, OpenSSH/10.6). */
      var src = null, re = null;
      if (m.banner === 'generator') {
        if (fp.generator && fp.generator.toLowerCase().indexOf(m.product.toLowerCase()) >= 0) {
          src = fp.generator;
          re = new RegExp(zEscapeRe(m.product) + '\\s+([\\d.]+)', 'i');
        }
      } else if (fp.server && fp.server.toLowerCase().indexOf(m.product.toLowerCase()) >= 0) {
        src = fp.server;
        re = new RegExp(zEscapeRe(m.product) + '\\/([\\d.]+)', 'i');
      }
      if (src) {
        var vm = src.match(re);
        if (vm) {
          var v = vm[1];
          if ((m.patched_versions || []).some(function (pv) { return zCmpVer(v, pv) === 0; })) out.push({ item: f, verdict: 'patched', evidence: src });
          else if (zInRange(v, m.affected_range)) out.push({ item: f, verdict: 'match', evidence: src });
          else out.push({ item: f, verdict: 'clear', evidence: src });
        }
      }
    } else if (m.type === 'page-signal') {
      var hits = (m.signals || []).filter(function (s) {
        return (fp.signals || []).indexOf(s) >= 0 || (s === '/_next/' && fp.next);
      });
      if (hits.length) out.push({ item: f, verdict: 'signal', evidence: hits.join(', ') });
    }
  });
  return out;
}
/* Full item list a fingerprint is checked against: the hand-written
   featured items first (authoritative), then auto-derived rules (from
   NVD data) attached to kev_recent entries and the top-level
   match_rules array. A CVE a featured item covers is never duplicated
   by an auto rule. Auto items are normalised to the featured shape
   ({id, cves, match}) the renderers expect. */
function zFeedItems(feed) {
  var items = [], covered = {};
  ((feed && feed.featured) || []).forEach(function (f) {
    if (!f || typeof f !== 'object') return;
    items.push(f);
    (f.cves || []).forEach(function (c) { covered[String(c).toUpperCase()] = 1; });
  });
  function addAuto(cve, match) {
    if (!cve || !match || covered[String(cve).toUpperCase()]) return;
    covered[String(cve).toUpperCase()] = 1;
    items.push({ id: cve, cves: [cve], match: match, auto: true });
  }
  ((feed && feed.kev_recent) || []).forEach(function (v) { addAuto(v.cve, v.match); });
  ((feed && feed.match_rules) || []).forEach(function (r) { addAuto(r.cve, r.match); });
  return items;
}
/* Fingerprint from raw homepage HTML + Server header (background checks). */
function zFingerprintFromHtml(html, server) {
  var h = String(html || '').slice(0, 300000);
  var signals = [];
  if (h.indexOf('/wp-content/') >= 0) signals.push('/wp-content/');
  if (h.indexOf('/_next/') >= 0) signals.push('/_next/');
  if (h.indexOf('__next_f') >= 0) signals.push('__next_f');
  if (h.indexOf('react-server-dom') >= 0) signals.push('react-server-dom');
  var gen = null;
  var gm = h.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)
        || h.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i);
  if (gm) gen = gm[1];
  return { server: server || null, generator: gen, signals: signals, next: signals.indexOf('/_next/') >= 0, wp: signals.indexOf('/wp-content/') >= 0 };
}
