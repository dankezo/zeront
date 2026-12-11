/* Zeront background service worker.
   Daily job: refresh the radar feed; notify on newly tracked flaws;
   re-check the user's permitted websites against tracked items. */
importScripts('match.js');

var ALARM = 'zeront-daily';
var zRefreshing = false;

/* Alarms survive service-worker restarts, but not every browser state
   (profile restore, alarm cleared by hand). Re-assert on every wake
   instead of trusting onInstalled alone; creating an existing alarm
   would reset its schedule, so only create when missing. */
async function zEnsureAlarm() {
  try {
    var existing = await chrome.alarms.get(ALARM);
    if (!existing) chrome.alarms.create(ALARM, { periodInMinutes: 60 * 24, delayInMinutes: 5 });
  } catch (e) { /* next wake retries */ }
}
zEnsureAlarm();

chrome.runtime.onInstalled.addListener(function (details) {
  zEnsureAlarm();
  /* Suppress the notification burst only on a true first install.
     On update, items that appeared since the old version are news. */
  zRefreshFeed(details && details.reason === 'install');
});
chrome.runtime.onStartup.addListener(function () { zEnsureAlarm(); });
chrome.alarms.onAlarm.addListener(function (a) {
  if (a.name === ALARM) zRefreshFeed(false);
});
/* Options page asks for an immediate re-check after a grant. */
chrome.runtime.onMessage.addListener(function (msg) {
  if (msg && msg.type === 'zeront-refresh') zRefreshFeed(false);
});

async function zFetchFeed() {
  for (var i = 0; i < ZERONT_FEEDS.length; i++) {
    try {
      var r = await zFetchTimeout(ZERONT_FEEDS[i], { cache: 'no-store' }, 15000);
      if (!r.ok) continue;
      var feed = await r.json();
      if (zValidFeed(feed)) return feed;
    } catch (e) { /* try next mirror */ }
  }
  return null;
}

async function zRefreshFeed(firstRun) {
  if (zRefreshing) return;
  zRefreshing = true;
  try {
    var feed = await zFetchFeed();
    var store = await chrome.storage.local.get(['feed', 'seenFeatured']);
    if (!feed) {
      /* Both mirrors down: still re-check sites against the cached
         feed so the badge reflects today, not the last good day.
         No notification from stale data. */
      if (zValidFeed(store.feed)) await zCheckSites(store.feed);
      return;
    }
    var featured = (feed.featured || []).filter(function (f) { return f && f.id; });
    var oldIds = store.seenFeatured || [];
    var newItems = featured.filter(function (f) { return oldIds.indexOf(f.id) < 0; });
    /* Union, capped: an item that rotates out of featured and back in
       must not notify twice. */
    var seen = oldIds.slice();
    featured.forEach(function (f) { if (seen.indexOf(f.id) < 0) seen.push(f.id); });
    await chrome.storage.local.set({
      feed: feed,
      feedAt: Date.now(),
      seenFeatured: seen.slice(-200)
    });
    if (!firstRun && newItems.length) {
      var lines = newItems.slice(0, 5).map(function (f) {
        return ((f.cves || []).join(', ') || f.id) + ' - ' + (f.title_vi || f.title || '');
      });
      if (newItems.length > 5) lines.push('... và ' + (newItems.length - 5) + ' lỗi nữa');
      /* Stable id: a second burst replaces the first instead of stacking. */
      chrome.notifications.create('zeront-new', {
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon128.png'),
        title: 'Zeront: có lỗi mới đang theo dõi',
        message: lines.join('\n')
      });
    }
    await zCheckSites(feed);
  } finally {
    zRefreshing = false;
  }
}

var Z_DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

async function zCheckSites(feed) {
  var store = await chrome.storage.local.get(['sites', 'siteResults']);
  var sites = (store.sites || []).filter(function (s) {
    return s && s.granted && Z_DOMAIN_RE.test(String(s.domain || ''));
  });
  var prev = store.siteResults || {};
  var results = {};
  var totalMatches = 0;
  for (var i = 0; i < sites.length; i++) {
    var s = sites[i];
    try {
      /* The stored granted flag can drift from reality (user revokes
         in chrome://extensions). Trust the permission, not the flag. */
      var has = await chrome.permissions.contains({ origins: ['https://' + s.domain + '/*'] })
        || await chrome.permissions.contains({ origins: ['http://' + s.domain + '/*'] });
      if (!has) throw new Error('permission revoked');
      var r = null;
      try {
        r = await zFetchTimeout('https://' + s.domain + '/', { cache: 'no-store' }, 15000);
      } catch (e1) {
        r = await zFetchTimeout('http://' + s.domain + '/', { cache: 'no-store' }, 15000);
      }
      var html = await r.text();
      var fp = zFingerprintFromHtml(html, r.headers.get('server'));
      var ev = zEvalFingerprint(fp, zFeedItems(feed));
      var hits = ev.filter(function (e) { return e.verdict === 'match' || e.verdict === 'signal'; });
      results[s.domain] = { at: Date.now(), hits: hits.map(function (h) { return { id: h.item.id, verdict: h.verdict, evidence: h.evidence }; }) };
      totalMatches += hits.length;
    } catch (e) {
      /* Keep yesterday's hits on a failed check: clearing them would
         paint a false green and drop the badge for a network blip. */
      var oldHits = (prev[s.domain] && prev[s.domain].hits) || [];
      results[s.domain] = { at: Date.now(), error: true, hits: oldHits };
      totalMatches += oldHits.length;
    }
  }
  await chrome.storage.local.set({ siteResults: results });
  if (totalMatches > 0) {
    chrome.action.setBadgeText({ text: String(totalMatches) });
    chrome.action.setBadgeBackgroundColor({ color: '#e63946' });
  } else {
    chrome.action.setBadgeText({ text: '' });
  }
}
