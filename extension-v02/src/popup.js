/* Zeront popup: fingerprint the current tab and evaluate it against the radar. */

function zerontFingerprint() {
  var out = { server: null, generator: null, signals: [], next: false, wp: false, jquery: null };
  var gen = document.querySelector('meta[name="generator"]');
  if (gen) out.generator = gen.getAttribute('content');
  var html = '';
  try { html = document.documentElement.innerHTML.slice(0, 300000); } catch (e) {}
  if (html.indexOf('/wp-content/') >= 0) { out.wp = true; out.signals.push('/wp-content/'); }
  if (html.indexOf('/_next/') >= 0) { out.next = true; out.signals.push('/_next/'); }
  if (html.indexOf('__next_f') >= 0) out.signals.push('__next_f');
  if (html.indexOf('react-server-dom') >= 0) out.signals.push('react-server-dom');
  var scripts = Array.prototype.slice.call(document.querySelectorAll('script[src]'));
  for (var i = 0; i < scripts.length; i++) {
    var m = scripts[i].src.match(/jquery[-.](\d+\.\d+\.\d+)/i);
    if (m) { out.jquery = m[1]; break; }
  }
  return fetch(location.origin + '/', { method: 'HEAD', credentials: 'omit' })
    .then(function (r) { out.server = r.headers.get('server'); return out; })
    .catch(function () { return out; });
}

var VERDICT_TEXT = {
  match: 'Trong dải phiên bản dính lỗi đang theo dõi',
  signal: 'Có dấu hiệu công nghệ dính lỗi - cần kiểm tra phiên bản',
  patched: 'Đã ở bản vá',
  clear: 'Ngoài dải phiên bản dính lỗi'
};

async function zGetFeed() {
  var store = await chrome.storage.local.get(['feed', 'feedAt']);
  if (zValidFeed(store.feed) && store.feedAt && (Date.now() - store.feedAt) < 6 * 3600 * 1000) return store.feed;
  for (var i = 0; i < ZERONT_FEEDS.length; i++) {
    try {
      var r = await zFetchTimeout(ZERONT_FEEDS[i], { cache: 'no-store' }, 12000);
      if (r.ok) {
        var feed = await r.json();
        if (!zValidFeed(feed)) continue;
        await chrome.storage.local.set({ feed: feed, feedAt: Date.now() });
        return feed;
      }
    } catch (e) {}
  }
  return zValidFeed(store.feed) ? store.feed : null;
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}

async function main() {
  var feed = await zGetFeed();
  var feedAtEl = document.getElementById('feedAt');
  if (feed && typeof feed.generated_at === 'string') feedAtEl.textContent = 'Radar ' + feed.generated_at.slice(0, 10);
  var tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  var tab = tabs[0];
  var hostEl = document.getElementById('host');
  var box = document.getElementById('verdicts');
  var fpEl = document.getElementById('fp');
  if (!tab || !tab.url || !/^https?:/.test(tab.url)) {
    hostEl.textContent = 'Trang này không kiểm tra được';
    box.innerHTML = '<div class="verdict"><div class="t">Mở một trang web http/https rồi bấm lại Zeront.</div></div>';
  } else {
    var url = new URL(tab.url);
    hostEl.textContent = url.hostname;
    try {
      var res = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: zerontFingerprint });
      var fp = res && res[0] && res[0].result;
      if (!fp) throw new Error('no result');
      var bits = [];
      if (fp.server) bits.push('Máy chủ: <b>' + esc(fp.server) + '</b>');
      if (fp.generator) bits.push('Generator: <b>' + esc(fp.generator) + '</b>');
      if (fp.jquery) bits.push('jQuery: <b>' + esc(fp.jquery) + '</b>');
      if (fp.next) bits.push('<b>Next.js</b>');
      if (fp.wp) bits.push('<b>WordPress</b>');
      fpEl.innerHTML = bits.length ? bits.join(' · ') : 'Không thấy dấu vết công nghệ nào nổi bật.';
      if (feed) {
        var ev = zEvalFingerprint(fp, zFeedItems(feed));
        var hits = ev.filter(function (e) { return e.verdict === 'match' || e.verdict === 'signal'; });
        if (hits.length) {
          box.innerHTML = hits.map(function (e) {
            return '<div class="verdict ' + e.verdict + '"><div class="t">' + VERDICT_TEXT[e.verdict] + '</div>'
              + '<div class="e">' + esc((e.item.cves || [e.item.id]).join(', ')) + ' · ' + esc(e.evidence) + '</div>'
              + '<div class="n">' + esc(e.item.match.note_vi) + ' <a href="https://secuscan.dannyphan.me/radar/" target="_blank" rel="noopener">Cách vá</a></div></div>';
          }).join('');
        } else {
          box.innerHTML = '<div class="verdict ok"><div class="t">Chưa thấy dấu hiệu dính các lỗi đang theo dõi</div>'
            + '<div class="n">Đối chiếu ' + zFeedItems(feed).length + ' mục radar với dấu vết công khai của trang này.</div></div>';
        }
      } else {
        box.innerHTML = '<div class="verdict"><div class="t">Chưa tải được dữ liệu radar để đối chiếu.</div><div class="n">Kiểm tra mạng rồi mở lại Zeront.</div></div>';
      }
    } catch (e) {
      box.innerHTML = '<div class="verdict"><div class="t">Trang chặn việc đọc dấu vết (hoặc là trang hệ thống).</div><div class="n">Thử lại trên trang web thông thường.</div></div>';
    }
  }
  var news = document.getElementById('news');
  if (feed && Array.isArray(feed.kev_recent) && feed.kev_recent.length) {
    news.innerHTML = feed.kev_recent.slice(0, 4).map(function (v) {
      v = v || {};
      return '<a href="' + esc(zSafeHttpsUrl(v.link)) + '" target="_blank" rel="noopener"><span class="d">' + esc(String(v.added || '').slice(5)) + '</span><span class="c">' + esc(v.cve) + '</span><span>' + esc(((v.vendor || '') + ' ' + (v.product || '')).trim()) + '</span></a>';
    }).join('');
  } else {
    news.innerHTML = '<span class="dim">Chưa tải được dữ liệu radar - kiểm tra mạng rồi mở lại.</span>';
  }
}

document.getElementById('optLink').addEventListener('click', function (e) {
  e.preventDefault();
  chrome.runtime.openOptionsPage();
});

/* v0.2: gateway scan buttons act on the current tab's host. */
async function zInitScanUi() {
  var deep = document.getElementById('scanDeep');
  var rbtn = document.getElementById('scanR');
  var pbtn = document.getElementById('scanPassive');
  var box = document.getElementById('scanBox');
  if (!deep || !rbtn || !box) return;
  var tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  var tab = tabs[0];
  if (!tab || !tab.url || !/^https?:/.test(tab.url)) {
    deep.disabled = true;
    rbtn.disabled = true;
    if (pbtn) pbtn.disabled = true;
    return;
  }
  var host = new URL(tab.url).hostname;
  deep.addEventListener('click', function () { zRunScan('deep', host, box); });
  rbtn.addEventListener('click', function () { zRunScan('tier-r', host, box); });
  if (pbtn) pbtn.addEventListener('click', function () { zRunScan('passive', host, box); });
  var states = [];
  var sd = await zGetScanState(host, 'deep');
  if (sd) states.push({ type: 'deep', st: sd });
  var sr = await zGetScanState(host, 'tier-r');
  if (sr) states.push({ type: 'tier-r', st: sr });
  var sp = await zGetScanState(host, 'passive');
  if (sp) states.push({ type: 'passive', st: sp });
  if (!states.length) return;
  states.sort(function (a, b) { return (b.st.at || 0) - (a.st.at || 0); });
  var last = states[0];
  if (last.st.status === 'done' && last.st.result) {
    box.innerHTML = zScanSummaryHtml(last.st.result);
  } else if (last.st.status === 'error') {
    box.innerHTML = '<div class="fp">Lần quét trước không chạy được: ' + esc(last.st.error || 'lỗi không rõ') + '</div>';
  } else if (last.st.jobId) {
    zPollScan(last.type, host, box, last.st.jobId);
  }
}
zInitScanUi();
main().catch(function () {
  var box = document.getElementById('verdicts');
  if (box && !box.innerHTML) box.innerHTML = '<div class="verdict"><div class="t">Zeront gặp lỗi khi đọc trang này.</div><div class="n">Đóng popup rồi mở lại.</div></div>';
});
