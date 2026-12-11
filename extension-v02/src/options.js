/* Zeront options: manage the user's own websites + per-domain permissions. */
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
async function getSites() {
  var s = await chrome.storage.local.get(['sites', 'siteResults']);
  return { sites: s.sites || [], results: s.siteResults || {} };
}
async function render() {
  var data = await getSites();
  var box = document.getElementById('sites');
  if (!data.sites.length) { box.innerHTML = '<p>Chưa có website nào.</p>'; return; }
  box.innerHTML = data.sites.map(function (s) {
    var r = data.results[s.domain];
    var hit = r && r.hits && r.hits.length;
    var status = hit
      ? '<span class="tag hit">' + r.hits.length + ' dấu hiệu cần xem</span>'
      : (r && r.error ? '<span class="tag hit">Không kiểm tra được lần gần nhất</span>'
        : (r ? '<span class="tag on">Đã kiểm tra - ổn</span>' : '<span class="tag">Chưa kiểm tra</span>'));
    var perm = s.granted
      ? '<span class="tag on">Tự kiểm tra mỗi ngày: BẬT</span>'
      : '<button class="ghost" data-grant="' + esc(s.domain) + '">Bật kiểm tra mỗi ngày</button>';
    return '<div class="site-wrap"><div class="site"><div class="shead"><span class="d">' + esc(s.domain) + '</span>'
      + '<button class="warn" data-del="' + esc(s.domain) + '">Xóa</button></div><span class="st">' + status + perm
      + '<button class="scan" data-scan-passive="' + esc(s.domain) + '">Quét nhanh</button>'
      + '<button class="scan" data-scan-deep="' + esc(s.domain) + '">Quét sâu</button>'
      + '<button class="scan" data-scan-r="' + esc(s.domain) + '">Quét R</button></span></div>'
      + '<div class="scanbox" id="scanbox-' + esc(s.domain) + '"></div></div>';
  }).join('');
  box.querySelectorAll('[data-scan-deep]').forEach(function (b) {
    b.addEventListener('click', function () {
      zRunScan('deep', b.getAttribute('data-scan-deep'),
               document.getElementById('scanbox-' + b.getAttribute('data-scan-deep')));
    });
  });
  box.querySelectorAll('[data-scan-r]').forEach(function (b) {
    b.addEventListener('click', function () {
      zRunScan('tier-r', b.getAttribute('data-scan-r'),
               document.getElementById('scanbox-' + b.getAttribute('data-scan-r')));
    });
  });
  box.querySelectorAll('[data-scan-passive]').forEach(function (b) {
    b.addEventListener('click', function () {
      zRunScan('passive', b.getAttribute('data-scan-passive'),
               document.getElementById('scanbox-' + b.getAttribute('data-scan-passive')));
    });
  });
  for (var i = 0; i < data.sites.length; i++) {
    var el2 = document.getElementById('scanbox-' + data.sites[i].domain);
    if (!el2) continue;
    var states = [];
    var types = ['deep', 'tier-r', 'passive'];
    for (var j = 0; j < types.length; j++) {
      var st = await zGetScanState(data.sites[i].domain, types[j]);
      if (st) states.push({ type: types[j], st: st });
    }
    if (!states.length) continue;
    states.sort(function (a, b) { return (b.st.at || 0) - (a.st.at || 0); });
    if (states[0].st.status === 'error') {
      el2.innerHTML = '<div class="fp">Lần quét trước không chạy được: ' + esc(states[0].st.error || 'lỗi không rõ') + '</div>';
    } else {
      zRestoreScan(states[0].type, data.sites[i].domain, el2);
    }
  }
  box.querySelectorAll('[data-grant]').forEach(function (b) {
    b.addEventListener('click', async function () {
      var domain = b.getAttribute('data-grant');
      var origins = ['https://' + domain + '/*', 'http://' + domain + '/*'];
      var ok = false;
      try { ok = await chrome.permissions.request({ origins: origins }); } catch (e) {}
      if (ok) {
        var d = await getSites();
        d.sites.forEach(function (s) { if (s.domain === domain) s.granted = true; });
        await chrome.storage.local.set({ sites: d.sites });
        try { chrome.runtime.sendMessage({ type: 'zeront-refresh' }); } catch (e) {}
      }
      render();
    });
  });
  box.querySelectorAll('[data-del]').forEach(function (b) {
    b.addEventListener('click', async function () {
      var domain = b.getAttribute('data-del');
      var d = await getSites();
      var sites = d.sites.filter(function (s) { return s.domain !== domain; });
      var results = d.results || {};
      delete results[domain];
      await chrome.storage.local.set({ sites: sites, siteResults: results });
      var total = 0;
      Object.keys(results).forEach(function (k) { total += ((results[k] && results[k].hits) || []).length; });
      try { chrome.action.setBadgeText({ text: total ? String(total) : '' }); } catch (e) {}
      try { await chrome.permissions.remove({ origins: ['https://' + domain + '/*', 'http://' + domain + '/*'] }); } catch (e) {}
      render();
    });
  });
}
document.getElementById('addForm').addEventListener('submit', async function (e) {
  e.preventDefault();
  var input = document.getElementById('domain');
  var domain = input.value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}$/.test(domain)) {
    input.setCustomValidity('Nhập tên miền hợp lệ, ví dụ: cuahangcuaban.vn');
    input.reportValidity();
    input.focus();
    return;
  }
  input.setCustomValidity('');
  var d = await getSites();
  if (!d.sites.some(function (s) { return s.domain === domain; })) {
    d.sites.push({ domain: domain, granted: false });
    await chrome.storage.local.set({ sites: d.sites });
  }
  input.value = '';
  render();
});
render();
