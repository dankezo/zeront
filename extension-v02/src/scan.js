/* Zeront gateway scans (v0.2): request a real scan from the SecuScan
   engines through the Zeront gateway, poll, and render a compact summary.
   Quota: 10 deep + 10 tier-r per source network per rolling 7 days,
   20 passive per day. Deep and tier-r require ownership verification
   of the target domain (gateway answers 403 verification_required
   with a token + DNS/file instructions); passive does not.
   Deploy note: ZERONT_GATEWAY_DEFAULT must be the production gateway
   origin before release; it can be overridden in storage ('gatewayUrl')
   for testing. */
var ZERONT_GATEWAY_DEFAULT = 'https://gateway.secuscan.dannyphan.me';

var ZSEV_LABEL = { critical: 'Nghiêm trọng', high: 'Cao', medium: 'Trung bình', low: 'Thấp', info: 'Quan sát' };
var ZSEV_CLASS = { critical: 'match', high: 'match', medium: 'signal', low: '', info: '' };

async function zGatewayBase() {
  try {
    var s = await chrome.storage.local.get(['gatewayUrl']);
    if (s.gatewayUrl && /^https:\/\//i.test(String(s.gatewayUrl))) return String(s.gatewayUrl).replace(/\/+$/, '');
  } catch (e) {}
  return ZERONT_GATEWAY_DEFAULT;
}

async function zScanHttp(method, path, body) {
  var base = await zGatewayBase();
  var opts = { method: method, headers: { 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  var ctl = (typeof AbortController !== 'undefined') ? new AbortController() : null;
  if (ctl) opts.signal = ctl.signal;
  var timer = ctl ? setTimeout(function () { ctl.abort(); }, 20000) : null;
  var r;
  try { r = await fetch(base + path, opts); } finally { if (timer) clearTimeout(timer); }
  var data = {};
  try { data = await r.json(); } catch (e) {}
  data._status = r.status;
  return data;
}

function zScanErrorText(data) {
  if (!data) return 'Gateway không phản hồi.';
  if (data.error === 'quota_exceeded') {
    if (data.type === 'passive') {
      return 'Đã hết lượt quét nhanh: mỗi mạng được 20 lượt mỗi ngày. Thử lại ngày mai.';
    }
    return 'Đã hết lượt quét loại này: mỗi mạng được 10 lượt mỗi 7 ngày. Thử lại sau ít hôm.';
  }
  if (data.error === 'domain_cooldown') {
    return 'Tên miền này vừa được quét - mỗi tên miền tối đa 1 lượt mỗi 10 phút. Thử lại sau ít phút.';
  }
  if (data.error === 'opted_out') {
    return 'Tên miền này đã từ chối quét (opt-out) nên SecuScan không quét nữa.';
  }
  if (data.error) return 'Gateway báo lỗi: ' + data.error;
  return 'Gateway không phản hồi.';
}

/* Ownership verification panel: shown when the gateway answers 403
   verification_required for deep / tier-r scans. The token and both
   proof methods come from the gateway payload - nothing is invented
   client-side. The button calls /verify-check on the gateway. */
function zVerifyHtml(target, verify) {
  if (!verify || !verify.dns || !verify.file) return '<div class="fp">Cần xác minh quyền sở hữu tên miền trước khi quét sâu hoặc quét R.</div>';
  return '<div class="fp">Quét sâu và quét R cần xác minh bạn là chủ tên miền <b>' + esc(target) + '</b>. Chọn 1 trong 2 cách:</div>'
    + '<div class="verdict"><div class="t">Cách 1 - Thêm bản ghi DNS TXT</div>'
    + '<div class="n">Tên: <b>' + esc(verify.dns.name) + '</b><br>Giá trị: <b>' + esc(verify.dns.value) + '</b></div></div>'
    + '<div class="verdict"><div class="t">Cách 2 - Đặt file lên web</div>'
    + '<div class="n">Địa chỉ: <b>' + esc(verify.file.url) + '</b><br>Nội dung file: <b>' + esc(verify.file.content) + '</b></div></div>'
    + '<div style="margin-top:10px"><button class="sbtn" data-verify-check="1" style="width:100%">Kiểm tra xác minh</button></div>'
    + '<div class="fp" data-verify-note></div>';
}

function zWireVerify(box, target) {
  var btn = box.querySelector('[data-verify-check]');
  var note = box.querySelector('[data-verify-note]');
  if (!btn) return;
  btn.addEventListener('click', async function () {
    btn.disabled = true;
    if (note) note.textContent = 'Đang kiểm tra...';
    var data;
    try {
      data = await zScanHttp('POST', '/verify-check', { target: target });
    } catch (e) {
      if (note) note.textContent = 'Không nối được gateway. Thử lại sau.';
      btn.disabled = false;
      return;
    }
    if (data.verified) {
      if (note) note.textContent = 'Đã xác minh xong (hiệu lực 90 ngày). Bấm nút quét lại để chạy.';
    } else {
      if (note) note.textContent = 'Chưa thấy bản ghi hoặc file - DNS thường cần vài phút để cập nhật, thử lại sau.';
      btn.disabled = false;
    }
  });
}

function zScanSummaryHtml(result) {
  if (!result) return '';
  var c = result.counts || {};
  var parts = [];
  ['critical', 'high', 'medium', 'low'].forEach(function (k) {
    if (c[k]) parts.push(ZSEV_LABEL[k] + ': <b>' + esc(c[k]) + '</b>');
  });
  var head = parts.length
    ? 'Kết quả: ' + parts.join(' · ')
    : 'Kết quả: không thấy vấn đề nào trong các hạng mục đã quét.';
  if (result.checks_total) {
    head += ' Đạt ' + esc(result.checks_passed) + '/' + esc(result.checks_total) + ' hạng mục.';
  }
  var html = '<div class="fp">' + head + '</div>';
  (result.top_findings || []).forEach(function (f) {
    html += '<div class="verdict ' + (ZSEV_CLASS[f.severity] || '') + '">'
      + '<div class="t">' + esc(f.title) + (f.advisory ? ' <span style="font-weight:400">(đề xuất)</span>' : '') + '</div>'
      + '<div class="n">' + esc(f.detail) + (f.advisory ? ' Mục đề xuất tăng cường - không tính là lỗi.' : '') + '</div></div>';
  });
  return html;
}

async function zSaveScanState(target, type, state) {
  var s = await chrome.storage.local.get(['gatewayScans']);
  var all = s.gatewayScans || {};
  all[target] = all[target] || {};
  all[target][type] = state;
  await chrome.storage.local.set({ gatewayScans: all });
}

async function zGetScanState(target, type) {
  var s = await chrome.storage.local.get(['gatewayScans']);
  return ((s.gatewayScans || {})[target] || {})[type] || null;
}

/* Run one scan end to end inside a result box element. */
async function zRunScan(type, target, box) {
  if (!box || box.dataset.zBusy) return;
  box.dataset.zBusy = '1';
  try { await zRunScanInner(type, target, box); }
  finally { delete box.dataset.zBusy; }
}
async function zRunScanInner(type, target, box) {
  box.innerHTML = '<div class="fp">Đang gửi yêu cầu quét...</div>';
  var data;
  try {
    data = await zScanHttp('POST', '/scan-request', { type: type, target: target });
  } catch (e) {
    box.innerHTML = '<div class="fp">Không nối được gateway Zeront. Kiểm tra mạng rồi thử lại.</div>';
    return;
  }
  if (!data.id) {
    if (data._status === 403 && data.error === 'verification_required') {
      box.innerHTML = zVerifyHtml(target, data.verify);
      zWireVerify(box, target);
      return;
    }
    box.innerHTML = '<div class="fp">' + esc(zScanErrorText(data)) + '</div>';
    return;
  }
  await zSaveScanState(target, type, { jobId: data.id, status: 'queued', at: Date.now() });
  zPollScan(type, target, box, data.id);
}

async function zPollScan(type, target, box, jobId) {
  var label = type === 'deep' ? 'Quét sâu' : (type === 'tier-r' ? 'Quét R' : 'Quét nhanh');
  var deadline = Date.now() + 15 * 60 * 1000;
  var badPolls = 0;
  while (Date.now() < deadline) {
    await new Promise(function (r) { setTimeout(r, 5000); });
    var data;
    try {
      data = await zScanHttp('GET', '/scan-result/' + encodeURIComponent(jobId));
    } catch (e) { continue; }
    if (data.status === 'done') {
      await zSaveScanState(target, type, { jobId: jobId, status: 'done', at: Date.now(), result: data.result });
      if (box) box.innerHTML = zScanSummaryHtml(data.result);
      return;
    }
    if (data.status === 'error') {
      await zSaveScanState(target, type, { jobId: jobId, status: 'error', at: Date.now(), error: data.error });
      if (box) box.innerHTML = '<div class="fp">' + label + ' không chạy được: ' + esc(data.error || 'lỗi không rõ') + '</div>';
      return;
    }
    if (data._status >= 400 || !data.status) {
      if (++badPolls >= 3) {
        if (box) box.innerHTML = '<div class="fp">' + label + ': gateway không còn giữ kết quả này. Bấm quét lại.</div>';
        return;
      }
      continue;
    }
    badPolls = 0;
    if (box) box.innerHTML = '<div class="fp">' + label + ' đang chạy (' + esc(data.status) + ')... quét từ engine SecuScan, thường mất 1-5 phút.</div>';
  }
  if (box) box.innerHTML = '<div class="fp">' + label + ' chạy lâu hơn dự kiến. Mở lại sau ít phút để xem kết quả.</div>';
}

/* On open: show the last finished result, or resume polling a live job. */
async function zRestoreScan(type, target, box) {
  var st = await zGetScanState(target, type);
  if (!st) return;
  if (st.status === 'done' && st.result) {
    box.innerHTML = zScanSummaryHtml(st.result);
  } else if (st.jobId && (st.status === 'queued' || st.status === 'running')) {
    box.innerHTML = '<div class="fp">Đang chờ kết quả quét trước đó...</div>';
    zPollScan(type, target, box, st.jobId);
  }
}
