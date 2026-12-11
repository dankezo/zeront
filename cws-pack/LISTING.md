# Chrome Web Store - Zeront v0.2.3 submission pack

Prepared 05/12/2026, updated 11/12/2026 (v0.2.1 audit fixes: feed validation, notification dedupe, badge false-green, XSS hardening, manifest summary shortened to 123 chars; v0.2.2 enterprise UX/UI + anti-slop pass: one primary button in popup, options rows wrap instead of overflowing, focus rings, copy trimmed - no behavior change, tests 15 pass). Package: `../dist/zeront-extension-v0.2.3.zip` (38663 bytes); v0.2.3 (11/12): new brand mark (radar + mirrored Z, green), canonical feed mirror zeront.dannyphan.me tried first + matching host permission, green-black palette (manifest at root, icons 16/32/48/128 included, icon128 verified 128x128 RGBA).
Screenshots: `screenshots/` (1280x800 radar + options, 640x400 popup), regenerated 11/12/2026 from the v0.2.2 UI (headless Chromium, mocked chrome APIs, sample domain cuahangcuaban.vn; Google Fonts blocked in that environment so typography is fallback - re-shoot on a real Chrome if pixel-exact font matters).
Privacy policy URL: https://dankezo.github.io/zeront/privacy.html (source: `../privacy.html` - must be pushed to the repo before submitting).

## Danny - afternoon steps (about 10 minutes + review wait)

1. Open https://chrome.google.com/webstore/devconsole in Chrome on the PC, sign in as dannyphan190@gmail.com, register as a developer and pay the one-time $5 fee.
2. "New item" -> upload `dist/zeront-extension-v0.2.3.zip`.
3. Store listing tab: paste the blocks below; upload the 3 screenshots from `cws-pack/screenshots/`.
4. Privacy tab: paste the privacy policy URL, then copy the data-use answers and permission justifications below.
5. Submit for review. Review usually takes a few days; deep host permissions can add questions - the justifications below are written to answer them upfront.

## Listing copy

**Name** (from manifest): Zeront - Vulnerability Radar

**Summary** (<=132 chars):
Daily vulnerability radar for your websites: KEV tracking, fingerprint matching and verified deep scans by SecuScan.

**Category:** Developer Tools

**Detailed description (EN):**

Zeront watches the vulnerabilities that are actually being exploited - so you hear about the ones that can hit YOUR websites, not thousands of irrelevant CVEs.

Every day the Zeront radar republishes CISA's Known Exploited Vulnerabilities catalogue with EPSS exploitation-probability scores, plain-language summaries and a watchlist of high-risk flaws not yet in KEV. The data tracks 61,000+ websites in Vietnam and grows daily.

With this extension you can:
- Check the page you are on: Zeront reads its public technology fingerprint (server banner, generator tag) and matches it against the flaws the radar tracks - right on your device.
- Watch your own websites: add your domains and Zeront re-checks them against the radar every day, with a badge count when something matches, plus a daily notification when new tracked flaws appear.
- Run a real scan: quick passive scan free for any site (20/day). Deep scan and Tier R recon run the SecuScan engine through the Zeront gateway (10 of each per network per 7 days) and require a one-time ownership verification (DNS TXT record or a well-known file), so nobody can scan sites they do not own.

Privacy by design: no browsing history, no accounts, no passwords, no analytics. Your watchlist never leaves your browser; a scan request sends only the domain name. Open source (MIT): https://github.com/dankezo/zeront

**Detailed description (VI) - optional second listing language:**

Zeront canh đúng những lỗ hổng đang bị khai thác thật - để bạn chỉ nghe về những lỗi có thể dính tới website của CHÍNH bạn, thay vì hàng nghìn CVE không liên quan.

Mỗi ngày radar Zeront cập nhật danh mục lỗ hổng bị khai thác của CISA (KEV) kèm điểm xác suất khai thác EPSS, tóm tắt dễ hiểu và danh sách theo dõi các lỗi nguy cơ cao chưa vào KEV. Dữ liệu đang theo dõi hơn 61.000 website tại Việt Nam.

Extension giúp bạn:
- Kiểm tra trang đang mở: đối chiếu dấu vết công nghệ công khai của trang (banner máy chủ, thẻ generator) với các lỗi radar đang theo dõi - ngay trên máy bạn.
- Theo dõi website của bạn: thêm tên miền, Zeront tự kiểm tra mỗi ngày, có cảnh báo khi dính lỗi.
- Quét thật bằng engine SecuScan qua gateway Zeront: quét nhanh miễn phí cho mọi trang (20 lượt/ngày); quét sâu và quét R (mỗi loại 10 lượt mỗi mạng mỗi 7 ngày) bắt buộc xác minh chủ sở hữu một lần bằng bản ghi DNS TXT hoặc file well-known - không ai quét hộ web người khác được.

Không thu lịch sử duyệt web, không tài khoản, không mật khẩu, không analytics. Mã nguồn mở (MIT): https://github.com/dankezo/zeront

## Privacy practices tab - copy answers

**Single purpose:**
Zeront checks the websites its user chooses against a daily vulnerability radar and runs read-only security scans the user explicitly requests.

**Permission justifications:**
- storage: Stores the user's own watchlist of domains and the check results locally in the browser. Nothing is synced or uploaded.
- alarms: Schedules the once-a-day background re-check of the user's watchlist against the radar feed.
- notifications: Notifies the user once a day when new vulnerabilities enter the radar watchlist (deduplicated; watched-site matches show as a badge count instead).
- scripting: Injects a small read-only script to collect the current page's public technology fingerprint (server banner is read from response data, generator meta tag and public page signals) for on-device matching. It does not read page text, forms, or credentials.
- activeTab: Limits the fingerprint read to the tab the user is viewing when they open the popup or start a check.
- host_permissions (secuscan.dannyphan.me, dankezo.github.io): Downloads the public radar feed (aggregate vulnerability data) published by the same developer.
- host_permissions (gateway.secuscan.dannyphan.me): Sends scan requests (domain name only) that the user explicitly starts, and polls for their results.
- optional_host_permissions (https/http, per-site): Requested only for a specific domain when the user adds it to the daily watchlist and presses "enable daily checks"; used solely to fetch that site's homepage fingerprint once a day. Revocable per site at any time.

**Remote code:** No. All code is packaged in the extension; the extension only downloads data (the radar feed JSON).

**Data usage:**
- Collected data type: "Website content" - public technology fingerprints (server banner, generator tag, page signals) of pages/sites the user chooses to check, and domain names the user submits for scanning.
- Not collected: personal information, browsing history, authentication information, location, financial data, communications.
- Certifications: data is NOT sold or transferred to third parties; NOT used or transferred for purposes unrelated to the single purpose; NOT used for creditworthiness/lending.

**Privacy policy URL:** https://dankezo.github.io/zeront/privacy.html
