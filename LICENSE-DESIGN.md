# Zeront license key va co che rotate

Trang thai: thiet ke da chot 11/12/2026, backend chua build (cho tai khoan cong thanh toan Paddle/Polar). Dashboard hien chi luu key local va noi ro cho gateway xac thuc - khong hua thu tien.

## Ba phuong an da so

| Phuong an | Trai nghiem user | Bao mat | Ket luan |
|---|---|---|---|
| (a) Gui key moi dau moi thang qua email | Te: moi thang phai dan lai key vao extension + dashboard, quen la mat tran goi du da tra tien; email key dinh ky tang be mat lo key trong hop thu | Key cu tu het han nen lo key chi hai trong thang | Bo |
| (b) Key co dinh theo goi + user tu rotate 1 cham | Tot: dan 1 lan dung mai; nghi lo key thi bam rotate trong dashboard/options, key moi dung ngay | Lo key chi hai toi khi user rotate hoac het ky; giam bang grace ngan + canh bao dung bat thuong | **Chot** |
| (c) Key co dinh, chi thu hoi khi lo (lien he support) | Trung binh: phai cho support, ngoai gio hanh chinh la ket | Tot neu thu hoi nhanh, nhung phu thuoc nguoi truc | Giu lam duong du phong thu cong |

## Phuong an chot (b) - chi tiet

- Key dang `ZRNT-XXXX-XXXX-XXXX`, sinh ngau nhien >= 96 bit entropy, gui qua email sau thanh toan kem hoa don. Email la noi nhan key, khong phai tai khoan; khong mat khau.
- Dan key 1 lan vao extension Options hoac dashboard. Doi may: dan lai cung key.
- Rotate: nut "Doi key moi" trong dashboard + Options. Key moi hieu luc ngay; key cu con dung duoc **24 gio an han** roi tu tat, de user khong bi gian doan giua chung. Email xac nhan rotate gui ve dia chi da thanh toan (chi thong bao, khong chua key cu).
- Gioi han rotate: toi da 5 lan/thang/key de chong lam dung; vuot thi lien he support (phuong an c).
- Gia han/huy goi: key khong doi. Webhook cong thanh toan cap nhat trang thai goi (active/past_due/cancelled) va ngay het han; het han thi tran ve Free, key van giu de gia han la dung tiep khong dan lai.
- Email chi gui khi: thanh toan thanh cong, rotate, sap het han, thanh toan loi. Khong gui key dinh ky.

## Gateway can build (truoc khi nhan tien)

1. Bang license: `key_hash` (SHA-256 cua key, khong luu plaintext), `plan`, `email_hash`, `status`, `expires_at`, `rotations_this_month`, `prev_key_hash`, `prev_key_expires_at`. Key plaintext chi ton tai trong email gui user va trinh duyet cua user.
2. API: `POST /license/verify` (key -> plan + tran), `POST /license/rotate` (key hien tai -> key moi, ap grace 24h cho key cu, ghi log), webhook Paddle/Polar (tao/gia han/huy -> cap nhat status + expires_at, idempotent theo event id).
3. Tran theo goi ap tai gateway scan: dem deep/Tier R theo key_hash (goi tra phi) thay vi theo IP (Free); vuot tran tra 429 kem so lieu con lai de dashboard hien thi trung thuc.
4. Chong chia se key: theo doi so IP/mang khac nhau dung cung key trong 7 ngay; vuot nguong goi (vd Pro > 5 mang) thi canh bao qua email truoc, khoa sau neu tiep dien. Khong khoa cung theo may vi user doi may la nhu cau that.
5. Log audit: rotate, verify fail lien tuc, webhook - khong log key plaintext.

## Nguon pattern dashboard (nghien cuu 11/12/2026)

- Detectify Overview: the attack surface, lo hong theo severity, asset nhieu lo hong nhat, thay doi dang chu y, scan can xu ly. Lay: tong quan truoc, viec can lam noi bat. Bo: policy alert phuc tap.
  https://support.detectify.com/support/solutions/articles/48001254523-overview-page
- Intruder Portal home: threat level, findings/issues/critical-high, exploit known, targets, scans in progress, top trending CVE, activity, cyber hygiene score theo han va. Lay: KPI hang dau, top CVE, trang thai quet. Bo: diem chu cai A-F (de gay hieu nham la diem an toan tuyet doi; Zeront hien so that).
  https://help.intruder.io/en/articles/6681094-portal-home
- Cloudflare Security Center: attack surface inventory, security insights theo severity, threat intel, sua ngay tu dashboard. Lay: danh sach asset + insight gan hanh dong. Bo: investigate IP/domain sau (ngoai pham vi).
  https://developers.cloudflare.com/learning-paths/get-started/security/security-center
- Sucuri Monitoring Overview: trang thai 4 goc (malware, blocklist, uptime, DNS/SSL), lich su su kien, tan suat quet. Lay: trang thai ro rang tung hang muc. Bo: WAF/cleanup (khong phai san pham Zeront).
  https://docs.sucuri.net/website-monitoring/
- Wordfence Central: nhieu site 1 man hinh, alert theo severity + digest, quan ly license tung site. Lay: watchlist nhieu domain 1 cho, license gan dashboard. Bo: template cau hinh WAF.
  https://www.wordfence.com/help/
