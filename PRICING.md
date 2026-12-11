# Zeront pricing - thiết kế 11/12/2026 (chưa mở bán, chờ Danny duyệt giá)

Trang: `pricing.html` (repo này + `~/workspace/zeront-site-v2/pricing.html`, đã thêm vào INCLUDE của deploy_zeront.py; CHƯA deploy/push).

## Gói

| Gói | VN/tháng | VN/năm | Intl/tháng | Intl/năm | Domain | Deep/tháng | Tier R/tháng | Passive/tháng |
|---|---|---|---|---|---|---|---|---|
| Free | 0 | 0 | $0 | $0 | 3 | 10/7 ngày | 10/7 ngày | 20/ngày |
| Pro | 49.000đ | 490.000đ | $3.9 | $39 | 10 | 60 | 60 | 200 |
| Team | 199.000đ | 1.990.000đ | $9.9 | $99 | 50 | 200 | 200 | 1.000 |
| Agency | 499.000đ | 4.990.000đ | $24.9 | $249 | 200 | 600 | 600 | 5.000 |

Trả năm = 10 tháng (tặng 2). Tính năng "sắp có" ghi rõ trên trang: lịch sử quét, báo cáo chia sẻ/theo khách. Chưa có hệ thống tài khoản/license key - trần gói trả phí cần build entitlement ở gateway trước khi thu tiền.

## Biên lợi nhuận ở trần dùng tối đa

Chi phí: deep/Tier R $0.0077/lượt, passive $0.0005/lượt. Phí cổng giả định Paddle 5% + $0.50/giao dịch. Tỷ giá 26.000đ/USD.

| Gói | Doanh thu/tháng | Chi phí tối đa | Lãi sau phí cổng (trả tháng) | Lãi (trả năm, quy tháng) |
|---|---|---|---|---|
| Pro VN | $1.88 | $1.02 | 14% | 23% |
| Pro intl | $3.90 | $1.02 | 56% | 52% |
| Team VN | $7.65 | $3.58 | 42% | 32% |
| Team intl | $9.90 | $3.58 | 54% | 43% |
| Agency VN | $19.19 | $11.74 | 31% | 18% |
| Agency intl | $24.90 | $11.74 | 46% | 32% |

Mọi gói dương ngay cả khi khách dùng hết trần. Điểm mỏng nhất: Pro VN trả tháng qua cổng quốc tế (phí cố định $0.50 ăn vào giá rẻ) - khách VN nên thu chuyển khoản/PayPal và đẩy trả năm. Hiện chi phí sandbox đang trừ vào E2B credit nên tiền mặt gần 0; bảng trên tính như tiền thật để giá bền khi hết credit.

## Thị trường (kiểm tra 11/12/2026)

- Wordfence Premium $199/năm/site (tăng từ $149 ngày 03/12/2026) - https://www.serplark.com/blog/best-ai-website-security-software/
- Sucuri Basic Platform $229/năm/site, firewall-only $9.99/tháng - cùng nguồn trên
- Detectify App Scanning từ €90/tháng/domain; platform từ €2.500/năm - https://www.itserva.com/blog/best-vulnerability-management-software-for-startups/
- Intruder từ $239/tháng (Cloud) - https://www.hertiv.com/blog/best-vulnerability-scanners-for-saas-companies
- Cloudzone VM Security Monitoring (VN) 50.000đ/VPS/tháng chưa VAT, chỉ VPS của Cloudzone - https://cloudzone.vn/vm-security-monitoring
- SecScan.us (đối thủ ngách vibe coder) $19/tháng unlimited - https://secscan.us/

Lưu ý phạm vi: Wordfence/Sucuri gồm WAF/dọn mã độc, Detectify/Intruder là scanner doanh nghiệp - Zeront là radar cảnh báo sớm + quét kiểm chứng, không thay thế các lớp đó. Trang giá ghi rõ điều này.

## Thanh toán

- Stripe: không hỗ trợ người bán tại Việt Nam. Lemon Squeezy: đóng đăng ký mới 16/11/2026, dừng xử lý 31/03/2027 - không chọn.
- Paddle / Polar (merchant of record): hỗ trợ người bán VN, phí Paddle 5% + $0.50. Nguồn: https://getpaidatlas.com/country/vietnam (kiểm tra 04/12/2026), https://remotebuilders.io/payments/vietnam/
- VN: chuyển khoản ngân hàng + PayPal dannyphan190@gmail.com (đã có).
- Bước tay duy nhất của Danny để bật thu tiền quốc tế: tạo tài khoản Paddle (hoặc Polar), xác minh danh tính/doanh nghiệp theo yêu cầu của họ, tạo 3 sản phẩm Pro/Team/Agency đúng giá trên, gửi Rem checkout link + webhook secret qua Secure Vault. Phía Rem còn phải build license key + trần theo gói ở gateway trước khi nhận tiền.
