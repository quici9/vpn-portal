# VPN portal

Trang web và bot Telegram để **mỗi người tự dựng profile OpenVPN của mình**: vào được những
địa chỉ nào, cổng nào, giao thức nào, đặt tên miền gì cho dịch vụ, có cho Internet đi qua VPN
không, và dùng bao lâu. Dành cho máy chủ cài bằng
[angristan/openvpn-install](https://github.com/angristan/openvpn-install) (bản có dòng lệnh
`client add/revoke`).

- **Tự dựng quyền:** mỗi dòng là một đích (IP hoặc dải, giao thức, cổng, tên miền tuỳ chọn);
  thêm hai công tắc "Internet qua VPN" và "Toàn quyền". Có nút điền nhanh cho các trường hợp
  hay gặp, điền xong vẫn sửa được.
- **Quyền càng hẹp, dùng càng lâu:** thời hạn tối đa tính theo độ rộng của profile (mặc định
  hẹp 1 năm, rộng 90 ngày, rất rộng hoặc toàn quyền 30 ngày). Người quản trị chỉ đặt giới hạn
  trong `/etc/vpn-portal/policy.toml`: dải mạng được mở, đuôi tên miền, thời hạn.
- **Tường lửa theo profile:** mỗi profile có địa chỉ VPN cố định và một chuỗi iptables riêng;
  mọi gói đều được xét lại (khóa khẩn cấp hay đổi quyền cắt cả kết nối đang mở).
- **Định tuyến và DNS tách:** profile hẹp chỉ nhận route tới đích của mình, Internet vẫn đi
  đường của máy; tên `.lan` được VPN trả lời, không phải sửa tệp hosts (client OpenVPN 2.6+).
- **Vòng đời có sổ (SQLite):** cấp, đổi quyền, gia hạn, thu hồi (client bị ngắt ngay), hết hạn
  tự động, file `.ovpn` tải một lần rồi xoá, nhắc hết hạn qua Telegram, khóa khẩn cấp, đối soát
  dọn rác, nhật ký mọi thao tác.
- **Trang quản trị:** tổng quan, danh sách lọc được (cả "lâu không dùng"), thao tác hàng loạt
  (gia hạn, thu hồi), xuất CSV, trang chi tiết từng profile (sửa quyền, ghi chú, gia hạn, miễn
  khóa, link cho người dùng, thu hồi, gói bị chặn, lịch sử), quản lý mẫu điền nhanh.
- **Cấp lại chứng chỉ** (admin hoặc người dùng): giữ tên, IP, quyền; file và mật khẩu mới.
- **Người tạo tự quản lý:** sau khi tạo, người dùng nhận một link riêng để xem hạn, gia hạn
  trong giới hạn, sửa ghi chú và thu hồi profile của mình, không cần đăng nhập. Sổ chỉ giữ
  băm SHA-256 của link.

Trang cấp profile **không yêu cầu đăng nhập**: ranh giới thật sự là ai tới được trang. Đặt
trang sau nginx và chỉ mở cho mạng cần thiết.

## Tài liệu

- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md): cài đặt, nâng cấp, quay lại.
- [docs/RUNBOOK.md](docs/RUNBOOK.md): vận hành hằng ngày, xử lý sự cố.
- [deploy/policy.toml](deploy/policy.toml): ví dụ chính sách, giải thích từng khóa.

## Phát triển

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest -q tests          # lõi, trang web, bot
.venv/bin/python lab/demo.py                  # giao diện với dữ liệu mẫu: http://127.0.0.1:5055/
node lab/ui_check.mjs                         # (demo đang chạy) bấm thử trên Chrome thật
cp <openvpn-install.sh của máy chủ> .         # không có trong repo (MIT, của angristan)
lab/run.sh                                    # lab Docker: OpenVPN thật, client thật
```

`lab/run.sh` dựng máy chủ OpenVPN như máy thật, cài bản đầu tiên (mẫu cố định), nâng lên bản
này, kiểm tra truy cập thật từ một client OpenVPN (quyền tự dựng, tên miền, giới hạn, đổi quyền,
khóa, thu hồi, hết hạn, tải một lần, đối soát), rồi chạy `deploy/rollback.sh`. Cần Docker và
container `privileged` (container `vpn` chạy systemd).

## Giấy phép bên thứ ba

Font Inter (OFL-1.1, `static/fonts/LICENSE-Inter-OFL.txt`), icon Lucide (ISC,
`static/LICENSE-lucide-ISC.txt`), đóng gói kèm để chạy không cần mạng ngoài.
