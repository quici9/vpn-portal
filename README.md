# VPN portal

Trang web và bot Telegram cấp profile OpenVPN theo **mẫu quyền**, cho máy chủ OpenVPN cài
bằng [angristan/openvpn-install](https://github.com/angristan/openvpn-install) (bản có
dòng lệnh `client add/revoke`).

- **Mẫu quyền** (`/etc/vpn-portal/templates.toml`): mỗi mẫu ghi rõ được vào đâu (địa chỉ,
  dải, giao thức, cổng, hoặc `any`), có đẩy Internet qua VPN không, và các thời hạn được
  chọn. Mẫu ít quyền dùng được lâu hơn. Sửa mẫu có hiệu lực ngay với mọi profile của mẫu.
- **Tường lửa theo profile:** mỗi profile có một địa chỉ VPN cố định; iptables giữ nó trong
  đúng mẫu, kể cả các kết nối đã mở. Profile không có trong sổ theo mẫu mặc định (mẫu hẹp).
- **Định tuyến tách:** mẫu hẹp chỉ đẩy route tới đích được phép; Internet của người dùng
  vẫn đi đường của họ. **DNS tách:** tên nội bộ (`[names]`) trả lời qua VPN, không phải sửa
  tệp hosts (client OpenVPN 2.6 trở lên).
- **Vòng đời có sổ (SQLite):** cấp, gia hạn, đổi mẫu, thu hồi (client bị ngắt ngay), hết hạn
  tự động (timer 10 phút), file `.ovpn` tải được một lần rồi bị xóa, đối soát sổ với máy chủ
  để dọn rác, nhắc hết hạn qua Telegram, khóa khẩn cấp, nhật ký mọi thao tác.
- **Trang quản trị:** profile và trạng thái kết nối, đổi mẫu, gia hạn, thu hồi, đối soát,
  gói bị tường lửa chặn trong 24 giờ, nhật ký.

Trang cấp profile **không yêu cầu đăng nhập** và mọi mẫu đều tự cấp được: ranh giới thật sự
là ai tới được trang. Đặt trang sau nginx và chỉ mở cho mạng cần thiết.

## Tài liệu

- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md): cài đặt, cập nhật, quay lại.
- [docs/RUNBOOK.md](docs/RUNBOOK.md): vận hành hằng ngày, xử lý sự cố.
- [deploy/templates.toml](deploy/templates.toml): ví dụ mẫu quyền, giải thích từng khóa.

## Phát triển

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest -q tests        # unit + trang web
cp <openvpn-install.sh của máy chủ> .       # không có trong repo (MIT, của angristan)
lab/run.sh                                  # lab Docker: OpenVPN thật, client thật
```

`lab/run.sh` dựng máy chủ OpenVPN bằng `openvpn-install.sh`, tạo profile kiểu cũ, chạy
`deploy/install.sh` hai lần, thử truy cập thật từ một client OpenVPN (mẫu hẹp, mẫu đầy đủ,
đổi mẫu, khóa, thu hồi, hết hạn, tải một lần, đối soát), rồi chạy `deploy/rollback.sh`.
Cần Docker và container `privileged` (container `vpn` chạy systemd).
