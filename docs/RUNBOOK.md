# Vận hành

Mọi lệnh chạy trên máy chủ OpenVPN bằng `sudo vpnportal <lệnh>` (chạy với cấu hình của dịch
vụ). `sudo vpnportal help` liệt kê đủ. Mọi thao tác, từ trang web, bot, timer hay dòng lệnh,
đều ghi vào nhật ký (trang quản trị, mục Nhật ký).

## 1. Thành phần

| Dịch vụ | Việc | Nhật ký |
|---|---|---|
| `vpn-portal-web` | trang cấp profile và trang quản trị, `127.0.0.1:5000` sau nginx | `journalctl -u vpn-portal-web` |
| `vpn-portal-bot` | bot Telegram | `journalctl -u vpn-portal-bot` |
| `vpn-portal-tick.timer` | mỗi 10 phút: hết hạn, nhắc, dọn file đã tải, sửa vị trí luật tường lửa | `journalctl -u vpn-portal-tick` |
| `vpn-portal-sync` | dựng lại tường lửa, tệp ccd, cấu hình DNS từ sổ (lúc khởi động và sau `iptables-openvpn`) | `journalctl -u vpn-portal-sync` |
| `vpn-portal-dns` | dnsmasq chỉ trên `tun0`, chỉ trả lời tên trong `[names]` | `journalctl -u vpn-portal-dns` |

Dữ liệu: sổ `/var/lib/vpn-portal/registry.db` (SQLite), file `.ovpn` chờ tải trong
`/var/lib/vpn-portal/ovpn/`. Cấu hình: `/etc/vpn-portal/env`, `/etc/vpn-portal/templates.toml`.

## 2. Việc hằng ngày

| Việc | Lệnh |
|---|---|
| Danh sách profile | `sudo vpnportal list` |
| Cấp profile | `sudo vpnportal issue <tên> <mẫu> <thời hạn>` (vd `8h`, `30d`). In đường dẫn file và mật khẩu **một lần** |
| Thu hồi | `sudo vpnportal revoke <tên>`: client bị ngắt ngay và không kết nối lại được |
| Gia hạn (mẫu cho phép) | `sudo vpnportal renew <tên> <thời hạn>` |
| Đổi mẫu | `sudo vpnportal set-template <tên> <mẫu>`: client nối lại trong vài giây với quyền mới |
| Đưa profile cũ vào sổ | `sudo vpnportal register <tên> <mẫu>` |
| Đối soát | `sudo vpnportal reconcile` (báo), `--fix` (dọn) |

Người dùng Telegram: `/getvpn [mẫu] [thời hạn]`, `/mau`, `/myvpn`, `/renew <tên>`,
`/revoke <tên>` (chỉ với profile của chính họ). Nhắc hết hạn gửi trước `reminder_days` ngày.

## 3. Sửa mẫu quyền

```bash
sudo nano /etc/vpn-portal/templates.toml
sudo vpnportal check-templates     # kiểm tra; lỗi thì không áp dụng gì
sudo vpnportal sync                # áp dụng: tường lửa, tệp ccd, DNS
```

- Đổi `allow`: tường lửa áp dụng ngay. Route mới (mẫu không đẩy Internet qua VPN) có từ lần
  kết nối sau của client; muốn ngay thì `set-template <tên> <cùng mẫu>` cho từng profile.
- Xóa một mẫu: profile của mẫu đó rơi về mẫu mặc định (trang quản trị ghi rõ). Chuyển họ
  sang mẫu khác bằng `set-template`.
- Thêm tên nội bộ: thêm dòng vào `[names]` rồi `sync` (dnsmasq tự khởi động lại).
- `default_template` không được là mẫu có `any`.

## 4. Khóa khẩn cấp

```bash
sudo vpnportal lock      # hoặc nút "Khóa khẩn cấp" trên trang quản trị
sudo vpnportal unlock
```

Khi khóa: không cấp profile mới (mọi mẫu); profile của mẫu không có `lock_exempt` bị chặn hết
và bị ngắt kết nối, kể cả kết nối đang mở; mẫu `lock_exempt` vẫn chạy.

## 5. Xử lý sự cố

**Người dùng báo không vào được một địa chỉ.** Trang quản trị, mục "Bị tường lửa chặn": nếu
đích nằm đó thì mẫu không cho phép (đúng thiết kế) hoặc cần thêm vào mẫu. Từ dòng lệnh:
`journalctl -k --since -1h | grep vpnp-drop`.

**Không kết nối được sau khi cấp.** `journalctl -u openvpn-server@server -n 50`: tìm tên
profile. `TLS Error`/`certificate revoked`: profile đã thu hồi hoặc hết hạn.

**Trang báo "Không tạo được profile".** `journalctl -u vpn-portal-web -n 50`: thường là
`openvpn-install.sh` lỗi (đĩa đầy, easy-rsa). Profile hỏng được ghi `issue-failed` và không
để lại gì trên máy.

**Luật tường lửa mất hoặc sai thứ tự** (vd sau khi ai đó chạy lại `iptables-openvpn`):
timer tự sửa trong 10 phút; sửa ngay: `sudo vpnportal sync`. Kiểm tra:
`sudo iptables -S FORWARD | sed -n 2p` phải là `-A FORWARD -i tun+ -j VPNP-FWD`.

**Tên nội bộ không phân giải.** Client phải là OpenVPN 2.6+ (OpenVPN Connect 3, OpenVPN GUI
2.6). Kiểm tra máy chủ: `systemctl status vpn-portal-dns`,
`dig @10.8.0.1 <tên>` từ một client đang kết nối.

**Hết địa chỉ cố định** (≈198 profile còn hiệu lực): dọn profile không dùng
(`reconcile --fix`, thu hồi), hoặc mở rộng mạng VPN (việc lớn: đổi `server` trong
`server.conf`, `VPNP_NETWORK`, `VPNP_STATIC_*`).

## 6. Sao lưu

Sổ là thứ duy nhất không dựng lại được: `/var/lib/vpn-portal/registry.db`. PKI của OpenVPN
(`/etc/openvpn/server/easy-rsa`) đã có cách sao lưu riêng của máy chủ. Sao lưu sổ khi đang chạy:

```bash
sudo python3 -c "import sqlite3,datetime; sqlite3.connect('/var/lib/vpn-portal/registry.db').backup(sqlite3.connect(f'/root/registry-{datetime.date.today()}.db'))"
```

Mất sổ: mọi profile thành "chưa có trong sổ" (mẫu mặc định); đưa lại bằng `register`.
