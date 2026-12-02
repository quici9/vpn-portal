# Triển khai

## 1. Yêu cầu

| Thứ | Yêu cầu |
|---|---|
| Hệ điều hành | Ubuntu 24.04 (đã thử), systemd, iptables |
| OpenVPN | 2.6, cài bằng `openvpn-install.sh` bản có lệnh `client add/revoke` (tệp còn nằm trên máy) |
| `server.conf` | dòng `server 10.8.0.0 255.255.255.0`, `management /var/run/openvpn/server.sock unix`, `topology subnet`, chế độ `tun` |
| Gói thêm | `python3-venv`, `dnsmasq-base`, `socat` (script tự cài nếu thiếu) |
| nginx | site trỏ `proxy_pass http://127.0.0.1:5000` và đặt `X-Real-IP $remote_addr` |

## 2. Những gì bị thay đổi trên máy

| Chỗ | Thay đổi | Quay lại |
|---|---|---|
| `/etc/openvpn/server/server.conf` | `server ... nopool` + `ifconfig-pool 10.8.0.200 10.8.0.253`; thêm `explicit-exit-notify 1` | bản sao `server.conf.before-vpn-portal-<giờ>` |
| `/etc/openvpn/server/ipp.txt` | làm trống (giữ địa chỉ cũ trùng dải cố định) | bản sao `ipp.txt.before-vpn-portal-<giờ>` |
| iptables | chuỗi `VPNP-*`, nhảy từ dòng 1 của `FORWARD` và `INPUT` cho `tun+` | `rollback.sh` xóa |
| `/etc/openvpn/server/ccd/<tên>` | một tệp cho mỗi profile trong sổ (dòng đầu `# managed by vpn-portal`) | `rollback.sh` xóa |
| systemd | `vpn-portal-{web,bot,sync,dns,tick}`, timer `vpn-portal-tick.timer`, drop-in cho `iptables-openvpn.service`; tắt `openvpn-web`, `openvpn-bot` | `rollback.sh` |
| nginx | `alias` của `/static/` sang `/opt/vpn-portal/static/` | bản sao `<site>.before-vpn-portal-<giờ>` |
| Mới | `/opt/vpn-portal` (mã, venv), `/etc/vpn-portal/{env,policy.toml}`, `/var/lib/vpn-portal` (sổ, file chờ tải), `/usr/local/sbin/vpnportal` | giữ lại |

Dải `10.8.0.2–199` dành cho profile trong sổ (địa chỉ cố định); `10.8.0.200–253` cho profile
chưa có trong sổ. Khi đổi `server.conf`, OpenVPN khởi động lại: script đóng cổng VPN vài giây
và báo mọi client kết nối lại, nên người dùng mất kết nối khoảng 5–15 giây.

## 3. Cài lần đầu

Trên máy phát triển:

```bash
git archive --format=tar.gz -o vpn-portal.tar.gz HEAD
scp vpn-portal.tar.gz <máy chủ>:
scp site/policy.toml <máy chủ>:policy.toml            # chính sách thật của đơn vị (không có trong repo)
```

Trên máy chủ, **từ console hoặc mạng LAN** (không qua VPN: VPN sẽ khởi động lại):

```bash
mkdir -p ~/vpn-portal && tar -xzf vpn-portal.tar.gz -C ~/vpn-portal
sudo install -d -m 750 /etc/vpn-portal
sudo install -m 644 ~/policy.toml /etc/vpn-portal/policy.toml
sudo ~/vpn-portal/deploy/install.sh
```

Lần đầu script lấy `.env` của bản cũ (`/home/ubuntu/openvpn/.env`) làm `/etc/vpn-portal/env`.
Kiểm tra và bổ sung (`sudo nano /etc/vpn-portal/env`):

| Biến | Ghi chú |
|---|---|
| `ADMIN_PASSWORD` | trống = tắt trang quản trị. Nên dài, ngẫu nhiên |
| `SECRET_KEY` | `python3 -c "import secrets; print(secrets.token_hex(32))"` |
| `BOT_TOKEN`, `ADMIN_USER_ID`, `ALLOWED_GROUP_IDS` | như bản cũ |
| `RATE_LIMIT_MAX`, `RATE_LIMIT_WINDOW` | số profile mỗi địa chỉ được tạo trong một khoảng (giây). Mặc định 10/600 |
| `EXTRA_NAT_IPS`, `OVPN_EXTRA_CONFIG` | như bản cũ: thêm vào mọi file `.ovpn` |

Sau khi sửa: `sudo systemctl restart vpn-portal-web vpn-portal-bot`.

## 4. Đưa profile cũ vào sổ

Profile tạo trước khi có sổ chỉ vào được quyền mặc định (`[default]` trong `policy.toml`).
Xem danh sách:

```bash
sudo vpnportal reconcile
```

Dòng `unregistered-cert` là profile cũ còn hạn. Đưa từng cái vào sổ với đúng quyền:

```bash
sudo vpnportal register <tên> --everything                        # toàn quyền
sudo vpnportal register <tên> "192.168.1.26 tcp/443 app.lan"   # chỉ một dịch vụ
```

Client đang kết nối được ngắt và nối lại ngay với địa chỉ cố định và quyền mới. Profile nào
không còn dùng: `sudo vpnportal revoke <tên>`. Trên trang quản trị: mục Đối soát, nút "Đưa vào
sổ" (đưa vào với quyền mặc định, rồi sửa quyền ở trang chi tiết).

Xem lại rác (file `.ovpn` cũ nằm trong `/root`, `/home/*`; tệp ccd thừa; `ipp.txt`) rồi dọn:

```bash
sudo vpnportal reconcile          # chỉ báo
sudo vpnportal reconcile --fix    # dọn; không đụng chứng chỉ còn hạn chưa có trong sổ
```

## 5. Kiểm tra sau khi cài

| Kiểm tra | Lệnh | Kết quả đúng |
|---|---|---|
| Dịch vụ | `systemctl status vpn-portal-web vpn-portal-dns vpn-portal-tick.timer` | active |
| Tường lửa | `sudo iptables -S FORWARD \| sed -n 2p` | `-A FORWARD -i tun+ -j VPNP-FWD` |
| Trang web | mở `https://<máy chủ>/` | form dựng profile, các nút điền nhanh |
| Một profile hẹp | tạo trên trang, kết nối từ máy ngoài | vào được đúng đích đã chọn; nơi khác bị từ chối ngay |
| DNS tách | từ client đó: `nslookup <tên trong [names]>` | địa chỉ nội bộ |

## 6. Cập nhật

Như mục 3 (giải nén bản mới rồi `sudo deploy/install.sh`). Script giữ `/etc/vpn-portal`, sổ,
và không đổi `server.conf` lần nữa ("already done"). Chỉ `vpn-portal-web` và `vpn-portal-bot`
khởi động lại; các phiên VPN không bị ngắt.

**Nâng cấp từ bản đầu (mẫu quyền cố định, `templates.toml`).** Trước khi chạy `install.sh`,
đặt `/etc/vpn-portal/policy.toml` (mục 3) và **giữ nguyên** `/etc/vpn-portal/templates.toml`.
Lần `sync` đầu tiên đọc mẫu mà mỗi profile đang theo và chép quyền đó thành quyền riêng của
profile (`allow = ["any"]` thành Toàn quyền; `lock_exempt` giữ nguyên), ghi `migrate` vào nhật
ký. Kiểm tra: `sudo vpnportal list`. **Giữ** `templates.toml`: bản đầu cần nó nếu phải quay lại
(mục 7), và cột mẫu cũ của từng profile được giữ nguyên trong sổ cho việc đó.

## 7. Quay lại

**Về bản portal trước** (vd bản mới có lỗi). `install.sh` lưu sổ trước mỗi lần cập nhật:
`/var/lib/vpn-portal/registry.db.before-<giờ>`. Dùng bản lưu **trước lần nâng cấp cần bỏ** (bản
cũ nhất sau lần cập nhật trước đó). Những thay đổi làm trên bản mới (đổi quyền, miễn khóa) sẽ
mất theo.

1. Dừng mọi thứ có thể cấp hay đổi profile:
   ```bash
   sudo systemctl stop vpn-portal-tick.timer vpn-portal-web vpn-portal-bot
   ```
2. Profile đang hiệu lực mà bản lưu không có (tạo sau mốc đó) vẫn giữ chứng chỉ, tệp ccd và
   một địa chỉ mà sổ cũ có thể đã giao cho profile khác. Liệt kê rồi thu hồi chúng bằng bản
   đang cài:
   ```bash
   B=/var/lib/vpn-portal/registry.db.before-<giờ>
   sudo python3 -c "import sqlite3,sys; q=\"SELECT name FROM clients WHERE state='active'\"; now={r[0] for r in sqlite3.connect('/var/lib/vpn-portal/registry.db').execute(q)}; old={r[0] for r in sqlite3.connect(sys.argv[1]).execute(q)}; print('\n'.join(sorted(now-old)))" "$B"
   sudo vpnportal revoke <tên>      # với từng tên ở trên
   ```
3. Khôi phục bằng API sao lưu của SQLite (không chép đè tệp: tệp `-wal` còn lại sẽ được ghi
   lên bản vừa chép):
   ```bash
   sudo python3 -c "import sqlite3,sys; sqlite3.connect(sys.argv[1]).backup(sqlite3.connect('/var/lib/vpn-portal/registry.db'))" "$B"
   ```
4. Bỏ khỏi `policy.toml` các khóa bản trước chưa biết (vd `[dns]`, `max_per_address`,
   `reserve_addresses`), hoặc với bản đầu thì kiểm tra `templates.toml` còn đó; rồi chạy
   `install.sh` của bản trước, và `sudo vpnportal sync` của nó.

**Gỡ hẳn portal** (về như trước khi cài):

```bash
sudo ~/vpn-portal/deploy/rollback.sh
```

Gỡ dịch vụ và luật tường lửa của portal, trả lại `server.conf`, `ipp.txt`, site nginx, bật lại
`openvpn-web`/`openvpn-bot`. Giữ sổ và cấu hình để thử lại sau. Lưu ý: OpenVPN khởi động lại
(mọi phiên bị ngắt), profile cấp trong lúc dùng portal vẫn hợp lệ, và sau khi gỡ thì **mọi**
profile có toàn quyền như trước.
