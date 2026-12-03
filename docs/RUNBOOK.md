# Vận hành

Mọi lệnh chạy trên máy chủ OpenVPN bằng `sudo vpnportal <lệnh>` (chạy với cấu hình của dịch
vụ). `sudo vpnportal help` liệt kê đủ. Mọi thao tác, từ trang web, bot, timer hay dòng lệnh,
đều ghi vào nhật ký (trang quản trị, mục Nhật ký).

## 1. Thành phần

| Dịch vụ | Việc | Nhật ký |
|---|---|---|
| `vpn-portal-web` | trang cấp profile và trang quản trị, `127.0.0.1:5000` sau nginx | `journalctl -u vpn-portal-web` |
| `vpn-portal-bot` | bot Telegram | `journalctl -u vpn-portal-bot` |
| `vpn-portal-tick.timer` | mỗi 10 phút: ghi lần kết nối cuối, hết hạn, nhắc, dọn file đã tải, sửa vị trí luật tường lửa | `journalctl -u vpn-portal-tick` |
| `vpn-portal-sync` | dựng lại tường lửa, tệp ccd, cấu hình DNS từ sổ (lúc khởi động và sau `iptables-openvpn`) | `journalctl -u vpn-portal-sync` |
| `vpn-portal-dns` | dnsmasq chỉ trên `tun0`, chỉ trả lời tên trong `[names]` | `journalctl -u vpn-portal-dns` |

Dữ liệu: sổ `/var/lib/vpn-portal/registry.db` (SQLite), file `.ovpn` chờ tải trong
`/var/lib/vpn-portal/ovpn/`. Cấu hình: `/etc/vpn-portal/env`, `/etc/vpn-portal/policy.toml`.

## 2. Việc hằng ngày

| Việc | Lệnh |
|---|---|
| Danh sách profile | `sudo vpnportal list` |
| Một profile: quyền, ngày, lịch sử | `sudo vpnportal show <tên>` |
| Cấp profile | `sudo vpnportal issue <tên> <thời hạn> <quyền>...`. In đường dẫn file và mật khẩu **một lần** |
| Đổi quyền | `sudo vpnportal set-access <tên> <quyền>...`: client nối lại trong vài giây với quyền mới |
| Gia hạn | `sudo vpnportal renew <tên> <thời hạn>` (không áp dụng cho toàn quyền / Internet qua VPN) |
| Cấp lại chứng chỉ | `sudo vpnportal reissue <tên> <thời hạn>`: giữ tên, IP, quyền, ghi chú, link của người dùng; in file và mật khẩu mới một lần. Chứng chỉ cũ bị thu hồi ngay (máy đang dùng rớt tới khi nhập file mới). Dùng khi chứng chỉ sắp hết hạn (gia hạn không vượt được hạn chứng chỉ), mất file, hoặc profile toàn quyền cần dùng tiếp |
| Thu hồi | `sudo vpnportal revoke <tên>`: client bị ngắt ngay và không kết nối lại được |
| Đưa profile cũ vào sổ | `sudo vpnportal register <tên> <quyền>...` |
| Miễn khóa khẩn cấp | `sudo vpnportal exempt <tên> on` (hoặc `off`) |
| Đối soát | `sudo vpnportal reconcile` (báo), `--fix` (dọn) |

Timer tự dọn (không cần duyệt): file đã tải hoặc quá hạn tải, profile web không ai tải file
trong thời hạn tải (`never-downloaded`, trả lại địa chỉ), chứng chỉ do portal cấp của profile
đã kết thúc mà lần thu hồi trước bị lỗi (`revoke-pending`, so đúng số serial: chứng chỉ tạo
tay trùng tên không bị đụng tới), profile mang tên dành riêng như `DEFAULT` (`reserved-name`),
chứng chỉ hết hạn chưa thu hồi, profile trong sổ mà chứng chỉ đã mất (`register-without-cert`),
phiên của chứng chỉ không còn hiệu lực, vị trí luật tường lửa.
Còn lại chờ người quản trị (`reconcile --fix`). Dòng `pki-unreadable`: không đọc được chỉ mục
chứng chỉ của easy-rsa, đối soát dừng hẳn và không thay đổi gì.
Dòng `bad-access`: quyền lưu trong sổ không đọc được, profile đang theo quyền mặc định; sửa
bằng `set-access`.

`<quyền>` là một hoặc nhiều đích, mỗi đích một đối số:

| Viết | Nghĩa |
|---|---|
| `"192.168.1.26 tcp/443 app.lan"` | một địa chỉ, TCP 443, kèm tên VPN trả lời |
| `"192.168.1.10 tcp/22,80"`, `"192.168.1.5 udp/53"` | nhiều cổng; UDP |
| `"192.168.1.0/24"` | cả dải, mọi cổng |
| `192.168.1.26:443@app.lan` | cách viết ngắn (như trong bot) |
| `preset:web-app` | một mẫu điền nhanh (trang quản trị, mục Điền nhanh) |
| `--internet`, `--everything` | Internet qua VPN; toàn quyền |

`<thời hạn>`: `8h`, `30d`, hoặc số ngày. Tối đa theo độ rộng (mục 3).

Trên trang quản trị (`/admin`, mật khẩu trong `/etc/vpn-portal/env`):

- **Danh sách:** lọc "Lâu không dùng" (không kết nối quá 14 ngày, hoặc chưa từng kết nối từ khi
  có tính năng ghi nhận và profile đã tạo quá 14 ngày) để thu hồi profile bỏ quên. Lần kết nối
  cuối do timer ghi mỗi 10 phút, nên phiên ngắn hơn 10 phút có thể không được ghi.
- **Cấp lại chứng chỉ:** trang chi tiết profile và trang của người dùng (`/m/…`) đều có. Trang
  hiện mật khẩu và nút tải file mới một lần, như khi tạo. File cấp lại không ai tải thì chỉ bị
  xoá, profile vẫn giữ (khác với profile mới tạo không ai tải).
- **Tên miền hiển thị:** địa chỉ có tên trong `[names]` của `policy.toml` được hiện kèm tên đó
  ở mọi nơi (danh sách, chi tiết, CSV, bot), vì resolver của VPN trả lời tên đó cho mọi profile
  vào được địa chỉ. Ô "Tên miền" khi sửa quyền cũng điền sẵn tên đó.
- **Hàng loạt:** tick các profile ở cột đầu, chọn "Gia hạn thêm" hoặc "Thu hồi". Gia hạn vẫn
  theo giới hạn của từng profile; profile không gia hạn được được báo riêng.
- **Xuất CSV:** danh sách profile đang hiệu lực (tên, quyền, IP, ngày, lần kết nối cuối, ghi
  chú), mở được bằng Excel. Ô bắt đầu bằng `=`, `+`, `-`, `@` được thêm dấu `'` để bảng tính
  không chạy nó như công thức. Mỗi lần xuất ghi vào nhật ký.
- **Ghi chú:** ai dùng, để làm gì; người dùng nhập lúc tạo hoặc trên trang của họ, quản trị sửa
  trên trang chi tiết.
- **Link cho người dùng:** mỗi profile tạo từ trang web có một link riêng (`/m/...`) hiện một lần
  sau khi tạo. Ai có link đều xem, gia hạn (trong giới hạn), sửa ghi chú, thu hồi được profile
  đó. Người dùng mất link hoặc profile tạo trước khi có tính năng này: trang chi tiết, "Tạo
  link"/"Cấp link mới" (link cũ hết hiệu lực ngay). Link chết khi profile hết hạn hoặc bị thu
  hồi. Khi khóa khẩn cấp, link không gia hạn được. Sổ chỉ giữ băm của link; nhật ký của
  `vpn-portal-web` che phần mã (`/m/…`). Nhật ký truy cập của nginx
  (`/var/log/nginx/access.log`, đọc được bởi root và nhóm `adm`) vẫn ghi đủ đường dẫn: đừng
  cho người không phải quản trị vào nhóm `adm`, hoặc tắt `access_log` cho site này.
- **Điền nhanh:** thêm, sửa, đổi thứ tự, xoá mẫu. Mẫu nằm trong sổ, được kiểm như một profile
  (phạm vi, thời hạn). Mã của mẫu dùng trong bot: `/getvpn <mã>`. Xoá mẫu không ảnh hưởng
  profile đã tạo từ mẫu đó. `[[presets]]` trong `policy.toml` chỉ được nhập **một lần**, lần đầu
  portal chạy; sau đó sửa tệp không còn tác dụng.

Người dùng Telegram: `/getvpn` (hướng dẫn), `/getvpn 30d 192.168.1.26:443@app.lan`,
`/getvpn web-app`, `/myvpn`, `/renew <tên>`, `/revoke <tên>` (chỉ profile của chính họ). Nhắc
hết hạn gửi trước `reminder_days` ngày.

## 3. Sửa chính sách

```bash
sudo nano /etc/vpn-portal/policy.toml
sudo vpnportal check-policy      # kiểm tra tệp, in cảnh báo
sudo vpnportal sync              # áp dụng: tường lửa, tệp ccd, DNS
```

Trang web, bot và timer đọc tệp mỗi lần dùng. Nếu một lần sửa làm tệp hỏng, chúng chạy tiếp
với bản tốt gần nhất (`/var/lib/vpn-portal/policy.last-good.toml`) và ghi lỗi vào nhật ký dịch
vụ: sửa lại tệp rồi `check-policy`. Mẫu điền nhanh không còn hợp với giới hạn mới thì bị ẩn
hoặc rút ngắn thời hạn, kèm cảnh báo trên trang Điền nhanh, chứ không làm hỏng cả trang.

- `scope.networks`: dải người dùng được mở. Thu hẹp dải không tự thu hồi profile đã cấp nằm
  ngoài dải mới: xem `vpnportal list` và sửa từng cái bằng `set-access`.
- `limits.*_days`: thời hạn tối đa theo độ rộng (hẹp: chỉ địa chỉ đơn có cổng cụ thể; rộng:
  có dải mạng hoặc mở mọi cổng; rất rộng: Internet qua VPN hoặc toàn quyền). Áp dụng cho
  profile cấp mới và lần gia hạn sau.
- `[names]`: tên chính thức (vd `app.lan`). Tên ở đây không ai giành được cho địa chỉ
  khác; tên người dùng tự đặt chỉ sống cùng profile của họ. Nên khai sẵn tên cho mọi dịch vụ
  chung để không ai đặt trước.
- `[default]`: quyền của client không có trong sổ (tạo tay). Nên để thật hẹp.
- `[dns] upstream`: DNS mà resolver của VPN chuyển tiếp các tên không phải `.lan`. Nên đặt
  giống DNS `server.conf` đẩy cho client (vd `1.1.1.1`, `1.0.0.1`): client không hỗ trợ DNS
  tách, hoặc chặn DNS ngoài đường hầm (`block-outside-dns` của OpenVPN GUI), vẫn phân giải
  được Internet. Profile đi Internet qua VPN: khi có `upstream`, resolver của VPN là DNS duy
  nhất của nó (trả lời `.lan`, chuyển tiếp phần còn lại); khi không có, nó giữ DNS mà
  `server.conf` đẩy và không phân giải được tên `.lan`.
- `[[root_certs]]` (`title`, `file`): chứng chỉ gốc người dùng phải cài để tin các trang HTTPS
  nội bộ. Trang sau khi tạo profile và trang của người dùng hiện nút tải, dấu vân tay SHA-256
  và các bước cài. Đặt tệp ở `/etc/vpn-portal/ca/` (đọc được bởi dịch vụ). Khi dịch vụ nội bộ
  đổi CA gốc: chép tệp mới đè lên, không cần khởi động lại. Tệp không đọc được thì bị bỏ qua,
  kèm cảnh báo trong `check-policy`.
- `limits.max_per_telegram_user`: số profile đang hiệu lực tối đa của một tài khoản Telegram.
  `limits.max_per_address`: số profile (còn hiệu lực) một địa chỉ đã tạo từ trang web trong 24 giờ
  qua; quá thì địa chỉ đó phải chờ.
  `limits.reserve_addresses`: số địa chỉ VPN cuối cùng giữ lại cho người quản trị (dòng lệnh):
  khi chỉ còn chừng đó, trang web và bot ngừng tự cấp.
- Hẹp/rộng: số cổng được cộng theo từng địa chỉ trên mọi dòng; quá 100 cổng trên một địa chỉ
  thì là "rộng".
- `[[presets]]`: các nút điền nhanh trên trang và trong bot.

## 4. Khóa khẩn cấp

```bash
sudo vpnportal lock      # hoặc nút "Khóa khẩn cấp" trên trang quản trị
sudo vpnportal unlock
```

Khi khóa: không cấp profile mới; mọi profile bị chặn hết và bị ngắt kết nối, kể cả kết nối đang
mở, trừ profile được miễn khóa (`vpnportal exempt <tên> on`, hoặc nút trên trang chi tiết). Nên
miễn khóa sẵn cho profile của người quản trị để còn vào xử lý sự cố.

## 5. Xử lý sự cố

**Người dùng báo không vào được một địa chỉ.** Trang quản trị, mục "Bị tường lửa chặn": nếu
đích nằm đó thì profile không có quyền vào đó (đúng thiết kế), hoặc cần mở thêm ở trang chi tiết. Từ dòng lệnh:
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

Mất sổ: mọi profile thành "chưa có trong sổ" (quyền mặc định); đưa lại bằng `register`.
