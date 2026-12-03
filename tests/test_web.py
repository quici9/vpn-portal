import importlib
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def web(tmp_path, monkeypatch):
    monkeypatch.setenv("VPNP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("OPENVPN_SERVER_DIR", str(tmp_path / "server"))
    monkeypatch.setenv("OPENVPN_MGMT_SOCKET", str(tmp_path / "none.sock"))
    monkeypatch.setenv("VPNP_POLICY", str(ROOT / "deploy" / "policy.toml"))
    monkeypatch.setenv("ADMIN_PASSWORD", "correct horse")
    monkeypatch.setenv("SECRET_KEY", "test")
    monkeypatch.setenv("USE_HTTPS", "false")
    monkeypatch.syspath_prepend(str(ROOT))
    sys.modules.pop("app", None)
    app = importlib.import_module("app")
    app.app.config["TESTING"] = True
    return app.app.test_client()


def csrf(client, path="/"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def form(token, **extra):
    data = {"csrf_token": token, "client_name": "nguyenvana_laptop", "t_addr": "192.168.1.26",
            "t_proto": "tcp", "t_ports": "443", "t_name": "", "amount": "30", "unit": "d"}
    data.update(extra)
    return data


def test_index_has_builder_presets_and_strict_headers(web):
    r = web.get("/")
    html = r.get_data(as_text=True)
    assert r.status_code == 200
    assert 'data-preset="web-app"' in html and 'name="t_addr"' in html and 'id="row-template"' in html
    assert "fonts.googleapis" not in html and "<script>" not in html  # only the static script file
    assert re.search(r'<script src="/static/portal\.js\?v=\d+" defer>', html)
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert r.headers["Cache-Control"] == "no-store"


def test_preset_prefills_the_form(web):
    html = web.get("/?preset=web-app").get_data(as_text=True)
    assert 'value="192.168.1.26"' in html and 'value="app.lan"' in html
    assert 'aria-pressed="true"' in html and 'value="180"' in html


def test_create_refuses_with_errors_next_to_the_rows(web):
    token = csrf(web)
    r = web.post("/create", data=form(token, client_name="nguyen van a"))
    assert r.status_code == 422 and "Tên profile chỉ gồm chữ không dấu" in r.get_data(as_text=True)
    r = web.post("/create", data=form(token, client_name="DEFAULT"))
    assert r.status_code == 422 and "dành riêng" in r.get_data(as_text=True)
    r = web.post("/create", data=form(token, amount="999999999999"))
    assert r.status_code == 422 and "tối đa" in r.get_data(as_text=True)     # not a 500
    r = web.post("/create", data=form(token, t_name="x\n.lan"))
    assert r.status_code == 422 and "Tên miền" in r.get_data(as_text=True)
    r = web.post("/create", data=form(token, t_addr="10.0.0.9"))
    html = r.get_data(as_text=True)
    assert r.status_code == 422 and "ngoài phạm vi" in html and 'value="10.0.0.9"' in html  # value kept
    r = web.post("/create", data=form(token, t_addr="192.168.1.0/24", t_ports="", amount="200"))
    assert r.status_code == 422 and "tối đa 90 ngày" in r.get_data(as_text=True)
    r = web.post("/create", data=form(token, t_name="app.lan", t_addr="192.168.1.27"))
    assert r.status_code == 422 and "là tên của 192.168.1.26" in r.get_data(as_text=True)


def test_create_needs_csrf(web):
    assert web.post("/create", data={"client_name": "x"}).status_code == 302


def test_unknown_download_token_is_gone(web):
    assert web.get("/d/" + "A" * 32).status_code == 410
    assert web.get("/d/short").status_code == 410


def test_static_assets_are_cached_but_pages_are_not(web):
    r = web.get("/static/portal.css")
    assert r.status_code == 200 and "no-store" not in r.headers.get("Cache-Control", "")


def test_admin_login_and_dashboard(web):
    assert web.get("/admin/dashboard").status_code == 302
    token = csrf(web, "/admin")
    r = web.post("/admin", data={"csrf_token": token, "password": "wrong"}, follow_redirects=True)
    assert "Mật khẩu không đúng" in r.get_data(as_text=True)
    r = web.post("/admin", data={"csrf_token": token, "password": "correct horse"}, follow_redirects=True)
    html = r.get_data(as_text=True)
    assert r.status_code == 200
    for part in ("Đang hiệu lực", "Đang kết nối", "Đối soát", "Bị chặn nhiều nhất", "Nhật ký"):
        assert part in html
    assert "management socket" in html  # no OpenVPN here: said so, not a crash
    assert web.get("/admin/p/nobody", follow_redirects=True).status_code == 200


def test_admin_lockout_after_five_failures(web):
    token = csrf(web, "/admin")
    for _ in range(5):
        web.post("/admin", data={"csrf_token": token, "password": "x"})
    r = web.post("/admin", data={"csrf_token": token, "password": "correct horse"}, follow_redirects=True)
    assert "Sai quá nhiều lần" in r.get_data(as_text=True)


def test_bot_parses_requests(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    sys.modules.pop("bot", None)
    bot = importlib.import_module("bot")
    from vpnportal import policy as P
    pol = P.load(ROOT / "deploy" / "policy.toml")
    access, hours, preset = bot.parse_request(["30d", "192.168.1.26:443@web.lan", "192.168.1.10:22"], pol)
    assert hours == 720 and preset is None
    assert [t.to_text() for t in access.targets] == ["192.168.1.26 tcp/443 web.lan", "192.168.1.10 tcp/22"]
    access, hours, preset = bot.parse_request(["web-app"], pol)
    assert preset == "web-app" and hours == 180 * 24 and access.targets[0].name == "app.lan"
    access, hours, _ = bot.parse_request(["toanquyen"], pol)
    assert access.everything and hours == 30 * 24       # default: 30 days, capped by the breadth
    access, hours, _ = bot.parse_request(["192.168.1.5:53/udp", "internet", "7d"], pol)
    assert access.internet and access.targets[0].proto == "udp" and hours == 168
    with pytest.raises(P.AccessError, match="kèm đơn vị"):        # "22" is not 22 days
        bot.parse_request(["192.168.1.10", "22"], pol)
    with pytest.raises(P.AccessError):                            # "all" is not full access
        bot.parse_request(["192.168.1.26", "all"], pol)
    access, hours, preset = bot.parse_request(["web-app", "7d"], pol)   # typed duration wins
    assert preset == "web-app" and hours == 168
    access, hours, _ = bot.parse_request(["web-app", "toanquyen"], pol)  # capped by the final breadth
    assert access.everything and hours == 30 * 24
    with pytest.raises(P.AccessError):
        bot.parse_request(["example.com"], pol)


# ---------------------------------------------------------------- owner's link, admin additions
@pytest.fixture()
def site(web, monkeypatch):
    """The web client, with OpenVPN, iptables and the resolver faked, and a profile in the register."""
    app = sys.modules["app"]
    from vpnportal import firewall, lifecycle, openvpn, policy as P
    from vpnportal.registry import now
    from datetime import timedelta
    monkeypatch.setattr(openvpn, "kill", lambda s, name, message="RESTART": False)
    monkeypatch.setattr(openvpn, "valid_certs", lambda s: {})
    monkeypatch.setattr(firewall, "apply", lambda *a, **k: None)
    monkeypatch.setattr(lifecycle.Portal, "_refresh_dns", lambda self: False)
    p = app.portal()
    access = P.build_access([P.parse_target_text("192.168.1.26 tcp/443")])
    for i, name in enumerate(("an", "binh")):
        p.reg.add(name=name, access=access, ip=f"10.8.0.{2 + i}", expires_at=now() + timedelta(days=3),
                  cert_expires=now() + timedelta(days=365), created_via="web", created_from="1.2.3.4",
                  note="=HYPERLINK(\"http://x\")" if name == "an" else None,
                  manage_hash=lifecycle.manage_digest(f"tok-{name}"))
    return web


def admin(client):
    token = csrf(client, "/admin")
    client.post("/admin", data={"csrf_token": token, "password": "correct horse"})
    return csrf(client, "/admin/dashboard")


def test_owner_page_renew_note_revoke(site):
    r = site.get("/m/tok-an")
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "an" in html and "Gia hạn" in html and "Thu hồi" in html
    assert site.get("/m/wrong").status_code == 404
    token = csrf(site, "/m/tok-an")
    r = site.post("/m/tok-an/renew", data={"csrf_token": token, "amount": "60", "unit": "d"}, follow_redirects=True)
    assert "Đã gia hạn" in r.get_data(as_text=True)
    r = site.post("/m/tok-an/renew", data={"csrf_token": token, "amount": "999", "unit": "d"}, follow_redirects=True)
    assert "tối đa" in r.get_data(as_text=True)
    site.post("/m/tok-an/note", data={"csrf_token": token, "note": "Anh An, phòng 3"})
    assert "Anh An, phòng 3" in site.get("/m/tok-an").get_data(as_text=True)
    r = site.post("/m/tok-an/revoke", data={"csrf_token": token}, follow_redirects=True)
    assert "Đã thu hồi" in r.get_data(as_text=True)
    assert site.get("/m/tok-an").status_code == 404
    assert site.post("/m/tok-binh/revoke", data={}).status_code in (302, 400)   # no CSRF: refused
    assert site.get("/m/tok-binh").status_code == 200


def test_owner_link_guessing_is_slowed(site):
    for i in range(30):
        site.get(f"/m/guess{i}")
    assert site.get("/m/tok-an").status_code == 429


def test_admin_bulk_export_and_quick_fills(site):
    token = admin(site)
    html = site.get("/admin/dashboard").get_data(as_text=True)
    assert 'name="names" value="an"' in html and "Kết nối cuối" in html and "Xuất CSV" in html
    r = site.get("/admin/export.csv")
    text = r.get_data(as_text=True)
    assert r.status_code == 200 and text.startswith("﻿profile,") and "'=HYPERLINK" in text
    r = site.post("/admin/bulk", data={"csrf_token": token, "action": "renew", "names": ["an", "binh", "nobody"],
                                       "amount": "10", "unit": "d"}, follow_redirects=True)
    html = r.get_data(as_text=True)
    assert "Đã gia hạn 2 profile" in html and "nobody" in html
    r = site.post("/admin/bulk", data={"csrf_token": token, "action": "revoke", "names": ["binh"]}, follow_redirects=True)
    assert "Đã thu hồi 1 profile" in r.get_data(as_text=True)
    # quick fills
    html = site.get("/admin/presets").get_data(as_text=True)
    assert "web-app" in html and "Thêm mẫu mới" in html
    r = site.post("/admin/presets", data={"csrf_token": token, "id": "db", "title": "Cơ sở dữ liệu", "description": "",
                                          "replaces": "", "t_addr": "192.168.1.40", "t_proto": "tcp", "t_ports": "5432",
                                          "t_name": "", "amount": "30", "unit": "d"}, follow_redirects=True)
    assert "Đã lưu mẫu" in r.get_data(as_text=True)
    assert 'data-preset="db"' in site.get("/").get_data(as_text=True)
    r = site.post("/admin/presets", data={"csrf_token": token, "id": "x", "title": "X", "replaces": "",
                                          "t_addr": "10.0.0.1", "t_proto": "tcp", "t_ports": "22", "t_name": "",
                                          "amount": "1", "unit": "d"})
    assert r.status_code == 422 and "ngoài phạm vi" in r.get_data(as_text=True)
    site.post("/admin/presets/web-app/delete", data={"csrf_token": token})
    assert 'data-preset="web-app"' not in site.get("/").get_data(as_text=True)
    # a new owner's link is shown once on the profile page
    r = site.post("/admin/p/an/link", data={"csrf_token": token})
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "/m/" in html and site.get("/m/tok-an").status_code == 404


def test_quick_fills_need_admin(site):
    assert site.get("/admin/presets").status_code == 302
    assert site.get("/admin/export.csv").status_code == 302


def test_tokens_are_redacted_in_the_request_log(web):
    import logging
    app = sys.modules["app"]
    rec = logging.LogRecord("werkzeug", logging.INFO, "x", 1, '%s - - [%s] "%s" %s %s',
                            ("1.2.3.4", "now", "GET /m/abcDEF_123-x HTTP/1.1", "200", "-"), None)
    app._RedactTokens().filter(rec)
    line = rec.getMessage()
    assert "abcDEF" not in line and "/m/…" in line
    rec = logging.LogRecord("werkzeug", logging.INFO, "x", 1, "GET /d/secret123 done", None, None)
    app._RedactTokens().filter(rec)
    assert "secret123" not in rec.getMessage()


def test_root_certificates_are_offered(tmp_path, monkeypatch, web):
    import base64, hashlib
    from vpnportal import policy as P
    der = b"0\x82fake-der-bytes" * 5
    pem = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode() + "\n-----END CERTIFICATE-----\n"
    f = tmp_path / "root.crt"
    f.write_text(pem)
    pol = P.load(ROOT / "deploy" / "policy.toml")
    data = __import__("tomllib").loads((ROOT / "deploy" / "policy.toml").read_text())
    data["root_certs"] = [{"title": "Gốc nội bộ", "file": str(f)}, {"title": "Mất", "file": str(tmp_path / "none")}]
    got = P.parse(data)
    (c,) = got.root_certs
    want = hashlib.sha256(der).hexdigest().upper()
    assert c.fingerprint.replace(":", "") == want and c.slug == "goc-noi-bo-1-ca.crt"
    assert any("Mất" in w for w in got.warnings)
    app = sys.modules["app"]
    monkeypatch.setattr(app.pol, "load_live", lambda *a, **k: got)
    r = web.get("/ca/0/goc-noi-bo-1-ca.crt")
    assert r.status_code == 200 and b"BEGIN CERTIFICATE" in r.data
    assert r.headers["Content-Type"].startswith("application/x-x509-ca-cert")
    assert web.get("/ca/0/other.crt").status_code == 404 and web.get("/ca/5/x.crt").status_code == 404
    with pytest.raises(P.AccessError):
        P.parse({**data, "root_certs": [{"title": "x", "file": str(f), "extra": 1}]})


def test_reissue_from_the_owner_link_and_the_admin(site, monkeypatch):
    from vpnportal import openvpn
    from vpnportal.registry import now
    from datetime import timedelta
    made = []

    def add_client(s, name, cert_days, password, output):
        output.write_text("client\nremote vpn.example 1189 udp\n")
        made.append((name, cert_days))
    monkeypatch.setattr(openvpn, "add_client", add_client)
    monkeypatch.setattr(openvpn, "revoke_client", lambda s, name: None)
    html = site.get("/m/tok-an").get_data(as_text=True)
    assert "Cấp lại chứng chỉ" in html and "192.168.1.26 · TCP 443 · app.lan" in html   # official name shown
    token = csrf(site, "/m/tok-an")
    r = site.post("/m/tok-an/reissue", data={"csrf_token": token, "amount": "30", "unit": "d"})
    page = r.get_data(as_text=True)
    assert r.status_code == 200 and "Đã cấp lại chứng chỉ cho «an»" in page and "Chứng chỉ cũ đã bị thu hồi" in page
    assert "Link quản lý profile" not in page and "/m/tok-an" in page                   # same link, back to it
    assert made == [("an", 365)]
    assert site.get("/m/tok-an").status_code == 200                                    # the link still works
    token = admin(site)
    html = site.get("/admin/p/binh").get_data(as_text=True)
    assert "Cấp lại chứng chỉ" in html and 'value="app.lan"' in html                    # name prefilled in the editor
    r = site.post("/admin/p/binh/reissue", data={"csrf_token": token, "amount": "9999", "unit": "d"}, follow_redirects=True)
    assert "Tối đa" in r.get_data(as_text=True) or "tối đa" in r.get_data(as_text=True)
    r = site.post("/admin/p/binh/reissue", data={"csrf_token": token, "amount": "90", "unit": "d"})
    assert r.status_code == 200 and "Quay lại profile" in r.get_data(as_text=True)
    assert "app.lan" in site.get("/admin/dashboard").get_data(as_text=True)
