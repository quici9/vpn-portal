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
