import importlib
import os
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
    monkeypatch.setenv("VPNP_TEMPLATES", str(ROOT / "deploy" / "templates.toml"))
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


def test_index_lists_templates_and_has_strict_headers(web):
    r = web.get("/")
    html = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "Xem trang web nội bộ" in html and 'value="web-app:8760"' in html
    assert "fonts.googleapis" not in html and "<script" not in html
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "unsafe-inline" not in csp
    assert r.headers["Cache-Control"] == "no-store"


def test_create_refuses_bad_input_without_touching_the_server(web):
    token = csrf(web)
    r = web.post("/create", data={"csrf_token": token, "client_name": "bad name!",
                                  "choice": "web-app:720"}, follow_redirects=True)
    assert "Tên chỉ gồm" in r.get_data(as_text=True)
    r = web.post("/create", data={"csrf_token": token, "client_name": "ok",
                                  "choice": "web-app:5"}, follow_redirects=True)
    assert "Thời hạn không hợp lệ" in r.get_data(as_text=True)
    r = web.post("/create", data={"csrf_token": token, "client_name": "ok",
                                  "choice": "nope:720"}, follow_redirects=True)
    assert "Mẫu quyền không tồn tại" in r.get_data(as_text=True)


def test_create_needs_csrf(web):
    r = web.post("/create", data={"client_name": "x", "choice": "web-app:720"})
    assert r.status_code == 302


def test_unknown_download_token_is_gone(web):
    assert web.get("/d/" + "A" * 32).status_code == 410
    assert web.get("/d/short").status_code == 410


def test_admin_login_and_dashboard(web):
    assert web.get("/admin/dashboard").status_code == 302
    token = csrf(web, "/admin")
    r = web.post("/admin", data={"csrf_token": token, "password": "wrong"}, follow_redirects=True)
    assert "Mật khẩu không đúng" in r.get_data(as_text=True)
    r = web.post("/admin", data={"csrf_token": token, "password": "correct horse"}, follow_redirects=True)
    html = r.get_data(as_text=True)
    assert r.status_code == 200
    for section in ("Profile đang hiệu lực", "Đối soát", "Bị tường lửa chặn", "Nhật ký"):
        assert section in html
    assert "management socket" in html  # no OpenVPN here: said so, not a crash


def test_admin_lockout_after_five_failures(web):
    token = csrf(web, "/admin")
    for _ in range(5):
        web.post("/admin", data={"csrf_token": token, "password": "x"})
    r = web.post("/admin", data={"csrf_token": token, "password": "correct horse"}, follow_redirects=True)
    assert "Sai quá nhiều lần" in r.get_data(as_text=True)


def test_bot_imports(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    sys.modules.pop("bot", None)
    bot = importlib.import_module("bot")
    assert callable(bot.main)
