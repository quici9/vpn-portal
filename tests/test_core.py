import ipaddress
import sqlite3
from datetime import timedelta
from pathlib import Path

import pytest
from werkzeug.datastructures import MultiDict

from vpnportal import firewall, openvpn, policy as P, render
from vpnportal.config import Settings
from vpnportal.lifecycle import access_from_form, name_from_telegram, parse_drop_line
from vpnportal.registry import Registry, now

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("VPNP_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("OPENVPN_SERVER_DIR", str(tmp_path / "server"))
    return Settings()


@pytest.fixture()
def policy():
    return P.load(ROOT / "deploy" / "policy.toml")


def acc(*targets, internet=False, everything=False):
    return P.build_access([P.parse_target_text(t) for t in targets], internet, everything)


# ---------------------------------------------------------------- targets
@pytest.mark.parametrize("text,canon", [
    ("192.168.1.26 tcp/443 app.lan", "192.168.1.26 tcp/443 app.lan"),
    ("192.168.1.0/24", "192.168.1.0/24"),
    ("192.168.1.10 22,80", "192.168.1.10 tcp/22,80"),
    ("192.168.1.5 udp/53", "192.168.1.5 udp/53"),
    ("192.168.1.7 tcp+udp/5000-5010", "192.168.1.7 tcp+udp/5000-5010"),
    ("192.168.1.26 all app.lan", "192.168.1.26 all app.lan"),
    ("192.168.1.26 tcp", "192.168.1.26 tcp"),
])
def test_target_text_round_trip(text, canon):
    t = P.parse_target_text(text)
    assert t.to_text() == canon
    assert P.parse_target_text(t.to_text()) == t


@pytest.mark.parametrize("token,canon", [
    ("192.168.1.26:443@app.lan", "192.168.1.26 tcp/443 app.lan"),
    ("192.168.1.5:53/udp", "192.168.1.5 udp/53"),
    ("192.168.1.0/24", "192.168.1.0/24"),
    ("192.168.1.0/24:22", "192.168.1.0/24 tcp/22"),
])
def test_target_token(token, canon):
    assert P.parse_target_token(token).to_text() == canon


@pytest.mark.parametrize("text,msg", [
    ("192.168.1.1/24", "dải này viết là 192.168.1.0/24"),
    ("example.com", "không phải địa chỉ IP"),
    ("1.2.3.4 tcp/0", "ngoài 1–65535"),
    ("1.2.3.4 tcp/x", "không hợp lệ"),
    ("192.168.1.0/24 tcp/443 x.lan", "chỉ gắn được cho một địa chỉ"),
    ("0.0.0.0/0", "Toàn quyền"),
    ("1.2.3.4 sctp/1", "Giao thức"),
    ("1.2.3.4 tcp/1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16", "Tối đa 15"),
    ("1.2.3.4 tcp/443 bad_name.lan", "Tên miền"),
])
def test_target_refused(text, msg):
    with pytest.raises(P.AccessError, match=msg):
        P.parse_target_text(text)


def test_describe_is_for_people():
    assert P.parse_target_text("192.168.1.26 tcp/443 app.lan").describe() == "192.168.1.26 · TCP 443 · app.lan"
    assert P.parse_target_text("192.168.1.0/24").describe() == "192.168.1.0/24 · mọi cổng"
    assert P.parse_target_text("192.168.1.9 udp").describe() == "192.168.1.9 · UDP mọi cổng"


# ---------------------------------------------------------------- breadth and limits
@pytest.mark.parametrize("access,breadth", [
    (acc("192.168.1.26 tcp/443"), "narrow"),
    (acc("192.168.1.26 tcp/443", "192.168.1.10 udp/53"), "narrow"),
    (acc("192.168.1.26 tcp"), "wide"),             # every port of a host
    (acc("192.168.1.26"), "wide"),                 # every protocol
    (acc("192.168.1.0/28 tcp/22"), "wide"),        # a range
    (acc("192.168.1.26 tcp/443", internet=True), "full"),
    (acc(everything=True), "full"),
])
def test_breadth(access, breadth):
    assert access.breadth() == breadth


def test_longer_life_for_narrower_access(policy):
    narrow, wide, full = acc("192.168.1.26 tcp/443"), acc("192.168.1.0/24"), acc(everything=True)
    assert policy.max_hours(narrow) == 365 * 24
    assert policy.max_hours(wide) == 90 * 24
    assert policy.max_hours(full) == 30 * 24
    assert policy.check_hours(narrow, 365 * 24) is None
    assert "tối đa 90 ngày" in policy.check_hours(wide, 91 * 24)
    assert "tối đa 30 ngày" in policy.check_hours(full, 31 * 24)
    assert "ít nhất" in policy.check_hours(narrow, 0)


def test_policy_scope_and_names(policy):
    assert policy.check(acc("192.168.1.26 tcp/443 web.lan")) == []
    (i, msg), = policy.check(acc("10.9.9.9 tcp/22"))
    assert i == 0 and "ngoài phạm vi" in msg
    (_, msg), = policy.check(acc("192.168.1.26 tcp/443 web.example.com"))
    assert ".lan" in msg
    (_, msg), = policy.check(acc("192.168.1.27 tcp/443 app.lan"))   # fixed name of another address
    assert "là tên của 192.168.1.26" in msg
    (_, msg), = policy.check(P.Access())
    assert "ít nhất một địa chỉ" in msg
    assert policy.check(acc(everything=True)) == []
    assert policy.check(P.Access(internet=True)) == []           # Internet only is allowed


def test_access_routes_collapse_and_full_tunnel():
    a = acc("192.168.1.26 tcp/443", "192.168.1.0/24 tcp/22", "192.168.1.27 tcp/80")
    assert [str(n) for n in a.routes()] == ["192.168.1.0/24"]
    assert acc("192.168.1.26 tcp/443", internet=True).routes() == []
    assert acc("192.168.1.26 tcp/443 app.lan").names() == {"app.lan": ipaddress.IPv4Address("192.168.1.26")}


def test_access_json_round_trip():
    a = acc("192.168.1.26 tcp/443 app.lan", "192.168.1.0/24", internet=True)
    assert P.Access.from_json(a.to_json()) == a
    assert P.Access.from_json(acc(everything=True).to_json()).everything


def test_everything_drops_targets_and_duplicates_are_merged():
    assert acc("192.168.1.26 tcp/443", everything=True).targets == ()
    assert len(acc("192.168.1.26 tcp/443", "192.168.1.26 tcp/443").targets) == 1


BASE = {"scope": {"networks": ["192.168.1.0/24"]}, "default": {"targets": ["192.168.1.26 tcp/443"]}}


@pytest.mark.parametrize("data,msg", [
    ({}, "scope.networks"),
    ({"scope": {"networks": ["192.168.1.0/24"]}}, "default"),
    ({**BASE, "limits": {"full_days": 100, "wide_days": 90}}, "full_days <= wide_days"),
    ({**BASE, "presets": [{"id": "x", "targets": ["10.0.0.1 tcp/22"]}]}, "ngoài phạm vi"),
    ({**BASE, "presets": [{"id": "x", "everything": True, "duration": "60d"}]}, "above the limit"),
    ({**BASE, "presets": [{"id": "Bad Id", "everything": True}]}, "bad id"),
    ({**BASE, "colour": 1}, "unknown keys"),
])
def test_bad_policy(data, msg):
    with pytest.raises(P.AccessError, match=msg):
        P.parse(data)


@pytest.mark.parametrize("text,hours", [("8h", 8), ("30d", 720), ("7", 168), (" 2 D ", 48)])
def test_parse_duration(text, hours):
    assert P.parse_duration(text) == hours


def test_format_duration():
    assert P.format_duration(8) == "8 giờ"
    assert P.format_duration(48) == "2 ngày"
    assert P.format_duration(365 * 24) == "1 năm"


# ---------------------------------------------------------------- registry
def test_registry_ip_allocation_and_unique_active_name(settings):
    reg = Registry(settings.db_path)
    ips = settings.static_addresses()
    assert str(ips[0]) == "10.8.0.2" and str(ips[-1]) == "10.8.0.199"
    a = reg.add(name="a", access=acc("192.168.1.26 tcp/443"), ip=reg.free_ip(ips), expires_at=now(),
                cert_expires=None, created_via="cli", created_from="t")
    assert str(a.ip) == "10.8.0.2" and a.access.breadth() == "narrow"
    with pytest.raises(sqlite3.IntegrityError):
        reg.add(name="a", access=acc("192.168.1.0/24"), ip=ips[5], expires_at=now(),
                cert_expires=None, created_via="cli", created_from="t")
    reg.end(a.id, "revoked", "test")
    assert str(reg.free_ip(ips)) == "10.8.0.2"
    assert oct(settings.db_path.stat().st_mode & 0o777) == "0o600"


def test_registry_upgrades_a_version_1_database(settings):
    """The register made by the template version (deployed first) opens and gains columns."""
    settings.state_dir.mkdir(parents=True)
    old = sqlite3.connect(settings.db_path)
    old.executescript("""
        CREATE TABLE clients (id INTEGER PRIMARY KEY, name TEXT NOT NULL, template TEXT NOT NULL,
          ip TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
          cert_expires TEXT, created_via TEXT NOT NULL, created_from TEXT, tg_user_id INTEGER,
          reminded_at TEXT, ended_at TEXT, end_reason TEXT);
        INSERT INTO clients VALUES (1,'dev1','dev','10.8.0.2','active','2026-12-02T13:23:06Z',
          '2026-12-28T07:36:17Z','2026-12-28T07:36:17Z','import','cli:root',NULL,NULL,NULL,NULL);
    """)
    old.commit()
    old.close()
    reg = Registry(settings.db_path)
    (c,) = reg.active()
    assert c.name == "dev1" and c.access is None and c.lock_exempt is False
    assert reg.db.execute("PRAGMA user_version").fetchone()[0] == 2


def test_legacy_template_to_access(tmp_path):
    f = tmp_path / "templates.toml"
    f.write_text('''default_template = "web"
[templates.web]
allow = ["192.168.1.26 tcp/443"]
durations = ["30d"]
[templates.dev]
allow = ["any"]
durations = ["7d"]
internet_via_vpn = true
lock_exempt = true
''')
    web, ex = P.access_from_legacy_template(f, "web")
    assert web.targets[0].to_text() == "192.168.1.26 tcp/443" and not web.full_tunnel and not ex
    dev, ex = P.access_from_legacy_template(f, "dev")
    assert dev.everything and ex
    gone, _ = P.access_from_legacy_template(f, "removed")   # falls back to the default template
    assert gone == web
    assert P.access_from_legacy_template(tmp_path / "missing.toml", "dev") is None


def test_download_is_single_use(settings):
    reg = Registry(settings.db_path)
    c = reg.add(name="a", access=acc("192.168.1.26 tcp/443"), ip=ipaddress.IPv4Address("10.8.0.2"),
                expires_at=now(), cert_expires=None, created_via="cli", created_from="t")
    reg.add_download("tok", c.id, settings.state_dir / "x.ovpn", now() + timedelta(hours=1))
    assert reg.use_download("tok") is True
    assert reg.use_download("tok") is False


# ---------------------------------------------------------------- firewall / ccd / dns
def clients(settings, *accesses, exempt=()):
    reg = Registry(settings.db_path)
    out = []
    for i, a in enumerate(accesses):
        out.append(reg.add(name=f"p{i}", access=a, ip=settings.static_addresses()[i], expires_at=now(),
                           cert_expires=None, created_via="cli", created_from="t", lock_exempt=i in exempt))
    return out


def test_firewall_render(settings, policy):
    cl = clients(settings, acc("192.168.1.26 tcp/443 app.lan", "192.168.1.5 udp/53,123"),
                 acc("192.168.1.0/28"), acc("192.168.1.9 tcp/22", internet=True), acc(everything=True))
    text = firewall.render(settings, policy, cl, locked=False)
    lines = text.splitlines()
    assert lines[0] == "*filter" and lines[-1] == "COMMIT"
    c0, c1, c2, c3 = (firewall.chain_for(c) for c in cl)
    assert f"-A {c0} -d 192.168.1.26/32 -p tcp --dport 443 -j ACCEPT" in lines
    assert f"-A {c0} -d 192.168.1.26/32 -p icmp --icmp-type echo-request -j ACCEPT" in lines
    assert f"-A {c0} -d 192.168.1.5/32 -p udp -m multiport --dports 53,123 -j ACCEPT" in lines
    assert f"-A {c1} -d 192.168.1.0/28 -j ACCEPT" in lines
    assert f"-A {c2} -j VPNP-INET" in lines
    assert f"-A {c3} -j ACCEPT" in lines
    assert "-A VPNP-INET -d 192.168.0.0/16 -j RETURN" in lines and "-A VPNP-INET -j ACCEPT" in lines
    assert "-A VPNP-DEF -d 192.168.1.26/32 -p tcp --dport 443 -j ACCEPT" in lines
    for parent in ("VPNP-FWD", "VPNP-IN"):
        assert f"-A {parent} -s 10.8.0.2/32 -j {c0}" in lines
        i = lines.index(f"-A {parent} -s 10.8.0.0/24 -j VPNP-DEF")
        assert lines[i + 1] == f"-A {parent} -j DROP"
    assert "-A VPNP-IN -s 10.8.0.0/24 -d 10.8.0.1 -p udp --dport 53 -j ACCEPT" in lines
    assert "ESTABLISHED" not in text
    own = [l for l in lines if l.startswith(f"-A {c0} ")]
    assert f'"vpnp-drop c{cl[0].id} "' in own[-2] and own[-1].endswith("REJECT --reject-with icmp-admin-prohibited")


def test_firewall_tcp_udp_and_many_ports(settings, policy):
    ports = ",".join(str(p) for p in range(1000, 1013)) + ",2000-2010"
    (c,) = clients(settings, acc(f"192.168.1.7 tcp+udp/{ports}"))
    lines = firewall.render(settings, policy, [c], locked=False).splitlines()
    mine = [l for l in lines if l.startswith(f"-A {firewall.chain_for(c)} ") and "dport" in l]
    # 15 items is the most one line may hold (parse_ports refuses more): one rule per protocol
    assert len(mine) == 2 and all("1012,2000:2010" in l for l in mine)


def test_firewall_lock_keeps_exempt_only(settings, policy):
    cl = clients(settings, acc("192.168.1.26 tcp/443"), acc(everything=True), exempt=(1,))
    lines = firewall.render(settings, policy, cl, locked=True).splitlines()
    assert not [l for l in lines if l.startswith(f"-A {firewall.chain_for(cl[0])} ") and "ACCEPT" in l]
    assert f"-A {firewall.chain_for(cl[1])} -j ACCEPT" in lines
    assert not [l for l in lines if l.startswith("-A VPNP-DEF ") and "ACCEPT" in l]


def test_ccd_narrow_and_full(settings, policy):
    narrow, full = clients(settings, acc("192.168.1.26 tcp/443 web.lan", "192.168.1.27 tcp/22"),
                           acc(everything=True))
    names = render.all_names(policy, [narrow, full])
    a = render.ccd(settings, policy, narrow, names)
    assert "ifconfig-push 10.8.0.2 255.255.255.0" in a
    assert "push-remove redirect-gateway" in a and "push-remove dhcp-option" in a
    # adjacent hosts are routed as one network; the firewall still allows only the targets
    assert 'push "route 192.168.1.26 255.255.255.254"' in a
    assert 'push "dns server 0 resolve-domains lan"' in a
    b = render.ccd(settings, policy, full, names)
    assert "push-remove" not in b and "route" not in b and b.startswith(render.CCD_MARK)


def test_dnsmasq_serves_policy_and_profile_names(settings, policy):
    (c,) = clients(settings, acc("192.168.1.30 tcp/8080 grafana.lan"))
    text = render.dnsmasq(settings, policy, render.all_names(policy, [c]))
    assert "host-record=app.lan,192.168.1.26" in text
    assert "host-record=grafana.lan,192.168.1.30" in text
    assert "no-resolv" in text and "local=/lan/" in text and "server=" not in text


def test_write_atomic(tmp_path):
    p = tmp_path / "f"
    assert render.write_atomic(p, "a\n") is True
    assert render.write_atomic(p, "a\n") is False
    assert oct(p.stat().st_mode & 0o777) == "0o644"


# ---------------------------------------------------------------- web form
def test_access_from_form(policy):
    form = MultiDict([
        ("t_addr", "192.168.1.26"), ("t_proto", "tcp"), ("t_ports", "443"), ("t_name", "web.lan"),
        ("t_addr", ""), ("t_proto", "tcp"), ("t_ports", ""), ("t_name", ""),          # blank row: skipped
        ("t_addr", "192.168.1.10"), ("t_proto", "all"), ("t_ports", "22"), ("t_name", ""),
    ])
    access, errors, rows = access_from_form(form, policy)
    assert errors == {} and len(rows) == 2
    assert [t.to_text() for t in access.targets] == ["192.168.1.26 tcp/443 web.lan", "192.168.1.10"]


def test_access_from_form_errors_point_at_rows(policy):
    form = MultiDict([("t_addr", "192.168.1.26"), ("t_proto", "tcp"), ("t_ports", "443"), ("t_name", ""),
                      ("t_addr", "10.0.0.1"), ("t_proto", "tcp"), ("t_ports", "22"), ("t_name", ""),
                      ("t_addr", "nope"), ("t_proto", "tcp"), ("t_ports", "22"), ("t_name", "")])
    _, errors, _ = access_from_form(form, policy)
    assert set(errors) == {2} and "không phải địa chỉ IP" in errors[2]
    form = MultiDict([("t_addr", "10.0.0.1"), ("t_proto", "tcp"), ("t_ports", "22"), ("t_name", "")])
    _, errors, _ = access_from_form(form, policy)
    assert "ngoài phạm vi" in errors[0]
    _, errors, _ = access_from_form(MultiDict(), policy)
    assert "ít nhất một địa chỉ" in errors[-1]


# ---------------------------------------------------------------- openvpn helpers
def test_read_index(tmp_path):
    idx = tmp_path / "index.txt"
    idx.write_text(
        "V\t351229000000Z\t\t01\tunknown\t/CN=server_uDWLltxyxt2vPC0V\n"
        "V\t270101000000Z\t\t02\tunknown\t/CN=alice\n"
        "R\t270101000000Z\t260901000000Z\t03\tunknown\t/CN=bob\n"
        "V\t20510101000000Z\t\t04\tunknown\t/CN=carol\n"
        "garbage\n")
    certs = openvpn.read_index(idx)
    assert [(c.name, c.status) for c in certs] == [("alice", "V"), ("bob", "R"), ("carol", "V")]
    assert certs[2].not_after.year == 2051


def test_parse_status3():
    text = ("TITLE\tOpenVPN 2.6\nHEADER\tCLIENT_LIST\t...\n"
            "CLIENT_LIST\talice\t1.2.3.4:5000\t10.8.0.2\t\t100\t200\tThu Dec  2 01:00:00 2026\t1796173200\tUNDEF\t7\t0\tAES-256-GCM\n"
            "END\n")
    (s,) = openvpn.parse_status3(text)
    assert (s.name, s.virtual_address, s.bytes_in, s.bytes_out, s.cid) == ("alice", "10.8.0.2", 100, 200, "7")


def test_parse_drop_line():
    line = ("vpnp-drop c12 IN=tun0 OUT=ens160 MAC= SRC=10.8.0.13 DST=192.168.1.24 LEN=60 "
            "TOS=0x00 PREC=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 SYN")
    assert parse_drop_line(line) == {"tag": "c12", "src": "10.8.0.13", "dst": "192.168.1.24",
                                     "proto": "TCP", "dport": "22"}
    assert parse_drop_line("vpnp-drop def IN=tun0 SRC=10.8.0.5 DST=10.8.0.1 LEN=84 PROTO=ICMP TYPE=8")["dport"] is None
    assert parse_drop_line("something else") is None


def test_name_from_telegram():
    n = name_from_telegram(42, "Nguyen.Van A")
    assert n.startswith("tg_Nguyen_Van_A_") and len(n) <= 64
    assert name_from_telegram(42, None).startswith("tg_42_")


# ---------------------------------------------------------------- lifecycle with fakes
@pytest.fixture()
def portal(settings, policy, monkeypatch):
    """A Portal whose OpenVPN, iptables and systemd are replaced by fakes."""
    from vpnportal import lifecycle
    certs = {}

    def add_client(s, name, cert_days, password, output):
        output.write_text("client\nremote vpn.example 1189 udp\n")
        certs[name] = openvpn.Cert(name, "V", now() + timedelta(days=cert_days), "01")

    monkeypatch.setattr(openvpn, "add_client", add_client)
    monkeypatch.setattr(openvpn, "revoke_client", lambda s, name: certs.pop(name, None))
    monkeypatch.setattr(openvpn, "valid_certs", lambda s: dict(certs))
    monkeypatch.setattr(openvpn, "sessions", lambda s: [])
    monkeypatch.setattr(openvpn, "kill", lambda s, name, message="RESTART": False)
    monkeypatch.setattr(firewall, "apply", lambda *a, **k: None)
    monkeypatch.setattr(lifecycle.Portal, "_refresh_dns", lambda self: False)
    p = lifecycle.Portal(settings, policy)
    p.certs = certs
    return p


def test_issue_cert_length_follows_breadth(portal):
    narrow = portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="t")
    assert (narrow.client.cert_expires - now()).days >= 364          # renewable within a year
    full = portal.issue(name="b", access=acc(everything=True), hours=8, actor="t", via="cli", origin="t")
    assert (full.client.cert_expires - now()).days <= 1               # ends with the profile


def test_names_cannot_be_taken_twice(portal):
    portal.issue(name="a", access=acc("192.168.1.30 tcp/80 grafana.lan"), hours=24, actor="t", via="cli", origin="t")
    from vpnportal.lifecycle import PortalError
    with pytest.raises(PortalError, match="grafana.lan đang được dùng cho 192.168.1.30"):
        portal.issue(name="b", access=acc("192.168.1.31 tcp/80 grafana.lan"), hours=24, actor="t", via="cli", origin="t")
    # the same name for the same address is fine (two people, one service)
    portal.issue(name="c", access=acc("192.168.1.30 tcp/80 grafana.lan"), hours=24, actor="t", via="cli", origin="t")


def test_register_caps_hand_made_certificates(portal):
    portal.certs["old"] = openvpn.Cert("old", "V", now() + timedelta(days=3650), "09")
    c = portal.register_existing("old", acc("192.168.1.26 tcp/443"), actor="t")
    assert (c.expires_at - now()).days <= 365 and (c.cert_expires - now()).days > 3000


def test_update_access_cuts_the_end_date_when_broader(portal):
    portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=300 * 24, actor="t", via="cli", origin="t")
    c = portal.update_access("a", acc(everything=True), actor="t")
    assert (c.expires_at - now()).days <= 30 and c.access.everything


def test_telegram_user_limit(portal):
    from vpnportal.lifecycle import PortalError
    for i in range(5):
        portal.issue(name=f"tg{i}", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="bot",
                     origin="tg", tg_user_id=77)
    with pytest.raises(PortalError, match="5 profile"):
        portal.issue(name="tg5", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="bot",
                     origin="tg", tg_user_id=77)


def test_renew_rules(portal):
    from vpnportal.lifecycle import PortalError
    portal.issue(name="a", access=acc("192.168.1.0/24"), hours=24, actor="t", via="cli", origin="t")
    assert (portal.renew("a", 60 * 24, actor="t").expires_at - now()).days >= 59
    with pytest.raises(PortalError, match="tối đa 90 ngày"):
        portal.renew("a", 91 * 24, actor="t")
    portal.issue(name="b", access=acc(everything=True), hours=8, actor="t", via="cli", origin="t")
    with pytest.raises(PortalError, match="không gia hạn"):
        portal.renew("b", 8, actor="t")


def test_migrate_legacy_template(portal, settings, tmp_path):
    f = tmp_path / "templates.toml"
    f.write_text('default_template = "web"\n[templates.web]\nallow = ["192.168.1.26 tcp/443"]\ndurations = ["30d"]\n'
                 '[templates.dev]\nallow = ["any"]\ndurations = ["7d"]\ninternet_via_vpn = true\nlock_exempt = true\n')
    object.__setattr__(settings, "legacy_templates_file", f)
    reg = portal.reg
    for name, tpl, ip in (("u1", "web", "10.8.0.50"), ("d1", "dev", "10.8.0.51")):
        reg.db.execute("INSERT INTO clients (name, template, ip, state, created_at, expires_at, created_via)"
                       " VALUES (?,?,?,'active','2026-12-01T00:00:00Z','2026-12-30T00:00:00Z','import')", (name, tpl, ip))
    assert sorted(portal.migrate_legacy()) == ["d1", "u1"]
    assert reg.by_name("d1").access.everything and reg.by_name("d1").lock_exempt
    assert reg.by_name("u1").access.targets[0].to_text() == "192.168.1.26 tcp/443"
    assert portal.migrate_legacy() == []   # once only
