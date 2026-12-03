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
    ("1.2.3.4 tcp/x", "không phải giao thức/cổng"),
    ("192.168.1.26 tcp 443", "không phải tên miền"),          # a word that is neither: refused, not dropped
    ("192.168.1.26 tcp/443 x.lan extra", "viết"),
    ("192.168.1.26 all/443", "bỏ trống ô Cổng"),
    ("192.168.1.0/24 tcp/443 x.lan", "chỉ gắn được cho một địa chỉ"),
    ("0.0.0.0/0", "Toàn quyền"),
    ("1.2.3.4 sctp/1", "không phải giao thức/cổng"),
    ("1.2.3.4 tcp/1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16", "Tối đa 15"),
    ("1.2.3.4 tcp/443 bad_name.lan", "Tên miền"),
    ("1.2.3.4 tcp/443 Ж.lan", "Tên miền"),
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
    assert reg.db.execute("PRAGMA user_version").fetchone()[0] == 4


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
    # DNS to the resolver belongs to each profile's chain, not to the whole VPN network
    assert f"-A {c0} -d 10.8.0.1 -p udp --dport 53 -j ACCEPT" in lines
    assert "-A VPNP-DEF -d 10.8.0.1 -p udp --dport 53 -j ACCEPT" in lines
    assert not [l for l in lines if l.startswith("-A VPNP-IN -s 10.8.0.0/24 -d 10.8.0.1")]
    assert "ESTABLISHED" not in text
    own = [l for l in lines if l.startswith(f"-A {c0} ")]
    assert f'"vpnp-drop c{cl[0].id} "' in own[-2] and own[-1].endswith("REJECT --reject-with icmp-admin-prohibited")


def test_firewall_tcp_udp_and_many_ports(settings, policy):
    ports = ",".join(str(p) for p in range(1000, 1013)) + ",2000-2010"
    (c,) = clients(settings, acc(f"192.168.1.7 tcp+udp/{ports}"))
    lines = firewall.render(settings, policy, [c], locked=False).splitlines()
    mine = [l for l in lines if l.startswith(f"-A {firewall.chain_for(c)} ") and "dport" in l and "-d 10.8.0.1 " not in l]
    # 15 items is the most one line may hold (parse_ports refuses more): one rule per protocol
    assert len(mine) == 2 and all("1012,2000:2010" in l for l in mine)


def test_firewall_lock_keeps_exempt_only(settings, policy):
    cl = clients(settings, acc("192.168.1.26 tcp/443"), acc(everything=True), exempt=(1,))
    lines = firewall.render(settings, policy, cl, locked=True).splitlines()
    # nothing at all for a locked profile, not even DNS (the resolver may forward upstream)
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
        ("t_addr", "192.168.1.10"), ("t_proto", "all"), ("t_ports", ""), ("t_name", ""),
    ])
    access, errors, rows = access_from_form(form, policy)
    assert errors == {} and len(rows) == 2
    assert [t.to_text() for t in access.targets] == ["192.168.1.26 tcp/443 web.lan", "192.168.1.10"]
    # ports typed with "every protocol" are refused, not silently dropped
    form = MultiDict([("t_addr", "192.168.1.10"), ("t_proto", "all"), ("t_ports", "22"), ("t_name", "")])
    _, errors, _ = access_from_form(form, policy)
    assert "bỏ trống ô Cổng" in errors[0]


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


# ---------------------------------------------------------------- review fixes
@pytest.mark.parametrize("bad", ["x\n.lan", "a\nb.lan", "a b.lan", "x\t.lan", "x\r.lan", "ä.lan", "-x.lan", "x..lan"])
def test_names_with_control_or_odd_characters_are_refused(bad):
    with pytest.raises(P.AccessError):
        P.normalize_name(bad)
    with pytest.raises(P.AccessError):
        P.make_target("192.168.1.26", "tcp", "443", bad)


def test_profile_names(portal):
    from vpnportal.lifecycle import name_problem
    for ok_name in ("nguyenvana_laptop", "a", "A-1_b"):
        assert name_problem(ok_name) is None
    for bad in ("", "x\n", "-output", "--output", "_x", "DEFAULT", "default", "server", "Server_abc", "a" * 65, "a b", "ă"):
        assert name_problem(bad), bad
    from vpnportal.lifecycle import PortalError
    with pytest.raises(PortalError, match="dành riêng"):
        portal.issue(name="DEFAULT", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="1.2.3.4")
    assert not (portal.s.ccd_dir / "DEFAULT").exists()


def test_poisoned_row_does_not_take_the_register_down(settings):
    reg = Registry(settings.db_path)
    reg.add(name="good", access=acc("192.168.1.26 tcp/443"), ip=settings.static_addresses()[0], expires_at=now(),
            cert_expires=None, created_via="cli", created_from="t")
    reg.db.execute("INSERT INTO clients (name, template, ip, state, created_at, expires_at, created_via, access)"
                   " VALUES ('bad','narrow','10.8.0.9','active','2026-12-01T00:00:00Z','2026-12-30T00:00:00Z','web',?)",
                   ('{"targets": ["192.168.1.26 tcp/443 x\\n.lan"]}',))
    rows = {c.name: c for c in reg.active()}
    assert set(rows) == {"good", "bad"}
    assert rows["bad"].access is None and rows["bad"].access_error


def test_access_json_is_structured_and_reads_the_earlier_text_form():
    a = acc("192.168.1.26 tcp/443 app.lan", "192.168.1.0/24")
    import json
    d = json.loads(a.to_json())
    assert d["targets"][0] == {"net": "192.168.1.26/32", "proto": "tcp", "ports": ["443"], "name": "app.lan"}
    assert P.Access.from_json(a.to_json()) == a
    old = '{"targets": ["192.168.1.26 tcp/443 app.lan", "192.168.1.0/24"], "internet": false, "everything": false}'
    assert P.Access.from_json(old) == a


def test_many_ports_are_not_narrow():
    assert acc("192.168.1.26 tcp/8000-8050").breadth() == "narrow"
    assert acc("192.168.1.26 tcp/1-65535").breadth() == "wide"
    assert acc("192.168.1.26 tcp/1000-1100").breadth() == "wide"


def test_ports_accept_spaces_and_refuse_glued_numbers():
    assert P.parse_ports("80 443") == ("80", "443")
    assert P.parse_ports("80, 443 8000-8010") == ("80", "443", "8000:8010")


def test_policy_sections_are_strict(policy):
    base = {"scope": {"networks": ["192.168.1.0/24"]}, "default": {"targets": ["192.168.1.26 tcp/443"]}}
    with pytest.raises(P.AccessError, match="unknown keys"):
        P.parse({**base, "scope": {"networks": ["192.168.1.0/24"], "alow_internet": False}})
    with pytest.raises(P.AccessError, match="true or false"):
        P.parse({**base, "scope": {"networks": ["192.168.1.0/24"], "allow_everything": "false"}})
    with pytest.raises(P.AccessError, match="unknown keys"):
        P.parse({**base, "presets": [{"id": "x", "targets": ["192.168.1.26 tcp/443"], "duraton": "1d"}]})
    # a limit lowered below a quick fill's duration shortens the fill, the policy still loads
    p = P.parse({**base, "limits": {"narrow_days": 30, "wide_days": 30, "full_days": 30},
                 "presets": [{"id": "x", "targets": ["192.168.1.26 tcp/443"], "duration": "180d"}]})
    assert p.presets[0].hours == 30 * 24


def test_full_tunnel_profiles_keep_the_servers_dns(settings, policy):
    (full, inet) = clients(settings, acc(everything=True), acc("192.168.1.26 tcp/443", internet=True))
    names = render.all_names(policy, [full, inet])
    for c in (full, inet):
        assert "dns server" not in render.ccd(settings, policy, c, names)


def test_dnsmasq_forwards_to_upstream_when_listed(settings):
    pol_ = P.parse({"scope": {"networks": ["192.168.1.0/24"]}, "default": {"targets": ["192.168.1.26 tcp/443"]},
                    "dns": {"upstream": ["1.1.1.1", "1.0.0.1"]}, "names": {"app.lan": "192.168.1.26"}})
    text = render.dnsmasq(settings, pol_, dict(pol_.names))
    assert "server=1.1.1.1" in text and "server=1.0.0.1" in text and "local=/lan/" in text


def test_form_with_an_all_protocol_row_keeps_rows_aligned(policy):
    # the browser sends every row's ports field (readonly, not disabled)
    form = MultiDict([("t_addr", "192.168.1.0/28"), ("t_proto", "all"), ("t_ports", ""), ("t_name", ""),
                      ("t_addr", "192.168.1.10"), ("t_proto", "tcp"), ("t_ports", "22"), ("t_name", ""),
                      ("t_addr", "192.168.1.26"), ("t_proto", "tcp"), ("t_ports", "443"), ("t_name", "app.lan")])
    access, errors, _ = access_from_form(form, policy)
    assert errors == {}
    assert [t.to_text() for t in access.targets] == ["192.168.1.0/28", "192.168.1.10 tcp/22", "192.168.1.26 tcp/443 app.lan"]


def test_form_full_access_ignores_hidden_rows(policy):
    form = MultiDict([("t_addr", "nonsense"), ("t_proto", "tcp"), ("t_ports", "x"), ("t_name", ""), ("everything", "1")])
    access, errors, _ = access_from_form(form, policy)
    assert errors == {} and access.everything


def test_renew_stops_at_the_certificate(portal):
    portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="t")
    c = portal.reg.by_name("a")
    portal.reg.db.execute("UPDATE clients SET cert_expires=? WHERE id=?",
                          ((now() + timedelta(days=40)).strftime("%Y-%m-%dT%H:%M:%SZ"), c.id))
    c = portal.renew("a", 365 * 24, actor="t")                 # what /renew without a duration asks for
    assert 39 <= (c.expires_at - now()).days <= 40


def test_expiry_leaves_a_profile_renewed_meanwhile(portal):
    portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="t")
    c = portal.reg.by_name("a")
    portal.reg.db.execute("UPDATE clients SET expires_at='2020-01-01T00:00:00Z' WHERE id=?", (c.id,))
    stale = portal.reg.active()                        # what expire_due saw before taking the lock
    portal.reg.set_expiry(c.id, now() + timedelta(days=5))   # renewed in between
    from unittest import mock
    with mock.patch.object(portal.reg, "active", return_value=stale):
        assert portal.expire_due() == []
    assert portal.reg.by_name("a").state == "active"


def test_reconcile_finishes_a_failed_revoke(portal):
    portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="t")
    c = portal.reg.by_name("a")
    portal.reg.end(c.id, "revoked", "test")             # register says ended, certificate still valid
    kinds = {f.kind: f for f in portal.reconcile(fix=True, only={"revoke-pending"})}
    assert kinds["revoke-pending"].fixed and "a" not in portal.certs


def test_unused_web_profile_is_freed_after_the_download_window(portal):
    issued = portal.issue(name="w", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="1.2.3.4")
    portal.reg.db.execute("UPDATE downloads SET expires_at='2020-01-01T00:00:00Z'")
    found = {f.kind: f for f in portal.reconcile(fix=True, only={"old-download", "never-downloaded"})}
    assert found["never-downloaded"].fixed and portal.reg.by_name("w") is None
    assert not issued.path.exists()


def test_web_profiles_per_address_are_capped(portal):
    from vpnportal.lifecycle import PortalError
    for i in range(10):
        portal.issue(name=f"w{i}", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="9.9.9.9")
    with pytest.raises(PortalError, match="10 profile"):
        portal.issue(name="w10", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="9.9.9.9")
    portal.issue(name="other", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="8.8.8.8")


def test_issue_works_from_another_thread(portal):
    """The bot hands the portal to asyncio.to_thread."""
    import asyncio
    issued = asyncio.run(asyncio.to_thread(portal.issue, name="th", access=acc("192.168.1.26 tcp/443"), hours=24,
                                           actor="t", via="bot", origin="tg", tg_user_id=1))
    assert issued.client.name == "th"


def test_migration_keeps_the_template_id(portal, settings, tmp_path):
    f = tmp_path / "templates.toml"
    f.write_text('default_template = "web"\n[templates.web]\nallow = ["192.168.1.26 tcp/443"]\ndurations = ["30d"]\n')
    object.__setattr__(settings, "legacy_templates_file", f)
    portal.reg.db.execute("INSERT INTO clients (name, template, ip, state, created_at, expires_at, created_via)"
                          " VALUES ('u1','web','10.8.0.50','active','2026-12-01T00:00:00Z','2026-12-30T00:00:00Z','import')")
    portal.migrate_legacy()
    row = portal.reg.db.execute("SELECT template FROM clients WHERE name='u1'").fetchone()
    assert row[0] == "web"          # the version with templates still reads it if reinstalled


# ---------------------------------------------------------------- second review round
def test_bad_preset_is_left_out_with_a_warning():
    p = P.parse({**BASE, "presets": [{"id": "x", "targets": ["10.0.0.1 tcp/22"]},
                                     {"id": "y", "targets": ["192.168.1.26 tcp/443"]}]})
    assert [x.id for x in p.presets] == ["y"] and "preset x left out" in p.warnings[0]
    p = P.parse({**BASE, "scope": {"networks": ["192.168.1.0/24"], "allow_everything": False},
                 "presets": [{"id": "full", "everything": True}]})
    assert p.presets == () and p.warnings
    p = P.parse({**BASE, "limits": {"min_hours": 24}, "presets": [{"id": "z", "targets": ["192.168.1.26 tcp/443"],
                                                                   "duration": "8h"}]})
    assert p.presets[0].hours == 24      # raised to the minimum, not refused later


@pytest.mark.parametrize("bad", ["30dxyz", "2w", "1y", "6 months", "8h30m", "1000000", "7; rm -rf /"])
def test_duration_must_match_entirely(bad):
    with pytest.raises(P.AccessError):
        P.parse_duration(bad)


def test_ports_with_spaces_and_empty_lists():
    assert P.parse_ports("8000 - 8100") == ("8000:8100",) == P.parse_ports("8000 -8100")
    for bad in (",", " , ", ",,"):
        with pytest.raises(P.AccessError):
            P.parse_ports(bad)
    for bad in ("192.168.1.26:", "192.168.1.26:@x.lan", "192.168.1.26:/udp"):
        with pytest.raises(P.AccessError):
            P.parse_target_token(bad)


def test_ports_add_up_per_address_across_lines():
    lines = [f"192.168.1.26 tcp/{a}-{a + 49}" for a in (1000, 2000, 3000)]    # 150 ports, 50 per line
    assert acc(*lines).breadth() == "wide"
    assert acc("192.168.1.26 tcp/1000-1049", "192.168.1.27 tcp/1000-1049").breadth() == "narrow"


def test_full_tunnel_gets_the_resolver_only_when_it_forwards(settings):
    with_up = P.parse({**BASE, "dns": {"upstream": ["1.1.1.1"]}, "names": {"app.lan": "192.168.1.26"}})
    without = P.parse({**BASE, "names": {"app.lan": "192.168.1.26"}})
    (c,) = clients(settings, acc(everything=True))
    assert 'push "dns server 0 address 10.8.0.1"' in render.ccd(settings, with_up, c, {})
    assert "resolve-domains" not in render.ccd(settings, with_up, c, {})
    assert "dns server" not in render.ccd(settings, without, c, {})


def test_load_live_keeps_the_last_good_policy(tmp_path):
    f = tmp_path / "policy.toml"
    f.write_text((ROOT / "deploy" / "policy.toml").read_text())
    good = P.load_live(f, tmp_path / "state")
    assert (tmp_path / "state" / "policy.last-good.toml").exists()
    f.write_text(f.read_text() + "\n[scope2]\nx = 1\n")             # a broken edit
    with pytest.raises(P.AccessError):
        P.load(f)
    assert P.load_live(f, tmp_path / "state") == good


def test_revoke_pending_matches_the_certificate_serial(portal):
    portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="t")
    assert portal.reg.by_name("a").cert_serial == "01"
    portal.revoke("a", actor="t")
    # someone makes "a" again by hand: a different certificate with the same name
    portal.certs["a"] = openvpn.Cert("a", "V", now() + timedelta(days=30), "77")
    found = {f.kind: f for f in portal.reconcile(fix=True, only={"revoke-pending"})}
    assert "revoke-pending" not in found and "a" in portal.certs        # left alone
    assert {f.kind for f in portal.reconcile(fix=False)} >= {"unregistered-cert"}


def test_unreadable_pki_changes_nothing(portal, monkeypatch):
    portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="t")

    def broken(s):
        raise openvpn.PkiError("cannot read index.txt")
    monkeypatch.setattr(openvpn, "valid_certs", broken)
    found = portal.reconcile(fix=True)
    assert [f.kind for f in found] == ["pki-unreadable"]
    assert portal.reg.by_name("a").state == "active"


def test_read_index_refuses_a_missing_file(tmp_path):
    with pytest.raises(openvpn.PkiError):
        openvpn.read_index(tmp_path / "missing.txt")


def test_server_certificate_is_found_from_server_conf(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENVPN_SERVER_DIR", str(tmp_path))
    (tmp_path / "server.conf").write_text("port 1189\ncert server_uDWL.crt\nkey server_uDWL.key\n")
    (tmp_path / "easy-rsa" / "pki").mkdir(parents=True)
    (tmp_path / "easy-rsa" / "pki" / "index.txt").write_text(
        "V\t351229000000Z\t\t01\tunknown\t/CN=server_uDWL\n"
        "V\t270101000000Z\t\t02\tunknown\t/CN=server_backup\n")
    assert set(openvpn.valid_certs(Settings())) == {"server_backup"}   # a client cert, reported


def test_reserved_name_rows_are_revoked_and_foreign_ccd_is_kept(portal):
    reg = portal.reg
    reg.db.execute("INSERT INTO clients (name, template, ip, state, created_at, expires_at, created_via, access)"
                   " VALUES ('DEFAULT','narrow','10.8.0.40','active','2026-12-01T00:00:00Z','2030-01-01T00:00:00Z','web',?)",
                   (acc(everything=True).to_json(),))
    portal.s.ccd_dir.mkdir(parents=True, exist_ok=True)
    (portal.s.ccd_dir / "DEFAULT").write_text("# written by the operator\npush-reset\n")
    portal.sync()
    assert (portal.s.ccd_dir / "DEFAULT").read_text().startswith("# written by the operator")
    found = {f.kind: f for f in portal.reconcile(fix=True, only={"reserved-name"})}
    assert found["reserved-name"].fixed and portal.reg.by_name("DEFAULT") is None
    assert (portal.s.ccd_dir / "DEFAULT").exists()          # the operator's file is not removed


def test_unreadable_access_is_not_rewritten_by_sync(portal, settings, tmp_path):
    f = tmp_path / "templates.toml"
    f.write_text('default_template = "dev"\n[templates.dev]\nallow = ["any"]\ndurations = ["7d"]\ninternet_via_vpn = true\n')
    object.__setattr__(settings, "legacy_templates_file", f)
    portal.reg.db.execute("INSERT INTO clients (name, template, ip, state, created_at, expires_at, created_via, access)"
                          " VALUES ('x','dev','10.8.0.41','active','2026-12-01T00:00:00Z','2026-12-30T00:00:00Z','web','{bad json')")
    portal.sync()
    raw = portal.reg.db.execute("SELECT access FROM clients WHERE name='x'").fetchone()[0]
    assert raw == "{bad json"
    assert "bad-access" in {f.kind for f in portal.reconcile(fix=False)}


def test_names_starting_with_underscore_stay_manageable(portal):
    portal.certs["_old"] = openvpn.Cert("_old", "V", now() + timedelta(days=30), "05")
    c = portal.register_existing("_old", acc("192.168.1.26 tcp/443"), actor="t")
    assert c.name == "_old"
    portal.revoke("_old", actor="t")
    assert "_old" not in portal.certs
    from vpnportal.lifecycle import PortalError, name_problem
    assert name_problem("_new")                                   # but new names start with a letter or digit
    with pytest.raises(PortalError):
        portal.revoke("-x", actor="t")


def test_per_address_cap_counts_one_day(portal):
    from vpnportal.lifecycle import PortalError
    for i in range(10):
        portal.issue(name=f"w{i}", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="9.9.9.9")
    with pytest.raises(PortalError, match="24 giờ"):
        portal.issue(name="w10", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="9.9.9.9")
    portal.reg.db.execute("UPDATE clients SET created_at='2020-01-01T00:00:00Z'")   # a day later
    portal.issue(name="w11", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="9.9.9.9")


def test_last_addresses_are_kept_for_operators(portal, monkeypatch):
    from vpnportal.lifecycle import PortalError
    monkeypatch.setattr(portal, "_free_count", lambda: 20)
    with pytest.raises(PortalError, match="Sắp hết địa chỉ"):
        portal.issue(name="w", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="1.1.1.1")
    portal.issue(name="ops", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="cli")


def test_failed_certificate_revoke_is_reported(portal, monkeypatch):
    from vpnportal.lifecycle import PortalError
    portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="t")

    def fail(s, name):
        raise openvpn.InstallerError("gen-crl failed")
    monkeypatch.setattr(openvpn, "revoke_client", fail)
    with pytest.raises(PortalError, match="thu hồi chứng chỉ lỗi"):
        portal.revoke("a", actor="t")
    assert portal.reg.by_name("a") is None                         # out of the register and the firewall


# ---------------------------------------------------------------- third review round
def test_wrong_structure_is_an_error_and_falls_back(tmp_path):
    bad = {**BASE, "presets": {"x": {"targets": ["192.168.1.26 tcp/443"]}}}   # a table, not a list
    with pytest.raises(P.AccessError, match="wrong structure"):
        P.parse(bad)
    f = tmp_path / "policy.toml"
    f.write_text((ROOT / "deploy" / "policy.toml").read_text())
    good = P.load_live(f, tmp_path / "state")
    f.write_text(f.read_text().replace("[[presets]]", "[presets.legacy]", 1))
    assert P.load_live(f, tmp_path / "state") == good


def test_legacy_conversion_never_widens(tmp_path):
    f = tmp_path / "templates.toml"
    f.write_text('default_template = "a"\n[templates.a]\nallow = ["192.168.1.26 tcp/443", "192.168.1.9 icmp"]\n'
                 'durations = ["1d"]\ninternet_via_vpn = true\n'
                 '[templates.b]\nallow = ["192.168.1.26 tcp/443", "internet"]\ndurations = ["1d"]\ninternet_via_vpn = true\n')
    a, _ = P.access_from_legacy_template(f, "a")
    assert [t.to_text() for t in a.targets] == ["192.168.1.26 tcp/443"] and not a.internet
    b, _ = P.access_from_legacy_template(f, "b")
    assert b.internet


def test_portal_converts_template_rows_as_soon_as_it_opens(settings, policy, tmp_path, monkeypatch):
    from vpnportal import lifecycle
    monkeypatch.setattr(openvpn, "sessions", lambda s: [])
    monkeypatch.setattr(openvpn, "valid_certs", lambda s: {"dev1": openvpn.Cert("dev1", "V", now() + timedelta(days=3650), "0A")})
    monkeypatch.setattr(firewall, "apply", lambda *a, **k: None)
    monkeypatch.setattr(lifecycle.Portal, "_refresh_dns", lambda self: False)
    f = tmp_path / "templates.toml"
    f.write_text('default_template = "dev"\n[templates.dev]\nallow = ["any"]\ndurations = ["7d"]\n'
                 'internet_via_vpn = true\nlock_exempt = true\n')
    object.__setattr__(settings, "legacy_templates_file", f)
    reg = Registry(settings.db_path)
    reg.db.execute("INSERT INTO clients (name, template, ip, state, created_at, expires_at, created_via)"
                   " VALUES ('dev1','dev','10.8.0.2','active','2026-12-01T00:00:00Z','2036-12-01T00:00:00Z','import')")
    p = lifecycle.Portal(settings, policy, reg)          # no sync: opening is enough
    c = p.reg.by_name("dev1")
    assert c.access.everything and c.lock_exempt
    assert (c.expires_at - now()).days <= 30             # capped to the breadth, not the 10-year certificate
    p.sync()
    assert p.reg.by_name("dev1").cert_serial == "0A"     # so a failed revoke is retried for it too


def test_only_default_is_revoked_automatically(portal):
    for name, ip in (("DEFAULT", "10.8.0.40"), ("default", "10.8.0.41"), ("Server_x", "10.8.0.42")):
        portal.reg.db.execute("INSERT INTO clients (name, template, ip, state, created_at, expires_at, created_via, access)"
                              " VALUES (?, 'narrow', ?, 'active', '2026-12-01T00:00:00Z', '2030-01-01T00:00:00Z', 'web', ?)",
                              (name, ip, acc("192.168.1.26 tcp/443").to_json()))
    found = portal.reconcile(fix=True, only={"reserved-name"})
    assert {f.subject for f in found if f.kind == "reserved-name" and f.fixed} == {"DEFAULT"}
    assert {f.subject for f in found if f.kind == "reserved-name-report"} == {"default", "Server_x"}


def test_a_foreign_ccd_file_blocks_the_name(portal):
    from vpnportal.lifecycle import PortalError
    portal.s.ccd_dir.mkdir(parents=True, exist_ok=True)
    (portal.s.ccd_dir / "ops").write_text("# written by hand\nifconfig-push 10.8.0.250 255.255.255.0\n")
    with pytest.raises(PortalError, match="đang được dùng"):
        portal.issue(name="ops", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="cli", origin="t")
    assert "written by hand" in (portal.s.ccd_dir / "ops").read_text()


# ---------------------------------------------------------------- notes, owner's links, quick fills
def test_quick_fills_are_imported_once_then_kept_in_the_register(settings, policy, portal):
    from vpnportal import lifecycle
    ids = [p.id for p in portal.policy.presets]
    assert ids == [p.id for p in policy.presets] and ids          # imported from the file
    portal.delete_preset(ids[0], actor="t")
    again = lifecycle.Portal(settings, policy, portal.reg)         # the file still lists it
    assert [p.id for p in again.policy.presets] == ids[1:]


def test_quick_fill_save_rename_move_and_checks(portal):
    from vpnportal import lifecycle
    from vpnportal.lifecycle import PortalError
    portal.save_preset("db", "Cơ sở\x00 dữ liệu\n", "", acc("192.168.1.40 tcp/5432"), 30 * 24, actor="t")
    p = lifecycle.Portal(portal.s, portal.policy, portal.reg)
    got = p.policy.preset("db")
    assert got.title == "Cơ sở dữ liệu" and got.hours == 720 and [x.id for x in p.policy.presets][-1] == "db"
    portal.save_preset("pg", "Postgres", "", acc("192.168.1.40 tcp/5432"), 24, actor="t", replaces="db")
    portal.move_preset("pg", -10, actor="t")
    p = lifecycle.Portal(portal.s, portal.policy, portal.reg)
    assert p.policy.preset("db") is None and p.policy.presets[0].id == "pg"
    for pid, msg in (("internet", "trùng"), ("30d", "trùng"), ("-bad", "chữ thường"), ("ssh", "Đã có")):
        with pytest.raises(PortalError, match=msg):
            portal.save_preset(pid, "x", "", acc("192.168.1.40 tcp/22"), 24, actor="t")
    with pytest.raises(PortalError, match="ngoài phạm vi"):
        portal.save_preset("far", "x", "", acc("10.9.9.9 tcp/22"), 24, actor="t")
    with pytest.raises(PortalError, match="tối đa"):
        portal.save_preset("long", "x", "", acc(everything=True), 365 * 24, actor="t")
    with pytest.raises(PortalError, match="tên hiển thị"):
        portal.save_preset("empty", " \n", "", acc("192.168.1.40 tcp/22"), 24, actor="t")


def test_unreadable_quick_fill_is_skipped_with_a_warning(portal):
    from vpnportal import lifecycle
    portal.reg.db.execute("INSERT INTO presets (id, title, access, hours, updated_at) VALUES ('bad','x','{nope',24,'x')")
    p = lifecycle.Portal(portal.s, portal.policy, portal.reg)
    assert p.policy.preset("bad") is None and any("bad" in w for w in p.policy.warnings)


def test_owner_link_note_and_last_seen(portal, monkeypatch):
    from vpnportal.lifecycle import manage_digest
    issued = portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web",
                          origin="1.2.3.4", note="  Anh A\tphòng 3 =cmd\x07 ")
    assert issued.manage_token and portal.by_manage_token(issued.manage_token).name == "a"
    row = portal.reg.db.execute("SELECT note, manage_hash FROM clients WHERE name='a'").fetchone()
    assert row[0] == "Anh A phòng 3 =cmd" and row[1] == manage_digest(issued.manage_token)
    assert issued.manage_token not in str(list(portal.reg.db.execute("SELECT * FROM clients")))
    assert portal.by_manage_token("x" * 43) is None and portal.by_manage_token("x" * 500) is None
    new = portal.new_manage_link("a", actor="t")
    assert portal.by_manage_token(issued.manage_token) is None and portal.by_manage_token(new).name == "a"
    portal.set_note("a", "x" * 500, actor="t")
    assert len(portal.reg.by_name("a").note) == 120
    sess = openvpn.Session("a", "1.2.3.4:5", "10.8.0.2", now(), 0, 0)
    monkeypatch.setattr(openvpn, "sessions", lambda s: [sess])
    assert portal.touch_seen() and portal.reg.by_name("a").last_seen is not None
    portal.revoke("a", actor="t")
    assert portal.by_manage_token(new) is None                     # the link ends with the profile


# ---------------------------------------------------------------- names shown, reissue
def test_official_names_are_shown_with_their_address(policy):
    shown = policy.with_names(acc("192.168.1.26 tcp/443"))
    assert shown.summary() == ["192.168.1.26 · TCP 443 · app.lan"]
    # an own name and a network stay as they are
    assert policy.with_names(acc("192.168.1.26 tcp/443 web.lan")).targets[0].name == "web.lan"
    assert policy.with_names(acc("192.168.1.0/24 tcp/22")).targets[0].name is None


def test_reissue_keeps_the_profile_and_renews_the_certificate(portal):
    from vpnportal.lifecycle import PortalError
    first = portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="t",
                         note="Kế toán")
    c = portal.reg.by_name("a")
    portal.reg.set_certificate(c.id, now() + timedelta(days=2), now() + timedelta(days=2), "01")
    with pytest.raises(PortalError, match="Cấp lại chứng chỉ"):
        portal.renew("a", 24 * 30, actor="t")
    again = portal.reissue("a", 24 * 60, actor="t")
    c2 = portal.reg.by_name("a")
    assert (c2.id, c2.ip, c2.note) == (c.id, c.ip, "Kế toán") and c2.has_manage_link
    assert (c2.cert_expires - now()).days >= 364 and 59 <= (c2.expires_at - now()).days <= 60
    assert again.password != first.password and again.path.exists() and not first.path.exists()
    assert [d["token"] for d in portal.reg.downloads()] == [again.token]
    portal.renew("a", 24 * 90, actor="t")                    # renewable again
    assert portal.reg.db.execute("SELECT count(*) FROM audit WHERE action='reissue'").fetchone()[0] == 1
    # a full profile gets a certificate as long as it lives
    portal.issue(name="b", access=acc(everything=True), hours=8, actor="t", via="cli", origin="t")
    portal.reissue("b", 24 * 30, actor="t")
    assert 29 <= (portal.reg.by_name("b").cert_expires - now()).days <= 30
    with pytest.raises(PortalError):
        portal.reissue("b", 24 * 31, actor="t")
    with pytest.raises(PortalError, match="Không có"):
        portal.reissue("nobody", 24, actor="t")


def test_a_reissued_file_left_untaken_does_not_end_the_profile(portal):
    portal.issue(name="a", access=acc("192.168.1.26 tcp/443"), hours=24, actor="t", via="web", origin="t")
    portal.reg.db.execute("UPDATE clients SET created_at=? WHERE name='a'",
                          ((now() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),))
    portal.reissue("a", 24 * 30, actor="t")
    portal.reg.db.execute("UPDATE downloads SET expires_at=?", ((now() - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),))
    found = {f.kind for f in portal.reconcile(fix=True)}
    assert "old-download" in found and "never-downloaded" not in found
    assert portal.reg.by_name("a").state == "active"
