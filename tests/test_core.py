import ipaddress
from datetime import timedelta
from pathlib import Path

import pytest

from vpnportal import firewall, openvpn, render, templates
from vpnportal.config import Settings
from vpnportal.lifecycle import name_from_telegram, parse_drop_line
from vpnportal.registry import Registry, now

ROOT = Path(__file__).resolve().parent.parent


def settings(tmp_path: Path) -> Settings:
    import os
    os.environ["VPNP_STATE_DIR"] = str(tmp_path / "state")
    os.environ["OPENVPN_SERVER_DIR"] = str(tmp_path / "server")
    return Settings()


def catalog():
    return templates.load(ROOT / "deploy" / "templates.toml")


# ---------------------------------------------------------------- templates
def test_shipped_templates_load():
    cat = catalog()
    assert cat.default_template == "web-app"
    web = cat.get("web-app")
    assert not web.full and web.renewable and web.dns
    assert web.max_hours == 365 * 24
    assert [str(n) for n in web.routes()] == ["192.168.1.26/32"]
    assert cat.get("dev").full and cat.get("dev").routes() == []
    assert cat.dns_domains() == ["lan"]


@pytest.mark.parametrize("text,kind,proto,ports", [
    ("192.168.1.26 tcp/443", "net", "tcp", ("443",)),
    ("192.168.1.0/24 tcp/22,80-90", "net", "tcp", ("22", "80:90")),
    ("10.0.0.5", "net", "any", ()),
    ("10.0.0.5 icmp", "net", "icmp", ()),
    ("any", "any", "any", ()),
    ("internet", "internet", "any", ()),
])
def test_parse_rule(text, kind, proto, ports):
    r = templates.parse_rule(text)
    assert (r.kind, r.proto, r.ports) == (kind, proto, ports)


@pytest.mark.parametrize("text", [
    "", "192.168.1.0/23 tcp/1", "192.168.1.1/24", "0.0.0.0/0", "1.2.3.4 tcp/0",
    "1.2.3.4 tcp/70000", "1.2.3.4 tcp/90-80", "1.2.3.4 sctp/1", "1.2.3.4 icmp/8",
    "any tcp/443", "host.lan tcp/443", "1.2.3.4 tcp/443 extra",
])
def test_parse_rule_refuses(text):
    with pytest.raises(templates.TemplateError):
        templates.parse_rule(text)


def base(**t):
    tpl = {"allow": ["10.0.0.1 tcp/443"], "durations": ["1d"]}
    tpl.update(t)
    return {"default_template": "a", "templates": {"a": tpl}}


@pytest.mark.parametrize("data,msg", [
    (base(allow=["any"]), "internet_via_vpn"),
    (base(allow=["internet"]), "internet_via_vpn"),
    (base(durations=[]), "durations"),
    (base(durations=["5m"]), "duration"),
    (base(allow=[]), "allow"),
    (base(colour="red"), "unknown"),
    ({**base(), "default_template": "zz"}, "default_template"),
    ({"default_template": "a", "templates": {"a": {"allow": ["any"], "durations": ["1d"],
                                                  "internet_via_vpn": True}}}, "must not"),
    ({**base(), "names": {"bad name": "1.2.3.4"}}, "DNS name"),
    ({**base(), "names": {"x.lan": "999.1.1.1"}}, "IPv4"),
    ({"default_template": "A_B", "templates": {"A_B": base()["templates"]["a"]}}, "template id"),
])
def test_bad_catalog(data, msg):
    with pytest.raises(templates.TemplateError, match=msg):
        templates.parse(data)


def test_routes_drop_covered_networks():
    t = templates.parse(base(allow=["192.168.1.0/24 tcp/22", "192.168.1.26 tcp/443",
                                    "10.1.0.0/16"])).get("a")
    assert [str(n) for n in t.routes()] == ["10.1.0.0/16", "192.168.1.0/24"]


# ---------------------------------------------------------------- registry
def test_registry_ip_allocation_and_unique_active_name(tmp_path):
    s = settings(tmp_path)
    reg = Registry(s.db_path)
    ips = s.static_addresses()
    assert str(ips[0]) == "10.8.0.2" and str(ips[-1]) == "10.8.0.199"
    a = reg.add(name="a", template="web-app", ip=reg.free_ip(ips), expires_at=now(),
                cert_expires=None, created_via="cli", created_from="t")
    assert str(a.ip) == "10.8.0.2"
    assert str(reg.free_ip(ips)) == "10.8.0.3"
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        reg.add(name="a", template="x", ip=ips[5], expires_at=now(), cert_expires=None,
                created_via="cli", created_from="t")
    reg.end(a.id, "revoked", "test")
    assert str(reg.free_ip(ips)) == "10.8.0.2"  # address returns to the pool
    b = reg.add(name="a", template="x", ip=ips[0], expires_at=now(), cert_expires=None,
                created_via="cli", created_from="t")  # name reusable once ended
    assert b.id != a.id
    assert oct(s.db_path.stat().st_mode & 0o777) == "0o600"


def test_download_is_single_use(tmp_path):
    s = settings(tmp_path)
    reg = Registry(s.db_path)
    c = reg.add(name="a", template="t", ip=ipaddress.IPv4Address("10.8.0.2"), expires_at=now(),
                cert_expires=None, created_via="cli", created_from="t")
    reg.add_download("tok", c.id, tmp_path / "x.ovpn", now() + timedelta(hours=1))
    assert reg.use_download("tok") is True
    assert reg.use_download("tok") is False


# ---------------------------------------------------------------- firewall / ccd / dns
def clients_for(tmp_path, *specs):
    s = settings(tmp_path)
    reg = Registry(s.db_path)
    out = []
    for i, (name, tpl) in enumerate(specs):
        out.append(reg.add(name=name, template=tpl, ip=s.static_addresses()[i], expires_at=now(),
                           cert_expires=None, created_via="cli", created_from="t"))
    return s, out


def test_firewall_render(tmp_path):
    s, cl = clients_for(tmp_path, ("alice", "web-app"), ("bob", "dev"), ("old", "removed-tpl"))
    text = firewall.render(s, catalog(), cl, locked=False)
    lines = text.splitlines()
    assert lines[0] == "*filter" and lines[-1] == "COMMIT"
    assert "-A VPNP-T-web-app -d 192.168.1.26/32 -p tcp --dport 443 -j ACCEPT" in lines
    assert "-A VPNP-T-dev -j ACCEPT" in lines
    for chain in ("VPNP-FWD", "VPNP-IN"):
        assert f"-A {chain} -s 10.8.0.2/32 -j VPNP-T-web-app" in lines
        assert f"-A {chain} -s 10.8.0.3/32 -j VPNP-T-dev" in lines
        # a template that disappeared falls back to the default, never to nothing
        assert f"-A {chain} -s 10.8.0.4/32 -j VPNP-T-web-app" in lines
        # unregistered clients: default template, then DROP last
        i = lines.index(f"-A {chain} -s 10.8.0.0/24 -j VPNP-T-web-app")
        assert lines[i + 1] == f"-A {chain} -j DROP"
    assert "-A VPNP-IN -s 10.8.0.0/24 -d 10.8.0.1 -p udp --dport 53 -j ACCEPT" in lines
    # no blanket ESTABLISHED accept: a lock or a template change also cuts open connections
    assert "ESTABLISHED" not in text
    # every template ends with log + reject
    web = [l for l in lines if l.startswith("-A VPNP-T-web-app")]
    assert "LOG" in web[-2] and web[-1].endswith("REJECT --reject-with icmp-admin-prohibited")


def test_firewall_lock_keeps_exempt_only(tmp_path):
    s, cl = clients_for(tmp_path, ("alice", "web-app"), ("bob", "dev"))
    lines = firewall.render(s, catalog(), cl, locked=True).splitlines()
    assert not [l for l in lines if l.startswith("-A VPNP-T-web-app") and "ACCEPT" in l]
    assert "-A VPNP-T-dev -j ACCEPT" in lines


def test_firewall_internet_and_multiport():
    cat = templates.parse({"default_template": "a", "templates": {
        "a": {"allow": ["10.0.0.1 tcp/22,443", "internet"], "durations": ["1d"],
              "internet_via_vpn": True}}})
    import os
    s = Settings()
    lines = firewall.render(s, cat, [], locked=False).splitlines()
    assert "-A VPNP-T-a -d 10.0.0.1/32 -p tcp -m multiport --dports 22,443 -j ACCEPT" in lines
    assert "-A VPNP-I-a -d 192.168.0.0/16 -j RETURN" in lines
    assert lines.index("-A VPNP-I-a -d 192.168.0.0/16 -j RETURN") < lines.index("-A VPNP-I-a -j ACCEPT")
    assert ":VPNP-I-a - [0:0]" in lines


def test_ccd_restricted_and_full(tmp_path):
    s, (alice, bob) = clients_for(tmp_path, ("alice", "web-app"), ("bob", "dev"))
    a = render.ccd(s, catalog(), alice)
    assert "ifconfig-push 10.8.0.2 255.255.255.0" in a
    assert "push-remove redirect-gateway" in a and "push-remove dhcp-option" in a
    assert 'push "route 192.168.1.26 255.255.255.255"' in a
    assert 'push "dns server 0 address 10.8.0.1"' in a
    assert 'push "dns server 0 resolve-domains lan"' in a
    b = render.ccd(s, catalog(), bob)
    assert "push-remove" not in b and "route" not in b and "dns server" not in b
    assert b.startswith(render.CCD_MARK)


def test_dnsmasq_answers_only_our_names(tmp_path):
    text = render.dnsmasq(settings(tmp_path), catalog())
    assert "no-resolv" in text and "local=/lan/" in text
    assert "host-record=app.lan,192.168.1.26" in text
    assert "server=" not in text


def test_write_atomic(tmp_path):
    p = tmp_path / "f"
    assert render.write_atomic(p, "a\n") is True
    assert render.write_atomic(p, "a\n") is False
    assert oct(p.stat().st_mode & 0o777) == "0o644"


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
            "CLIENT_LIST\talice\t1.2.3.4:5000\t10.8.0.2\t\t100\t200\tThu Dec  2 01:00:00 2026\t1796173200\tUNDEF\t1\t0\tAES-256-GCM\n"
            "ROUTING_TABLE\t10.8.0.2\talice\t1.2.3.4:5000\t...\nEND\n")
    (s,) = openvpn.parse_status3(text)
    assert (s.name, s.virtual_address, s.bytes_in, s.bytes_out) == ("alice", "10.8.0.2", 100, 200)


def test_parse_drop_line():
    line = ("vpnp-drop web-app IN=tun0 OUT=ens160 MAC= SRC=10.8.0.130 DST=192.168.1.24 LEN=60 "
            "TOS=0x00 PREC=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 SYN")
    assert parse_drop_line(line) == {"template": "web-app", "src": "10.8.0.130",
                                     "dst": "192.168.1.24", "proto": "TCP", "dport": "22"}
    icmp = "vpnp-drop dev IN=tun0 OUT= SRC=10.8.0.5 DST=10.8.0.1 LEN=84 PROTO=ICMP TYPE=8 CODE=0"
    assert parse_drop_line(icmp)["dport"] is None
    assert parse_drop_line("something else") is None


def test_name_from_telegram():
    assert name_from_telegram(42, "Nguyen.Van A", "web-app") == "tg_Nguyen_Van_A_web-app"
    assert name_from_telegram(42, None, "dev") == "tg_42_dev"
    assert len(name_from_telegram(1, "x" * 100, "web-app")) <= 64
