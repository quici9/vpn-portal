#!/usr/bin/env python3
"""Dev-only demo server: the real web app with OpenVPN, iptables and systemd replaced by
fakes, and a register filled with plausible profiles. For looking at the pages and
taking screenshots; never deploy it.

    .venv/bin/python lab/demo.py [policy.toml] [port]       then open http://127.0.0.1:5055/
    /admin/dashboard and /admin/p/<name> need no login here; /demo/issued shows the
    page a user sees after creating a profile.
"""

from __future__ import annotations

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
STATE = Path(tempfile.mkdtemp(prefix="vpnp-demo-"))
POLICY = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "deploy" / "policy.toml"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 5055
os.environ.update(VPNP_STATE_DIR=str(STATE / "state"), OPENVPN_SERVER_DIR=str(STATE / "server"),
                  VPNP_POLICY=str(POLICY), ADMIN_PASSWORD="demo", USE_HTTPS="false",
                  VPNP_LEGACY_OVPN_DIRS=str(STATE / "legacy"), RATE_LIMIT_MAX="1000")

from vpnportal import firewall, lifecycle, openvpn, policy as pol  # noqa: E402
from vpnportal.registry import iso, now  # noqa: E402

FAKE_CERTS: dict[str, openvpn.Cert] = {}


def fake_add_client(settings, name, cert_days, password, output):
    output.write_text(f"client\nremote vpn.example 1189 udp\n# demo profile {name}\n")
    FAKE_CERTS[name] = openvpn.Cert(name, "V", now() + timedelta(days=cert_days), "00")


def fake_revoke(settings, name):
    FAKE_CERTS.pop(name, None)


openvpn.add_client = fake_add_client
openvpn.revoke_client = fake_revoke
openvpn.valid_certs = lambda settings: dict(FAKE_CERTS)
openvpn.kill = lambda settings, name, message="RESTART": True
firewall.apply = lambda *a, **k: None
firewall.hooks_ok = lambda settings: True
lifecycle.Portal._refresh_dns = lambda self: False

import app as webapp  # noqa: E402

SESSIONS: list[openvpn.Session] = []
openvpn.sessions = lambda settings: list(SESSIONS)
webapp.admin_required = lambda: None
DROPS: list[dict] = []
lifecycle.recent_drops = lambda since="-24h": list(DROPS)
webapp.recent_drops = lifecycle.recent_drops


def seed() -> None:
    p = webapp.portal()
    P = p.policy
    net = P.networks[0]
    host = lambda n: str(net.network_address + n)  # noqa: E731
    first_name = next(iter(P.names), "app.lan")
    first_addr = str(P.names.get(first_name, net.network_address + 26))
    specs = [
        ("nguyenvana_laptop", [f"{first_addr} tcp/443 {first_name}"], False, False, 180 * 24, "web"),
        ("tranthib_dienthoai", [f"{first_addr} tcp/443"], False, False, 30 * 24, "bot"),
        ("devops_tung_thinkpad", [f"{host(10)} tcp/22", f"{host(11)} tcp/22,80,443", f"{host(30)} tcp/8080 grafana.lan"], False, False, 90 * 24, "web"),
        ("ketoan_pc", [f"{first_addr} tcp/443"], False, False, 29 * 24, "import"),
        ("monitoring_zabbix_proxy_backup_site", [f"{net}"], False, False, 60 * 24, "cli"),
        ("quantri_laptop", [], False, True, 20 * 24, "import"),
        ("khach_demo_tam", [f"{first_addr} tcp/443", f"{host(5)} udp/53"], True, False, 2 * 24, "web"),
    ]
    for name, targets, internet, everything, hours, via in specs:
        access = pol.build_access([pol.parse_target_text(t) for t in targets], internet, everything)
        hours = min(hours, P.max_hours(access))
        issued = p.issue(name=name, access=access, hours=hours, actor=f"{via}:demo", via=via,
                         origin="113.161.24.87" if via == "web" else ("tg:5512" if via == "bot" else "cli:root"))
        p.finish_download(issued.token)
    # one ends soon, one is lock-exempt
    c = p.reg.by_name("khach_demo_tam")
    p.reg.db.execute("UPDATE clients SET expires_at=? WHERE id=?", (iso(now() + timedelta(hours=19)), c.id))
    p.set_lock_exempt("quantri_laptop", True, actor="cli:root")
    for nm, real in (("nguyenvana_laptop", "14.232.198.40:51822"), ("devops_tung_thinkpad", "171.244.61.9:40211"),
                     ("quantri_laptop", "113.185.42.17:61200")):
        cl = p.reg.by_name(nm)
        SESSIONS.append(openvpn.Session(nm, real, str(cl.ip), now() - timedelta(minutes=47), 18_400_000, 92_100_000, "3"))
    dev = p.reg.by_name("tranthib_dienthoai")
    web = p.reg.by_name("devops_tung_thinkpad")
    for _ in range(14):
        DROPS.append({"tag": f"c{dev.id}", "src": str(dev.ip), "dst": host(24), "proto": "TCP", "dport": "22"})
    for _ in range(5):
        DROPS.append({"tag": f"c{web.id}", "src": str(web.ip), "dst": host(40), "proto": "TCP", "dport": "3389"})
    DROPS.append({"tag": "def", "src": "10.8.0.214", "dst": host(1), "proto": "ICMP", "dport": None})
    # garbage for the reconcile panel
    FAKE_CERTS["thuctap_2025"] = openvpn.Cert("thuctap_2025", "V", now() - timedelta(days=12), "01")
    FAKE_CERTS["legacy_tool"] = openvpn.Cert("legacy_tool", "V", now() + timedelta(days=40), "02")
    (STATE / "legacy").mkdir(exist_ok=True)
    (STATE / "legacy" / "yaya.ovpn").write_text("old\n")
    p.reg.audit("web-admin:192.168.1.24", "change-access", "devops_tung_thinkpad", "wide -> wide: thêm grafana.lan")
    # notes and last sessions, as the timer would have recorded them
    for nm, note in (("nguyenvana_laptop", "Nguyễn Văn A, phòng vận hành"),
                     ("tranthib_dienthoai", "Trần Thị B, trực ca đêm"),
                     ("devops_tung_thinkpad", "Tùng, triển khai hệ thống giám sát")):
        p.set_note(nm, note, actor="demo")
    for nm, days in (("tranthib_dienthoai", 2), ("ketoan_pc", 23)):
        p.reg.db.execute("UPDATE clients SET last_seen=? WHERE name=?", (iso(now() - timedelta(days=days)), nm))
    p.reg.db.execute("UPDATE clients SET created_at=? WHERE name='monitoring_zabbix_proxy_backup_site'",
                     (iso(now() - timedelta(days=40)),))
    p.reg.touch_seen([x.name for x in SESSIONS])


seed()


@webapp.app.get("/demo/issued")
def demo_issued():
    p = webapp.portal()
    name = "demo_" + datetime.now(timezone.utc).strftime("%H%M%S")
    first_name = next(iter(p.policy.names), "app.lan")
    access = pol.build_access([pol.parse_target_text(f"{p.policy.names.get(first_name, '192.168.1.26')} tcp/443 {first_name}")])
    issued = p.issue(name=name, access=access, hours=180 * 24, actor="demo", via="web", origin="127.0.0.1")
    return webapp.render_template("issued.html", issued=issued, ttl=p.policy.ovpn_ttl_hours, policy=p.policy,
                                  names=sorted(set(p.policy.names) | set(access.names())))


@webapp.app.get("/demo/manage")
def demo_manage():
    """The owner's page of a seeded profile, through a fresh link."""
    p = webapp.portal()
    token = p.new_manage_link("nguyenvana_laptop", actor="demo")
    return webapp.redirect(webapp.url_for("manage", token=token))


if __name__ == "__main__":
    print(f"demo on http://127.0.0.1:{PORT}/  (state in {STATE})")
    webapp.app.run(host="127.0.0.1", port=PORT, debug=False)
