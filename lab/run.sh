#!/bin/sh
# Full lab run, the way the real server goes:
#   1. OpenVPN installed like the production server, with old-style clients
#   2. the FIRST portal version (583dff6, fixed templates) installed, two clients registered
#   3. upgrade to this version: profiles must keep the access their template gave them
#   4. install.sh again (must be repeatable), every check of test.sh, then rollback
set -e
cd "$(dirname "$0")"
V1=583dff6
r() { if docker compose exec -T vpn sh -c "$2" >/dev/null 2>&1; then echo "  ok    $1"; else echo "  FAIL  $1"; rc=1; fi; }
rc=0
./reset.sh >/dev/null 2>&1
rm -rf state/v1 && mkdir -p state/v1 && git -C .. archive "$V1" | tar -x -C state/v1
echo "0. upgrade from the first version ($V1)"
docker compose exec -T vpn sh -c 'install -m 644 /src/lab/state/v1/lab/templates.toml /etc/vpn-portal/templates.toml && bash /src/lab/state/v1/deploy/install.sh' > state/install-v1.log 2>&1 || { tail -20 state/install-v1.log; exit 1; }
docker compose exec -T vpn vpnportal register legacy-dev dev > state/register-v1.log 2>&1
docker compose exec -T vpn vpnportal register legacy-user web-app >> state/register-v1.log 2>&1
r "first version running with template chains" 'iptables -S | grep -q "^-N VPNP-T-web-app"'
docker compose exec -T vpn bash /src/deploy/install.sh > state/install.log 2>&1 || { tail -20 state/install.log; exit 1; }
r "legacy-dev (template dev) now has full access"     'vpnportal show legacy-dev | grep -q "Mọi địa chỉ, mọi cổng"'
r "legacy-user (template web-app) keeps only web"     'vpnportal show legacy-user | grep -q "172.30.43.26 · TCP 443" && ! vpnportal show legacy-user | grep -q "Mọi địa chỉ"'
r "lock exemption carried over from the template"     'vpnportal list | grep legacy-dev | grep -q "miễn khóa"'
r "migration recorded in the audit"                   'python3 -c "import sqlite3,sys; d=sqlite3.connect(\"/var/lib/vpn-portal/registry.db\"); sys.exit(0 if d.execute(\"SELECT count(*) FROM audit WHERE action=\x27migrate\x27\").fetchone()[0]==2 else 1)"'
r "template chains gone, per-profile chains present"  '! iptables -S | grep -q "^-N VPNP-T-" && iptables -S | grep -q "^-N VPNP-C"'
docker compose exec -T vpn bash /src/deploy/install.sh > state/install2.log 2>&1 || { tail -20 state/install2.log; exit 1; }
grep -q 'already done' state/install2.log && echo "  ok    second install.sh run leaves server.conf alone" || { echo "  FAIL  second install.sh run"; rc=1; }
./test.sh 2>&1 | grep -vE "Note: Treating|block-outside-dns" || rc=1

printf '\n12. rollback\n'
docker compose exec -T vpn bash /src/deploy/rollback.sh > state/rollback.log 2>&1
r "no portal chains left"            '! iptables -S | grep -q VPNP'
r "server.conf restored"             'grep -qx "server 10.8.0.0 255.255.255.0" /etc/openvpn/server/server.conf && ! grep -q "^ifconfig-pool " /etc/openvpn/server/server.conf'
r "no portal ccd files"              '! grep -rl "managed by vpn-portal" /etc/openvpn/server/ccd'
r "OpenVPN running"                  'systemctl is-active --quiet openvpn-server@server'
r "portal units gone"                '! systemctl list-unit-files "vpn-portal*" | grep -q vpn-portal'
r "register kept for a later attempt" 'test -s /var/lib/vpn-portal/registry.db'
exit $rc
