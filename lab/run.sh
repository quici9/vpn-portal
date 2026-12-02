#!/bin/sh
# Full lab run: fresh OpenVPN like the production server, install the portal (twice: must be repeatable),
# run every check, then roll back and check the server is as before.
set -e
cd "$(dirname "$0")"
./reset.sh >/dev/null 2>&1
docker compose exec -T vpn bash /src/deploy/install.sh > state/install.log 2>&1 || { tail -20 state/install.log; exit 1; }
docker compose exec -T vpn bash /src/deploy/install.sh > state/install2.log 2>&1 || { tail -20 state/install2.log; exit 1; }
grep -q 'already done' state/install2.log && echo "  ok    second install.sh run leaves server.conf alone" || echo "  FAIL  second install.sh run"
rc=0
./test.sh 2>&1 | grep -vE "Note: Treating|block-outside-dns" || rc=1

printf '\n12. rollback\n'
docker compose exec -T vpn bash /src/deploy/rollback.sh > state/rollback.log 2>&1
r() { if docker compose exec -T vpn sh -c "$2" >/dev/null 2>&1; then echo "  ok    $1"; else echo "  FAIL  $1"; rc=1; fi; }
r "no portal chains left"            '! iptables -S | grep -q VPNP'
r "server.conf restored"             'grep -qx "server 10.8.0.0 255.255.255.0" /etc/openvpn/server/server.conf && ! grep -q "^ifconfig-pool " /etc/openvpn/server/server.conf'
r "no portal ccd files"              '! grep -rl "managed by vpn-portal" /etc/openvpn/server/ccd'
r "OpenVPN running"                  'systemctl is-active --quiet openvpn-server@server'
r "portal units gone"                '! systemctl list-unit-files "vpn-portal*" | grep -q vpn-portal'
r "register kept for a later attempt" 'test -s /var/lib/vpn-portal/registry.db'
exit $rc
