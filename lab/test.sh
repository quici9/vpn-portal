#!/usr/bin/env bash
# Integration test on the lab (run lab/reset.sh, then deploy/install.sh in vpn, then this).
# Every check connects a real OpenVPN client and tries real connections.
set -uo pipefail
cd "$(dirname "$0")"

WEB=172.30.43.26 OTHER=172.30.43.24 GW=10.8.0.1
pass=0 failed=0
ok()   { pass=$((pass+1)); printf '  ok    %s\n' "$*"; }
bad()  { failed=$((failed+1)); printf '  FAIL  %s\n' "$*"; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }
refuse() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$what"; else ok "$what"; fi; }
vpn() { docker compose exec -T vpn "$@"; }
cli() { docker compose exec -T client "$@"; }
portal() { vpn vpnportal "$@"; }
http() { cli curl -s -m 4 -o /dev/null -w '%{http_code}' "$1" | grep -q '^200$'; }
section() { printf '\n%s\n' "$*"; }

connect() { # name: fetch the profile file the CLI issued, connect, wait for the tunnel
    local name="$1" path="$2" password="$3"
    cli sh -c 'pkill openvpn; sleep 1; ip route flush table main dev tun0 2>/dev/null; true'
    vpn cat "$path" > "state/client/$name.ovpn"
    printf '%s\n' "$password" > "state/client/$name.pass"
    cli openvpn --config "/profiles/$name.ovpn" --askpass "/profiles/$name.pass" \
        --log "/tmp/$name.log" --daemon
    for _ in $(seq 1 25); do
        if online "$name" && cli grep -q 'Initialization Sequence Completed' "/tmp/$name.log"; then
            sleep 1; return 0
        fi
        sleep 1
    done
    return 1
}
issue() { # name template duration -> sets PATH_ PASS_
    local out
    out="$(portal issue "$1" "$2" "$3" 2>&1)" || { echo "$out"; return 1; }
    PATH_="$(printf '%s\n' "$out" | sed -n 's/^file: //p')"
    PASS_="$(printf '%s\n' "$out" | sed -n 's/^password: //p')"
}
online() { # name: the server lists a session for it
    docker compose exec -T vpn sh -c 'echo "status 3" | socat -t 2 - UNIX-CONNECT:/var/run/openvpn/server.sock' \
        | grep -q "^CLIENT_LIST	$1	"
}
inits() { cli sh -c "grep -c 'Initialization Sequence Completed' /tmp/$1.log 2>/dev/null || echo 0"; }
wait_reinit() { # name count-before: wait for a new completed connection
    for _ in $(seq 1 40); do [ "$(inits "$1")" -gt "$2" ] && return 0; sleep 1; done; return 1
}
tun_ip() { cli ip -4 -br addr show tun0 | awk '{print $3}'; }

section "1. client of a legacy profile (unregistered) falls under the default template"
# OpenVPN was restarted by install.sh: the client reconnects into the dynamic pool
for _ in $(seq 1 90); do tun_ip | grep -q '^10\.8\.0\.2[0-9][0-9]/' && online legacy-user && break; sleep 1; done
addr="$(tun_ip)"
case "$addr" in 10.8.0.2[0-9][0-9]/24) ok "dynamic pool address $addr";; *) bad "address $addr";; esac
check  "web :443 reachable" http "http://$WEB:443/"
refuse "web :22 refused" http "http://$WEB:22/"
refuse "other host refused" http "http://$OTHER/"

section "2. web-app profile: only $WEB tcp/443, split routes, split DNS"
issue t-web web-app 30d && ok "issued t-web" || bad "issue t-web"
WEB_PATH="$PATH_" WEB_PASS="$PASS_"
connect t-web "$PATH_" "$PASS_" && ok "connected" || bad "connect"
[ "$(tun_ip)" = "10.8.0.2/24" ] && ok "fixed address 10.8.0.2" || bad "address $(tun_ip)"
refuse "no default route through the VPN" sh -c "docker compose exec -T client ip route | grep -q '^0.0.0.0/1 .*tun0'"
check  "route to $WEB only" sh -c "docker compose exec -T client ip route | grep -q '^$WEB via .* dev tun0'"
check  "DNS options pushed" sh -c "docker compose exec -T client grep -q 'dns server 0 resolve-domains lan' /tmp/t-web.log"
check  "web :443 reachable" http "http://$WEB:443/"
refuse "web :22 refused" http "http://$WEB:22/"
cli ip route add 172.30.43.0/24 dev tun0 2>/dev/null
refuse "other host refused even with a hand-made route" http "http://$OTHER/"
refuse "VPN server itself refused" cli nc -z -w 3 "$GW" 22
check  "app.lan resolves through the VPN" sh -c "docker compose exec -T client dig +short +time=3 @$GW app.lan | grep -qx $WEB"
refuse "other names not answered" sh -c "docker compose exec -T client dig +short +time=3 @$GW example.com | grep -q ."
# LOG in a container's network namespace reaches the kernel log only with
# net.netfilter.nf_log_all_netns=1 on the host; the counter shows the rule fired.
check  "drop rule counted packets" sh -c "docker compose exec -T vpn iptables -L VPNP-T-web-app -v -n -x | awk '/LOG/ {exit !(\$1 > 0)}'"

section "3. renew and template change"
check  "renew web-app 90d" portal renew t-web 90d
refuse "renew beyond the template refused" portal renew t-web 400d
n=$(inits t-web)
check  "move t-web to dev" portal set-template t-web dev
check  "client reconnected" wait_reinit t-web "$n"
sleep 2
check  "after the move: other host reachable" http "http://$OTHER/"
check  "after the move: web :22 reachable" http "http://$WEB:22/"
check  "move back to web-app" portal set-template t-web web-app

section "4. dev-short profile: full access, not renewable"
issue t-dev dev-short 8h && ok "issued t-dev" || bad "issue t-dev"
DEV_PATH="$PATH_" DEV_PASS="$PASS_"
refuse "renew refused (not renewable)" portal renew t-dev 8h
refuse "duration outside the template refused" portal issue t-bad dev-short 30d
refuse "name in use refused" portal issue t-dev web-app 30d
connect t-dev "$PATH_" "$PASS_" && ok "connected" || bad "connect"
check  "other host reachable" http "http://$OTHER/"
check  "web :22 reachable" http "http://$WEB:22/"

section "5. emergency lock"
connect t-web "$WEB_PATH" "$WEB_PASS" >/dev/null && check "t-web (web-app) works before the lock" http "http://$WEB:443/"
check  "lock" portal lock
refuse "issuing refused while locked" portal issue t-locked web-app 30d
sleep 3
refuse "t-web cut off by the lock" http "http://$WEB:443/"
connect t-dev "$DEV_PATH" "$DEV_PASS" && ok "lock-exempt t-dev connects" || bad "t-dev connect"
check  "lock-exempt t-dev still works" http "http://$OTHER/"
check  "unlock" portal unlock

section "6. revoke while connected"
check  "revoke t-dev" portal revoke t-dev
sleep 2
refuse "session is gone" online t-dev
refuse "ccd file removed" vpn test -e /etc/openvpn/server/ccd/t-dev
refuse "firewall rule removed" sh -c "docker compose exec -T vpn iptables -S VPNP-FWD | grep -q '10.8.0.3/32'"
sleep 12
refuse "cannot reconnect with the revoked certificate" online t-dev
check  "client was told to stop (HALT)" sh -c "docker compose exec -T client grep -q 'Halt command was pushed by server' /tmp/t-dev.log"

section "7. expiry by the timer"
issue t-exp web-app 30d && ok "issued t-exp" || bad "issue t-exp"
connect t-exp "$PATH_" "$PASS_" && ok "connected" || bad "connect"
vpn python3 -c "import sqlite3; d=sqlite3.connect('/var/lib/vpn-portal/registry.db'); d.execute(\"UPDATE clients SET expires_at='2020-01-01T00:00:00Z' WHERE name='t-exp' AND state='active'\"); d.commit()"
vpn systemctl start vpn-portal-tick.service
sleep 4
check  "expired in the register" sh -c "docker compose exec -T vpn python3 -c \"import sqlite3,sys; d=sqlite3.connect('/var/lib/vpn-portal/registry.db'); sys.exit(0 if d.execute(\\\"SELECT state FROM clients WHERE name='t-exp' ORDER BY id DESC\\\").fetchone()[0]=='expired' else 1)\""
check  "certificate revoked" sh -c "docker compose exec -T vpn grep -q '^R.*CN=t-exp$' /etc/openvpn/server/easy-rsa/pki/index.txt"
refuse "session is gone" online t-exp
check  "name reusable after expiry" portal issue t-exp web-app 30d

section "8. web page: issue, one-time download"
vpn sh -c 'rm -f /tmp/jar; curl -s -c /tmp/jar http://127.0.0.1:5000/ > /tmp/index.html'
token=$(vpn sh -c "grep -o 'name=\"csrf_token\" value=\"[^\"]*' /tmp/index.html | head -1 | sed 's/.*value=\"//'")
vpn sh -c "curl -s -b /tmp/jar -c /tmp/jar -H 'Referer: http://127.0.0.1:5000/' --data-urlencode 'csrf_token=$token' --data-urlencode client_name=t-page --data-urlencode choice=web-app:720 http://127.0.0.1:5000/create > /tmp/issued.html"
link=$(vpn sh -c "grep -o '/d/[A-Za-z0-9_-]*' /tmp/issued.html | head -1")
[ -n "$link" ] && ok "issued from the page ($link)" || bad "issue from the page"
check  "password shown once on the page" vpn grep -q 'class="secret"' /tmp/issued.html
check  "first download works" sh -c "docker compose exec -T vpn curl -s -f http://127.0.0.1:5000$link | grep -q '^client'"
refuse "second download refused" vpn curl -s -f "http://127.0.0.1:5000$link"
refuse "file gone from the server" vpn test -e "/var/lib/vpn-portal/ovpn/${link#/d/}.ovpn"
refuse "admin page off without ADMIN_PASSWORD" sh -c "docker compose exec -T vpn curl -s http://127.0.0.1:5000/admin | grep -q 'type=\"submit\" >'"
check  "forged X-Forwarded-For is ignored" sh -c "docker compose exec -T vpn curl -s -H 'X-Forwarded-For: 1.2.3.4' http://127.0.0.1:5000/ -o /dev/null -w '%{http_code}' | grep -q 200"

section "9. reconcile"
out="$(portal reconcile)"
printf '%s\n' "$out" | grep -q 'legacy-ovpn *\/root\/gone-user.ovpn' && ok "reports left-over file of a revoked profile" || bad "left-over report"
printf '%s\n' "$out" | grep -q 'unregistered-cert *legacy-dev' && ok "reports unregistered legacy-dev" || bad "unregistered report"
check  "register legacy-dev as dev" portal register legacy-dev dev
check  "reconcile --fix" portal reconcile --fix
refuse "left-over files gone" vpn sh -c 'ls /root/*.ovpn /home/ubuntu/*.ovpn 2>/dev/null | grep -q .'
check  "legacy-user still valid (reported, never revoked by fix)" sh -c "docker compose exec -T vpn grep -q '^V.*CN=legacy-user$' /etc/openvpn/server/easy-rsa/pki/index.txt"
cli sh -c 'pkill openvpn; sleep 1; openvpn --config /profiles/legacy-dev.ovpn --log /tmp/legacy-dev.log --daemon'
for _ in $(seq 1 30); do online legacy-dev && break; sleep 1; done; sleep 2
case "$(tun_ip)" in 10.8.0.2[0-9][0-9]/24|"") bad "legacy-dev did not get a fixed address ($(tun_ip))";; *) ok "legacy-dev on fixed address $(tun_ip)";; esac
check  "legacy-dev (dev) reaches the other host" http "http://$OTHER/"

section "10. firewall survives a restart of openvpn-install's rules"
vpn systemctl restart iptables-openvpn.service
sleep 4
check  "our jump is rule 1 of FORWARD again" sh -c "docker compose exec -T vpn iptables -S FORWARD | sed -n 2p | grep -q 'VPNP-FWD'"
check  "our jump is rule 1 of INPUT again" sh -c "docker compose exec -T vpn iptables -S INPUT | sed -n 2p | grep -q 'VPNP-IN'"

section "11. audit"
check  "audit has issue, renew, revoke, expired, lock, reconcile" sh -c "docker compose exec -T vpn python3 -c \"import sqlite3; d=sqlite3.connect('/var/lib/vpn-portal/registry.db'); a={r[0] for r in d.execute('SELECT action FROM audit')}; import sys; sys.exit(0 if {'issue','renew','revoke','expired','lock','unlock','reconcile','download','change-template','register'} <= a else 1)\""

printf '\n%d passed, %d failed\n' "$pass" "$failed"
[ "$failed" = 0 ]
