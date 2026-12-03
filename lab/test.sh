#!/usr/bin/env bash
# Integration test on the lab (lab/run.sh runs it after installing). Every check connects
# a real OpenVPN client and tries real connections.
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
online() { # name: the server lists a session for it
    docker compose exec -T vpn sh -c 'echo "status 3" | socat -t 2 - UNIX-CONNECT:/var/run/openvpn/server.sock' \
        | grep -q "^CLIENT_LIST	$1	"
}
inits() { cli sh -c "grep -c 'Initialization Sequence Completed' /tmp/$1.log 2>/dev/null || echo 0"; }
wait_reinit() { for _ in $(seq 1 40); do [ "$(inits "$1")" -gt "$2" ] && return 0; sleep 1; done; return 1; }
tun_ip() { cli ip -4 -br addr show tun0 | awk '{print $3}'; }
start_client() { # name [password]: connect with /profiles/<name>.ovpn
    local name="$1" password="${2:-}"
    # the previous client must be gone, or the new one opens tun1 and they fight over routes
    cli sh -c 'pkill openvpn; for i in $(seq 1 50); do pgrep -x openvpn >/dev/null || break; sleep 0.2; done; pkill -9 openvpn 2>/dev/null; sleep 0.5; true'
    if [ -n "$password" ]; then
        printf '%s\n' "$password" > "state/client/$name.pass"
        cli openvpn --config "/profiles/$name.ovpn" --askpass "/profiles/$name.pass" --log "/tmp/$name.log" --daemon
    else
        cli openvpn --config "/profiles/$name.ovpn" --log "/tmp/$name.log" --daemon
    fi
    for _ in $(seq 1 30); do
        if online "$name" && cli grep -q 'Initialization Sequence Completed' "/tmp/$name.log"; then sleep 1; return 0; fi
        sleep 1
    done
    return 1
}
issue() { # name duration access...: issue and copy the file; sets PASS_
    local name="$1" out; shift
    out="$(portal issue "$name" "$@" 2>&1)" || { echo "$out"; return 1; }
    vpn cat "$(printf '%s\n' "$out" | sed -n 's/^file: //p')" > "state/client/$name.ovpn"
    PASS_="$(printf '%s\n' "$out" | sed -n 's/^password: //p')"
}

section "1. a profile migrated from the first version keeps its template's access"
for _ in $(seq 1 40); do online legacy-user && break; sleep 1; done
case "$(tun_ip)" in 10.8.0.[2-9]/24|10.8.0.[1-9][0-9]/24|10.8.0.1[0-9][0-9]/24) ok "fixed address $(tun_ip)";; *) bad "address $(tun_ip)";; esac
check  "web :443 reachable" http "http://$WEB:443/"
refuse "web :22 refused" http "http://$WEB:22/"
refuse "other host refused" http "http://$OTHER/"

section "2. a certificate made by hand (not in the register) gets only the default access"
start_client hand-made && ok "connected" || bad "connect"
case "$(tun_ip)" in 10.8.0.2[0-9][0-9]/24) ok "dynamic pool address $(tun_ip)";; *) bad "address $(tun_ip)";; esac
check  "web :443 reachable" http "http://$WEB:443/"
refuse "other host refused" http "http://$OTHER/"
out="$(portal reconcile)"
printf '%s\n' "$out" | grep -q 'unregistered-cert *hand-made' && ok "reconcile reports it" || bad "reconcile report"

section "3. a profile built by hand: two addresses, a name, split routes and DNS"
issue t-web 30d "$WEB tcp/443 intranet.lan" "$OTHER tcp/80" && ok "issued" || bad "issue"
start_client t-web "$PASS_" && ok "connected" || bad "connect"
refuse "no default route through the VPN" sh -c "docker compose exec -T client ip route | grep -q '^0.0.0.0/1 .*tun0'"
check  "routes for the two addresses" sh -c "docker compose exec -T client ip route | grep -qE '^172\.30\.43\.(24/31|26) via'"
check  "web :443 reachable" http "http://$WEB:443/"
check  "other :80 reachable" http "http://$OTHER/"
refuse "web :22 refused" http "http://$WEB:22/"
refuse "VPN server itself refused" cli nc -z -w 3 "$GW" 22
check  "the profile's own name resolves" sh -c "docker compose exec -T client dig +short +time=3 @$GW intranet.lan | grep -qx $WEB"
check  "the policy's name resolves" sh -c "docker compose exec -T client dig +short +time=3 @$GW app.lan | grep -qx $WEB"
refuse "other names not answered" sh -c "docker compose exec -T client dig +short +time=3 @$GW example.com | grep -q ."
check  "drop rule counted packets" sh -c "docker compose exec -T vpn iptables -L -v -n -x | awk '/vpnp-drop c/ && \$1 > 0 {f=1} END {exit !f}'"

section "4. limits: breadth sets the longest life; names belong to one address"
refuse "a network range for 100 days refused (wide: 90)" portal issue t-wide 100d "172.30.43.0/24"
check  "the same for 90 days accepted" portal issue t-wide 90d "172.30.43.0/24"
refuse "full access for 31 days refused" portal issue t-full 31d --everything
refuse "an address outside the scope refused" portal issue t-out 30d "10.20.30.40 tcp/22"
refuse "app.lan for another address refused" portal issue t-name 30d "$OTHER tcp/80 app.lan"
refuse "intranet.lan (taken by t-web) for another address refused" portal issue t-name 30d "$OTHER tcp/80 intranet.lan"
refuse "name in use refused" portal issue t-web 30d "$WEB tcp/443"

section "5. change the access of a connected profile"
n=$(inits t-web)
check  "open everything for t-web" portal set-access t-web --everything
check  "client reconnected at once" wait_reinit t-web "$n"
sleep 2
check  "web :22 reachable now" http "http://$WEB:22/"
n=$(inits t-web)
check  "narrow it again" portal set-access t-web "$WEB tcp/443 intranet.lan"
check  "client reconnected" wait_reinit t-web "$n"
sleep 2
refuse "web :22 refused again" http "http://$WEB:22/"
refuse "other :80 refused now (no longer listed)" http "http://$OTHER/"
check  "renew a narrow profile to 300 days" portal renew t-web 300d
refuse "renew beyond its breadth refused" portal renew t-web 400d

section "6. full access, emergency lock, exemption"
issue t-dev 8h --everything && ok "issued full access" || bad "issue"
DEV_PASS="$PASS_"
refuse "full access cannot be renewed" portal renew t-dev 8h
start_client t-web "$(cat state/client/t-web.pass)" >/dev/null && check "t-web works before the lock" http "http://$WEB:443/"
check  "lock" portal lock
refuse "issuing refused while locked" portal issue t-locked 30d "$WEB tcp/443"
sleep 3
refuse "t-web cut off by the lock" http "http://$WEB:443/"
check  "exempt t-dev" portal exempt t-dev on
start_client t-dev "$DEV_PASS" && ok "exempt t-dev connects" || bad "t-dev connect"
check  "exempt t-dev still works" http "http://$OTHER/"
check  "unlock" portal unlock

section "7. revoke while connected"
check  "revoke t-dev" portal revoke t-dev
sleep 2
refuse "session is gone" online t-dev
refuse "ccd file removed" vpn test -e /etc/openvpn/server/ccd/t-dev
check  "client was told to stop (HALT)" sh -c "docker compose exec -T client grep -q 'Halt command was pushed by server' /tmp/t-dev.log"
sleep 10
refuse "cannot reconnect with the revoked certificate" online t-dev

section "8. expiry by the timer, and names that end with their profile"
issue t-exp 30d "$OTHER tcp/80 gone-soon.lan" && ok "issued with its own name" || bad "issue"
check  "its name is served" vpn grep -q 'host-record=gone-soon.lan' /var/lib/vpn-portal/dnsmasq.conf
start_client t-exp "$PASS_" && ok "connected" || bad "connect"
vpn python3 -c "import sqlite3; d=sqlite3.connect('/var/lib/vpn-portal/registry.db'); d.execute(\"UPDATE clients SET expires_at='2020-01-01T00:00:00Z' WHERE name='t-exp' AND state='active'\"); d.commit()"
vpn systemctl start vpn-portal-tick.service
sleep 4
check  "certificate revoked" sh -c "docker compose exec -T vpn grep -q '^R.*CN=t-exp$' /etc/openvpn/server/easy-rsa/pki/index.txt"
refuse "session is gone" online t-exp
refuse "its name is gone from the resolver" vpn grep -q 'gone-soon.lan' /var/lib/vpn-portal/dnsmasq.conf
check  "name reusable after expiry" portal issue t-exp 30d "$WEB tcp/443"

section "9. web page: build, issue, one-time download"
vpn sh -c 'rm -f /tmp/jar; curl -s -c /tmp/jar http://127.0.0.1:5000/ > /tmp/index.html'
token=$(vpn sh -c "grep -o 'name=\"csrf_token\" value=\"[^\"]*' /tmp/index.html | head -1 | sed 's/.*value=\"//'")
vpn sh -c "curl -s -b /tmp/jar -c /tmp/jar --data-urlencode 'csrf_token=$token' --data-urlencode client_name=t-page \
  --data-urlencode t_addr=$WEB --data-urlencode t_proto=tcp --data-urlencode t_ports=443 --data-urlencode t_name= \
  --data-urlencode t_addr=$OTHER --data-urlencode t_proto=tcp --data-urlencode t_ports=80 --data-urlencode t_name=svc.lan \
  --data-urlencode amount=30 --data-urlencode unit=d http://127.0.0.1:5000/create > /tmp/issued.html"
link=$(vpn sh -c "grep -o '/d/[A-Za-z0-9_-]*' /tmp/issued.html | head -1")
[ -n "$link" ] && ok "issued from the page ($link)" || bad "issue from the page"
check  "password shown once" vpn grep -q 'data-secret' /tmp/issued.html
check  "first download works" sh -c "docker compose exec -T vpn curl -s -f http://127.0.0.1:5000$link | grep -q '^client'"
refuse "second download refused" vpn curl -s -f "http://127.0.0.1:5000$link"
refuse "file gone from the server" vpn test -e "/var/lib/vpn-portal/ovpn/${link#/d/}.ovpn"
check  "the page's profile has both rows" sh -c "docker compose exec -T vpn vpnportal show t-page | grep -q 'svc.lan'"

section "10. reconcile"
out="$(portal reconcile)"
printf '%s\n' "$out" | grep -q 'legacy-ovpn *\/root\/gone-user.ovpn' && ok "reports left-over file of a revoked profile" || bad "left-over report"
check  "register hand-made with its own access" portal register hand-made "$WEB tcp/443"
check  "reconcile --fix" portal reconcile --fix
refuse "left-over files gone" vpn sh -c 'ls /root/*.ovpn /home/ubuntu/*.ovpn 2>/dev/null | grep -q .'
start_client legacy-dev && ok "legacy-dev connects with its old file" || bad "legacy-dev connect"
check  "legacy-dev (migrated to full access) reaches the other host" http "http://$OTHER/"

section "11. firewall survives a restart of openvpn-install's rules; audit"
vpn systemctl restart iptables-openvpn.service
sleep 4
check  "our jump is rule 1 of FORWARD again" sh -c "docker compose exec -T vpn iptables -S FORWARD | sed -n 2p | grep -q 'VPNP-FWD'"
check  "our jump is rule 1 of INPUT again" sh -c "docker compose exec -T vpn iptables -S INPUT | sed -n 2p | grep -q 'VPNP-IN'"
check  "audit has every kind of change" sh -c "docker compose exec -T vpn python3 -c \"import sqlite3,sys; d=sqlite3.connect('/var/lib/vpn-portal/registry.db'); a={r[0] for r in d.execute('SELECT action FROM audit')}; sys.exit(0 if {'issue','renew','revoke','expired','lock','unlock','reconcile','download','change-access','register','migrate','lock-exempt'} <= a else 1)\""

section "12. reissue: same profile, new certificate; the old file stops working"
cp state/client/legacy-dev.ovpn state/client/legacy-dev-old.ovpn
ip_before="$(vpn python3 -c "import sqlite3; print(sqlite3.connect('/var/lib/vpn-portal/registry.db').execute(\"SELECT ip FROM clients WHERE name='legacy-dev' AND state='active'\").fetchone()[0])" | tr -d '\r')"
out="$(portal reissue legacy-dev 20d 2>&1)" && ok "reissued" || { bad "reissue"; echo "$out"; }
vpn cat "$(printf '%s\n' "$out" | sed -n 's/^file: //p')" > state/client/legacy-dev.ovpn
pw="$(printf '%s\n' "$out" | sed -n 's/^password: //p')"
for _ in $(seq 1 10); do online legacy-dev || break; sleep 1; done
refuse "the device on the old certificate was cut" online legacy-dev
cli sh -c 'pkill openvpn; true'; sleep 1
cli openvpn --config /profiles/legacy-dev-old.ovpn --log /tmp/old.log --daemon
sleep 8
refuse "the old file is refused" online legacy-dev
start_client legacy-dev "$pw" && ok "the new file connects" || bad "new file connect"
[ "$(tun_ip)" = "$ip_before/24" ] && ok "same address $ip_before" || bad "address $(tun_ip) (was $ip_before)"
check  "same access: the other host" http "http://$OTHER/"
refuse "full access is still not renewable (reissue instead)" portal renew legacy-dev 25d
check  "a narrow profile reissued" portal reissue t-web 30d
check  "and renewable past its old certificate" portal renew t-web 200d
check  "reissue in the audit" sh -c "docker compose exec -T vpn python3 -c \"import sqlite3,sys; d=sqlite3.connect('/var/lib/vpn-portal/registry.db'); sys.exit(0 if d.execute(\\\"SELECT count(*) FROM audit WHERE action='reissue'\\\").fetchone()[0]==2 else 1)\""

printf '\n%d passed, %d failed\n' "$pass" "$failed"
[ "$failed" = 0 ]
