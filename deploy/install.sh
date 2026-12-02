#!/usr/bin/env bash
# Install or update the VPN portal on the OpenVPN server (openvpn-install.sh layout).
#
#   sudo deploy/install.sh            from an unpacked release (git archive) on the server
#
# What it does, each step safe to repeat:
#   1. code to /opt/vpn-portal, venv with pinned requirements
#   2. /etc/vpn-portal/env (taken over from the old manager's .env the first time) and
#      /etc/vpn-portal/policy.toml (the example, only if missing: write the real one)
#   3. server.conf: the dynamic pool moves to .200-.253 so registered profiles get fixed
#      addresses .2-.199; explicit-exit-notify so clients reconnect at once after a
#      restart (backup next to it; OpenVPN restarted, every session reconnects)
#   4. systemd units; the old openvpn-web/openvpn-bot units are stopped and disabled
#   5. nginx serves the new static files
#   6. sync (firewall, ccd, resolver), then a reconcile report (nothing deleted)
# The policy is checked with the new code before anything changes. The web page, the bot
# and the timer are stopped while code and register change (started again even if a step
# fails); the register is saved first (/var/lib/vpn-portal/registry.db.before-<time>).
# Ways back: docs/DEPLOYMENT.md section 7.
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
DEST=/opt/vpn-portal
ETC=/etc/vpn-portal
OLD=/home/ubuntu/openvpn
SERVER_CONF=/etc/openvpn/server/server.conf
NGINX_SITE=/etc/nginx/sites-available/openvpn
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

say() { printf '== %s\n' "$*"; }
fail() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run with sudo"
[ -f "$SERVER_CONF" ] || fail "$SERVER_CONF not found: is OpenVPN installed with openvpn-install.sh?"
systemctl is-active --quiet openvpn-server@server || fail "openvpn-server@server is not running"
grep -q '^management /var/run/openvpn/server.sock unix' "$SERVER_CONF" \
    || fail "server.conf has no management socket at /var/run/openvpn/server.sock"

say "packages"
need=()
for pkg in python3-venv dnsmasq-base socat; do
    dpkg -s "$pkg" >/dev/null 2>&1 || need+=("$pkg")
done
if [ ${#need[@]} -gt 0 ]; then
    apt-get install -y --no-install-recommends "${need[@]}"
fi

# The policy as this version reads it, before anything is stopped or replaced
# (policy.py needs only the standard library).
if [ -f "$ETC/policy.toml" ]; then
    python3 -c "import sys; sys.path.insert(0, sys.argv[1]); from vpnportal import policy; p = policy.load(__import__('pathlib').Path(sys.argv[2])); [print('   warning:', w) for w in p.warnings]" \
        "$SRC" "$ETC/policy.toml" || fail "$ETC/policy.toml is invalid for this version: fix it first (nothing was changed)"
fi

# The running web page, bot and timer must not use half-replaced code or a register that
# is being upgraded: stop them now. Those that were running start again at the end, or
# on any failure (a signal included).
stopped=()
if systemctl cat vpn-portal-tick.timer >/dev/null 2>&1; then
    systemctl is-active --quiet vpn-portal-tick.timer && stopped+=(vpn-portal-tick.timer)
    systemctl stop vpn-portal-tick.timer
    # a tick in progress may be revoking a certificate: let it finish, do not kill it
    for _ in $(seq 1 120); do
        systemctl is-active --quiet vpn-portal-tick.service || break
        sleep 1
    done
fi
for unit in vpn-portal-web.service vpn-portal-bot.service; do
    if systemctl cat "$unit" >/dev/null 2>&1; then
        state="$(systemctl is-active "$unit" 2>/dev/null || true)"
        case "$state" in active|activating|reloading) stopped+=("$unit") ;; esac
        systemctl stop "$unit" 2>/dev/null || true
    fi
done
restart_stopped() {
    for unit in "${stopped[@]}"; do
        systemctl start "$unit" 2>/dev/null || true
    done
}
trap 'exit 130' INT TERM HUP     # so the exit handler sees a failure, not success
drop_proto="" drop_port=""   # set while the VPN port is closed for the one-time restart below
on_exit() {
    rc=$?
    if [ -n "$drop_port" ]; then
        iptables -D INPUT -p "$drop_proto" --dport "$drop_port" -j DROP 2>/dev/null || true
    fi
    if [ "$rc" != 0 ] && [ ${#stopped[@]} -gt 0 ]; then
        echo "install.sh failed: starting ${stopped[*]} again" >&2
        restart_stopped
    fi
}
trap on_exit EXIT
[ ${#stopped[@]} -gt 0 ] && echo "   stopped for the update: ${stopped[*]}"
# The register before anything touches it: the way back to the previous version.
if [ -s /var/lib/vpn-portal/registry.db ]; then
    python3 -c "import sqlite3,sys; sqlite3.connect(sys.argv[1]).backup(sqlite3.connect(sys.argv[2]))" \
        /var/lib/vpn-portal/registry.db "/var/lib/vpn-portal/registry.db.before-$STAMP"
    chmod 600 "/var/lib/vpn-portal/registry.db.before-$STAMP"
    echo "   register saved: /var/lib/vpn-portal/registry.db.before-$STAMP"
fi

say "code -> $DEST"
install -d -m 0755 -o root -g root "$DEST" "$DEST/bin"
for item in app.py bot.py vpnportal templates static requirements.txt; do
    rm -rf "${DEST:?}/$item.new"
    cp -a "$SRC/$item" "$DEST/$item.new"
    chown -R root:root "$DEST/$item.new"
    rm -rf "${DEST:?}/$item"
    mv "$DEST/$item.new" "$DEST/$item"
done
install -m 0755 -o root -g root "$SRC/deploy/vpnportal" /usr/local/sbin/vpnportal
# openvpn-install.sh (angristan, MIT) is not shipped: use the copy this server was
# installed with, so the portal drives exactly the version that made its PKI.
if [ ! -f "$DEST/openvpn-install.sh" ]; then
    found=""
    for cand in "$(sed -n 's/^OPENVPN_INSTALL_SCRIPT=//p' "$OLD/.env" 2>/dev/null | tr -d "\"'")" \
                "$OLD/openvpn-install.sh" /root/openvpn-install.sh "$SRC/openvpn-install.sh"; do
        if [ -n "$cand" ] && [ -f "$cand" ] && grep -q 'cmd_client_add' "$cand"; then found="$cand"; break; fi
    done
    [ -n "$found" ] || fail "openvpn-install.sh (with the 'client add' command line) not found; copy it to $DEST/openvpn-install.sh"
    install -m 0750 -o root -g root "$found" "$DEST/openvpn-install.sh"
    echo "   openvpn-install.sh from $found"
fi
if [ ! -x "$DEST/venv/bin/python" ]; then
    python3 -m venv "$DEST/venv"
fi
"$DEST/venv/bin/pip" install --quiet --disable-pip-version-check -r "$DEST/requirements.txt"

say "configuration -> $ETC"
install -d -m 0750 -o root -g root "$ETC"
if [ ! -f "$ETC/env" ]; then
    if [ -f "$OLD/.env" ]; then
        install -m 0600 -o root -g root "$OLD/.env" "$ETC/env"
        echo "   took over $OLD/.env"
    else
        install -m 0600 -o root -g root "$SRC/.env.example" "$ETC/env"
        echo "   NEW $ETC/env from .env.example: fill in BOT_TOKEN, ADMIN_PASSWORD, SECRET_KEY"
    fi
fi
# the script the old .env pointed to may be anywhere; use the copy shipped with the code
if grep -q '^OPENVPN_INSTALL_SCRIPT=' "$ETC/env"; then
    sed -i "s|^OPENVPN_INSTALL_SCRIPT=.*|OPENVPN_INSTALL_SCRIPT=$DEST/openvpn-install.sh|" "$ETC/env"
fi
if [ ! -f "$ETC/policy.toml" ]; then
    install -m 0644 -o root -g root "$SRC/deploy/policy.toml" "$ETC/policy.toml"
    echo "   NEW $ETC/policy.toml from the EXAMPLE: put your networks, names and quick fills in it"
fi
"$DEST/venv/bin/python" -c "import sys; sys.path.insert(0, '$DEST'); from vpnportal import policy; policy.load(__import__('pathlib').Path('$ETC/policy.toml'))" \
    || fail "$ETC/policy.toml is invalid"
# templates.toml of the first version stays: sync reads it once to give the profiles
# registered under a template their own access (vpnportal list shows the result).
install -d -m 0700 -o root -g root /var/lib/vpn-portal

say "server.conf: dynamic pool 10.8.0.200-253, fixed addresses for registered profiles"
if grep -q '^server 10\.8\.0\.0 255\.255\.255\.0$' "$SERVER_CONF"; then
    cp -p "$SERVER_CONF" "$SERVER_CONF.before-vpn-portal-$STAMP"
    sed -i 's/^server 10\.8\.0\.0 255\.255\.255\.0$/server 10.8.0.0 255.255.255.0 nopool\nifconfig-pool 10.8.0.200 10.8.0.253 255.255.255.0/' "$SERVER_CONF"
    grep -q '^client-config-dir ccd' "$SERVER_CONF" || echo 'client-config-dir ccd' >> "$SERVER_CONF"
    # on restart the server tells UDP clients to reconnect at once (else: ping-restart, 2 min)
    grep -q '^explicit-exit-notify' "$SERVER_CONF" || echo 'explicit-exit-notify 1' >> "$SERVER_CONF"
    install -d -m 0755 /etc/openvpn/server/ccd
    # The running server has no explicit-exit-notify yet, so clients would notice the
    # restart only after ping-restart (2 minutes). Close the port for the few seconds
    # of the restart, tell every client to reconnect, and they come back to the new one.
    port="$(awk '$1 == "port" {print $2}' "$SERVER_CONF")"
    proto="$(awk '$1 == "proto" {sub(/[0-9]+$/, "", $2); print $2}' "$SERVER_CONF")"
    iptables -I INPUT 1 -p "${proto:-udp}" --dport "${port:-1194}" -j DROP
    drop_proto="${proto:-udp}" drop_port="${port:-1194}"
    { printf 'status 3\n'; sleep 1; printf 'quit\n'; } \
        | socat -t 3 - UNIX-CONNECT:/var/run/openvpn/server.sock 2>/dev/null \
        | awk -F'\t' '$1 == "CLIENT_LIST" && $11 != "" {print $11}' | while read -r cid; do
            { printf 'client-kill %s RESTART\n' "$cid"; sleep 0.3; printf 'quit\n'; } \
                | socat -t 2 - UNIX-CONNECT:/var/run/openvpn/server.sock >/dev/null 2>&1 || true
        done
    # ipp.txt pins old clients to addresses now reserved for registered profiles, and
    # OpenVPN keeps honouring them outside the pool: start it empty. Stopped first,
    # because OpenVPN writes the file when it exits.
    systemctl stop openvpn-server@server
    if [ -f /etc/openvpn/server/ipp.txt ]; then
        cp -p /etc/openvpn/server/ipp.txt "/etc/openvpn/server/ipp.txt.before-vpn-portal-$STAMP"
        : > /etc/openvpn/server/ipp.txt
    fi
    if ! systemctl start openvpn-server@server || ! sleep 3 || ! systemctl is-active --quiet openvpn-server@server; then
        echo "   OpenVPN did not start with the new server.conf; putting the old one back" >&2
        cp -p "$SERVER_CONF.before-vpn-portal-$STAMP" "$SERVER_CONF"
        [ -f "/etc/openvpn/server/ipp.txt.before-vpn-portal-$STAMP" ] && \
            cp -p "/etc/openvpn/server/ipp.txt.before-vpn-portal-$STAMP" /etc/openvpn/server/ipp.txt
        systemctl restart openvpn-server@server
        fail "server.conf change rolled back; see: journalctl -u openvpn-server@server"
    fi
    iptables -D INPUT -p "$drop_proto" --dport "$drop_port" -j DROP 2>/dev/null || true
    drop_proto="" drop_port=""
    echo "   changed (backup: $SERVER_CONF.before-vpn-portal-$STAMP); OpenVPN restarted"
elif grep -q '^server 10\.8\.0\.0 255\.255\.255\.0 nopool$' "$SERVER_CONF"; then
    echo "   already done"
else
    fail "unexpected 'server' line in $SERVER_CONF; change it by hand (docs/DEPLOYMENT.md)"
fi

say "systemd units"
for old in openvpn-web openvpn-bot; do
    if systemctl list-unit-files "$old.service" >/dev/null 2>&1 && systemctl is-enabled --quiet "$old" 2>/dev/null; then
        systemctl disable --now "$old"
        echo "   stopped and disabled $old"
    fi
done
install -m 0644 "$SRC"/deploy/systemd/vpn-portal-*.service "$SRC"/deploy/systemd/vpn-portal-*.timer /etc/systemd/system/
install -d -m 0755 /etc/systemd/system/iptables-openvpn.service.d
install -m 0644 "$SRC/deploy/systemd/iptables-openvpn.service.d/vpn-portal.conf" \
    /etc/systemd/system/iptables-openvpn.service.d/vpn-portal.conf
systemctl daemon-reload

say "sync: firewall, ccd files, resolver"
systemctl enable --quiet vpn-portal-sync.service
systemctl restart vpn-portal-sync.service
systemctl enable --quiet --now vpn-portal-dns.service
systemctl restart vpn-portal-dns.service
systemctl enable --quiet --now vpn-portal-tick.timer
systemctl enable --quiet vpn-portal-web.service vpn-portal-bot.service
systemctl restart vpn-portal-web.service
if grep -q '^BOT_TOKEN=..*' "$ETC/env"; then
    systemctl restart vpn-portal-bot.service
else
    echo "   BOT_TOKEN not set: bot not started"
fi

if [ -f "$NGINX_SITE" ] && grep -q "alias $OLD/static/;" "$NGINX_SITE"; then
    say "nginx: static files from $DEST/static"
    cp -p "$NGINX_SITE" "$NGINX_SITE.before-vpn-portal-$STAMP"
    sed -i "s|alias $OLD/static/;|alias $DEST/static/;|" "$NGINX_SITE"
    nginx -t && systemctl reload nginx
fi

say "status"
systemctl --no-pager --lines=0 status vpn-portal-web vpn-portal-dns vpn-portal-sync vpn-portal-tick.timer | grep -E '^(●|\s+Active:)'
say "reconcile report (nothing removed; review, then: vpnportal reconcile --fix)"
/usr/local/sbin/vpnportal reconcile
