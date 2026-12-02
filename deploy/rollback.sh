#!/usr/bin/env bash
# Put the server back as it was before deploy/install.sh: old manager, old server.conf,
# no portal firewall rules. The register (/var/lib/vpn-portal) and /etc/vpn-portal are
# kept for a later attempt. Certificates issued meanwhile stay valid; profiles of
# restricted templates then get full access again (as every profile had before).
#
#   sudo deploy/rollback.sh
set -euo pipefail

SERVER_CONF=/etc/openvpn/server/server.conf
NGINX_SITE=/etc/nginx/sites-available/openvpn
say() { printf '== %s\n' "$*"; }
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }

say "stop the portal"
for u in vpn-portal-web.service vpn-portal-bot.service vpn-portal-tick.timer vpn-portal-dns.service vpn-portal-sync.service; do
    systemctl disable --now "$u" 2>/dev/null || true
done
rm -f /etc/systemd/system/vpn-portal-*.service /etc/systemd/system/vpn-portal-*.timer
rm -f /etc/systemd/system/iptables-openvpn.service.d/vpn-portal.conf
rmdir /etc/systemd/system/iptables-openvpn.service.d 2>/dev/null || true
systemctl daemon-reload

say "firewall: remove the portal's chains"
for parent_chain in "FORWARD VPNP-FWD" "INPUT VPNP-IN"; do
    set -- $parent_chain
    while iptables -C "$1" -i tun+ -j "$2" 2>/dev/null; do iptables -D "$1" -i tun+ -j "$2"; done
done
for chain in $(iptables -S | awk '/^-N VPNP-/ {print $2}'); do iptables -F "$chain"; done
for chain in $(iptables -S | awk '/^-N VPNP-/ {print $2}'); do iptables -X "$chain"; done

say "ccd files written by the portal"
grep -l '^# managed by vpn-portal' /etc/openvpn/server/ccd/* 2>/dev/null | xargs -r rm -f --

backup="$(ls -1t "$SERVER_CONF".before-vpn-portal-* 2>/dev/null | head -1 || true)"
if [ -n "$backup" ]; then
    say "server.conf from $backup"
    cp -p "$backup" "$SERVER_CONF"
    systemctl stop openvpn-server@server
    ipp_backup="$(ls -1t /etc/openvpn/server/ipp.txt.before-vpn-portal-* 2>/dev/null | head -1 || true)"
    [ -n "$ipp_backup" ] && cp -p "$ipp_backup" /etc/openvpn/server/ipp.txt
    systemctl start openvpn-server@server
fi

nbackup="$(ls -1t "$NGINX_SITE".before-vpn-portal-* 2>/dev/null | head -1 || true)"
if [ -n "$nbackup" ]; then
    say "nginx site from $nbackup"
    cp -p "$nbackup" "$NGINX_SITE"
    nginx -t && systemctl reload nginx
fi

say "old manager"
for old in openvpn-web openvpn-bot; do
    if systemctl list-unit-files "$old.service" | grep -q "^$old.service"; then
        systemctl enable --now "$old" || true
    fi
done
echo "done. Kept: /var/lib/vpn-portal (register), /etc/vpn-portal, /opt/vpn-portal"
