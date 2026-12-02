#!/bin/sh
# Rebuild the lab from nothing: OpenVPN installed like the production server, three
# legacy clients (legacy-dev, legacy-user, hand-made), a revoked client whose .ovpn was
# left behind, and the client container connected as legacy-user.
set -e
cd "$(dirname "$0")"
[ -f ../openvpn-install.sh ] || { echo "copy openvpn-install.sh (the version of the server) to the repository root first" >&2; exit 1; }
docker compose down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf state && mkdir -p state/client
docker compose up -d --build >/dev/null
docker compose exec -T vpn sh -c 'systemctl is-system-running --wait >/dev/null 2>&1; true'
docker compose exec -T vpn sh -c '
  cp /src/openvpn-install.sh /root/ &&
  bash /root/openvpn-install.sh install --endpoint 172.30.99.10 --ip 172.30.99.10 --port 1189 \
    --protocol udp --dns cloudflare --cipher AES-256-GCM --no-client >/tmp/install.log 2>&1 &&
  for n in legacy-dev legacy-user gone-user hand-made; do
    bash /root/openvpn-install.sh client add $n --cert-days 30 --output /root/$n.ovpn >/dev/null 2>&1; done &&
  cp /root/gone-user.ovpn /tmp/keep.ovpn &&
  bash /root/openvpn-install.sh client revoke gone-user --force >/dev/null 2>&1 &&
  cp /tmp/keep.ovpn /root/gone-user.ovpn &&
  mkdir -p /home/ubuntu && cp /root/legacy-user.ovpn /home/ubuntu/ &&
  install -d /etc/vpn-portal && install -m 644 /src/lab/policy.toml /etc/vpn-portal/policy.toml'
docker compose exec -T vpn cat /root/legacy-user.ovpn > state/client/legacy-user.ovpn
docker compose exec -T vpn cat /root/legacy-dev.ovpn > state/client/legacy-dev.ovpn
docker compose exec -T vpn cat /root/hand-made.ovpn > state/client/hand-made.ovpn
docker compose exec -T client openvpn --config /profiles/legacy-user.ovpn --log /tmp/legacy-user.log --daemon
sleep 5
docker compose exec -T client ip -br addr show tun0
