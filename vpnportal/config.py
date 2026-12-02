"""Paths and settings, read once from the environment (systemd EnvironmentFile).

Every path has the default of a server installed by openvpn-install.sh, so the
production .env only carries secrets and site-specific values.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path


def _path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    install_script: Path = field(default_factory=lambda: _path(
        "OPENVPN_INSTALL_SCRIPT", "/opt/vpn-portal/openvpn-install.sh"))
    server_dir: Path = field(default_factory=lambda: _path("OPENVPN_SERVER_DIR", "/etc/openvpn/server"))
    mgmt_socket: Path = field(default_factory=lambda: _path(
        "OPENVPN_MGMT_SOCKET", "/var/run/openvpn/server.sock"))
    state_dir: Path = field(default_factory=lambda: _path("VPNP_STATE_DIR", "/var/lib/vpn-portal"))
    policy_file: Path = field(default_factory=lambda: _path(
        "VPNP_POLICY", "/etc/vpn-portal/policy.toml"))
    # templates of the first version; read once to give their profiles their own access
    legacy_templates_file: Path = field(default_factory=lambda: _path(
        "VPNP_LEGACY_TEMPLATES", "/etc/vpn-portal/templates.toml"))
    tun_iface: str = field(default_factory=lambda: os.environ.get("VPNP_TUN", "tun0"))
    vpn_network: ipaddress.IPv4Network = field(default_factory=lambda: ipaddress.IPv4Network(
        os.environ.get("VPNP_NETWORK", "10.8.0.0/24")))
    # Registered clients get a fixed address from this range; the server's dynamic
    # pool (unregistered clients) must lie outside it. See docs/DEPLOYMENT.md.
    static_first: int = field(default_factory=lambda: int(os.environ.get("VPNP_STATIC_FIRST", "2")))
    static_last: int = field(default_factory=lambda: int(os.environ.get("VPNP_STATIC_LAST", "199")))
    # Old places where openvpn-install.sh and earlier versions left .ovpn files.
    legacy_ovpn_dirs: tuple[Path, ...] = field(default_factory=lambda: tuple(
        Path(p) for p in os.environ.get(
            "VPNP_LEGACY_OVPN_DIRS",
            "/root:/home/ubuntu:/home/adminpro:/etc/openvpn/client:/home/ubuntu/openvpn",
        ).split(":") if p))
    bot_token: str = field(default_factory=lambda: os.environ.get("BOT_TOKEN", ""))
    # Extra remotes and lines appended to every .ovpn (kept from the earlier version).
    extra_remotes: tuple[str, ...] = field(default_factory=lambda: tuple(
        x.strip() for x in os.environ.get("EXTRA_NAT_IPS", "").split(",") if x.strip()))
    ovpn_extra_config: tuple[str, ...] = field(default_factory=lambda: tuple(
        line.strip() for line in os.environ.get("OVPN_EXTRA_CONFIG", "mssfix 1360\ntun-mtu 1400")
        .replace("\\n", "\n").replace(";", "\n").splitlines() if line.strip()))

    @property
    def gateway(self) -> ipaddress.IPv4Address:
        """The server's own address in the VPN (10.8.0.1)."""
        return self.vpn_network.network_address + 1

    @property
    def easyrsa_dir(self) -> Path:
        return self.server_dir / "easy-rsa"

    @property
    def index_file(self) -> Path:
        return self.easyrsa_dir / "pki" / "index.txt"

    @property
    def ccd_dir(self) -> Path:
        return self.server_dir / "ccd"

    @property
    def ipp_file(self) -> Path:
        return self.server_dir / "ipp.txt"

    @property
    def db_path(self) -> Path:
        return self.state_dir / "registry.db"

    @property
    def ovpn_dir(self) -> Path:
        return self.state_dir / "ovpn"

    @property
    def lock_path(self) -> Path:
        return self.state_dir / "lock"

    @property
    def dnsmasq_conf(self) -> Path:
        return self.state_dir / "dnsmasq.conf"

    def static_addresses(self) -> list[ipaddress.IPv4Address]:
        base = self.vpn_network.network_address
        return [base + i for i in range(self.static_first, self.static_last + 1)]


def load() -> Settings:
    return Settings()
