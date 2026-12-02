"""Files derived from the register: per-client ccd files and the resolver's config."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .config import Settings
from .registry import Client
from .templates import Catalog, Template

CCD_MARK = "# managed by vpn-portal"


def ccd(settings: Settings, catalog: Catalog, client: Client) -> str:
    t: Template = catalog.templates.get(client.template, catalog.default)
    lines = [f"{CCD_MARK}: {client.name} ({t.id})",
             f"ifconfig-push {client.ip} {settings.vpn_network.netmask}"]
    if not t.internet_via_vpn:
        # Internet stays on the user's own line; only the allowed networks go through.
        lines += ["push-remove redirect-gateway", "push-remove dhcp-option", "push-remove block-ipv6"]
        for net in t.routes():
            lines.append(f'push "route {net.network_address} {net.netmask}"')
    if t.dns and catalog.names:
        # Split DNS (OpenVPN 2.6 clients): only these domains are asked through the VPN.
        lines.append(f'push "dns server 0 address {settings.gateway}"')
        lines.append(f'push "dns server 0 resolve-domains {" ".join(catalog.dns_domains())}"')
    return "\n".join(lines) + "\n"


def dnsmasq(settings: Settings, catalog: Catalog) -> str:
    lines = [
        "# managed by vpn-portal: names for VPN clients, nothing else",
        f"interface={settings.tun_iface}",
        "bind-dynamic",
        "except-interface=lo",
        "no-resolv",
        "no-hosts",
        "no-poll",
        "domain-needed",
        "bogus-priv",
    ]
    for domain in catalog.dns_domains():
        lines.append(f"local=/{domain}/")
    for name, addr in sorted(catalog.names.items()):
        lines.append(f"host-record={name},{addr}")
    return "\n".join(lines) + "\n"


def write_atomic(path: Path, text: str, mode: int = 0o644) -> bool:
    """Write if different; True if the file changed."""
    try:
        if path.read_text() == text:
            return False
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return True
