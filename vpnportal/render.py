"""Files derived from the register: per-client ccd files and the resolver's config."""

from __future__ import annotations

import ipaddress
import os
import tempfile
from pathlib import Path

from .config import Settings
from .policy import Policy
from .registry import Client

CCD_MARK = "# managed by vpn-portal"


def all_names(policy: Policy, clients: list[Client]) -> dict[str, ipaddress.IPv4Address]:
    """Names the resolver answers: the policy's, then those profiles gave their addresses.
    Conflicts are refused when a profile is issued, so the first one seen stands."""
    names = dict(policy.names)
    for c in clients:
        for name, addr in (c.access.names() if c.access else {}).items():
            names.setdefault(name, addr)
    return names


def ccd(settings: Settings, policy: Policy, client: Client, names: dict) -> str:
    access = client.access or policy.default
    lines = [f"{CCD_MARK}: {client.name} ({access.breadth()})",
             f"ifconfig-push {client.ip} {settings.vpn_network.netmask}"]
    if not access.full_tunnel:
        # Internet stays on the user's own line; only the allowed networks go through.
        lines += ["push-remove redirect-gateway", "push-remove dhcp-option", "push-remove block-ipv6"]
        for net in access.routes():
            lines.append(f'push "route {net.network_address} {net.netmask}"')
    domains = policy.dns_domains(list(names))
    if not access.full_tunnel:
        # Split DNS (OpenVPN 2.6 clients): only these domains are asked through the VPN.
        if domains:
            lines.append(f'push "dns server 0 address {settings.gateway}"')
            lines.append(f'push "dns server 0 resolve-domains {" ".join(domains)}"')
    elif policy.upstream_dns:
        # Everything goes through the VPN: the resolver answers the .lan names and forwards
        # the rest, so it can be the client's only DNS.
        lines.append(f'push "dns server 0 address {settings.gateway}"')
    # else: keep the server's own DNS push (a --dns push would replace it on 2.6
    # clients, and the resolver could not answer Internet names)
    return "\n".join(lines) + "\n"


def dnsmasq(settings: Settings, policy: Policy, names: dict) -> str:
    lines = [
        "# managed by vpn-portal: resolver for VPN clients",
        f"interface={settings.tun_iface}",
        "bind-dynamic",
        "except-interface=lo",
        "no-resolv",
        "no-hosts",
        "no-poll",
        "domain-needed",
        "bogus-priv",
    ]
    for domain in policy.dns_domains(list(names)):
        lines.append(f"local=/{domain}/")
    # Other names go to the upstream resolvers when the policy lists any: a client that
    # does not do split DNS (or blocks DNS outside the tunnel) still resolves the Internet.
    for addr in policy.upstream_dns:
        lines.append(f"server={addr}")
    for name, addr in sorted(names.items()):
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
