"""iptables rules that hold every VPN client to the access of its own profile.

Layout (filter table, all chains ours, prefix VPNP-):

    FORWARD  -i tun+ -j VPNP-FWD      (rule 1, before openvpn-install's ACCEPT rules)
    INPUT    -i tun+ -j VPNP-IN       (rule 1: the VPN server itself is a destination too)

    VPNP-FWD / VPNP-IN:
        -s <client ip>                 -> VPNP-C<id>    one per registered profile
        -s <vpn network>               -> VPNP-DEF      clients the register does not know
        anything else                  -> DROP
    VPNP-C<id> / VPNP-DEF:
        DNS to the VPN resolver on the gateway                     -> ACCEPT
        each target: address [+ protocol + ports], and ping to it  -> ACCEPT
        Internet through the VPN       -> VPNP-INET (private ranges RETURN, the rest ACCEPT)
        full access                    -> ACCEPT
        rate-limited LOG "vpnp-drop c<id> " (or "def"), then REJECT (fails fast in the browser)

There is no blanket "established -> ACCEPT": every packet from a client is judged again,
so a lock or a change of access also stops connections that were already open. (Replies
to the client come in on another interface and are not here.) DNS to the resolver is part
of each profile's chain, not open to the whole VPN network: a locked profile gets none,
which matters when the resolver forwards to the Internet ([dns] upstream).

OpenVPN (tun mode) drops packets whose source is not the address it gave the client, so
matching on source address identifies the profile.

Everything is written with one `iptables-restore --noflush`: declaring our chains flushes
and refills them in one atomic step, and the other chains are left alone.
"""

from __future__ import annotations

import subprocess

from .config import Settings
from .policy import MAX_PORT_ITEMS, PRIVATE_NETS, Access, Policy, Target
from .registry import Client

PREFIX = "VPNP-"
FWD = "VPNP-FWD"
INP = "VPNP-IN"
DEF = "VPNP-DEF"
INET = "VPNP-INET"


def chain_for(client: Client) -> str:
    return f"{PREFIX}C{client.id}"


def log_tag(client: Client | None) -> str:
    return f"c{client.id}" if client else "def"


def _port_groups(ports: tuple[str, ...]) -> list[list[str]]:
    groups, cur, weight = [], [], 0
    for p in ports:
        w = 2 if ":" in p else 1
        if cur and weight + w > MAX_PORT_ITEMS:
            groups.append(cur)
            cur, weight = [], 0
        cur.append(p)
        weight += w
    if cur:
        groups.append(cur)
    return groups


def _target_lines(chain: str, t: Target) -> list[str]:
    dest = f"-d {t.net}"
    if t.proto == "all":
        return [f"-A {chain} {dest} -j ACCEPT"]
    lines = []
    for proto in ("tcp", "udp"):
        if proto not in t.proto.split("+"):
            continue
        if not t.ports:
            lines.append(f"-A {chain} {dest} -p {proto} -j ACCEPT")
            continue
        for group in _port_groups(t.ports):
            if len(group) == 1:
                lines.append(f"-A {chain} {dest} -p {proto} --dport {group[0]} -j ACCEPT")
            else:
                lines.append(f"-A {chain} {dest} -p {proto} -m multiport --dports {','.join(group)} -j ACCEPT")
    # ping, so users can tell "not reachable" from "port closed"
    lines.append(f"-A {chain} {dest} -p icmp --icmp-type echo-request -j ACCEPT")
    return lines


def _access_lines(chain: str, access: Access, tag: str, blocked: bool, gateway) -> list[str]:
    lines: list[str] = []
    if not blocked:
        lines.append(f"-A {chain} -d {gateway} -p udp --dport 53 -j ACCEPT")
        lines.append(f"-A {chain} -d {gateway} -p tcp --dport 53 -j ACCEPT")
        if access.everything:
            lines.append(f"-A {chain} -j ACCEPT")
        else:
            for t in access.targets:
                lines += _target_lines(chain, t)
            if access.internet:
                lines.append(f"-A {chain} -j {INET}")
    lines.append(f'-A {chain} -m limit --limit 6/minute --limit-burst 20 -j LOG --log-prefix "vpnp-drop {tag} "')
    lines.append(f"-A {chain} -j REJECT --reject-with icmp-admin-prohibited")
    return lines


def render(settings: Settings, policy: Policy, clients: list[Client], locked: bool) -> str:
    """The iptables-restore input for our chains."""
    decls = [f":{FWD} - [0:0]", f":{INP} - [0:0]", f":{DEF} - [0:0]", f":{INET} - [0:0]"]
    rules: list[str] = [f"-A {INET} -d {net} -j RETURN" for net in PRIVATE_NETS]
    rules.append(f"-A {INET} -j ACCEPT")
    net, gw = settings.vpn_network, settings.gateway
    rules += _access_lines(DEF, policy.default, log_tag(None), blocked=locked, gateway=gw)
    for c in clients:
        chain = chain_for(c)
        decls.append(f":{chain} - [0:0]")
        rules += _access_lines(chain, c.access or policy.default, log_tag(c),
                               blocked=locked and not c.lock_exempt, gateway=gw)
    for parent in (FWD, INP):
        for c in clients:
            rules.append(f"-A {parent} -s {c.ip}/32 -j {chain_for(c)}")
        rules.append(f"-A {parent} -s {net} -j {DEF}")
        rules.append(f"-A {parent} -j DROP")
    return "*filter\n" + "\n".join(decls + rules) + "\nCOMMIT\n"


def _run(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=30)


def existing_chains() -> list[str]:
    out = _run(["iptables", "-S"]).stdout
    return [line.split()[1] for line in out.splitlines() if line.startswith(f"-N {PREFIX}")]


def hooks_ok(settings: Settings) -> bool:
    """Our jumps are rule 1 of FORWARD and INPUT."""
    for parent, chain in (("FORWARD", FWD), ("INPUT", INP)):
        lines = [l for l in _run(["iptables", "-S", parent]).stdout.splitlines() if l.startswith("-A ")]
        if not lines or lines[0] != f"-A {parent} -i tun+ -j {chain}":
            return False
    return True


def apply(settings: Settings, policy: Policy, clients: list[Client], locked: bool) -> None:
    text = render(settings, policy, clients, locked)
    res = _run(["iptables-restore", "--noflush"], stdin=text)
    if res.returncode != 0:
        raise RuntimeError(f"iptables-restore failed: {res.stderr.strip()}")
    for parent, chain in (("FORWARD", FWD), ("INPUT", INP)):
        spec = ["-i", "tun+", "-j", chain]
        while _run(["iptables", "-C", parent, *spec]).returncode == 0:
            _run(["iptables", "-D", parent, *spec])
        res = _run(["iptables", "-I", parent, "1", *spec])
        if res.returncode != 0:
            raise RuntimeError(f"iptables -I {parent} failed: {res.stderr.strip()}")
    # chains of profiles that ended (and of the earlier per-template layout)
    wanted = {FWD, INP, DEF, INET} | {chain_for(c) for c in clients}
    for chain in existing_chains():
        if chain not in wanted:
            _run(["iptables", "-F", chain])
    for chain in existing_chains():
        if chain not in wanted:
            _run(["iptables", "-X", chain])
