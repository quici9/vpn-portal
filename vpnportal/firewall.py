"""iptables rules that hold every VPN client to its template.

Layout (filter table, all chains ours, prefix VPNP-):

    FORWARD  -i tun+ -j VPNP-FWD      (rule 1, before openvpn-install's ACCEPT rules)
    INPUT    -i tun+ -j VPNP-IN       (rule 1: the VPN server itself is a destination too)

    VPNP-FWD / VPNP-IN:
        (IN only) DNS to the gateway   -> ACCEPT
        -s <client ip>                 -> VPNP-T-<template>   one per registered client
        -s <vpn network>               -> VPNP-T-<default>    unregistered clients
        anything else                  -> DROP
    VPNP-T-<template>:
        allowed destinations           -> ACCEPT
        rate-limited LOG "vpnp-drop <template> "
        REJECT (fails fast in the user's browser instead of hanging)

There is no blanket "established -> ACCEPT": every packet from a client is judged by
its template again, so a lock or a template change also stops connections that were
already open. (Replies to the client come in on another interface and are not here.)

OpenVPN (tun mode) drops packets whose source is not the address it gave the client,
so matching on source address identifies the profile.

Everything is written with one `iptables-restore --noflush`: declaring our chains
flushes and refills them in one atomic step, and the other chains are left alone.
"""

from __future__ import annotations

import subprocess

from .config import Settings
from .registry import Client
from .templates import PRIVATE_NETS, Catalog, Rule, Template

PREFIX = "VPNP-"
FWD = "VPNP-FWD"
INP = "VPNP-IN"


def chain_for(template_id: str) -> str:
    return f"{PREFIX}T-{template_id}"


def _rule_lines(chain: str, rule: Rule) -> list[str]:
    if rule.kind == "any":
        return [f"-A {chain} -j ACCEPT"]
    proto = "" if rule.proto == "any" else f" -p {rule.proto}"
    dest = f" -d {rule.dest}"
    if not rule.ports:
        return [f"-A {chain}{dest}{proto} -j ACCEPT"]
    if len(rule.ports) == 1:
        return [f"-A {chain}{dest}{proto} --dport {rule.ports[0]} -j ACCEPT"]
    return [f"-A {chain}{dest}{proto} -m multiport --dports {','.join(rule.ports)} -j ACCEPT"]


def _template_lines(t: Template, locked: bool) -> tuple[list[str], list[str]]:
    """(chain declarations, rules) for one template."""
    chain = chain_for(t.id)
    decls = [f":{chain} - [0:0]"]
    lines: list[str] = []
    if not (locked and not t.lock_exempt):
        for rule in t.rules:
            if rule.kind == "internet":
                inet = f"{PREFIX}I-{t.id}"
                decls.append(f":{inet} - [0:0]")
                lines += [f"-A {inet} -d {net} -j RETURN" for net in PRIVATE_NETS]
                lines.append(f"-A {inet} -j ACCEPT")
                lines.append(f"-A {chain} -j {inet}")
            else:
                lines += _rule_lines(chain, rule)
    prefix = f"vpnp-drop {t.id} "
    lines.append(f'-A {chain} -m limit --limit 6/minute --limit-burst 20 -j LOG --log-prefix "{prefix}"')
    lines.append(f"-A {chain} -j REJECT --reject-with icmp-admin-prohibited")
    return decls, lines


def render(settings: Settings, catalog: Catalog, clients: list[Client], locked: bool) -> str:
    """The iptables-restore input for our chains."""
    decls = [f":{FWD} - [0:0]", f":{INP} - [0:0]"]
    rules: list[str] = []
    for t in catalog.templates.values():
        d, r = _template_lines(t, locked)
        decls += d
        rules += r
    net = settings.vpn_network
    gw = settings.gateway
    for chain in (FWD, INP):
        if chain == INP:
            # the VPN resolver (names of [names]); answers nothing else
            rules.append(f"-A {INP} -s {net} -d {gw} -p udp --dport 53 -j ACCEPT")
            rules.append(f"-A {INP} -s {net} -d {gw} -p tcp --dport 53 -j ACCEPT")
        for c in clients:
            template_id = c.template if c.template in catalog.templates else catalog.default_template
            rules.append(f"-A {chain} -s {c.ip}/32 -j {chain_for(template_id)}")
        rules.append(f"-A {chain} -s {net} -j {chain_for(catalog.default_template)}")
        rules.append(f"-A {chain} -j DROP")
    return "*filter\n" + "\n".join(decls + rules) + "\nCOMMIT\n"


def _run(args: list[str], stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=30)


def existing_chains() -> list[str]:
    out = _run(["iptables", "-S"]).stdout
    return [line.split()[1] for line in out.splitlines()
            if line.startswith(f"-N {PREFIX}")]


def hooks_ok(settings: Settings) -> bool:
    """Our jumps are rule 1 of FORWARD and INPUT."""
    for parent, chain in (("FORWARD", FWD), ("INPUT", INP)):
        lines = [l for l in _run(["iptables", "-S", parent]).stdout.splitlines() if l.startswith("-A ")]
        if not lines or lines[0] != f"-A {parent} -i tun+ -j {chain}":
            return False
    return True


def apply(settings: Settings, catalog: Catalog, clients: list[Client], locked: bool) -> None:
    text = render(settings, catalog, clients, locked)
    res = _run(["iptables-restore", "--noflush"], stdin=text)
    if res.returncode != 0:
        raise RuntimeError(f"iptables-restore failed: {res.stderr.strip()}")
    # our jumps first, exactly once
    for parent, chain in (("FORWARD", FWD), ("INPUT", INP)):
        spec = ["-i", "tun+", "-j", chain]
        while _run(["iptables", "-C", parent, *spec]).returncode == 0:
            _run(["iptables", "-D", parent, *spec])
        res = _run(["iptables", "-I", parent, "1", *spec])
        if res.returncode != 0:
            raise RuntimeError(f"iptables -I {parent} failed: {res.stderr.strip()}")
    # chains of templates that no longer exist
    wanted = {FWD, INP} | {chain_for(t) for t in catalog.templates} | {
        f"{PREFIX}I-{t}" for t in catalog.templates}
    for chain in existing_chains():
        if chain not in wanted:
            _run(["iptables", "-F", chain])
            _run(["iptables", "-X", chain])


def current(settings: Settings) -> str:
    """Our chains as iptables -S prints them (for comparison in reconcile)."""
    out = _run(["iptables", "-S"]).stdout
    return "\n".join(l for l in out.splitlines() if f" {PREFIX}" in l or l.startswith(f"-N {PREFIX}"))
