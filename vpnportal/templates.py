"""Access templates: what a VPN profile may reach, for how long, how it is routed.

Loaded from a TOML file (deploy/templates.example.toml documents every key). The file
is validated as a whole: a mistake stops the load instead of producing a template that
admits more than written.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

TEMPLATE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,15}$")  # iptables chain and log prefix limits
DNS_NAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
DURATION = re.compile(r"^([1-9][0-9]{0,4})([hd])$")
PRIVATE_NETS = tuple(ipaddress.IPv4Network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"))


class TemplateError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    """One allowed destination. kind: "net" (dest set), "any" or "internet"."""

    kind: str
    dest: ipaddress.IPv4Network | None
    proto: str  # tcp, udp, icmp or any
    ports: tuple[str, ...]  # "443", "8000:8100" (iptables syntax); empty = all ports

    def describe(self) -> str:
        where = {"any": "mọi nơi", "internet": "Internet"}.get(self.kind) or (
            str(self.dest.network_address) if self.dest.prefixlen == 32 else str(self.dest))
        if self.proto == "any":
            return where
        if not self.ports:
            return f"{where} {self.proto}"
        return f"{where} {self.proto}/{','.join(p.replace(':', '-') for p in self.ports)}"


@dataclass(frozen=True)
class Template:
    id: str
    title: str
    description: str
    rules: tuple[Rule, ...]
    durations: tuple[int, ...]  # hours, ascending
    renewable: bool
    internet_via_vpn: bool
    dns: bool
    lock_exempt: bool

    @property
    def full(self) -> bool:
        return any(r.kind == "any" for r in self.rules)

    @property
    def max_hours(self) -> int:
        return self.durations[-1]

    def routes(self) -> list[ipaddress.IPv4Network]:
        """Networks to push as routes when the default route is not pushed."""
        if self.internet_via_vpn:
            return []
        nets = sorted({r.dest for r in self.rules if r.kind == "net"},
                      key=lambda n: (int(n.network_address), n.prefixlen))
        # drop networks already covered by a wider one
        return [n for n in nets if not any(o != n and n.subnet_of(o) for o in nets)]


@dataclass(frozen=True)
class Catalog:
    templates: dict[str, Template]
    default_template: str
    names: dict[str, ipaddress.IPv4Address]
    reminder_days: int
    ovpn_ttl_hours: int

    def get(self, template_id: str) -> Template:
        try:
            return self.templates[template_id]
        except KeyError:
            raise TemplateError(f"no template '{template_id}'") from None

    @property
    def default(self) -> Template:
        return self.templates[self.default_template]

    def dns_domains(self) -> list[str]:
        """Top-level domains served by the VPN resolver (split DNS), e.g. ["lan"]."""
        return sorted({name.rsplit(".", 1)[-1] for name in self.names})


def format_duration(hours: int) -> str:
    if hours % 24 == 0:
        return f"{hours // 24} ngày"
    return f"{hours} giờ"


def parse_duration(text: str) -> int:
    m = DURATION.match(text.strip())
    if not m:
        raise TemplateError(f"duration '{text}': write a number followed by h or d, e.g. 8h, 30d")
    n = int(m.group(1))
    return n if m.group(2) == "h" else n * 24


def parse_rule(text: str) -> Rule:
    parts = text.split()
    if not 1 <= len(parts) <= 2:
        raise TemplateError(f"rule '{text}': write '<address or network> [tcp|udp/<ports>]'")
    where = parts[0].lower()
    proto, ports = "any", ()
    if len(parts) == 2:
        spec = parts[1].lower()
        proto, _, port_text = spec.partition("/")
        if proto not in ("tcp", "udp", "icmp"):
            raise TemplateError(f"rule '{text}': protocol must be tcp, udp or icmp")
        if port_text:
            if proto == "icmp":
                raise TemplateError(f"rule '{text}': icmp has no ports")
            ports = tuple(_parse_port(p, text) for p in port_text.split(","))
    if where in ("any", "internet"):
        if proto != "any":
            raise TemplateError(f"rule '{text}': '{where}' takes no protocol")
        return Rule(where, None, "any", ())
    try:
        dest = ipaddress.IPv4Network(where, strict=True)
    except ValueError as e:
        raise TemplateError(f"rule '{text}': {e}") from None
    if dest.prefixlen == 0:
        raise TemplateError(f"rule '{text}': write 'any' instead of 0.0.0.0/0")
    return Rule("net", dest, proto, ports)


def _parse_port(p: str, text: str) -> str:
    lo, _, hi = p.partition("-")
    try:
        a, b = int(lo), int(hi or lo)
    except ValueError:
        raise TemplateError(f"rule '{text}': bad port '{p}'") from None
    if not (1 <= a <= b <= 65535):
        raise TemplateError(f"rule '{text}': bad port '{p}'")
    return str(a) if a == b else f"{a}:{b}"


def parse(data: dict) -> Catalog:
    known_top = {"default_template", "names", "templates", "reminder_days", "ovpn_ttl_hours"}
    unknown = set(data) - known_top
    if unknown:
        raise TemplateError(f"unknown keys: {', '.join(sorted(unknown))}")
    raw_templates = data.get("templates") or {}
    if not raw_templates:
        raise TemplateError("no [templates.<id>] defined")
    templates: dict[str, Template] = {}
    for tid, t in raw_templates.items():
        templates[tid] = _parse_template(tid, t)
    default = data.get("default_template", "")
    if default not in templates:
        raise TemplateError(f"default_template '{default}' is not a defined template")
    if templates[default].full:
        raise TemplateError("default_template must not be a template that allows 'any'")
    names: dict[str, ipaddress.IPv4Address] = {}
    for name, addr in (data.get("names") or {}).items():
        lname = name.lower().rstrip(".")
        if not DNS_NAME.match(lname):
            raise TemplateError(f"names: '{name}' is not a DNS name")
        try:
            names[lname] = ipaddress.IPv4Address(addr)
        except ValueError:
            raise TemplateError(f"names: '{name}' = '{addr}' is not an IPv4 address") from None
    reminder_days = int(data.get("reminder_days", 3))
    ttl = int(data.get("ovpn_ttl_hours", 24))
    if not 1 <= ttl <= 168:
        raise TemplateError("ovpn_ttl_hours must be 1 to 168")
    return Catalog(templates, default, names, reminder_days, ttl)


def _parse_template(tid: str, t: dict) -> Template:
    if not TEMPLATE_ID.match(tid):
        raise TemplateError(f"template id '{tid}': lowercase letters, digits and -, at most 16")
    known = {"title", "description", "allow", "durations", "renewable", "internet_via_vpn",
             "dns", "lock_exempt"}
    unknown = set(t) - known
    if unknown:
        raise TemplateError(f"template '{tid}': unknown keys {', '.join(sorted(unknown))}")
    allow = t.get("allow") or []
    if not allow:
        raise TemplateError(f"template '{tid}': 'allow' is empty")
    try:
        rules = tuple(parse_rule(r) for r in allow)
        durations = tuple(sorted({parse_duration(d) for d in t.get("durations") or []}))
    except TemplateError as e:
        raise TemplateError(f"template '{tid}': {e}") from None
    if not durations:
        raise TemplateError(f"template '{tid}': 'durations' is empty")
    internet = bool(t.get("internet_via_vpn", False))
    if any(r.kind in ("any", "internet") for r in rules) and not internet:
        raise TemplateError(f"template '{tid}': 'any'/'internet' need internet_via_vpn = true")
    return Template(
        id=tid,
        title=str(t.get("title") or tid),
        description=str(t.get("description") or ""),
        rules=rules,
        durations=durations,
        renewable=bool(t.get("renewable", False)),
        internet_via_vpn=internet,
        dns=bool(t.get("dns", not internet)),
        lock_exempt=bool(t.get("lock_exempt", False)),
    )


def load(path: Path) -> Catalog:
    with open(path, "rb") as f:
        return parse(tomllib.load(f))
