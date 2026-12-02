"""What a profile may reach, and what users may ask for.

Every profile carries its own Access: a list of Targets (an address or network, a
protocol, ports, and optionally a name the VPN resolver answers for it), plus two
switches: Internet through the VPN, and full access. Users build it themselves; the
operator's policy file (/etc/vpn-portal/policy.toml, see deploy/policy.toml) only sets
the limits: which networks may be opened, which domain names may be given, and how long
a profile may live depending on how broad it is.

Three text forms of a target, all parsed here:
    config / command line   "192.168.1.26 tcp/443 app.lan", "192.168.1.0/24"
    Telegram                "192.168.1.26:443@app.lan", "192.168.1.5:53/udp"
    web form                one row of fields (address, protocol, ports, name)
"""

from __future__ import annotations

import ipaddress
import json
import re
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

PROTOS = ("all", "tcp", "udp", "tcp+udp")
PROTO_LABEL = {"all": "mọi giao thức", "tcp": "TCP", "udp": "UDP", "tcp+udp": "TCP+UDP"}
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
DURATION = re.compile(r"^\s*([1-9][0-9]{0,4})\s*([hd]?)\s*$", re.I)
PRESET_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
PRIVATE_NETS = tuple(ipaddress.IPv4Network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"))
MAX_PORT_ITEMS = 15  # iptables multiport limit (a range counts as two)

BREADTH_LABEL = {"narrow": "Hẹp", "wide": "Rộng", "full": "Rất rộng"}


class AccessError(ValueError):
    """A refusal to show to the user as it is (Vietnamese)."""


# ---------------------------------------------------------------- targets
@dataclass(frozen=True)
class Target:
    net: ipaddress.IPv4Network
    proto: str = "all"            # all, tcp, udp, tcp+udp
    ports: tuple[str, ...] = ()   # iptables syntax: "443", "8000:8100"; empty = every port
    name: str | None = None       # answered by the VPN resolver (single host only)

    @property
    def host(self) -> bool:
        return self.net.prefixlen == 32

    @property
    def address(self) -> str:
        return str(self.net.network_address) if self.host else str(self.net)

    def ports_text(self, sep: str = ",") -> str:
        return sep.join(p.replace(":", "-") for p in self.ports)

    def to_text(self) -> str:
        """Canonical config form: '192.168.1.26 tcp/443 app.lan'."""
        parts = [self.address]
        if self.proto != "all":
            parts.append(self.proto + (f"/{self.ports_text()}" if self.ports else ""))
        elif self.name:
            parts.append("all")
        if self.name:
            parts.append(self.name)
        return " ".join(parts)

    def describe(self) -> str:
        """For people: '192.168.1.26 · TCP 443 · app.lan'."""
        bits = [self.address]
        if self.proto == "all":
            bits.append("mọi cổng")
        else:
            bits.append(f"{PROTO_LABEL[self.proto]} {self.ports_text(', ')}" if self.ports
                        else f"{PROTO_LABEL[self.proto]} mọi cổng")
        if self.name:
            bits.append(self.name)
        return " · ".join(bits)

    def to_dict(self) -> dict:
        return {"address": self.address, "proto": self.proto,
                "ports": self.ports_text(), "name": self.name or ""}


def _parse_net(text: str) -> ipaddress.IPv4Network:
    text = text.strip()
    if not text:
        raise AccessError("Thiếu địa chỉ.")
    if re.search(r"[a-z]", text, re.I):
        raise AccessError(f"«{text}» không phải địa chỉ IP. Tên miền điền ở ô Tên miền.")
    try:
        net = ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        raise AccessError(f"«{text}» không phải địa chỉ IPv4 hay dải mạng "
                          "(vd 192.168.1.26, 192.168.1.0/24).") from None
    if "/" in text and ipaddress.IPv4Interface(text).ip != net.network_address:
        raise AccessError(f"«{text}»: dải này viết là {net}.")
    if net.prefixlen == 0:
        raise AccessError("Không mở 0.0.0.0/0: dùng công tắc Toàn quyền.")
    return net


def parse_ports(text: str) -> tuple[str, ...]:
    text = (text or "").replace(" ", "")
    if not text:
        return ()
    out: list[str] = []
    weight = 0
    for item in text.split(","):
        lo, sep, hi = item.partition("-")
        try:
            a, b = int(lo), int(hi or lo)
        except ValueError:
            raise AccessError(f"Cổng «{item}» không hợp lệ (vd 443, 80,443, 8000-8100).") from None
        if not (1 <= a <= b <= 65535):
            raise AccessError(f"Cổng «{item}» nằm ngoài 1–65535.")
        val = str(a) if a == b else f"{a}:{b}"
        if val not in out:
            out.append(val)
            weight += 1 if a == b else 2
    if weight > MAX_PORT_ITEMS:
        raise AccessError(f"Tối đa {MAX_PORT_ITEMS} cổng mỗi dòng (một dải tính là 2): tách thành nhiều dòng.")
    return tuple(out)


def normalize_name(text: str | None) -> str | None:
    name = (text or "").strip().lower().rstrip(".")
    if not name:
        return None
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(LABEL.match(l) for l in labels):
        raise AccessError(f"Tên miền «{text}» không hợp lệ (vd dichvu.lan).")
    return name


def make_target(address: str, proto: str = "", ports: str = "", name: str = "") -> Target:
    """One row of the web form."""
    net = _parse_net(address)
    proto = (proto or "").strip().lower() or ("tcp" if (ports or "").strip() else "all")
    if proto not in PROTOS:
        raise AccessError(f"Giao thức «{proto}» không hợp lệ.")
    port_items = parse_ports(ports) if proto != "all" else ()
    nm = normalize_name(name)
    if nm and net.prefixlen != 32:
        raise AccessError("Tên miền chỉ gắn được cho một địa chỉ, không cho cả dải.")
    return Target(net, proto, port_items, nm)


def parse_target_text(text: str) -> Target:
    """Config / command-line form: '<addr[/prefix]> [proto[/ports] | ports] [name]'."""
    parts = text.split()
    if not 1 <= len(parts) <= 3:
        raise AccessError(f"«{text}»: viết '<địa chỉ> [tcp/443] [tên.miền]'.")
    addr, proto, ports, name = parts[0], "", "", ""
    rest = parts[1:]
    if rest and "." in rest[-1] and not re.match(r"^[\d,\-]+$", rest[-1]):
        name = rest.pop()
    if rest:
        spec = rest[0].lower()
        if re.match(r"^[\d,\-]+$", spec):
            proto, ports = "tcp", spec
        else:
            proto, _, ports = spec.partition("/")
    return make_target(addr, proto, ports, name)


def parse_target_token(token: str) -> Target:
    """Telegram form: 'ADDR[/PREFIX][:PORTS[/PROTO]][@NAME]'."""
    body, _, name = token.partition("@")
    addr, sep, spec = body.partition(":")
    proto, ports = "", ""
    if sep:
        ports, _, proto = spec.partition("/")
        proto = proto or "tcp"
    return make_target(addr, proto, ports, name)


# ---------------------------------------------------------------- access
@dataclass(frozen=True)
class Access:
    targets: tuple[Target, ...] = ()
    internet: bool = False     # default route through the VPN; Internet allowed
    everything: bool = False   # every destination, every port, Internet through the VPN

    @property
    def full_tunnel(self) -> bool:
        return self.internet or self.everything

    def breadth(self) -> str:
        if self.full_tunnel:
            return "full"
        if any(not t.host or t.proto == "all" or not t.ports for t in self.targets):
            return "wide"
        return "narrow"

    def label(self) -> str:
        """For people: "Toàn quyền" only for full access; otherwise the breadth."""
        return "Toàn quyền" if self.everything else BREADTH_LABEL[self.breadth()]

    def names(self) -> dict[str, ipaddress.IPv4Address]:
        return {t.name: t.net.network_address for t in self.targets if t.name}

    def routes(self) -> list[ipaddress.IPv4Network]:
        if self.full_tunnel:
            return []
        return list(ipaddress.collapse_addresses(t.net for t in self.targets))

    def summary(self) -> list[str]:
        if self.everything:
            return ["Mọi địa chỉ, mọi cổng; Internet đi qua VPN"]
        out = [t.describe() for t in self.targets]
        if self.internet:
            out.append("Internet đi qua VPN")
        return out

    def to_json(self) -> str:
        return json.dumps({"targets": [t.to_text() for t in self.targets],
                           "internet": self.internet, "everything": self.everything},
                          ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str) -> "Access":
        d = json.loads(text)
        return cls(tuple(parse_target_text(t) for t in d.get("targets", [])),
                   bool(d.get("internet")), bool(d.get("everything")))

    def to_dict(self) -> dict:
        return {"targets": [t.to_dict() for t in self.targets],
                "internet": self.internet, "everything": self.everything}


def build_access(targets: list[Target], internet: bool = False, everything: bool = False) -> Access:
    seen: list[Target] = []
    for t in targets:
        if t not in seen:
            seen.append(t)
    if everything:
        return Access((), False, True)
    return Access(tuple(seen), internet, False)


# ---------------------------------------------------------------- policy
@dataclass(frozen=True)
class Preset:
    id: str
    title: str
    description: str
    access: Access
    hours: int


@dataclass(frozen=True)
class Policy:
    networks: tuple[ipaddress.IPv4Network, ...]
    allow_internet: bool
    allow_everything: bool
    domains: tuple[str, ...]
    max_targets: int
    min_hours: int
    max_days: dict[str, int]
    default: Access
    names: dict[str, ipaddress.IPv4Address]
    presets: tuple[Preset, ...] = field(default_factory=tuple)
    reminder_days: int = 3
    ovpn_ttl_hours: int = 24
    max_per_telegram_user: int = 5

    @property
    def example_address(self) -> str:
        """An address of this site for hints: the first named service, else one in scope."""
        if self.names:
            return str(next(iter(self.names.values())))
        net = self.networks[0]
        return str(net.network_address + min(10, net.num_addresses - 2)) if net.num_addresses > 2 else str(net.network_address)

    @property
    def example_name(self) -> str:
        return next(iter(self.names), f"dichvu.{self.domains[0]}")

    def max_hours(self, access: Access) -> int:
        return self.max_days[access.breadth()] * 24

    def preset(self, preset_id: str) -> Preset | None:
        return next((p for p in self.presets if p.id == preset_id), None)

    def check(self, access: Access) -> list[tuple[int | None, str]]:
        """Problems as (target index or None, message). Empty: acceptable."""
        errs: list[tuple[int | None, str]] = []
        if access.everything and not self.allow_everything:
            errs.append((None, "Máy chủ này không cho cấp Toàn quyền."))
        if access.internet and not self.allow_internet:
            errs.append((None, "Máy chủ này không cho Internet đi qua VPN."))
        if not access.everything:
            if not access.targets and not access.internet:
                errs.append((None, "Thêm ít nhất một địa chỉ cần vào."))
            if len(access.targets) > self.max_targets:
                errs.append((None, f"Tối đa {self.max_targets} dòng."))
            for i, t in enumerate(access.targets):
                if not any(t.net.subnet_of(n) for n in self.networks):
                    allowed = ", ".join(str(n) for n in self.networks)
                    errs.append((i, f"{t.address} nằm ngoài phạm vi được mở ({allowed})."))
                if t.name:
                    if not any(t.name.endswith("." + d) for d in self.domains):
                        errs.append((i, "Tên miền phải kết thúc bằng " +
                                     " hoặc ".join("." + d for d in self.domains) + "."))
                    fixed = self.names.get(t.name)
                    if fixed is not None and fixed != t.net.network_address:
                        errs.append((i, f"{t.name} là tên của {fixed}, không gắn cho địa chỉ khác được."))
        return errs

    def check_hours(self, access: Access, hours: int) -> str | None:
        if hours < self.min_hours:
            return f"Thời hạn ít nhất {self.min_hours} giờ."
        limit = self.max_hours(access)
        if hours > limit:
            return (f"Phạm vi {BREADTH_LABEL[access.breadth()].lower()} dùng được tối đa "
                    f"{format_duration(limit)}.")
        return None

    def dns_domains(self, extra_names: list[str] = ()) -> list[str]:
        """Top-level domains asked through the VPN (split DNS)."""
        return sorted(set(self.domains) | {n.rsplit(".", 1)[-1] for n in [*self.names, *extra_names]})

    def to_client(self) -> dict:
        """What the page's script needs to mirror the checks."""
        return {
            "networks": [str(n) for n in self.networks],
            "domains": list(self.domains),
            "allowInternet": self.allow_internet,
            "allowEverything": self.allow_everything,
            "maxTargets": self.max_targets,
            "minHours": self.min_hours,
            "maxHours": {k: v * 24 for k, v in self.max_days.items()},
            "names": {k: str(v) for k, v in self.names.items()},
            "presets": [{"id": p.id, "title": p.title, "description": p.description,
                         "hours": p.hours, **p.access.to_dict()} for p in self.presets],
        }


def format_duration(hours: int) -> str:
    if hours % (24 * 365) == 0:
        return f"{hours // (24 * 365)} năm"
    if hours % 24 == 0:
        return f"{hours // 24} ngày"
    return f"{hours} giờ"


def parse_duration(text: str, default_unit: str = "d") -> int:
    m = DURATION.match(str(text))
    if not m:
        raise AccessError(f"Thời hạn «{text}» không hợp lệ: viết số kèm h (giờ) hoặc d (ngày), vd 8h, 30d.")
    n, unit = int(m.group(1)), (m.group(2) or default_unit).lower()
    return n if unit == "h" else n * 24


def _bad(msg: str) -> AccessError:
    return AccessError(f"policy.toml: {msg}")


def parse(data: dict) -> Policy:
    known = {"limits", "scope", "default", "names", "presets", "reminder_days", "ovpn_ttl_hours"}
    unknown = set(data) - known
    if unknown:
        raise _bad(f"unknown keys {', '.join(sorted(unknown))}")
    limits = data.get("limits") or {}
    scope = data.get("scope") or {}
    try:
        networks = tuple(ipaddress.IPv4Network(n) for n in scope.get("networks") or [])
    except ValueError as e:
        raise _bad(f"scope.networks: {e}") from None
    if not networks:
        raise _bad("scope.networks is empty: list the networks users may open")
    domains = tuple(d.strip(".").lower() for d in scope.get("domains") or ["lan"])
    if not all(LABEL.match(d) for d in domains):
        raise _bad("scope.domains: write top-level names like 'lan'")
    max_days = {"narrow": int(limits.get("narrow_days", 365)),
                "wide": int(limits.get("wide_days", 90)),
                "full": int(limits.get("full_days", 30))}
    if not (1 <= max_days["full"] <= max_days["wide"] <= max_days["narrow"] <= 3650):
        raise _bad("limits: need 1 <= full_days <= wide_days <= narrow_days <= 3650")
    names: dict[str, ipaddress.IPv4Address] = {}
    for name, addr in (data.get("names") or {}).items():
        try:
            n = normalize_name(name)
            names[n] = ipaddress.IPv4Address(addr)
        except (AccessError, ValueError):
            raise _bad(f"names: '{name}' = '{addr}'") from None
    pol = Policy(
        networks=networks,
        allow_internet=bool(scope.get("allow_internet", True)),
        allow_everything=bool(scope.get("allow_everything", True)),
        domains=domains,
        max_targets=int(limits.get("max_targets", 20)),
        min_hours=int(limits.get("min_hours", 1)),
        max_days=max_days,
        default=Access(),
        names=names,
        reminder_days=int(data.get("reminder_days", 3)),
        ovpn_ttl_hours=int(data.get("ovpn_ttl_hours", 24)),
        max_per_telegram_user=int(limits.get("max_per_telegram_user", 5)),
    )
    if not 1 <= pol.ovpn_ttl_hours <= 168:
        raise _bad("ovpn_ttl_hours must be 1 to 168")
    try:
        default = build_access([parse_target_text(t) for t in (data.get("default") or {}).get("targets") or []])
    except AccessError as e:
        raise _bad(f"default: {e}") from None
    if default.full_tunnel or not default.targets:
        raise _bad("default: list a few targets (clients outside the register get only these)")
    presets = []
    for raw in data.get("presets") or []:
        pid = str(raw.get("id", ""))
        if not PRESET_ID.match(pid):
            raise _bad(f"presets: bad id '{pid}'")
        try:
            acc = build_access([parse_target_text(t) for t in raw.get("targets") or []],
                               bool(raw.get("internet")), bool(raw.get("everything")))
            hours = parse_duration(raw.get("duration", "7d"))
        except AccessError as e:
            raise _bad(f"preset {pid}: {e}") from None
        presets.append(Preset(pid, str(raw.get("title") or pid), str(raw.get("description") or ""),
                              acc, hours))
    pol = replace(pol, default=default, presets=tuple(presets))
    for p in presets:
        problems = pol.check(p.access)
        if problems:
            raise _bad(f"preset {p.id}: {problems[0][1]}")
        if pol.check_hours(p.access, p.hours):
            raise _bad(f"preset {p.id}: duration above the limit of its breadth")
    return pol


def load(path: Path) -> Policy:
    with open(path, "rb") as f:
        return parse(tomllib.load(f))


# ---------------------------------------------------------------- legacy templates
def access_from_legacy_template(path: Path, template_id: str) -> tuple[Access, bool] | None:
    """(access, lock_exempt) for a template of the earlier templates.toml, or None."""
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError):
        return None
    t = (data.get("templates") or {}).get(template_id)
    if t is None:
        t = (data.get("templates") or {}).get(data.get("default_template", ""))
        if t is None:
            return None
    allow = t.get("allow") or []
    everything = "any" in [a.strip().lower() for a in allow]
    internet = bool(t.get("internet_via_vpn"))
    targets = []
    for rule in allow:
        r = rule.strip().lower()
        if r in ("any", "internet"):
            continue
        parts = r.split()
        if len(parts) == 2 and parts[1] == "icmp":
            parts = parts[:1]
        try:
            targets.append(parse_target_text(" ".join(parts)))
        except AccessError:
            continue
    return build_access(targets, internet and not everything, everything), bool(t.get("lock_exempt"))
