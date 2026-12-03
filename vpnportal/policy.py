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

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import unicodedata
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path

PROTOS = ("all", "tcp", "udp", "tcp+udp")
PROTO_LABEL = {"all": "mọi giao thức", "tcp": "TCP", "udp": "UDP", "tcp+udp": "TCP+UDP"}
# Always used with fullmatch(): "$" alone would also accept a trailing newline.
LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
DURATION = re.compile(r"\s*([1-9][0-9]{0,4})\s*([hd]?)\s*", re.I)
PRESET_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
NAME_CHARS = re.compile(r"[a-z0-9.-]+")
NARROW_PORTS = 100  # more ports than this on one target is not "narrow"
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
    text = (text or "").strip()
    if not text:
        return ()
    text = re.sub(r"\s*-\s*", "-", text)          # "8000 - 8100" is one range
    items = [i for i in re.split(r"[,\s]+", text) if i]
    if not items:
        raise AccessError(f"Cổng «{text[:20]}» không hợp lệ (vd 443, 80,443, 8000-8100).")
    out: list[str] = []
    weight = 0
    for item in items:
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", item)
        if not m:
            raise AccessError(f"Cổng «{item}» không hợp lệ (vd 443, 80,443, 8000-8100).")
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (1 <= a <= b <= 65535):
            raise AccessError(f"Cổng «{item}» nằm ngoài 1–65535.")
        val = str(a) if a == b else f"{a}:{b}"
        if val not in out:
            out.append(val)
            weight += 1 if a == b else 2
    if weight > MAX_PORT_ITEMS:
        raise AccessError(f"Tối đa {MAX_PORT_ITEMS} cổng mỗi dòng (một dải tính là 2): tách thành nhiều dòng.")
    return tuple(out)


def port_count(ports: tuple[str, ...]) -> int:
    n = 0
    for p in ports:
        lo, _, hi = p.partition(":")
        n += int(hi or lo) - int(lo) + 1
    return n


def normalize_name(text: str | None) -> str | None:
    name = (text or "").strip().lower().rstrip(".")
    if not name:
        return None
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or not NAME_CHARS.fullmatch(name)
            or not all(LABEL.fullmatch(l) for l in labels)):
        raise AccessError(f"Tên miền «{(text or '').strip()[:60]}» không hợp lệ (vd dichvu.lan).")
    return name


def make_target(address: str, proto: str = "", ports: str = "", name: str = "") -> Target:
    """One row of the web form."""
    net = _parse_net(address)
    proto = (proto or "").strip().lower() or ("tcp" if (ports or "").strip() else "all")
    if proto not in PROTOS:
        raise AccessError(f"Giao thức «{proto[:20]}» không hợp lệ.")
    if proto == "all" and (ports or "").strip():
        raise AccessError("Đã chọn «Mọi giao thức»: bỏ trống ô Cổng, hoặc chọn TCP/UDP để giới hạn cổng.")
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
    addr, rest = parts[0], parts[1:]
    proto, ports, name = "", "", ""
    spec_re = r"(all|tcp|udp|tcp\+udp)(/[\d,\-]+)?|[\d,\-]+"
    if rest and not re.fullmatch(spec_re, rest[0], re.I):
        if len(rest) == 1 and "." in rest[0]:
            name, rest = rest[0], []
        else:
            raise AccessError(f"«{text}»: «{rest[0]}» không phải giao thức/cổng (vd tcp/443, udp/53, 22).")
    if rest:
        spec = rest.pop(0).lower()
        if re.fullmatch(r"[\d,\-]+", spec):
            proto, ports = "tcp", spec
        else:
            proto, _, ports = spec.partition("/")
    if rest:
        name = rest.pop(0)
        if "." not in name:
            raise AccessError(f"«{text}»: «{name}» không phải tên miền.")
    return make_target(addr, proto, ports, name)


def parse_target_token(token: str) -> Target:
    """Telegram form: 'ADDR[/PREFIX][:PORTS[/PROTO]][@NAME]'."""
    body, _, name = token.partition("@")
    addr, sep, spec = body.partition(":")
    proto, ports = "", ""
    if sep:
        ports, _, proto = spec.partition("/")
        if not ports.strip():
            raise AccessError(f"«{token}»: ghi cổng sau dấu hai chấm (vd {addr}:443), hoặc bỏ dấu hai chấm để mở mọi cổng.")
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
        # ports are added up per address: one opening split over several lines is still one
        per_host: dict = {}
        for t in self.targets:
            per_host[t.net] = per_host.get(t.net, 0) + port_count(t.ports) * len(t.proto.split("+"))
        if any(n > NARROW_PORTS for n in per_host.values()):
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
        return json.dumps({"targets": [{"net": str(t.net), "proto": t.proto, "ports": list(t.ports),
                                        "name": t.name} for t in self.targets],
                           "internet": self.internet, "everything": self.everything},
                          ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str) -> "Access":
        d = json.loads(text)
        targets = []
        for t in d.get("targets", []):
            if isinstance(t, str):  # written by an earlier build as config text
                targets.append(parse_target_text(t))
                continue
            ports = ",".join(p.replace(":", "-") for p in t.get("ports") or [])
            targets.append(make_target(t["net"], t.get("proto") or "all", ports, t.get("name") or ""))
        return cls(tuple(targets), bool(d.get("internet")), bool(d.get("everything")))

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
class RootCert:
    """A root certificate users install so the services behind the VPN are trusted."""
    title: str
    pem: str
    fingerprint: str      # SHA-256 of the DER, as AA:BB:...
    slug: str             # file name offered for download
    sha1: str = ""        # what Windows shows as "Thumbprint" 


PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----")


def read_root_cert(path: Path, title: str, index: int) -> RootCert:
    """One PEM certificate (public), its fingerprint computed here for users to compare."""
    text = Path(path).read_text(encoding="ascii")
    found = PEM_CERT.findall(text)
    if len(found) != 1:
        raise ValueError("expected exactly one PEM certificate")
    try:
        der = base64.b64decode("".join(found[0].split()), validate=True)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"bad base64: {e}") from None
    digest = hashlib.sha256(der).hexdigest().upper()
    pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(
        base64.b64encode(der).decode()[i:i + 64] for i in range(0, len(base64.b64encode(der)), 64)
    ) + "\n-----END CERTIFICATE-----\n"
    slug = re.sub(r"[^a-z0-9]+", "-", unicodedata.normalize("NFKD", title).encode("ascii", "ignore").decode().lower()).strip("-")
    sha1 = hashlib.sha1(der).hexdigest().upper()  # noqa: S324 - only to compare with Windows' display
    return RootCert(title, pem, ":".join(digest[i:i + 2] for i in range(0, 64, 2)),
                    f"{slug or 'root'}-{index + 1}-ca.crt", " ".join(sha1[i:i + 4] for i in range(0, 40, 4)))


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
    max_per_address: int = 10
    reserve_addresses: int = 20
    upstream_dns: tuple[ipaddress.IPv4Address, ...] = ()
    root_certs: tuple[RootCert, ...] = ()
    warnings: tuple[str, ...] = ()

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

    def with_names(self, access: Access) -> Access:
        """The access as users experience it: a single address that has an official name
        in [names] is answered by that name for every profile, so it is shown with it."""
        by_addr: dict = {}
        for n, a in sorted(self.names.items()):
            by_addr.setdefault(a, n)
        targets = tuple(replace(t, name=by_addr[t.net.network_address])
                        if t.host and not t.name and t.net.network_address in by_addr else t
                        for t in access.targets)
        return replace(access, targets=targets)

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
    m = DURATION.fullmatch(str(text))
    if not m:
        raise AccessError(f"Thời hạn «{text}» không hợp lệ: viết số kèm h (giờ) hoặc d (ngày), vd 8h, 30d.")
    n, unit = int(m.group(1)), (m.group(2) or default_unit).lower()
    return n if unit == "h" else n * 24


def _bad(msg: str) -> AccessError:
    return AccessError(f"policy.toml: {msg}")


def _keys(section: str, d: dict, allowed: set[str]) -> None:
    unknown = set(d) - allowed
    if unknown:
        raise _bad(f"[{section}]: unknown keys {', '.join(sorted(unknown))}")


def _bool(section: str, d: dict, key: str, default: bool) -> bool:
    v = d.get(key, default)
    if not isinstance(v, bool):
        raise _bad(f"[{section}] {key} must be true or false, got {v!r}")
    return v


def _int(section: str, d: dict, key: str, default: int, lo: int, hi: int) -> int:
    v = d.get(key, default)
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise _bad(f"[{section}] {key} must be a whole number {lo}..{hi}, got {v!r}")
    return v


def parse(data: dict) -> Policy:
    try:
        return _parse(data)
    except AccessError:
        raise
    except (TypeError, AttributeError, KeyError, ValueError) as e:
        # e.g. [presets.x] tables where a [[presets]] list is expected
        raise _bad(f"wrong structure: {type(e).__name__}: {e}") from None


def _parse(data: dict) -> Policy:
    _keys("top level", data, {"limits", "scope", "default", "names", "presets", "dns",
                              "reminder_days", "ovpn_ttl_hours", "root_certs"})
    limits = data.get("limits") or {}
    scope = data.get("scope") or {}
    dns = data.get("dns") or {}
    _keys("limits", limits, {"max_targets", "min_hours", "narrow_days", "wide_days", "full_days",
                             "max_per_telegram_user", "max_per_address", "reserve_addresses"})
    _keys("scope", scope, {"networks", "allow_internet", "allow_everything", "domains"})
    _keys("dns", dns, {"upstream"})
    _keys("default", data.get("default") or {}, {"targets"})
    try:
        networks = tuple(ipaddress.IPv4Network(n) for n in scope.get("networks") or [])
    except ValueError as e:
        raise _bad(f"scope.networks: {e}") from None
    if not networks:
        raise _bad("scope.networks is empty: list the networks users may open")
    domains = tuple(str(d).strip(".").lower() for d in scope.get("domains") or ["lan"])
    if not all(LABEL.fullmatch(d) for d in domains):
        raise _bad("scope.domains: write top-level names like 'lan'")
    max_days = {"narrow": _int("limits", limits, "narrow_days", 365, 1, 3650),
                "wide": _int("limits", limits, "wide_days", 90, 1, 3650),
                "full": _int("limits", limits, "full_days", 30, 1, 3650)}
    if not (max_days["full"] <= max_days["wide"] <= max_days["narrow"]):
        raise _bad("limits: need full_days <= wide_days <= narrow_days")
    names: dict[str, ipaddress.IPv4Address] = {}
    for name, addr in (data.get("names") or {}).items():
        try:
            n = normalize_name(name)
            names[n] = ipaddress.IPv4Address(addr)
        except (AccessError, ValueError):
            raise _bad(f"names: '{name}' = '{addr}'") from None
    try:
        upstream = tuple(ipaddress.IPv4Address(a) for a in dns.get("upstream") or [])
    except ValueError as e:
        raise _bad(f"dns.upstream: {e}") from None
    pol = Policy(
        networks=networks,
        allow_internet=_bool("scope", scope, "allow_internet", True),
        allow_everything=_bool("scope", scope, "allow_everything", True),
        domains=domains,
        max_targets=_int("limits", limits, "max_targets", 20, 1, 200),
        min_hours=_int("limits", limits, "min_hours", 1, 1, 24 * 30),
        max_days=max_days,
        default=Access(),
        names=names,
        reminder_days=_int("top level", data, "reminder_days", 3, 0, 60),
        ovpn_ttl_hours=_int("top level", data, "ovpn_ttl_hours", 24, 1, 168),
        max_per_telegram_user=_int("limits", limits, "max_per_telegram_user", 5, 1, 1000),
        max_per_address=_int("limits", limits, "max_per_address", 10, 1, 1000),
        reserve_addresses=_int("limits", limits, "reserve_addresses", 20, 0, 190),
        upstream_dns=upstream,
    )
    if pol.min_hours > max_days["full"] * 24:
        raise _bad("limits: min_hours is longer than full_days")
    try:
        default = build_access([parse_target_text(t) for t in (data.get("default") or {}).get("targets") or []])
    except AccessError as e:
        raise _bad(f"default: {e}") from None
    if default.full_tunnel or not default.targets:
        raise _bad("default: list a few targets (clients outside the register get only these)")
    presets = []
    for raw in data.get("presets") or []:
        pid = str(raw.get("id", ""))
        if not PRESET_ID.fullmatch(pid):
            raise _bad(f"presets: bad id '{pid}'")
        _keys(f"presets.{pid}", raw, {"id", "title", "description", "targets", "internet", "everything", "duration"})
        try:
            acc = build_access([parse_target_text(t) for t in raw.get("targets") or []],
                               _bool(f"presets.{pid}", raw, "internet", False),
                               _bool(f"presets.{pid}", raw, "everything", False))
            hours = parse_duration(raw.get("duration", "7d"))
        except AccessError as e:
            raise _bad(f"preset {pid}: {e}") from None
        presets.append(Preset(pid, str(raw.get("title") or pid), str(raw.get("description") or ""),
                              acc, hours))
    pol = replace(pol, default=default)
    kept, warnings = fit_presets(pol, presets)
    # Root certificates users install to trust services behind the VPN. A file that cannot
    # be read is left out with a warning: it must not take the page down.
    certs = []
    for i, raw in enumerate(data.get("root_certs") or []):
        if not isinstance(raw, dict):
            raise _bad("root_certs: each entry is a table with title and file")
        _keys(f"root_certs[{i}]", raw, {"title", "file"})
        title = clean_text(raw.get("title"), 80)
        if not title or not raw.get("file"):
            raise _bad(f"root_certs[{i}]: title and file are both needed")
        try:
            certs.append(read_root_cert(Path(str(raw["file"])), title, i))
        except (OSError, ValueError, UnicodeDecodeError) as e:
            warnings.append(f"root certificate {title} left out: {e}")
    return replace(pol, presets=tuple(kept), root_certs=tuple(certs), warnings=tuple(warnings))


def fit_presets(pol: Policy, presets) -> tuple[list[Preset], list[str]]:
    """A quick fill that the limits no longer allow is left out (or shortened) with a
    warning: a policy edit must not take the page, the bot and the timer down."""
    kept, warnings = [], []
    for p in presets:
        problems = pol.check(p.access)
        if problems:
            warnings.append(f"preset {p.id} left out: {problems[0][1]}")
            continue
        hours = max(pol.min_hours, min(p.hours, pol.max_hours(p.access)))
        if hours != p.hours:
            warnings.append(f"preset {p.id}: duration set to {hours} hours by the limits")
        kept.append(replace(p, hours=hours))
    return kept, warnings


# Words the bot reads itself in /getvpn: a quick fill named like one would never be reached.
BOT_WORDS = {"internet", "toanquyen", "all", "everything"}


def preset_id_problem(pid: str) -> str | None:
    if not PRESET_ID.fullmatch(pid or ""):
        return "Mã chỉ gồm chữ thường không dấu, số và gạch ngang (bắt đầu bằng chữ hoặc số), tối đa 32 ký tự."
    if pid in BOT_WORDS or DURATION.fullmatch(pid) or re.fullmatch(r"[0-9]+", pid):
        return f"Mã «{pid}» trùng với từ khoá hoặc thời hạn của bot: chọn mã khác."
    return None


def clean_text(text: str | None, limit: int) -> str:
    """One line of free text from a user: no control characters, spaces collapsed, cut to limit."""
    text = "".join(" " if unicodedata.category(ch).startswith("C") else ch for ch in str(text or ""))
    return " ".join(text.split())[:limit]


def load(path: Path) -> Policy:
    with open(path, "rb") as f:
        return parse(tomllib.load(f))


def load_live(path: Path, state_dir: Path) -> Policy:
    """The policy for the running services. A copy of the last file that loaded is kept;
    if an edit breaks the file, the page, the bot and the timer go on with that copy
    (and log the error) instead of stopping."""
    import logging
    import shutil
    good = Path(state_dir) / "policy.last-good.toml"
    try:
        pol = load(path)
    except Exception as e:  # noqa: BLE001 - any broken edit: run on with the last good copy
        if not good.exists():
            raise
        logging.getLogger("vpnportal").error("policy %s is invalid, using the last good copy: %s", path, e)
        return load(good)
    try:
        if not good.exists() or good.read_bytes() != Path(path).read_bytes():
            Path(state_dir).mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, good)
    except OSError:
        pass
    return pol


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
    allow = [str(a).strip().lower() for a in t.get("allow") or []]
    everything = "any" in allow
    # Never wider than before: the old firewall let a template reach the Internet only
    # with an explicit "internet" rule (internet_via_vpn alone just moved the route), and
    # an "X icmp" rule allowed ping only, which every target now gets anyway: it is dropped.
    internet = "internet" in allow
    targets = []
    for r in allow:
        if r in ("any", "internet"):
            continue
        parts = r.split()
        if len(parts) == 2 and parts[1] == "icmp":
            continue
        try:
            targets.append(parse_target_text(" ".join(parts)))
        except AccessError:
            continue
    return build_access(targets, internet and not everything, everything), bool(t.get("lock_exempt"))
