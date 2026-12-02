"""Issue, revoke, expire, renew, re-template, lock, reconcile.

Every operation that changes state holds one lock file, so the web page, the bot and
the timer never interleave. Each step can be repeated safely: a failure half-way leaves
something that the next reconcile finds and finishes.
"""

from __future__ import annotations

import fcntl
import logging
import math
import re
import secrets
import string
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from . import firewall, openvpn, render
from .config import Settings
from .registry import Client, Registry, now
from .templates import Catalog, Template, format_duration

log = logging.getLogger("vpnportal")

NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
DNS_UNIT = "vpn-portal-dns.service"


class PortalError(Exception):
    """A refusal to show to the user as it is (Vietnamese)."""


@dataclass
class Issued:
    client: Client
    password: str
    token: str
    path: Path


@dataclass
class Finding:
    kind: str
    subject: str
    detail: str
    fixed: bool = False


def generate_password(length: int = 12) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


class Portal:
    def __init__(self, settings: Settings, catalog: Catalog, registry: Registry | None = None):
        self.s = settings
        self.catalog = catalog
        settings.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        settings.ovpn_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.reg = registry or Registry(settings.db_path)

    # ------------------------------------------------------------------ helpers
    @contextmanager
    def locked(self):
        with open(self.s.lock_path, "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    @property
    def is_locked(self) -> bool:
        return self.reg.setting("locked", "0") == "1"

    def template_of(self, client: Client) -> Template:
        return self.catalog.templates.get(client.template, self.catalog.default)

    def _free_ip(self):
        """A fixed address not in the register and not held by a live session."""
        live = {sess.virtual_address for sess in openvpn.sessions(self.s) or []}
        return self.reg.free_ip([ip for ip in self.s.static_addresses() if str(ip) not in live])

    def _apply_firewall(self) -> None:
        firewall.apply(self.s, self.catalog, self.reg.active(), self.is_locked)

    def _write_ccd(self, client: Client) -> None:
        render.write_atomic(self.s.ccd_dir / client.name, render.ccd(self.s, self.catalog, client))

    def _remove_ccd(self, name: str) -> None:
        path = self.s.ccd_dir / name
        try:
            if render.CCD_MARK in path.read_text():
                path.unlink()
        except FileNotFoundError:
            pass

    def _drop_downloads(self, client_id: int | None = None) -> None:
        for d in self.reg.downloads():
            if client_id is None or d["client_id"] == client_id:
                Path(d["path"]).unlink(missing_ok=True)
                self.reg.delete_download(d["token"])

    # ------------------------------------------------------------------ issue
    def issue(self, *, name: str, template_id: str, hours: int, actor: str, via: str,
              origin: str | None, tg_user_id: int | None = None) -> Issued:
        if not NAME.match(name):
            raise PortalError("Tên chỉ gồm chữ, số, dấu gạch dưới và gạch ngang, tối đa 64 ký tự.")
        t = self.catalog.templates.get(template_id)
        if t is None:
            raise PortalError("Mẫu quyền không tồn tại.")
        if hours not in t.durations:
            raise PortalError(f"Thời hạn không hợp lệ cho mẫu «{t.title}».")
        with self.locked():
            # Every template is open to everyone, so during a lock nothing is issued at
            # all; lock_exempt only keeps profiles that already exist working.
            if self.is_locked:
                raise PortalError("Hệ thống đang khóa khẩn cấp, tạm ngừng cấp profile mới.")
            if self.reg.by_name(name) or name in openvpn.valid_certs(self.s):
                raise PortalError(f"Tên «{name}» đang được dùng. Chọn tên khác.")
            ip = self._free_ip()
            if ip is None:
                raise PortalError("Hết địa chỉ VPN để cấp. Báo quản trị dọn profile cũ.")
            expires = now() + timedelta(hours=hours)
            # Renewable templates get a certificate as long as the template allows, so a
            # renewal needs no new file; the timer ends the profile at expires_at.
            cert_hours = t.max_hours if t.renewable else hours
            cert_days = max(1, math.ceil(cert_hours / 24))
            cert_expires = now() + timedelta(days=cert_days)
            client = self.reg.add(name=name, template=t.id, ip=ip, expires_at=expires,
                                  cert_expires=cert_expires, created_via=via,
                                  created_from=origin, tg_user_id=tg_user_id)
            token = secrets.token_urlsafe(24)
            path = self.s.ovpn_dir / f"{token}.ovpn"
            password = generate_password()
            try:
                # rules and routes exist before the certificate can connect
                self._write_ccd(client)
                self._apply_firewall()
                openvpn.add_client(self.s, name, cert_days, password, path)
                path.chmod(0o600)
                self._patch_ovpn(path)
            except Exception as e:
                log.error("issue %s failed: %s", name, e)
                self.reg.end(client.id, "revoked", f"issue failed: {e}"[:300])
                self._remove_ccd(name)
                path.unlink(missing_ok=True)
                try:
                    self._apply_firewall()
                finally:
                    self.reg.audit(actor, "issue-failed", name, str(e)[:300])
                raise PortalError("Không tạo được profile. Báo quản trị kiểm tra nhật ký.") from e
            self.reg.add_download(token, client.id, path,
                                  now() + timedelta(hours=self.catalog.ovpn_ttl_hours))
            self.reg.audit(actor, "issue", name,
                           f"template={t.id} hours={hours} ip={ip} cert_days={cert_days}")
            return Issued(client, password, token, path)

    def _patch_ovpn(self, path: Path) -> None:
        if not (self.s.extra_remotes or self.s.ovpn_extra_config):
            return
        lines = path.read_text().splitlines()
        out = []
        injected = False
        for line in lines:
            out.append(line)
            if not injected and line.startswith("remote "):
                parts = line.split()
                port = parts[2] if len(parts) > 2 else "1194"
                proto = parts[3] if len(parts) > 3 else "udp"
                out += [f"remote {ip} {port} {proto}" for ip in self.s.extra_remotes]
                if self.s.extra_remotes:
                    out += ["remote-random", "resolv-retry infinite"]
                injected = True
        text = "\n".join(out)
        for extra in self.s.ovpn_extra_config:
            if extra not in text:
                out.append(extra)
        path.write_text("\n".join(out) + "\n")

    # ------------------------------------------------------------------ downloads
    def take_download(self, token: str) -> tuple[Path, Client] | None:
        """The file for a one-time token, marked used; None if unknown/used/expired."""
        if not re.fullmatch(r"[A-Za-z0-9_-]{20,64}", token or ""):
            return None
        with self.locked():
            d = self.reg.download(token)
            if d is None or d["used_at"] or d["expires_at"] <= now().strftime("%Y-%m-%dT%H:%M:%SZ"):
                return None
            path = Path(d["path"])
            if not path.exists() or not self.reg.use_download(token):
                return None
            client = self.reg.by_id(d["client_id"])
            return path, client

    def finish_download(self, token: str) -> None:
        with self.locked():
            d = self.reg.download(token)
            if d:
                Path(d["path"]).unlink(missing_ok=True)
                self.reg.delete_download(token)

    # ------------------------------------------------------------------ revoke / expire
    def revoke(self, name: str, *, actor: str, reason: str = "revoked", state: str = "revoked") -> None:
        with self.locked():
            client = self.reg.by_name(name)
            if client is None:
                if name in openvpn.valid_certs(self.s):
                    # a certificate the register does not know (legacy, created by hand)
                    openvpn.revoke_client(self.s, name)
                    self._remove_ccd(name)
                    self.reg.audit(actor, "revoke-unregistered", name, reason)
                    return
                raise PortalError(f"Không có profile «{name}».")
            self._end(client, actor=actor, state=state, reason=reason)

    def _end(self, client: Client, *, actor: str, state: str, reason: str) -> None:
        # 1. out of the register and the firewall; 2. revoke, CRL, disconnect;
        # 3. files. A failure in 2 is recorded and retried by reconcile.
        # HALT tells the client to stop (it does not retry), so it is sent before the
        # installer's own silent kill, which leaves a UDP client believing it is still
        # connected until ping-restart. The CRL then refuses any later attempt.
        self.reg.end(client.id, state, reason)
        self._apply_firewall()
        self._remove_ccd(client.name)
        openvpn.kill(self.s, client.name, "HALT")
        error = None
        if client.name in openvpn.valid_certs(self.s):
            try:
                openvpn.revoke_client(self.s, client.name)
            except Exception as e:  # noqa: BLE001 - recorded, reconcile retries
                error = str(e)[:300]
                log.error("revoke %s: %s", client.name, e)
        self._drop_downloads(client.id)
        self.reg.audit(actor, state if state == "expired" else "revoke", client.name,
                       reason + (f"; revoke failed: {error}" if error else ""))

    def expire_due(self, actor: str = "timer") -> list[str]:
        done = []
        for c in self.reg.active():
            if c.expires_at <= now():
                with self.locked():
                    fresh = self.reg.by_id(c.id)
                    if fresh and fresh.state == "active":
                        self._end(fresh, actor=actor, state="expired", reason="hết hạn")
                        done.append(c.name)
        return done

    # ------------------------------------------------------------------ renew / template
    def renew(self, name: str, hours: int, *, actor: str) -> Client:
        with self.locked():
            c = self.reg.by_name(name)
            if c is None:
                raise PortalError(f"Không có profile «{name}».")
            t = self.template_of(c)
            if not t.renewable:
                raise PortalError(f"Mẫu «{t.title}» không gia hạn được: cấp profile mới.")
            if hours not in t.durations:
                raise PortalError("Thời hạn không hợp lệ.")
            new_exp = now() + timedelta(hours=hours)
            if c.cert_expires and new_exp > c.cert_expires:
                raise PortalError("Chứng chỉ của profile này không đủ dài để gia hạn: cấp profile mới.")
            self.reg.set_expiry(c.id, new_exp)
            self.reg.audit(actor, "renew", name, f"hours={hours} until={new_exp:%Y-%m-%d %H:%M}Z")
            return self.reg.by_id(c.id)

    def change_template(self, name: str, template_id: str, *, actor: str) -> None:
        t = self.catalog.templates.get(template_id)
        if t is None:
            raise PortalError("Mẫu quyền không tồn tại.")
        with self.locked():
            c = self.reg.by_name(name)
            if c is None:
                raise PortalError(f"Không có profile «{name}».")
            old = c.template
            self.reg.set_template(c.id, t.id)
            c = self.reg.by_id(c.id)
            self._write_ccd(c)
            self._apply_firewall()
            openvpn.kill(self.s, name)  # reconnects at once and gets the new routes
            self.reg.audit(actor, "change-template", name, f"{old} -> {t.id}")

    def register_existing(self, name: str, template_id: str, *, actor: str) -> Client:
        """Put a certificate issued before the register under a template."""
        t = self.catalog.get(template_id)
        with self.locked():
            cert = openvpn.valid_certs(self.s).get(name)
            if cert is None:
                raise PortalError(f"Không có chứng chỉ hợp lệ tên «{name}».")
            if self.reg.by_name(name):
                raise PortalError(f"«{name}» đã có trong sổ.")
            ip = self._free_ip()
            if ip is None:
                raise PortalError("Hết địa chỉ VPN để cấp.")
            c = self.reg.add(name=name, template=t.id, ip=ip, expires_at=cert.not_after,
                             cert_expires=cert.not_after, created_via="import", created_from=actor)
            self._write_ccd(c)
            self._apply_firewall()
            openvpn.kill(self.s, name)
            self.reg.audit(actor, "register", name, f"template={t.id} ip={ip}")
            return c

    # ------------------------------------------------------------------ lock
    def set_lock(self, on: bool, *, actor: str) -> list[str]:
        with self.locked():
            self.reg.set_setting("locked", "1" if on else "0")
            self._apply_firewall()
            killed = []
            if on:
                for c in self.reg.active():
                    if not self.template_of(c).lock_exempt and openvpn.kill(self.s, c.name):
                        killed.append(c.name)
                sessions = openvpn.sessions(self.s) or []
                registered = {c.name for c in self.reg.active()}
                for sess in sessions:
                    if sess.name not in registered and openvpn.kill(self.s, sess.name):
                        killed.append(sess.name)
            self.reg.audit(actor, "lock" if on else "unlock", None, f"killed={','.join(killed)}")
            return killed

    # ------------------------------------------------------------------ sync & reconcile
    def sync(self) -> list[str]:
        """Rewrite every derived file and rule from the register. Returns what changed."""
        changed = []
        with self.locked():
            for c in self.reg.active():
                if render.write_atomic(self.s.ccd_dir / c.name, render.ccd(self.s, self.catalog, c)):
                    changed.append(f"ccd {c.name}")
            if render.write_atomic(self.s.dnsmasq_conf, render.dnsmasq(self.s, self.catalog)):
                changed.append("dnsmasq.conf")
                subprocess.run(["systemctl", "try-restart", DNS_UNIT], capture_output=True, timeout=30)
            self._apply_firewall()
        return changed

    def reconcile(self, fix: bool, actor: str = "timer", only: set[str] | None = None) -> list[Finding]:
        """Compare the register with the server; with fix, remove what should not be there.

        Certificates the register does not know are only reported (and revoked when
        already past their end date): they may belong to someone who still uses them.
        """
        out: list[Finding] = []

        def fx(kind: str) -> bool:
            return fix and (only is None or kind in only)

        with self.locked():
            at = now()
            certs = openvpn.valid_certs(self.s)
            active = {c.name: c for c in self.reg.active()}

            for name, c in active.items():
                if name not in certs:
                    f = Finding("register-without-cert", name,
                                "trong sổ còn hiệu lực nhưng chứng chỉ không còn (bị thu hồi ngoài hệ thống?)")
                    if fx("register-without-cert"):
                        self.reg.end(c.id, "revoked", "certificate gone")
                        self._remove_ccd(name)
                        self._drop_downloads(c.id)
                        f.fixed = True
                    out.append(f)

            for name, cert in certs.items():
                if name in active:
                    continue
                if cert.expired(at):
                    f = Finding("expired-cert", name, f"hết hạn {cert.not_after:%Y-%m-%d} nhưng chưa thu hồi")
                    if fx("expired-cert"):
                        try:
                            openvpn.revoke_client(self.s, name)
                            f.fixed = True
                        except Exception as e:  # noqa: BLE001
                            f.detail += f"; thu hồi lỗi: {e}"
                    out.append(f)
                else:
                    out.append(Finding("unregistered-cert", name,
                                       f"chứng chỉ hợp lệ tới {cert.not_after:%Y-%m-%d} chưa có trong sổ: "
                                       f"đang theo mẫu mặc định «{self.catalog.default.title}»"))

            # ccd files: ours without an active client
            if self.s.ccd_dir.is_dir():
                for p in self.s.ccd_dir.iterdir():
                    if p.name in active or not p.is_file():
                        continue
                    try:
                        ours = render.CCD_MARK in p.read_text()
                    except OSError:
                        ours = False
                    f = Finding("stray-ccd", p.name, "tệp ccd không thuộc profile nào" +
                                ("" if ours else " (không do hệ thống tạo, chỉ báo)"))
                    if fx("stray-ccd") and ours:
                        p.unlink()
                        f.fixed = True
                    out.append(f)

            # .ovpn files: our store
            known = {d["path"]: d for d in self.reg.downloads()}
            stamp = at.strftime("%Y-%m-%dT%H:%M:%SZ")
            for d in known.values():
                if d["used_at"] or d["expires_at"] <= stamp:
                    f = Finding("old-download", Path(d["path"]).name, "file profile đã tải hoặc quá hạn tải")
                    if fx("old-download"):
                        Path(d["path"]).unlink(missing_ok=True)
                        self.reg.delete_download(d["token"])
                        f.fixed = True
                    out.append(f)
            for p in self.s.ovpn_dir.glob("*.ovpn"):
                if str(p) not in known:
                    f = Finding("stray-ovpn", str(p), "file profile không có trong sổ")
                    if fx("stray-ovpn"):
                        p.unlink()
                        f.fixed = True
                    out.append(f)

            # .ovpn files left by earlier versions: key material lying around
            for d in self.s.legacy_ovpn_dirs:
                if not d.is_dir():
                    continue
                for p in d.glob("*.ovpn"):
                    name = p.stem
                    state = "của profile còn hiệu lực" if name in certs else "của profile đã hết hiệu lực"
                    f = Finding("legacy-ovpn", str(p), f"file profile cũ nằm lại trên máy ({state})")
                    if fx("legacy-ovpn"):
                        p.unlink()
                        f.fixed = True
                    out.append(f)

            # ipp.txt: lines for names that are no longer valid
            ipp = self.s.ipp_file
            if ipp.exists():
                static = {str(ip) for ip in self.s.static_addresses()}
                lines = ipp.read_text().splitlines()
                # a line is stale for a certificate that is gone, or when it pins an
                # address of the range reserved for registered profiles
                keep = [l for l in lines if l.split(",", 1)[0] in certs
                        and (l.split(",") + ["", ""])[1] not in static]
                stale = len(lines) - len(keep)
                if stale:
                    f = Finding("stale-ipp", "ipp.txt",
                                f"{stale} dòng của profile đã hết hiệu lực hoặc giữ địa chỉ của dải cố định")
                    if fx("stale-ipp"):
                        render.write_atomic(ipp, "\n".join(keep) + ("\n" if keep else ""), 0o600)
                        f.fixed = True
                    out.append(f)

            # sessions of certificates that should not be connected
            for sess in openvpn.sessions(self.s) or []:
                if sess.name not in certs:
                    f = Finding("ghost-session", sess.name, f"đang kết nối từ {sess.real_address} "
                                "dù chứng chỉ không còn hiệu lực")
                    if fx("ghost-session") and openvpn.kill(self.s, sess.name, "HALT"):
                        f.fixed = True
                    out.append(f)

            # firewall hooks
            if not firewall.hooks_ok(self.s):
                f = Finding("firewall-hook", "iptables", "luật của hệ thống không đứng đầu FORWARD/INPUT")
                if fx("firewall-hook"):
                    self._apply_firewall()
                    f.fixed = True
                out.append(f)

            if fix and any(f.fixed for f in out):
                self.reg.audit(actor, "reconcile", None,
                               f"fixed={sum(f.fixed for f in out)} findings={len(out)}")
        return out

    # ------------------------------------------------------------------ reminders
    def due_reminders(self) -> list[Client]:
        limit = now() + timedelta(days=self.catalog.reminder_days)
        return [c for c in self.reg.active()
                if c.tg_user_id and c.expires_at <= limit and c.reminded_at is None]


def describe_expiry(c: Client) -> str:
    left = c.expires_at - now()
    if left.total_seconds() <= 0:
        return "đã hết hạn"
    hours = int(left.total_seconds() // 3600)
    return f"còn {format_duration(hours) if hours >= 1 else 'dưới 1 giờ'}"


def name_from_telegram(user_id: int, username: str | None, template_id: str) -> str:
    base = re.sub(r"[^A-Za-z0-9_-]", "_", username or str(user_id))[:40]
    return f"tg_{base}_{template_id}"[:64]


def parse_drop_line(line: str) -> dict | None:
    """A kernel LOG line of ours -> {template, src, dst, proto, dport}."""
    m = re.search(r"vpnp-drop (\S+) .*?SRC=(\S+) DST=(\S+).*?PROTO=(\S+)(?:.*?DPT=(\d+))?", line)
    if not m:
        return None
    return {"template": m.group(1), "src": m.group(2), "dst": m.group(3),
            "proto": m.group(4), "dport": m.group(5)}


def recent_drops(since: str = "-24h") -> list[dict]:
    try:
        res = subprocess.run(["journalctl", "-k", "--no-pager", "-o", "cat", "--since", since,
                              "--grep", "vpnp-drop"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [d for d in (parse_drop_line(l) for l in res.stdout.splitlines()) if d]
