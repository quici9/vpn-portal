"""Issue, change, renew, revoke, expire, lock, reconcile.

Every operation that changes state holds one lock file, so the web page, the bot and
the timer never interleave. Each step can be repeated safely: a failure half-way leaves
something that the next reconcile finds and finishes.
"""

from __future__ import annotations

import fcntl
import hashlib
import logging
import math
import re
import secrets
import string
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path

from . import firewall, openvpn, policy as pol, render
from .config import Settings
from .policy import Access, AccessError, Policy, Preset, format_duration
from .registry import Client, Registry, now

log = logging.getLogger("vpnportal")

# fullmatch only. A leading "-" would reach openvpn-install.sh as an option; "DEFAULT"
# is the ccd file OpenVPN applies to every client without its own; "server"/"server_*"
# are the server's own certificate names in easy-rsa. New names also start with a
# letter or digit; names made earlier (or by hand) may start with "_" and must stay
# manageable.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
EXISTING_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}")
RESERVED = {"default", "server"}
DNS_UNIT = "vpn-portal-dns.service"
NOTE_LIMIT = 120
PRESET_TITLE_LIMIT = 60
PRESET_DESC_LIMIT = 160


def manage_digest(token: str) -> str:
    """Only this is stored: the register never holds a working owner's link."""
    return hashlib.sha256(token.encode()).hexdigest()


def is_reserved(name: str) -> bool:
    low = (name or "").lower()
    return low in RESERVED or low.startswith("server_")


def hijacks_others(name: str) -> bool:
    """ccd/DEFAULT is applied by OpenVPN to every client without a ccd file of its own."""
    return name == "DEFAULT"


def name_problem(name: str, existing: bool = False) -> str | None:
    """Why a profile name cannot be used (existing=True: for a certificate already made), or None."""
    if not (EXISTING_NAME if existing else NAME).fullmatch(name or ""):
        return "Tên profile chỉ gồm chữ không dấu, số, dấu gạch dưới và gạch ngang (bắt đầu bằng chữ hoặc số), tối đa 64 ký tự."
    if is_reserved(name):
        return f"Tên «{name}» dành riêng cho hệ thống: chọn tên khác."
    return None


class PortalError(Exception):
    """A refusal to show to the user as it is (Vietnamese)."""


@dataclass
class Issued:
    client: Client
    password: str
    token: str
    path: Path
    manage_token: str = ""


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
    def __init__(self, settings: Settings, policy: Policy, registry: Registry | None = None):
        self.s = settings
        self.policy = policy
        settings.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        settings.ovpn_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.reg = registry or Registry(settings.db_path)
        # Rows from the template version are converted before anything reads them, so no
        # process of this version (web, bot, timer) ever applies the default access to
        # them in the meantime.
        if self.reg.db.execute("SELECT 1 FROM clients WHERE state='active' AND access IS NULL LIMIT 1").fetchone():
            self.migrate_legacy()
        self.file_presets = policy.presets
        self._load_presets()

    def _load_presets(self) -> None:
        """Quick fills live in the register (managed on the admin page). Those in
        policy.toml are imported once, the first time; after that the file's are ignored."""
        if self.reg.setting("presets_seeded") != "1":
            if not self.reg.preset_rows():
                for p in self.file_presets:
                    self.reg.save_preset(p.id, p.title, p.description, p.access, p.hours)
            self.reg.set_setting("presets_seeded", "1")
        presets, warnings = [], []
        for r in self.reg.preset_rows():
            try:
                presets.append(Preset(r["id"], r["title"], r["description"], Access.from_json(r["access"]), r["hours"]))
            except (AccessError, ValueError, KeyError, TypeError) as e:
                warnings.append(f"preset {r['id']} unreadable: {e}")
        kept, more = pol.fit_presets(self.policy, presets)
        self.policy = replace(self.policy, presets=tuple(kept),
                              warnings=tuple(self.policy.warnings) + tuple(warnings + more))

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

    def access_of(self, client: Client) -> Access:
        return client.access or self.policy.default

    def names(self) -> dict:
        return render.all_names(self.policy, self.reg.active())

    def _free_count(self) -> int:
        used = {str(c.ip) for c in self.reg.active()}
        return sum(1 for ip in self.s.static_addresses() if str(ip) not in used)

    def _free_ip(self):
        """A fixed address not in the register and not held by a live session."""
        live = {sess.virtual_address for sess in openvpn.sessions(self.s) or []}
        return self.reg.free_ip([ip for ip in self.s.static_addresses() if str(ip) not in live])

    def _apply_firewall(self) -> None:
        firewall.apply(self.s, self.policy, self.reg.active(), self.is_locked)

    def _ccd_writable(self, name: str) -> bool:
        if is_reserved(name):
            log.error("profile %s has a reserved name: no ccd file written", name)
            return False
        path = self.s.ccd_dir / name
        try:
            if render.CCD_MARK not in path.read_text():
                log.error("ccd file %s was not written by the portal: left alone", path)
                return False
        except FileNotFoundError:
            pass
        except OSError:
            return False
        return True

    def _write_ccd(self, client: Client) -> None:
        if self._ccd_writable(client.name):
            render.write_atomic(self.s.ccd_dir / client.name,
                                render.ccd(self.s, self.policy, client, self.names()))

    def _remove_ccd(self, name: str) -> None:
        path = self.s.ccd_dir / name
        try:
            if render.CCD_MARK in path.read_text():
                path.unlink()
        except FileNotFoundError:
            pass

    def _refresh_dns(self) -> bool:
        changed = render.write_atomic(self.s.dnsmasq_conf,
                                      render.dnsmasq(self.s, self.policy, self.names()))
        if changed:
            # --no-block: sync itself runs inside a unit the resolver is ordered after;
            # waiting here would stall until the timeout and stop sync before the firewall.
            subprocess.run(["systemctl", "--no-block", "try-restart", DNS_UNIT], capture_output=True, timeout=30)
        return changed

    def _drop_downloads(self, client_id: int | None = None) -> None:
        for d in self.reg.downloads():
            if client_id is None or d["client_id"] == client_id:
                Path(d["path"]).unlink(missing_ok=True)
                self.reg.delete_download(d["token"])

    def _check(self, access: Access, hours: int | None, exclude_id: int | None = None) -> None:
        """Refuse what the policy does not allow, and names taken by another address."""
        problems = [msg for _, msg in self.policy.check(access)]
        if hours is not None:
            msg = self.policy.check_hours(access, hours)
            if msg:
                problems.append(msg)
        taken = {}
        for c in self.reg.active():
            if c.id != exclude_id:
                for n, a in self.access_of(c).names().items():
                    taken.setdefault(n, a)
        for n, a in access.names().items():
            if n in taken and taken[n] != a:
                problems.append(f"Tên {n} đang được dùng cho {taken[n]}: chọn tên khác.")
        if problems:
            raise PortalError(" ".join(dict.fromkeys(problems)))

    def cert_days(self, access: Access, hours: int) -> int:
        # Narrow and wide profiles get a certificate as long as their breadth allows, so
        # a renewal needs no new file; the timer ends the profile at expires_at. Full
        # access is not renewable: its certificate ends with it.
        if access.breadth() == "full":
            return max(1, math.ceil(hours / 24))
        return self.policy.max_days[access.breadth()]

    # ------------------------------------------------------------------ issue
    def issue(self, *, name: str, access: Access, hours: int, actor: str, via: str,
              origin: str | None, tg_user_id: int | None = None, preset: str | None = None,
              note: str | None = None) -> Issued:
        problem = name_problem(name)
        note = pol.clean_text(note, NOTE_LIMIT) or None
        if problem:
            raise PortalError(problem)
        with self.locked():
            # Every profile is self-service, so during a lock nothing is issued at all;
            # lock_exempt only keeps profiles that already exist working.
            if self.is_locked:
                raise PortalError("Hệ thống đang khóa khẩn cấp, tạm ngừng cấp profile mới.")
            self._check(access, hours)
            if tg_user_id is not None and len(self.reg.by_tg_user(tg_user_id)) >= self.policy.max_per_telegram_user:
                raise PortalError(f"Bạn đã có {self.policy.max_per_telegram_user} profile đang hiệu lực: "
                                  "thu hồi bớt (/myvpn, /revoke) rồi tạo mới.")
            if via == "web" and origin and self.reg.recent_active_from(
                    "web", origin, now() - timedelta(hours=24)) >= self.policy.max_per_address:
                raise PortalError(f"Địa chỉ này đã tạo {self.policy.max_per_address} profile trong 24 giờ qua. "
                                  "Thử lại sau, hoặc báo quản trị nếu thật sự cần thêm.")
            try:
                taken = name in openvpn.valid_certs(self.s)
            except openvpn.PkiError as e:
                log.error("issue %s: %s", name, e)
                raise PortalError("Máy chủ VPN đang lỗi chỉ mục chứng chỉ: tạm ngừng cấp. Báo quản trị.") from e
            if self.reg.by_name(name) or taken or not self._ccd_writable(name):
                raise PortalError(f"Tên «{name}» đang được dùng. Chọn tên khác.")
            ip = self._free_ip()
            if ip is None:
                raise PortalError("Hết địa chỉ VPN để cấp. Báo quản trị dọn profile cũ.")
            if via in ("web", "bot") and self._free_count() <= self.policy.reserve_addresses:
                # the last addresses are kept for the operators (command line, admin)
                raise PortalError("Sắp hết địa chỉ VPN: tạm ngừng tự cấp. Báo quản trị dọn profile cũ.")
            expires = now() + timedelta(hours=hours)
            cert_days = self.cert_days(access, hours)
            token = secrets.token_urlsafe(24)
            path = self.s.ovpn_dir / f"{token}.ovpn"
            password = generate_password()
            manage_token = secrets.token_urlsafe(32)
            client = None
            try:
                client = self.reg.add(name=name, access=access, ip=ip, expires_at=expires,
                                      cert_expires=now() + timedelta(days=cert_days), created_via=via,
                                      created_from=origin, tg_user_id=tg_user_id, preset=preset,
                                      note=note, manage_hash=manage_digest(manage_token))
                # rules, routes and names exist before the certificate can connect
                self._write_ccd(client)
                self._apply_firewall()
                self._refresh_dns()
                openvpn.add_client(self.s, name, cert_days, password, path)
                cert = openvpn.valid_certs(self.s).get(name)
                self.reg.set_serial(client.id, cert.serial if cert else None)
                path.chmod(0o600)
                self._patch_ovpn(path)
            except Exception as e:
                log.error("issue %s failed: %s", name, e)
                if client is not None:
                    self.reg.end(client.id, "revoked", f"issue failed: {e}"[:300])
                else:  # the row may exist even if reading it back failed
                    self.reg.db.execute("UPDATE clients SET state='revoked', ended_at=?, end_reason=?"
                                        " WHERE name=? AND state='active'",
                                        (now().strftime("%Y-%m-%dT%H:%M:%SZ"), "issue failed", name))
                self._remove_ccd(name)
                path.unlink(missing_ok=True)
                try:
                    if name in openvpn.valid_certs(self.s):
                        openvpn.revoke_client(self.s, name)
                except Exception:  # noqa: BLE001 - reconcile finishes it (revoke-pending)
                    pass
                try:
                    self._apply_firewall()
                    self._refresh_dns()
                finally:
                    self.reg.audit(actor, "issue-failed", name, str(e)[:300])
                raise PortalError("Không tạo được profile. Báo quản trị kiểm tra nhật ký.") from e
            self.reg.add_download(token, client.id, path,
                                  now() + timedelta(hours=self.policy.ovpn_ttl_hours))
            self.reg.audit(actor, "issue", name,
                           f"{access.breadth()} hours={hours} ip={ip} cert_days={cert_days} "
                           f"access={'; '.join(access.summary())}"[:500])
            return Issued(client, password, token, path, manage_token)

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
            return path, self.reg.by_id(d["client_id"])

    def finish_download(self, token: str) -> None:
        with self.locked():
            d = self.reg.download(token)
            if d:
                Path(d["path"]).unlink(missing_ok=True)
                self.reg.delete_download(token)

    # ------------------------------------------------------------------ revoke / expire
    def revoke(self, name: str, *, actor: str, reason: str = "revoked", state: str = "revoked") -> None:
        if not EXISTING_NAME.fullmatch(name or ""):
            raise PortalError(f"Không có profile «{name[:64]}».")
        with self.locked():
            client = self.reg.by_name(name)
            if client is None:
                if name in openvpn.valid_certs(self.s):
                    # a certificate the register does not know (made by hand)
                    openvpn.kill(self.s, name, "HALT")
                    openvpn.revoke_client(self.s, name)
                    self._remove_ccd(name)
                    self.reg.audit(actor, "revoke-unregistered", name, reason)
                    return
                raise PortalError(f"Không có profile «{name}».")
            error = self._end(client, actor=actor, state=state, reason=reason)
        if error:
            raise PortalError(f"Đã gỡ «{name}» khỏi sổ và tường lửa, nhưng thu hồi chứng chỉ lỗi ({error}). "
                              "Timer sẽ thử lại; xem nhật ký dịch vụ.")

    def _end(self, client: Client, *, actor: str, state: str, reason: str) -> str | None:
        # HALT tells the client to stop (it does not retry), so it is sent before the
        # installer's own silent kill, which leaves a UDP client believing it is still
        # connected until ping-restart. The CRL then refuses any later attempt.
        self.reg.end(client.id, state, reason)
        self._apply_firewall()
        self._remove_ccd(client.name)
        self._refresh_dns()
        openvpn.kill(self.s, client.name, "HALT")
        error = None
        try:
            if client.name in openvpn.valid_certs(self.s):
                openvpn.revoke_client(self.s, client.name)
        except Exception as e:  # noqa: BLE001 - recorded; reconcile retries (revoke-pending)
            error = str(e)[:300]
            log.error("revoke %s: %s", client.name, e)
        self._drop_downloads(client.id)
        self.reg.audit(actor, state if state == "expired" else "revoke", client.name,
                       reason + (f"; revoke failed: {error}" if error else ""))
        return error

    def expire_due(self, actor: str = "timer") -> list[str]:
        done = []
        for c in self.reg.active():
            if c.expires_at <= now():
                with self.locked():
                    fresh = self.reg.by_id(c.id)
                    # renewed while this loop waited for the lock: leave it alone
                    if fresh and fresh.state == "active" and fresh.expires_at <= now():
                        self._end(fresh, actor=actor, state="expired", reason="hết hạn")
                        done.append(c.name)
        return done

    # ------------------------------------------------------------------ change
    def renew(self, name: str, hours: int, *, actor: str) -> Client:
        with self.locked():
            c = self.reg.by_name(name)
            if c is None:
                raise PortalError(f"Không có profile «{name}».")
            access = self.access_of(c)
            if access.breadth() == "full":
                raise PortalError("Profile toàn quyền không gia hạn được: tạo profile mới khi cần.")
            msg = self.policy.check_hours(access, hours)
            if msg:
                raise PortalError(msg)
            new_exp = now() + timedelta(hours=hours)
            if c.cert_expires and new_exp > c.cert_expires:
                # as far as the certificate allows; beyond it a new profile is needed
                new_exp = c.cert_expires
                if new_exp <= c.expires_at:
                    raise PortalError(f"Chứng chỉ của profile này hết hạn lúc {c.cert_expires:%d/%m/%Y %H:%M} UTC: "
                                      "không gia hạn thêm được. Dùng «Cấp lại chứng chỉ» (giữ tên, địa chỉ, quyền).")
            self.reg.set_expiry(c.id, new_exp)
            self.reg.audit(actor, "renew", name, f"hours={hours} until={new_exp:%Y-%m-%d %H:%M}Z")
            return self.reg.by_id(c.id)

    def shown_access(self, client: Client) -> Access:
        """For display: with the official names the resolver answers for its addresses."""
        return self.policy.with_names(self.access_of(client))

    def reissue(self, name: str, hours: int, *, actor: str) -> Issued:
        """A new certificate for the same profile (name, address, access, note): for a
        certificate near its end, or a lost file. OpenVPN allows one valid certificate per
        name, so the old one is revoked first and the device is cut until the new file is
        imported. The owner's link stays."""
        with self.locked():
            if self.is_locked:
                raise PortalError("Hệ thống đang khóa khẩn cấp: tạm ngừng cấp lại chứng chỉ.")
            c = self.reg.by_name(name)
            if c is None:
                raise PortalError(f"Không có profile «{name}».")
            access = self.access_of(c)
            problems = [msg for _, msg in self.policy.check(access)]
            if problems:
                raise PortalError(f"Quyền hiện tại của profile không còn hợp với chính sách ({problems[0]}): "
                                  "sửa quyền trước rồi cấp lại.")
            msg = self.policy.check_hours(access, hours)
            if msg:
                raise PortalError(msg)
            try:
                certs = openvpn.valid_certs(self.s)
            except openvpn.PkiError as e:
                log.error("reissue %s: %s", name, e)
                raise PortalError("Máy chủ VPN đang lỗi chỉ mục chứng chỉ: tạm ngừng cấp. Báo quản trị.") from e
            cert_days = self.cert_days(access, hours)
            token = secrets.token_urlsafe(24)
            path = self.s.ovpn_dir / f"{token}.ovpn"
            password = generate_password()
            self._drop_downloads(c.id)
            openvpn.kill(self.s, name, "HALT")
            try:
                if name in certs:
                    openvpn.revoke_client(self.s, name)
                openvpn.add_client(self.s, name, cert_days, password, path)
                cert = openvpn.valid_certs(self.s).get(name)
                path.chmod(0o600)
                self._patch_ovpn(path)
            except Exception as e:
                log.error("reissue %s failed: %s", name, e)
                path.unlink(missing_ok=True)
                self.reg.audit(actor, "reissue-failed", name, str(e)[:300])
                raise PortalError("Không cấp lại được chứng chỉ; chứng chỉ cũ có thể đã bị thu hồi. "
                                  "Báo quản trị kiểm tra nhật ký.") from e
            expires = now() + timedelta(hours=hours)
            cert_end = cert.not_after if cert else now() + timedelta(days=cert_days)
            self.reg.set_certificate(c.id, min(expires, cert_end), cert_end, cert.serial if cert else None)
            self.reg.add_download(token, c.id, path, now() + timedelta(hours=self.policy.ovpn_ttl_hours))
            self.reg.audit(actor, "reissue", name, f"hours={hours} cert_days={cert_days} serial={cert.serial if cert else '?'}")
            return Issued(self.reg.by_id(c.id), password, token, path, "")

    def set_note(self, name: str, note: str | None, *, actor: str) -> None:
        c = self.reg.by_name(name)
        if c is None:
            raise PortalError(f"Không có profile «{name}».")
        note = pol.clean_text(note, NOTE_LIMIT) or None
        self.reg.set_note(c.id, note)
        self.reg.audit(actor, "note", name, note or "(bỏ ghi chú)")

    def new_manage_link(self, name: str, *, actor: str) -> str:
        """A new owner's link for the profile; the previous one stops working."""
        with self.locked():
            c = self.reg.by_name(name)
            if c is None:
                raise PortalError(f"Không có profile «{name}».")
            token = secrets.token_urlsafe(32)
            self.reg.set_manage_hash(c.id, manage_digest(token))
            self.reg.audit(actor, "manage-link", name, "link mới, link cũ hết hiệu lực")
            return token

    def by_manage_token(self, token: str) -> Client | None:
        if not token or len(token) > 100:
            return None
        return self.reg.by_manage_hash(manage_digest(token))

    def touch_seen(self) -> bool:
        """Record which profiles have a session now. False: the server did not answer."""
        sess = openvpn.sessions(self.s)
        if sess is None:
            return False
        self.reg.touch_seen([x.name for x in sess])
        return True

    # ------------------------------------------------------------------ quick fills
    def save_preset(self, pid: str, title: str, description: str, access: Access, hours: int,
                    *, actor: str, replaces: str | None = None) -> None:
        pid = (pid or "").strip().lower()
        problem = pol.preset_id_problem(pid)
        if problem:
            raise PortalError(problem)
        title = pol.clean_text(title, PRESET_TITLE_LIMIT)
        if not title:
            raise PortalError("Đặt tên hiển thị cho mẫu.")
        description = pol.clean_text(description, PRESET_DESC_LIMIT)
        problems = [msg for _, msg in self.policy.check(access)]
        if problems:
            raise PortalError(problems[0])
        msg = self.policy.check_hours(access, hours)
        if msg:
            raise PortalError(msg)
        with self.locked():
            ids = {r["id"] for r in self.reg.preset_rows()}
            if replaces and replaces not in ids:
                raise PortalError(f"Không còn mẫu «{replaces}».")
            if pid in ids and pid != replaces:
                raise PortalError(f"Đã có mẫu mã «{pid}».")
            self.reg.save_preset(pid, title, description, access, hours, replaces=replaces)
            self.reg.audit(actor, "preset-save", None,
                           f"{pid}{f' (was {replaces})' if replaces and replaces != pid else ''}: {title}; "
                           f"{'; '.join(access.summary())}; hours={hours}"[:500])

    def delete_preset(self, pid: str, *, actor: str) -> None:
        with self.locked():
            if not self.reg.delete_preset(pid):
                raise PortalError(f"Không có mẫu «{pid[:32]}».")
            self.reg.audit(actor, "preset-delete", None, pid)

    def move_preset(self, pid: str, delta: int, *, actor: str) -> None:
        with self.locked():
            self.reg.move_preset(pid, delta)

    def update_access(self, name: str, access: Access, *, actor: str) -> Client:
        """Change what a profile may reach. The client reconnects at once for new routes;
        the end date is cut if the new breadth allows less time than is left."""
        with self.locked():
            c = self.reg.by_name(name)
            if c is None:
                raise PortalError(f"Không có profile «{name}».")
            self._check(access, None, exclude_id=c.id)
            if not self._ccd_writable(name):
                raise PortalError(f"Tệp ccd của «{name}» không do portal tạo: không đổi được quyền. Xem nhật ký.")
            old = self.access_of(c)
            self.reg.set_access(c.id, access)
            limit = now() + timedelta(hours=self.policy.max_hours(access))
            if c.expires_at > limit:
                self.reg.set_expiry(c.id, limit)
            c = self.reg.by_id(c.id)
            self._write_ccd(c)
            self._apply_firewall()
            self._refresh_dns()
            openvpn.kill(self.s, name)  # RESTART: reconnects with the new routes
            self.reg.audit(actor, "change-access", name,
                           f"{old.breadth()} -> {access.breadth()}: {'; '.join(access.summary())}"[:500])
            return c

    def set_lock_exempt(self, name: str, exempt: bool, *, actor: str) -> None:
        with self.locked():
            c = self.reg.by_name(name)
            if c is None:
                raise PortalError(f"Không có profile «{name}».")
            self.reg.set_lock_exempt(c.id, exempt)
            self._apply_firewall()
            self.reg.audit(actor, "lock-exempt" if exempt else "lock-not-exempt", name)

    def register_existing(self, name: str, access: Access, *, actor: str) -> Client:
        """Put a certificate issued before the register under an access."""
        problem = name_problem(name, existing=True)
        if problem:
            raise PortalError(problem)
        with self.locked():
            cert = openvpn.valid_certs(self.s).get(name)
            if cert is None:
                raise PortalError(f"Không có chứng chỉ hợp lệ tên «{name}».")
            if cert.serial in self.reg.ended_serials().get(name, set()):
                raise PortalError(f"Profile «{name}» đã kết thúc và đang chờ thu hồi chứng chỉ: không đưa lại vào sổ được.")
            if self.reg.by_name(name):
                raise PortalError(f"«{name}» đã có trong sổ.")
            self._check(access, None)
            ip = self._free_ip()
            if ip is None:
                raise PortalError("Hết địa chỉ VPN để cấp.")
            # certificates made by hand often live 10 years: the breadth limit still applies
            expires = min(cert.not_after, now() + timedelta(hours=self.policy.max_hours(access)))
            c = self.reg.add(name=name, access=access, ip=ip, expires_at=expires,
                             cert_expires=cert.not_after, created_via="import", created_from=actor)
            self.reg.set_serial(c.id, cert.serial)
            self._write_ccd(c)
            self._apply_firewall()
            self._refresh_dns()
            openvpn.kill(self.s, name)
            self.reg.audit(actor, "register", name, f"ip={ip} access={'; '.join(access.summary())}"[:500])
            return c

    def _backfill_serials(self) -> None:
        """Profiles registered before serials were kept get their certificate's serial, so a
        failed revoke is retried for them too (reconcile revoke-pending)."""
        missing = [c for c in self.reg.active() if not c.cert_serial]
        if not missing:
            return
        try:
            certs = openvpn.valid_certs(self.s)
        except openvpn.PkiError:
            return
        for c in missing:
            if c.name in certs:
                self.reg.set_serial(c.id, certs[c.name].serial)

    def migrate_legacy(self, *, actor: str = "upgrade") -> list[str]:
        """Profiles registered under the earlier fixed templates get their own access,
        taken from the template they had (the templates file of that version)."""
        done = []
        with self.locked():
            for c in self.reg.active():
                # only rows from the template version; an unreadable access stays as it is
                # (reconcile reports it) instead of being rewritten here
                if c.access is not None or c.access_error is not None or not self.reg.raw_access_is_null(c.id):
                    continue
                got = pol.access_from_legacy_template(self.s.legacy_templates_file, c.template)
                access, exempt = got if got else (self.policy.default, False)
                self.reg.set_access(c.id, access)
                self.reg.set_lock_exempt(c.id, exempt)
                limit = now() + timedelta(hours=self.policy.max_hours(access))
                if c.expires_at > limit:
                    self.reg.set_expiry(c.id, limit)
                self.reg.audit(actor, "migrate", c.name,
                               f"template {c.template} -> {'; '.join(access.summary())}"[:500])
                done.append(c.name)
        return done

    # ------------------------------------------------------------------ lock
    def set_lock(self, on: bool, *, actor: str) -> list[str]:
        with self.locked():
            self.reg.set_setting("locked", "1" if on else "0")
            self._apply_firewall()
            killed = []
            if on:
                exempt = {c.name for c in self.reg.active() if c.lock_exempt}
                for sess in openvpn.sessions(self.s) or []:
                    if sess.name not in exempt and openvpn.kill(self.s, sess.name):
                        killed.append(sess.name)
            self.reg.audit(actor, "lock" if on else "unlock", None, f"killed={','.join(killed)}")
            return killed

    # ------------------------------------------------------------------ sync & reconcile
    def sync(self) -> list[str]:
        """Rewrite every derived file and rule from the register. Returns what changed."""
        changed = [f"migrated {n}" for n in self.migrate_legacy()]
        with self.locked():
            self._backfill_serials()
            names = self.names()
            for c in self.reg.active():
                if self._ccd_writable(c.name) and render.write_atomic(
                        self.s.ccd_dir / c.name, render.ccd(self.s, self.policy, c, names)):
                    changed.append(f"ccd {c.name}")
            if self._refresh_dns():
                changed.append("dnsmasq.conf")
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
            try:
                certs = openvpn.valid_certs(self.s)
            except openvpn.PkiError as e:
                # without the index nothing can be concluded: change nothing
                return [Finding("pki-unreadable", str(self.s.index_file), f"không đọc được chỉ mục chứng chỉ: {e}")]
            active = {c.name: c for c in self.reg.active()}
            for name, c in active.items():
                if hijacks_others(name):
                    f = Finding("reserved-name", name, "profile tên DEFAULT: OpenVPN áp tệp ccd này cho mọi client "
                                "không có tệp riêng; thu hồi")
                    if fx("reserved-name"):
                        self._end(c, actor=actor, state="revoked", reason="tên DEFAULT")
                        f.fixed = True
                    out.append(f)
                elif is_reserved(name):
                    out.append(Finding("reserved-name-report", name, "profile mang tên dành riêng cho hệ thống: "
                                       "xem xét thu hồi và cấp lại với tên khác"))
            active = {c.name: c for c in self.reg.active()}

            for name, c in active.items():
                if c.access_error:
                    out.append(Finding("bad-access", name, f"quyền lưu trong sổ không đọc được, đang theo quyền "
                                       f"mặc định: {c.access_error}"))
                if name not in certs:
                    f = Finding("register-without-cert", name,
                                "trong sổ còn hiệu lực nhưng chứng chỉ không còn (bị thu hồi ngoài hệ thống?)")
                    if fx("register-without-cert"):
                        self.reg.end(c.id, "revoked", "certificate gone")
                        self._remove_ccd(name)
                        self._drop_downloads(c.id)
                        f.fixed = True
                    out.append(f)

            ended = self.reg.ended_serials()
            for name, cert in certs.items():
                if name in active:
                    continue
                if cert.serial in ended.get(name, set()):
                    # we ended it, but revoking the certificate failed at the time
                    f = Finding("revoke-pending", name, "profile đã kết thúc nhưng chứng chỉ chưa thu hồi được")
                    if fx("revoke-pending"):
                        try:
                            openvpn.kill(self.s, name, "HALT")
                            openvpn.revoke_client(self.s, name)
                            f.fixed = True
                            self.reg.audit(actor, "revoke-pending", name, f"serial {cert.serial}")
                        except Exception as e:  # noqa: BLE001
                            f.detail += f"; thu hồi lỗi: {e}"
                    out.append(f)
                    continue
                if cert.expired(at):
                    f = Finding("expired-cert", name, f"hết hạn {cert.not_after:%Y-%m-%d} nhưng chưa thu hồi")
                    if fx("expired-cert"):
                        try:
                            openvpn.revoke_client(self.s, name)
                            f.fixed = True
                            self.reg.audit(actor, "revoke-expired-cert", name, f"serial {cert.serial}")
                        except Exception as e:  # noqa: BLE001
                            f.detail += f"; thu hồi lỗi: {e}"
                    out.append(f)
                else:
                    out.append(Finding("unregistered-cert", name,
                                       f"chứng chỉ hợp lệ tới {cert.not_after:%Y-%m-%d} chưa có trong sổ: "
                                       "chỉ vào được " + "; ".join(self.policy.default.summary())))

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
                    # a web profile whose file nobody took is of no use to anyone: free its address
                    c = self.reg.by_id(d["client_id"])
                    # (a file from a reissue is only dropped: the profile is kept for another try)
                    first = c is not None and d["created_at"][:16] <= (c.created_at + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M")
                    if not d["used_at"] and c and c.state == "active" and c.created_via == "web" and first:
                        g = Finding("never-downloaded", c.name, "profile web không ai tải file trong thời hạn tải")
                        if fx("never-downloaded"):
                            self._end(c, actor=actor, state="revoked", reason="không ai tải file")
                            g.fixed = True
                        out.append(g)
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
                    state = "của profile còn hiệu lực" if p.stem in certs else "của profile đã hết hiệu lực"
                    f = Finding("legacy-ovpn", str(p), f"file profile cũ nằm lại trên máy ({state})")
                    if fx("legacy-ovpn"):
                        p.unlink()
                        f.fixed = True
                    out.append(f)

            # ipp.txt: lines for names that are no longer valid, or pinning a fixed address
            ipp = self.s.ipp_file
            if ipp.exists():
                static = {str(ip) for ip in self.s.static_addresses()}
                lines = ipp.read_text().splitlines()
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
        limit = now() + timedelta(days=self.policy.reminder_days)
        return [c for c in self.reg.active()
                if c.tg_user_id and c.expires_at <= limit and c.reminded_at is None]


def describe_expiry(c: Client) -> str:
    left = c.expires_at - now()
    secs = left.total_seconds()
    if secs <= 0:
        return "đã hết hạn"
    hours = int(secs // 3600)
    if hours < 1:
        return "còn dưới 1 giờ"
    if hours < 48:
        return f"còn {hours} giờ"
    return f"còn {hours // 24} ngày"


def name_from_telegram(user_id: int, username: str | None) -> str:
    base = re.sub(r"[^A-Za-z0-9_-]", "_", username or str(user_id))[:40]
    return f"tg_{base}_{now():%m%d}{secrets.token_hex(2)}"[:64]


def parse_drop_line(line: str) -> dict | None:
    """A kernel LOG line of ours -> {tag, src, dst, proto, dport}."""
    m = re.search(r"vpnp-drop (\S+) .*?SRC=(\S+) DST=(\S+).*?PROTO=(\S+)(?:.*?DPT=(\d+))?", line)
    if not m:
        return None
    return {"tag": m.group(1), "src": m.group(2), "dst": m.group(3),
            "proto": m.group(4), "dport": m.group(5)}


def recent_drops(since: str = "-24h") -> list[dict]:
    try:
        res = subprocess.run(["journalctl", "-k", "--no-pager", "-o", "cat", "--since", since,
                              "--grep", "vpnp-drop"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [d for d in (parse_drop_line(l) for l in res.stdout.splitlines()) if d]


def access_from_form(form, policy: Policy) -> tuple[Access, dict[int, str], list[dict]]:
    """Rows of the web form -> (access, row errors, rows as entered for redisplay)."""
    addrs = form.getlist("t_addr")
    protos = form.getlist("t_proto")
    ports = form.getlist("t_ports")
    names = form.getlist("t_name")
    rows, targets, errors = [], [], {}
    if form.get("everything") == "1":
        # full access: the rows are hidden on the page and mean nothing; ignore them
        addrs = []
    for i, addr in enumerate(addrs[: policy.max_targets + 5]):
        row = {"address": addr.strip(), "proto": (protos[i] if i < len(protos) else "").strip(),
               "ports": (ports[i] if i < len(ports) else "").strip(),
               "name": (names[i] if i < len(names) else "").strip()}
        if not any((row["address"], row["ports"], row["name"])):
            continue
        rows.append(row)
        try:
            targets.append(pol.make_target(row["address"], row["proto"], row["ports"], row["name"]))
        except AccessError as e:
            errors[len(rows) - 1] = str(e)
    access = pol.build_access(targets, form.get("internet") == "1", form.get("everything") == "1")
    if not errors:
        index = {t: i for i, t in enumerate(targets)}
        for idx, msg in policy.check(access):
            key = -1 if idx is None else index.get(access.targets[idx], idx)
            errors[key] = f"{errors[key]} {msg}" if key in errors else msg
    return access, errors, rows
