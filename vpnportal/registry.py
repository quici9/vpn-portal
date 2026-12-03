"""The register of profiles: the single record of what was issued, to whom, what it
may reach, for how long, and everything made for it. SQLite, one file, owned by root.
"""

from __future__ import annotations

import ipaddress
import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .policy import Access, AccessError

log = logging.getLogger("vpnportal")

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    template      TEXT NOT NULL,
    ip            TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('active', 'revoked', 'expired')),
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    cert_expires  TEXT,
    created_via   TEXT NOT NULL,          -- web, bot, cli, import
    created_from  TEXT,                   -- client IP address, Telegram user, operator
    tg_user_id    INTEGER,
    reminded_at   TEXT,
    ended_at      TEXT,
    end_reason    TEXT,
    access        TEXT,                   -- policy.Access as JSON (NULL: from a legacy template)
    lock_exempt   INTEGER NOT NULL DEFAULT 0,
    preset        TEXT,                   -- quick fill it started from, for display only
    cert_serial   TEXT,                   -- serial of the certificate issued or registered
    note          TEXT,                   -- who uses it / what for (free text from the user)
    last_seen     TEXT,                   -- last time a session of it was seen
    manage_hash   TEXT                    -- sha256 of the owner's private management link
);
CREATE UNIQUE INDEX IF NOT EXISTS clients_active_name ON clients(name) WHERE state = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS clients_active_ip ON clients(ip) WHERE state = 'active';
CREATE TABLE IF NOT EXISTS downloads (
    token       TEXT PRIMARY KEY,
    client_id   INTEGER NOT NULL REFERENCES clients(id),
    path        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    used_at     TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id      INTEGER PRIMARY KEY,
    ts      TEXT NOT NULL,
    actor   TEXT NOT NULL,                -- web:<ip>, bot:<tg id>, timer, cli:<user>
    action  TEXT NOT NULL,
    client  TEXT,
    detail  TEXT
);
CREATE TABLE IF NOT EXISTS presets (
    id           TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    access       TEXT NOT NULL,           -- policy.Access as JSON
    hours        INTEGER NOT NULL,
    position     INTEGER NOT NULL DEFAULT 0,
    updated_at   TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS clients_manage ON clients(manage_hash) WHERE manage_hash IS NOT NULL;
CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
"""


SCHEMA_VERSION = 4


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


@dataclass
class Client:
    id: int
    name: str
    template: str
    ip: ipaddress.IPv4Address
    state: str
    created_at: datetime
    expires_at: datetime
    cert_expires: datetime | None
    created_via: str
    created_from: str | None
    tg_user_id: int | None
    reminded_at: datetime | None
    ended_at: datetime | None
    end_reason: str | None
    access: Access | None = None
    lock_exempt: bool = False
    preset: str | None = None
    access_error: str | None = None   # stored access that could not be read: default applies
    cert_serial: str | None = None
    note: str | None = None
    last_seen: datetime | None = None
    has_manage_link: bool = False

    @classmethod
    def from_row(cls, r: sqlite3.Row) -> "Client":
        def opt(v):
            return parse_iso(v) if v else None
        # One unreadable row must not take the whole register down: it falls back to the
        # default access (the narrowest) and reconcile reports it.
        access, error = None, None
        if r["access"]:
            try:
                access = Access.from_json(r["access"])
            except (AccessError, ValueError, KeyError, TypeError) as e:
                error = str(e)[:200]
                log.error("profile %s: unreadable access, default applies: %s", r["name"], error)
        return cls(
            id=r["id"], name=r["name"], template=r["template"],
            ip=ipaddress.IPv4Address(r["ip"]), state=r["state"],
            created_at=parse_iso(r["created_at"]), expires_at=parse_iso(r["expires_at"]),
            cert_expires=opt(r["cert_expires"]), created_via=r["created_via"],
            created_from=r["created_from"], tg_user_id=r["tg_user_id"],
            reminded_at=opt(r["reminded_at"]), ended_at=opt(r["ended_at"]),
            end_reason=r["end_reason"],
            access=access, access_error=error,
            lock_exempt=bool(r["lock_exempt"]), preset=r["preset"], cert_serial=r["cert_serial"],
            note=r["note"], last_seen=opt(r["last_seen"]), has_manage_link=bool(r["manage_hash"]),
        )


class Registry:
    def __init__(self, path: Path):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # One Portal per request or command; the bot hands it to a worker thread, so the
        # connection must not be pinned to the thread that opened it. Writers serialise
        # on the portal's lock file and on SQLite's own locking.
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self._migrate()
        path.chmod(0o600)

    def _migrate(self) -> None:
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        exists = self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='clients'").fetchone()
        if exists and version < SCHEMA_VERSION:
            # 1 (templates) -> 2 (per-profile access) -> 3 (certificate serial)
            # -> 4 (note, last seen, owner's link; quick fills in the register)
            cols = {r[1] for r in self.db.execute("PRAGMA table_info(clients)")}
            for col, decl in (("access", "TEXT"), ("lock_exempt", "INTEGER NOT NULL DEFAULT 0"),
                              ("preset", "TEXT"), ("cert_serial", "TEXT"), ("note", "TEXT"),
                              ("last_seen", "TEXT"), ("manage_hash", "TEXT")):
                if col not in cols:
                    self.db.execute(f"ALTER TABLE clients ADD COLUMN {col} {decl}")
        self.db.executescript(SCHEMA)
        self.db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def close(self) -> None:
        self.db.close()

    # ---- clients ----
    def active(self) -> list[Client]:
        rows = self.db.execute("SELECT * FROM clients WHERE state='active' ORDER BY name")
        return [Client.from_row(r) for r in rows]

    def by_name(self, name: str) -> Client | None:
        r = self.db.execute("SELECT * FROM clients WHERE state='active' AND name=?", (name,)).fetchone()
        return Client.from_row(r) if r else None

    def by_id(self, client_id: int) -> Client | None:
        r = self.db.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        return Client.from_row(r) if r else None

    def by_tg_user(self, tg_user_id: int) -> list[Client]:
        rows = self.db.execute(
            "SELECT * FROM clients WHERE state='active' AND tg_user_id=? ORDER BY name", (tg_user_id,))
        return [Client.from_row(r) for r in rows]

    def recent_ended(self, limit: int = 50) -> list[Client]:
        rows = self.db.execute(
            "SELECT * FROM clients WHERE state!='active' ORDER BY ended_at DESC LIMIT ?", (limit,))
        return [Client.from_row(r) for r in rows]

    def free_ip(self, candidates: list[ipaddress.IPv4Address]) -> ipaddress.IPv4Address | None:
        used = {r[0] for r in self.db.execute("SELECT ip FROM clients WHERE state='active'")}
        for ip in candidates:
            if str(ip) not in used:
                return ip
        return None

    def add(self, *, name: str, access: Access, ip: ipaddress.IPv4Address, expires_at: datetime,
            cert_expires: datetime | None, created_via: str, created_from: str | None,
            tg_user_id: int | None = None, preset: str | None = None,
            lock_exempt: bool = False, note: str | None = None, manage_hash: str | None = None) -> Client:
        cur = self.db.execute(
            "INSERT INTO clients (name, template, ip, state, created_at, expires_at, cert_expires,"
            " created_via, created_from, tg_user_id, access, lock_exempt, preset, note, manage_hash)"
            " VALUES (?,?,?,'active',?,?,?,?,?,?,?,?,?,?,?)",
            (name, access.breadth(), str(ip), iso(now()), iso(expires_at),
             iso(cert_expires) if cert_expires else None, created_via, created_from, tg_user_id,
             access.to_json(), int(lock_exempt), preset, note, manage_hash))
        return self.by_id(cur.lastrowid)

    def end(self, client_id: int, state: str, reason: str) -> None:
        assert state in ("revoked", "expired")
        # the owner's link dies with the profile
        self.db.execute("UPDATE clients SET state=?, ended_at=?, end_reason=?, manage_hash=NULL"
                        " WHERE id=? AND state='active'",
                        (state, iso(now()), reason, client_id))

    def set_access(self, client_id: int, access: Access) -> None:
        # "template" keeps the template a migrated profile came from, so the version
        # that used templates still reads the register correctly if it is reinstalled.
        self.db.execute("UPDATE clients SET access=? WHERE id=?", (access.to_json(), client_id))

    def set_serial(self, client_id: int, serial: str | None) -> None:
        self.db.execute("UPDATE clients SET cert_serial=? WHERE id=?", (serial, client_id))

    def ended_serials(self) -> dict[str, set[str]]:
        """For names with no active row: serials of the certificates their ended rows had."""
        out: dict[str, set[str]] = {}
        rows = self.db.execute(
            "SELECT name, cert_serial FROM clients WHERE cert_serial IS NOT NULL AND name IN"
            " (SELECT name FROM clients GROUP BY name HAVING SUM(state='active') = 0)")
        for name, serial in rows:
            out.setdefault(name, set()).add(serial)
        return out

    def recent_active_from(self, via: str, origin: str, since: datetime) -> int:
        return self.db.execute(
            "SELECT count(*) FROM clients WHERE state='active' AND created_via=? AND created_from=? AND created_at>=?",
            (via, origin, iso(since))).fetchone()[0]

    def raw_access_is_null(self, client_id: int) -> bool:
        return self.db.execute("SELECT access IS NULL FROM clients WHERE id=?", (client_id,)).fetchone()[0] == 1

    def set_lock_exempt(self, client_id: int, exempt: bool) -> None:
        self.db.execute("UPDATE clients SET lock_exempt=? WHERE id=?", (int(exempt), client_id))

    def by_ids(self, ids: list[int]) -> dict[int, Client]:
        if not ids:
            return {}
        marks = ",".join("?" * len(ids))
        rows = self.db.execute(f"SELECT * FROM clients WHERE id IN ({marks})", ids)
        return {r["id"]: Client.from_row(r) for r in rows}

    def audit_for(self, name: str, limit: int = 50) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM audit WHERE client=? ORDER BY id DESC LIMIT ?",
                                    (name, limit)))

    def set_certificate(self, client_id: int, expires_at: datetime, cert_expires: datetime,
                        serial: str | None) -> None:
        """After a new certificate for the same profile."""
        self.db.execute("UPDATE clients SET expires_at=?, cert_expires=?, cert_serial=?, reminded_at=NULL"
                        " WHERE id=?", (iso(expires_at), iso(cert_expires), serial, client_id))

    def set_note(self, client_id: int, note: str | None) -> None:
        self.db.execute("UPDATE clients SET note=? WHERE id=?", (note, client_id))

    def set_manage_hash(self, client_id: int, digest: str | None) -> None:
        self.db.execute("UPDATE clients SET manage_hash=? WHERE id=?", (digest, client_id))

    def by_manage_hash(self, digest: str) -> Client | None:
        r = self.db.execute("SELECT * FROM clients WHERE state='active' AND manage_hash=?", (digest,)).fetchone()
        return Client.from_row(r) if r else None

    def touch_seen(self, names: list[str]) -> None:
        """Profiles with a session right now."""
        if names:
            marks = ",".join("?" * len(names))
            self.db.execute(f"UPDATE clients SET last_seen=? WHERE state='active' AND name IN ({marks})",
                            (iso(now()), *names))

    # ---- quick fills ----
    def preset_rows(self) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM presets ORDER BY position, id"))

    def save_preset(self, pid: str, title: str, description: str, access: Access, hours: int,
                    replaces: str | None = None) -> None:
        """Insert or update; `replaces` renames an existing quick fill, keeping its place."""
        old = replaces or pid
        row = self.db.execute("SELECT position FROM presets WHERE id=?", (old,)).fetchone()
        position = row[0] if row else (self.db.execute("SELECT coalesce(max(position), -1) + 1 FROM presets").fetchone()[0])
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if old != pid:
                self.db.execute("DELETE FROM presets WHERE id=?", (old,))
            self.db.execute(
                "INSERT INTO presets (id, title, description, access, hours, position, updated_at)"
                " VALUES (?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title,"
                " description=excluded.description, access=excluded.access, hours=excluded.hours,"
                " updated_at=excluded.updated_at",
                (pid, title, description, access.to_json(), hours, position, iso(now())))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def delete_preset(self, pid: str) -> bool:
        return self.db.execute("DELETE FROM presets WHERE id=?", (pid,)).rowcount == 1

    def move_preset(self, pid: str, delta: int) -> None:
        ids = [r["id"] for r in self.preset_rows()]
        if pid not in ids:
            return
        i = ids.index(pid)
        j = max(0, min(len(ids) - 1, i + delta))
        ids.insert(j, ids.pop(i))
        for pos, x in enumerate(ids):
            self.db.execute("UPDATE presets SET position=? WHERE id=?", (pos, x))

    def set_expiry(self, client_id: int, expires_at: datetime) -> None:
        self.db.execute("UPDATE clients SET expires_at=?, reminded_at=NULL WHERE id=?",
                        (iso(expires_at), client_id))

    def mark_reminded(self, client_id: int) -> None:
        self.db.execute("UPDATE clients SET reminded_at=? WHERE id=?", (iso(now()), client_id))

    # ---- downloads ----
    def add_download(self, token: str, client_id: int, path: Path, expires_at: datetime) -> None:
        self.db.execute("INSERT INTO downloads (token, client_id, path, created_at, expires_at)"
                        " VALUES (?,?,?,?,?)", (token, client_id, str(path), iso(now()), iso(expires_at)))

    def download(self, token: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM downloads WHERE token=?", (token,)).fetchone()

    def use_download(self, token: str) -> bool:
        """Mark a download used; False if it was already used (one download only)."""
        cur = self.db.execute("UPDATE downloads SET used_at=? WHERE token=? AND used_at IS NULL",
                              (iso(now()), token))
        return cur.rowcount == 1

    def downloads(self) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM downloads"))

    def delete_download(self, token: str) -> None:
        self.db.execute("DELETE FROM downloads WHERE token=?", (token,))

    # ---- audit and settings ----
    def audit(self, actor: str, action: str, client: str | None = None, detail: str | None = None) -> None:
        self.db.execute("INSERT INTO audit (ts, actor, action, client, detail) VALUES (?,?,?,?,?)",
                        (iso(now()), actor, action, client, detail))

    def audit_log(self, limit: int = 200) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)))

    def setting(self, key: str, default: str = "") -> str:
        r = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return r[0] if r else default

    def set_setting(self, key: str, value: str) -> None:
        self.db.execute("INSERT INTO settings (key, value) VALUES (?,?)"
                        " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
