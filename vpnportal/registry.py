"""The register of profiles: the single record of what was issued, to whom, what it
may reach, for how long, and everything made for it. SQLite, one file, owned by root.
"""

from __future__ import annotations

import ipaddress
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .policy import Access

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
    preset        TEXT                    -- quick fill it started from, for display only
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
CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
"""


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

    @classmethod
    def from_row(cls, r: sqlite3.Row) -> "Client":
        def opt(v):
            return parse_iso(v) if v else None
        return cls(
            id=r["id"], name=r["name"], template=r["template"],
            ip=ipaddress.IPv4Address(r["ip"]), state=r["state"],
            created_at=parse_iso(r["created_at"]), expires_at=parse_iso(r["expires_at"]),
            cert_expires=opt(r["cert_expires"]), created_via=r["created_via"],
            created_from=r["created_from"], tg_user_id=r["tg_user_id"],
            reminded_at=opt(r["reminded_at"]), ended_at=opt(r["ended_at"]),
            end_reason=r["end_reason"],
            access=Access.from_json(r["access"]) if r["access"] else None,
            lock_exempt=bool(r["lock_exempt"]), preset=r["preset"],
        )


class Registry:
    def __init__(self, path: Path):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self._migrate()
        path.chmod(0o600)

    def _migrate(self) -> None:
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        exists = self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='clients'").fetchone()
        if exists and version < 2:
            # version 1 (templates): add the per-profile access columns
            cols = {r[1] for r in self.db.execute("PRAGMA table_info(clients)")}
            for col, decl in (("access", "TEXT"), ("lock_exempt", "INTEGER NOT NULL DEFAULT 0"),
                              ("preset", "TEXT")):
                if col not in cols:
                    self.db.execute(f"ALTER TABLE clients ADD COLUMN {col} {decl}")
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA user_version = 2")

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
            lock_exempt: bool = False) -> Client:
        cur = self.db.execute(
            "INSERT INTO clients (name, template, ip, state, created_at, expires_at, cert_expires,"
            " created_via, created_from, tg_user_id, access, lock_exempt, preset)"
            " VALUES (?,?,?,'active',?,?,?,?,?,?,?,?,?)",
            (name, access.breadth(), str(ip), iso(now()), iso(expires_at),
             iso(cert_expires) if cert_expires else None, created_via, created_from, tg_user_id,
             access.to_json(), int(lock_exempt), preset))
        return self.by_id(cur.lastrowid)

    def end(self, client_id: int, state: str, reason: str) -> None:
        assert state in ("revoked", "expired")
        self.db.execute("UPDATE clients SET state=?, ended_at=?, end_reason=? WHERE id=? AND state='active'",
                        (state, iso(now()), reason, client_id))

    def set_access(self, client_id: int, access: Access) -> None:
        self.db.execute("UPDATE clients SET access=?, template=? WHERE id=?",
                        (access.to_json(), access.breadth(), client_id))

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
