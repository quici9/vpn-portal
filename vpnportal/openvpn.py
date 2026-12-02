"""The OpenVPN server: its PKI (through openvpn-install.sh) and its management socket."""

from __future__ import annotations

import os
import socket
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .config import Settings


@dataclass(frozen=True)
class Cert:
    name: str
    status: str  # V (valid), R (revoked), E (expired)
    not_after: datetime
    serial: str

    def expired(self, at: datetime) -> bool:
        return self.not_after <= at


def _asn1_time(text: str) -> datetime:
    fmt = "%Y%m%d%H%M%SZ" if len(text) == 15 else "%y%m%d%H%M%SZ"
    return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)


class PkiError(RuntimeError):
    """easy-rsa's index cannot be read: nothing may be concluded about certificates."""


def server_cert_name(settings: Settings) -> str | None:
    """The server's own certificate, from the 'cert' line of server.conf."""
    try:
        for line in (settings.server_dir / "server.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "cert":
                return Path(parts[1]).stem
    except OSError:
        pass
    return None


def read_index(path: Path, server_name: str | None = None) -> list[Cert]:
    """Client certificates in easy-rsa's index.txt (the server's own is left out).
    A missing or unreadable index raises PkiError: an empty list would read as
    "every certificate is gone" and end every profile."""
    try:
        lines = path.read_text().splitlines()
    except OSError as e:
        raise PkiError(f"cannot read {path}: {e}") from e
    certs = []
    for line in lines:
        parts = line.split("\t")
        if len(parts) < 6 or "/CN=" not in parts[5]:
            continue
        name = parts[5].split("/CN=", 1)[1].split("/", 1)[0]
        if name == server_name or name == "server" or (server_name is None and name.startswith("server_")):
            continue
        certs.append(Cert(name, parts[0], _asn1_time(parts[1]), parts[3]))
    return certs


def valid_certs(settings: Settings) -> dict[str, Cert]:
    """Certificates easy-rsa still lists as valid, by name (latest wins)."""
    out: dict[str, Cert] = {}
    for c in read_index(settings.index_file, server_cert_name(settings)):
        if c.status == "V":
            out[c.name] = c
    return out


class InstallerError(RuntimeError):
    pass


def _installer(settings: Settings, args: list[str], env_extra: dict | None = None,
               timeout: int = 180) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items()
           if k in ("PATH", "LANG", "LC_ALL", "HOME", "TERM")}
    env.setdefault("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    env.update(env_extra or {})
    return subprocess.run(["bash", str(settings.install_script), *args], env=env,
                          capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def add_client(settings: Settings, name: str, cert_days: int, password: str, output: Path) -> None:
    # The passphrase goes through the environment, never on a command line that
    # every local user can read in the process list.
    res = _installer(settings, ["client", "add", name, "--cert-days", str(cert_days),
                                "--output", str(output), "--password"],
                     env_extra={"PASSPHRASE": password})
    if res.returncode != 0 or not output.exists():
        raise InstallerError(_tail(res))


def revoke_client(settings: Settings, name: str) -> None:
    """Revoke, regenerate the CRL, remove .ovpn under /home and /root, drop ipp.txt
    line, disconnect (openvpn-install.sh does all of that)."""
    res = _installer(settings, ["client", "revoke", name, "--force"])
    if res.returncode != 0:
        raise InstallerError(_tail(res))


def _tail(res: subprocess.CompletedProcess) -> str:
    text = (res.stderr or "") + (res.stdout or "")
    lines = [l for l in text.splitlines() if l.strip()]
    return "\n".join(lines[-8:]) or f"exit {res.returncode}"


# ---- management interface ----

def _mgmt(settings: Settings, command: str, timeout: float = 5.0) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(settings.mgmt_socket))
        buf = b""
        # greeting line
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        s.sendall(command.encode() + b"\n")
        out = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
            text = out.decode(errors="replace")
            if text.rstrip().endswith("END") or text.startswith(("SUCCESS:", "ERROR:")):
                break
        s.sendall(b"quit\n")
    return out.decode(errors="replace")


@dataclass(frozen=True)
class Session:
    name: str
    real_address: str
    virtual_address: str
    connected_since: datetime
    bytes_in: int
    bytes_out: int
    cid: str = ""


def sessions(settings: Settings) -> list[Session] | None:
    """Connected clients, or None when the management socket does not answer."""
    try:
        text = _mgmt(settings, "status 3")
    except OSError:
        return None
    return parse_status3(text)


def parse_status3(text: str) -> list[Session]:
    out = []
    for line in text.splitlines():
        f = line.split("\t")
        # CLIENT_LIST CN Real Virtual Virtual6 BytesRecv BytesSent Since Since_t Username CID ...
        if f[0] == "CLIENT_LIST" and len(f) >= 9:
            try:
                since = datetime.fromtimestamp(int(f[8]), timezone.utc)
            except ValueError:
                since = datetime.now(timezone.utc)
            out.append(Session(f[1], f[2], f[3], since, int(f[5] or 0), int(f[6] or 0),
                               f[10] if len(f) > 10 else ""))
    return out


def kill(settings: Settings, name: str, message: str = "RESTART") -> bool:
    """End every session of a certificate name; True if one was found.

    The client is told (RESTART: reconnect at once, e.g. to get new routes; HALT: stop).
    A plain "kill <cn>" only drops the server side: over UDP the client notices after
    ping-restart (two minutes) and keeps its old routes until then.
    """
    assert message in ("RESTART", "HALT")
    found = False
    for sess in sessions(settings) or []:
        if sess.name != name:
            continue
        found = True
        try:
            reply = _mgmt(settings, f"client-kill {sess.cid} {message}") if sess.cid else ""
        except OSError:
            reply = ""
        if not reply.startswith("SUCCESS"):
            try:
                _mgmt(settings, f"kill {name}")
            except OSError:
                pass
    return found
