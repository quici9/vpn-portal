"""Command line for operators and the timer:  python -m vpnportal <command> ...

    tick                         expire, remind, drop used downloads, check firewall hooks
    sync                         rewrite ccd files, resolver config and firewall from the register
    reconcile [--fix]            compare the register with the server (report by default)
    list                         active profiles
    issue NAME TEMPLATE DURATION issue a profile (prints the .ovpn path and password once)
    revoke NAME                  revoke a profile (or an unregistered certificate)
    renew NAME DURATION          extend a renewable profile
    set-template NAME TEMPLATE   move a profile to another template
    register NAME TEMPLATE       put a certificate issued before the register under a template
    lock | unlock                emergency lock of every template not marked lock_exempt
    check-templates [FILE]       validate a templates file
    firewall-show                print the rules that sync would write
"""

from __future__ import annotations

import getpass
import logging
import sys

from . import config, firewall, notify, templates
from .lifecycle import Portal, PortalError, describe_expiry

SAFE_FIXES = {"old-download", "firewall-hook", "ghost-session", "expired-cert", "register-without-cert"}


def _actor() -> str:
    try:
        return f"cli:{getpass.getuser()}"
    except Exception:  # noqa: BLE001
        return "cli"


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]
    s = config.load()
    if cmd == "check-templates":
        path = args[0] if args else s.templates_file
        cat = templates.load(path)
        for t in cat.templates.values():
            rules = "; ".join(r.describe() for r in t.rules)
            durs = ", ".join(templates.format_duration(h) for h in t.durations)
            print(f"{t.id:16} {t.title} | {rules} | {durs}"
                  f"{' | gia hạn được' if t.renewable else ''}{' | miễn khóa' if t.lock_exempt else ''}")
        print(f"default: {cat.default_template}; names: {', '.join(cat.names) or '-'}")
        return 0
    cat = templates.load(s.templates_file)
    p = Portal(s, cat)
    actor = _actor()
    try:
        if cmd == "tick":
            expired = p.expire_due()
            for c in p.due_reminders():
                t = p.template_of(c)
                text = (f"Profile VPN «{c.name}» ({t.title}) {describe_expiry(c)}, "
                        f"hết hạn lúc {c.expires_at:%Y-%m-%d %H:%M} UTC.")
                if t.renewable:
                    text += f"\nGia hạn: /renew {c.name}"
                else:
                    text += "\nCấp profile mới bằng /getvpn khi cần."
                if notify.telegram(s.bot_token, c.tg_user_id, text):
                    p.reg.mark_reminded(c.id)
            # garbage by definition, fixed without review; the rest waits for an operator
            p.reconcile(fix=True, actor="timer", only=SAFE_FIXES)
            if expired:
                print("expired:", ", ".join(expired))
            return 0
        if cmd == "sync":
            for line in p.sync():
                print("changed:", line)
            return 0
        if cmd == "reconcile":
            fix = "--fix" in args
            findings = p.reconcile(fix=fix, actor=actor)
            for f in findings:
                mark = "FIXED " if f.fixed else ""
                print(f"{mark}{f.kind:22} {f.subject}: {f.detail}")
            print(f"{len(findings)} finding(s){', fixed ' + str(sum(f.fixed for f in findings)) if fix else ''}")
            return 0
        if cmd == "list":
            for c in p.reg.active():
                print(f"{c.name:32} {c.template:16} {c.ip!s:15} {c.created_via:6} "
                      f"{c.expires_at:%Y-%m-%d %H:%M}Z ({describe_expiry(c)})")
            print(f"locked: {'yes' if p.is_locked else 'no'}")
            return 0
        if cmd == "issue" and len(args) == 3:
            name, tid, dur = args
            issued = p.issue(name=name, template_id=tid, hours=templates.parse_duration(dur),
                             actor=actor, via="cli", origin=actor)
            # the file stays in the store until downloaded once or the TTL ends
            print(f"file: {issued.path}\npassword: {issued.password}\n"
                  f"expires: {issued.client.expires_at:%Y-%m-%d %H:%M}Z ip: {issued.client.ip}")
            return 0
        if cmd == "revoke" and len(args) == 1:
            p.revoke(args[0], actor=actor, reason="thu hồi bằng dòng lệnh")
            print("revoked", args[0])
            return 0
        if cmd == "renew" and len(args) == 2:
            c = p.renew(args[0], templates.parse_duration(args[1]), actor=actor)
            print(f"{c.name} until {c.expires_at:%Y-%m-%d %H:%M}Z")
            return 0
        if cmd == "set-template" and len(args) == 2:
            p.change_template(args[0], args[1], actor=actor)
            print(f"{args[0]} -> {args[1]}")
            return 0
        if cmd == "register" and len(args) == 2:
            c = p.register_existing(args[0], args[1], actor=actor)
            print(f"{c.name} -> {c.template} ip {c.ip} until {c.expires_at:%Y-%m-%d}")
            return 0
        if cmd in ("lock", "unlock"):
            killed = p.set_lock(cmd == "lock", actor=actor)
            print(f"{cmd}ed; disconnected: {', '.join(killed) or '-'}")
            return 0
        if cmd == "firewall-show":
            sys.stdout.write(firewall.render(s, cat, p.reg.active(), p.is_locked))
            return 0
    except PortalError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
