"""Command line for operators and the timer:  vpnportal <command> ...

    tick                               expire, remind, drop used downloads, check firewall hooks
    sync                               rewrite ccd files, resolver config and firewall from the register
    reconcile [--fix]                  compare the register with the server (report by default)
    list                               active profiles
    show NAME                          one profile: access, dates, history
    issue NAME DURATION ACCESS...      issue a profile (prints the .ovpn path and password once)
    set-access NAME ACCESS...          change what a profile may reach
    renew NAME DURATION                extend a profile (not full access)
    reissue NAME DURATION              new certificate, same profile (old one revoked; prints file and password once)
    revoke NAME                        revoke a profile (or an unregistered certificate)
    register NAME ACCESS...            put a certificate made by hand under an access
    lock | unlock                      emergency lock; exempt NAME on|off keeps one profile working
    check-policy [FILE]                validate a policy file
    firewall-show                      print the rules that sync would write

ACCESS is one or more of:
    "192.168.1.26 tcp/443 app.lan"   one argument per target (config form), or
    192.168.1.26:443@app.lan          the short form, or
    preset:ID                                  a quick fill from the policy, or
    --internet                                 Internet through the VPN, or
    --everything                               full access
DURATION: 8h, 30d, or a number of days.
"""

from __future__ import annotations

import getpass
import logging
import sys

from . import config, firewall, notify, policy as pol
from .lifecycle import Portal, PortalError, describe_expiry
from .policy import AccessError, format_duration, parse_duration

# garbage by definition: the timer fixes these without review
SAFE_FIXES = {"old-download", "firewall-hook", "ghost-session", "expired-cert", "register-without-cert",
              "revoke-pending", "never-downloaded", "reserved-name"}


def _actor() -> str:
    try:
        return f"cli:{getpass.getuser()}"
    except Exception:  # noqa: BLE001
        return "cli"


def parse_access(args: list[str], policy: pol.Policy) -> tuple[pol.Access, str | None]:
    targets, internet, everything, preset = [], False, False, None
    for a in args:
        if a == "--internet":
            internet = True
        elif a == "--everything":
            everything = True
        elif a.startswith("preset:"):
            p = policy.preset(a.split(":", 1)[1])
            if p is None:
                raise AccessError(f"không có quick fill «{a}»")
            preset = p.id
            targets += list(p.access.targets)
            internet |= p.access.internet
            everything |= p.access.everything
        elif " " in a.strip():
            targets.append(pol.parse_target_text(a))
        else:
            targets.append(pol.parse_target_token(a))
    return pol.build_access(targets, internet, everything), preset


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]
    s = config.load()
    if cmd == "check-policy":
        try:
            p = pol.load(args[0] if args else s.policy_file)
        except (AccessError, OSError, ValueError) as e:  # tomllib errors are ValueError
            print(f"invalid: {e}", file=sys.stderr)
            return 1
        print("networks:", ", ".join(str(n) for n in p.networks),
              "| internet:", p.allow_internet, "| everything:", p.allow_everything)
        print("longest:", {k: format_duration(v * 24) for k, v in p.max_days.items()})
        print("default:", "; ".join(p.default.summary()))
        print("names:", ", ".join(f"{k}={v}" for k, v in p.names.items()) or "-")
        print("upstream DNS:", ", ".join(str(a) for a in p.upstream_dns) or "- (only .lan names answered)")
        for w in p.warnings:
            print("warning:", w)
        for pr in p.presets:
            print(f"preset {pr.id:12} {pr.title} | {'; '.join(pr.access.summary())} | {format_duration(pr.hours)}")
        return 0
    try:
        # a broken edit falls back to the last good copy: expiry and the lock keep working
        policy = pol.load_live(s.policy_file, s.state_dir)
    except (AccessError, OSError, ValueError) as e:
        print(f"error: policy: {e}", file=sys.stderr)
        return 1
    p = Portal(s, policy)
    actor = _actor()
    try:
        if cmd == "tick":
            p.touch_seen()
            expired = p.expire_due()
            for c in p.due_reminders():
                text = (f"Profile VPN «{c.name}» {describe_expiry(c)}, "
                        f"hết hạn lúc {c.expires_at:%Y-%m-%d %H:%M} UTC.")
                if p.access_of(c).breadth() != "full":
                    text += f"\nGia hạn: /renew {c.name}"
                else:
                    text += "\nTạo profile mới bằng /getvpn khi cần."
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
                print(f"{'FIXED ' if f.fixed else ''}{f.kind:22} {f.subject}: {f.detail}")
            print(f"{len(findings)} finding(s){', fixed ' + str(sum(f.fixed for f in findings)) if fix else ''}")
            return 0
        if cmd == "list":
            for c in p.reg.active():
                a = p.shown_access(c)
                print(f"{c.name:28} {a.breadth():6} {c.ip!s:12} {c.expires_at:%Y-%m-%d %H:%M}Z "
                      f"({describe_expiry(c)}){' [miễn khóa]' if c.lock_exempt else ''}  {'; '.join(a.summary())}")
            print(f"locked: {'yes' if p.is_locked else 'no'}")
            return 0
        if cmd == "show" and len(args) == 1:
            c = p.reg.by_name(args[0])
            if c is None:
                raise PortalError(f"Không có profile «{args[0]}».")
            a = p.shown_access(c)
            print(f"{c.name}  ip {c.ip}  {pol.BREADTH_LABEL[a.breadth()]}  "
                  f"until {c.expires_at:%Y-%m-%d %H:%M}Z ({describe_expiry(c)})  via {c.created_via} {c.created_from or ''}")
            if c.note:
                print("  note:", c.note)
            print("  last seen:", f"{c.last_seen:%Y-%m-%d %H:%M}Z" if c.last_seen else "not recorded")
            for line in a.summary():
                print("  -", line)
            for r in p.reg.audit_for(c.name, 20):
                print(f"  {r['ts']} {r['actor']:18} {r['action']:16} {r['detail'] or ''}")
            return 0
        if cmd == "issue" and len(args) >= 3:
            access, preset = parse_access(args[2:], p.policy)
            issued = p.issue(name=args[0], access=access, hours=parse_duration(args[1]), actor=actor,
                             via="cli", origin=actor, preset=preset)
            # the file stays in the store until downloaded once or the TTL ends
            print(f"file: {issued.path}\npassword: {issued.password}\n"
                  f"owner's link: /m/{issued.manage_token}  (after the portal's address)\n"
                  f"expires: {issued.client.expires_at:%Y-%m-%d %H:%M}Z ip: {issued.client.ip}")
            return 0
        if cmd == "reissue" and len(args) == 2:
            issued = p.reissue(args[0], parse_duration(args[1]), actor=actor)
            print(f"file: {issued.path}\npassword: {issued.password}\n"
                  f"expires: {issued.client.expires_at:%Y-%m-%d %H:%M}Z certificate: {issued.client.cert_expires:%Y-%m-%d}")
            return 0
        if cmd == "set-access" and len(args) >= 2:
            access, _ = parse_access(args[1:], p.policy)
            c = p.update_access(args[0], access, actor=actor)
            print(f"{c.name}: {'; '.join(access.summary())} until {c.expires_at:%Y-%m-%d %H:%M}Z")
            return 0
        if cmd == "register" and len(args) >= 2:
            access, _ = parse_access(args[1:], p.policy)
            c = p.register_existing(args[0], access, actor=actor)
            print(f"{c.name} -> ip {c.ip} until {c.expires_at:%Y-%m-%d}: {'; '.join(access.summary())}")
            return 0
        if cmd == "revoke" and len(args) == 1:
            p.revoke(args[0], actor=actor, reason="thu hồi bằng dòng lệnh")
            print("revoked", args[0])
            return 0
        if cmd == "renew" and len(args) == 2:
            c = p.renew(args[0], parse_duration(args[1]), actor=actor)
            print(f"{c.name} until {c.expires_at:%Y-%m-%d %H:%M}Z")
            return 0
        if cmd in ("lock", "unlock") and not args:
            killed = p.set_lock(cmd == "lock", actor=actor)
            print(f"{cmd}ed; disconnected: {', '.join(killed) or '-'}")
            return 0
        if cmd == "exempt" and len(args) == 2 and args[1] in ("on", "off"):
            p.set_lock_exempt(args[0], args[1] == "on", actor=actor)
            print(f"{args[0]}: lock exempt {args[1]}")
            return 0
        if cmd == "firewall-show":
            sys.stdout.write(firewall.render(s, policy, p.reg.active(), p.is_locked))
            return 0
    except (PortalError, AccessError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
