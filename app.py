#!/usr/bin/env python3
"""VPN portal, web side: anyone who reaches the page builds and issues a profile;
the admin pages manage profiles. Runs behind nginx on 127.0.0.1:5000."""

from __future__ import annotations

import csv
import hmac
import io
import re
import logging
import os
import secrets
import time
from collections import Counter
from datetime import timedelta
from io import BytesIO

from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request,
                   send_file, session, url_for)
from flask_wtf.csrf import CSRFError, CSRFProtect

from vpnportal import config, openvpn, policy as pol
from vpnportal.lifecycle import (NOTE_LIMIT, Portal, PortalError, access_from_form, describe_expiry,
                                 name_problem, recent_drops)
from vpnportal.policy import BREADTH_LABEL, AccessError, format_duration
from vpnportal.registry import now

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("vpnportal.web")
_TOKEN_PATH = re.compile(r"/(m|d)/[A-Za-z0-9_-]+")


class _RedactTokens(logging.Filter):
    """Request lines in the service log must not carry working owner's links or download
    tokens: anyone who can read the journal could otherwise use them."""
    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            record.args = tuple(_TOKEN_PATH.sub(r"/\1/…", a) if isinstance(a, str) else a
                                for a in (record.args if isinstance(record.args, tuple) else (record.args,)))
        if isinstance(record.msg, str):
            record.msg = _TOKEN_PATH.sub(r"/\1/…", record.msg)
        return True


logging.getLogger("werkzeug").addFilter(_RedactTokens())

SETTINGS = config.load()
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get("USE_HTTPS", "true").lower() == "true",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    WTF_CSRF_TIME_LIMIT=3600,
    MAX_CONTENT_LENGTH=32 * 1024,
    SEND_FILE_MAX_AGE_DEFAULT=3600,
)
CSRFProtect(app)

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
RATE_MAX = int(os.environ.get("RATE_LIMIT_MAX", "10"))
RATE_WINDOW = int(os.environ.get("RATE_LIMIT_WINDOW", "600"))
_rate: dict[str, list[float]] = {}
_failed: dict[str, list[float]] = {}
_manage_miss: dict[str, list[float]] = {}


def portal() -> Portal:
    # The policy is read per request so an edit applies without a restart; a broken edit
    # falls back to the last good copy instead of taking the page down.
    return Portal(SETTINGS, pol.load_live(SETTINGS.policy_file, SETTINGS.state_dir))


def client_ip() -> str:
    """The address nginx saw. X-Real-IP is set by nginx itself (it overwrites any value
    the client sent); X-Forwarded-For is not used because the client controls its start."""
    if request.remote_addr in ("127.0.0.1", "::1"):
        return request.headers.get("X-Real-IP", request.remote_addr)
    return request.remote_addr or "?"


def _hit(store: dict[str, list[float]], key: str, window: int) -> int:
    t = time.time()
    hits = [x for x in store.get(key, []) if t - x < window]
    hits.append(t)
    store[key] = hits
    return len(hits)


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(CSRFError)
def csrf_error(e):
    flash("Phiên làm việc hết hạn. Vui lòng thử lại.", "error")
    return redirect(request.referrer if request.referrer and request.referrer.startswith(request.host_url)
                    else url_for("index"))


@app.context_processor
def _assets():
    """static(): a URL that changes when the file does, so browsers never keep an old copy."""
    def static(filename: str) -> str:
        try:
            v = int(os.stat(os.path.join(app.static_folder, filename)).st_mtime)
        except OSError:
            v = 0
        return url_for("static", filename=filename, v=v)
    return {"static": static}


@app.template_filter("dur")
def _dur(hours: int) -> str:
    return format_duration(hours)


@app.template_filter("when")
def _when(dt) -> str:
    return dt.strftime("%d/%m/%Y %H:%M") + " UTC" if dt else "–"


IDLE_DAYS = 14


def describe_seen(c, online: bool = False) -> str:
    if online:
        return "Đang kết nối"
    if c.last_seen is None:
        return "Chưa ghi nhận"
    d = now() - c.last_seen
    if d < timedelta(hours=1):
        return "Vừa xong"
    if d < timedelta(days=1):
        return f"{int(d.total_seconds() // 3600)} giờ trước"
    return f"{d.days} ngày trước"


def is_idle(c, online: bool = False) -> bool:
    """No session seen for IDLE_DAYS (or never, on a profile at least that old)."""
    if online:
        return False
    since = c.last_seen or c.created_at
    return now() - since > timedelta(days=IDLE_DAYS)


# ------------------------------------------------------------------ form state
def _state(policy: pol.Policy, *, name="", rows=None, internet=False, everything=False, hours=None,
           preset=None, errors=None, name_error=None, duration_error=None) -> dict:
    """Everything the builder needs to render, before or after a submit."""
    rows = rows if rows else [{"address": "", "proto": "tcp", "ports": "", "name": ""}]
    targets = []
    for i, r in enumerate(rows):
        if errors and i in errors:
            continue  # refused rows are not shown as reachable
        try:
            targets.append(pol.make_target(r["address"], r["proto"], r["ports"], r["name"]))
        except AccessError:
            pass
    access = pol.build_access(targets, internet, everything)
    breadth = access.breadth() if (access.targets or access.full_tunnel) else "none"
    max_h = policy.max_hours(access) if breadth != "none" else policy.max_days["narrow"] * 24
    hours = hours if hours is not None else 30 * 24
    use_days = hours % 24 == 0
    reach = policy.with_names(access).summary() if breadth != "none" else []
    if reach and not access.everything:
        reach = reach + ["Mọi nơi khác: bị chặn"]
    return {
        "name": name, "rows": rows, "internet": internet, "everything": everything,
        "preset": preset, "errors": errors or {}, "name_error": name_error,
        "duration_error": duration_error,
        "amount": hours // 24 if use_days else hours, "unit": "d" if use_days else "h",
        "breadth": breadth, "breadth_label": access.label() if breadth != "none" else "Chưa chọn",
        "reach": reach, "max_label": format_duration(max_h),
        "limit_note": f"Phạm vi {BREADTH_LABEL.get(breadth, 'hẹp').lower()} dùng được tối đa {format_duration(max_h)}.",
        "expiry_label": _when(now() + timedelta(hours=hours)) if hours > 0 else "–",
        "note": "",
    }


def _state_from_preset(policy: pol.Policy, preset_id: str | None) -> dict:
    p = policy.preset(preset_id) if preset_id else None
    if p is None:
        return _state(policy)
    rows = [t.to_dict() for t in p.access.targets]
    return _state(policy, rows=rows, internet=p.access.internet, everything=p.access.everything,
                  hours=p.hours, preset=p.id)


MAX_FORM_HOURS = 100 * 365 * 24  # anything above is refused by the limits; keeps date math in range


def _hours_from_form(form) -> int:
    try:
        n = int(form.get("amount", "0"))
    except ValueError:
        return 0
    hours = n if form.get("unit") == "h" else n * 24
    return max(0, min(hours, MAX_FORM_HOURS))


# ------------------------------------------------------------------ public
@app.get("/")
def index():
    p = portal()
    state = _state_from_preset(p.policy, request.args.get("preset"))
    return render_template("index.html", state=state, policy=p.policy, policy_client=p.policy.to_client(),
                           locked=p.is_locked)


@app.post("/create")
def create():
    ip = client_ip()
    if _hit(_rate, ip, RATE_WINDOW) > RATE_MAX:
        log.warning("rate limit: %s", ip)
        abort(429)
    p = portal()
    name = request.form.get("client_name", "").strip()
    access, errors, rows = access_from_form(request.form, p.policy)
    hours = _hours_from_form(request.form)
    preset = request.form.get("preset") or None
    preset = preset if p.policy.preset(preset or "") else None
    name_error = name_problem(name)
    note = pol.clean_text(request.form.get("note"), NOTE_LIMIT)
    duration_error = p.policy.check_hours(access, hours) if not errors else None

    def again(msg: str | None = None):
        if msg:
            flash(msg, "error")
        state = _state(p.policy, name=name, rows=rows, internet=access.internet or request.form.get("internet") == "1",
                       everything=access.everything, hours=hours, preset=preset, errors=errors,
                       name_error=name_error, duration_error=duration_error)
        state["note"] = note
        return render_template("index.html", state=state, policy=p.policy, policy_client=p.policy.to_client(),
                               locked=p.is_locked), 422

    if errors or name_error or duration_error:
        return again()
    try:
        issued = p.issue(name=name, access=access, hours=hours, actor=f"web:{ip}", via="web",
                         origin=ip, preset=preset, note=note)
    except PortalError as e:
        return again(str(e))
    log.info("issued %s (%s) for %s", name, access.breadth(), ip)
    # Rendered directly, not via a redirect: the password is never stored anywhere.
    return _render_issued(p, issued)


def _render_issued(p: Portal, issued, reissued: bool = False, back: str | None = None):
    """The one-time page (password, file, owner's link). Rendered directly, never stored."""
    access = p.shown_access(issued.client)
    names = sorted(n for n, a in p.policy.names.items()
                   if any(t.net.network_address == a or a in t.net for t in access.targets) or access.everything)
    names = sorted(set(names) | set(access.names()))
    return render_template("issued.html", issued=issued, ttl=p.policy.ovpn_ttl_hours, policy=p.policy,
                           access=access, names=names, reissued=reissued, back=back)


@app.get("/d/<token>")
def download(token: str):
    p = portal()
    got = p.take_download(token)
    if got is None:
        return render_template("gone.html"), 410
    path, client = got
    data = path.read_bytes()
    p.finish_download(token)  # the only copy on the server is gone once sent
    p.reg.audit(f"web:{client_ip()}", "download", client.name)
    return send_file(BytesIO(data), as_attachment=True, download_name=f"{client.name}.ovpn",
                     mimetype="application/x-openvpn-profile")


@app.get("/ca/<int:index>/<filename>")
def root_cert(index: int, filename: str):
    """A root certificate from the policy (public information)."""
    certs = portal().policy.root_certs
    if index >= len(certs) or certs[index].slug != filename:
        abort(404)
    return Response(certs[index].pem, mimetype="application/x-x509-ca-cert",
                    headers={"Content-Disposition": f"attachment; filename={certs[index].slug}"})


@app.get("/status")
def status():
    up = openvpn.sessions(SETTINGS) is not None
    return jsonify({"status": "running" if up else "unknown"})


# ------------------------------------------------------------------ admin
def admin_required():
    if not session.get("admin") or time.time() - session.get("admin_at", 0) > 3600:
        session.clear()
        abort(redirect(url_for("admin_login")))


@app.get("/admin")
def admin_login():
    if session.get("admin"):
        return redirect(url_for("admin_dashboard"))
    return render_template("admin_login.html", configured=bool(ADMIN_PASSWORD))


@app.post("/admin")
def admin_login_post():
    ip = client_ip()
    if not ADMIN_PASSWORD:
        abort(403)
    if len([x for x in _failed.get(ip, []) if time.time() - x < 300]) >= 5:
        flash("Sai quá nhiều lần. Thử lại sau 5 phút.", "error")
        return redirect(url_for("admin_login"))
    if not hmac.compare_digest(request.form.get("password", "").encode(), ADMIN_PASSWORD.encode()):
        _hit(_failed, ip, 300)
        portal().reg.audit(f"web:{ip}", "admin-login-failed")
        flash("Mật khẩu không đúng.", "error")
        return redirect(url_for("admin_login"))
    _failed.pop(ip, None)
    session.clear()
    session.update(admin=True, admin_at=time.time())
    session.permanent = True
    portal().reg.audit(f"web:{ip}", "admin-login")
    return redirect(url_for("admin_dashboard"))


@app.post("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


def _drops(p: Portal):
    """Kernel log lines of the last day, with the profile each came from."""
    out = []
    for d in recent_drops():
        cid = int(d["tag"][1:]) if d["tag"].startswith("c") and d["tag"][1:].isdigit() else None
        out.append((cid, d))
    names = {c.id: c.name for c in p.reg.by_ids([cid for cid, _ in out if cid]).values()}
    return out, names


@app.get("/admin/dashboard")
def admin_dashboard():
    admin_required()
    p = portal()
    sess = openvpn.sessions(SETTINGS)
    if sess is not None:
        p.reg.touch_seen([x.name for x in sess])
    clients = p.reg.active()
    online = {s.name: s for s in (sess or [])}
    drops, names = _drops(p)
    soon = now() + timedelta(days=3)
    return render_template(
        "admin.html", clients=clients, online=online, sessions_known=sess is not None,
        locked=p.is_locked, default_access=p.policy.default,
        by_breadth={"narrow": 0, "wide": 0, "full": 0} | Counter(p.access_of(c).breadth() for c in clients),
        expiring=sum(1 for c in clients if c.expires_at <= soon),
        drops_total=len(drops),
        drops_by_client=Counter(cid for cid, _ in drops if cid),
        drops=Counter((names.get(cid, "ngoài sổ" if cid is None else f"#{cid}"), d["dst"], d["proto"], d["dport"] or "")
                      for cid, d in drops).most_common(8),
        findings=p.reconcile(fix=False, actor=f"web:{client_ip()}"),
        ended=p.reg.recent_ended(20), audit=p.reg.audit_log(60), describe_expiry=describe_expiry,
        describe_seen=describe_seen, is_idle=is_idle, idle_days=IDLE_DAYS, shown=p.shown_access,
        idle=sum(1 for c in clients if is_idle(c, c.name in online)))


@app.get("/admin/p/<name>")
def admin_profile(name):
    admin_required()
    p = portal()
    c = p.reg.by_name(name)
    if c is None:
        flash(f"Không có profile «{name}» đang hiệu lực.", "error")
        return redirect(url_for("admin_dashboard"))
    a = p.shown_access(c)
    state = _state(p.policy, name=c.name, rows=[t.to_dict() for t in a.targets], internet=a.internet,
                   everything=a.everything, preset=None)
    return _render_profile(p, c, state)


def _render_profile(p: Portal, c, state, status: int = 200, new_link: str | None = None):
    sess = {s.name: s for s in (openvpn.sessions(SETTINGS) or [])}
    drops, _ = _drops(p)
    mine = Counter((d["dst"], d["proto"], d["dport"] or "") for cid, d in drops if cid == c.id).most_common(10)
    return render_template(
        "admin_profile.html", client=c, state=state, policy=p.policy, policy_client=p.policy.to_client(),
        session_=sess.get(c.name), drops=mine, history=p.reg.audit_for(c.name, 40), locked=p.is_locked,
        default_access=p.policy.default, describe_expiry=describe_expiry, new_link=new_link,
        seen=describe_seen(c, c.name in sess), note_limit=NOTE_LIMIT, shown=p.shown_access(c),
        reissue_days=_reissue_default_days(p, p.access_of(c)),
        max_label=format_duration(p.policy.max_hours(p.access_of(c)))), status


def _admin_action(fn, ok: str, back: str | None = None):
    admin_required()
    try:
        fn(portal(), f"web-admin:{client_ip()}")
        flash(ok, "success")
    except (PortalError, AccessError, ValueError) as e:
        flash(str(e), "error")
    except Exception as e:  # noqa: BLE001 - shown to the operator, details in the log
        log.exception("admin action")
        flash(f"Lỗi: {type(e).__name__}. Xem nhật ký dịch vụ.", "error")
    return redirect(back or url_for("admin_dashboard"))


@app.post("/admin/p/<name>/access")
def admin_access(name):
    admin_required()
    p = portal()
    c = p.reg.by_name(name)
    if c is None:
        return redirect(url_for("admin_dashboard"))
    access, errors, rows = access_from_form(request.form, p.policy)
    if not errors:
        try:
            p.update_access(name, access, actor=f"web-admin:{client_ip()}")
            flash("Đã lưu quyền. Máy đang kết nối được nối lại với quyền mới.", "success")
            return redirect(url_for("admin_profile", name=name))
        except PortalError as e:
            flash(str(e), "error")
    state = _state(p.policy, name=c.name, rows=rows, internet=request.form.get("internet") == "1",
                   everything=access.everything, errors=errors)
    return _render_profile(p, c, state, 422)


@app.post("/admin/p/<name>/renew")
def admin_renew(name):
    hours = _hours_from_form(request.form)
    return _admin_action(lambda p, a: p.renew(name, hours, actor=a), f"Đã gia hạn {name}.",
                         url_for("admin_profile", name=name))


@app.post("/admin/p/<name>/exempt")
def admin_exempt(name):
    on = request.form.get("on") == "1"
    return _admin_action(lambda p, a: p.set_lock_exempt(name, on, actor=a),
                         f"{name}: {'miễn khóa' if on else 'bỏ miễn khóa'}.", url_for("admin_profile", name=name))


@app.post("/admin/p/<name>/revoke")
def admin_revoke(name):
    return _admin_action(lambda p, a: p.revoke(name, actor=a, reason="quản trị thu hồi"),
                         f"Đã thu hồi {name}.")


@app.post("/admin/register/<name>")
def admin_register(name):
    # under the default access first; the operator then widens it on the profile page
    def run(p, a):
        p.register_existing(name, p.policy.default, actor=a)
    return _admin_action(run, f"Đã đưa {name} vào sổ với quyền mặc định. Chỉnh quyền bên dưới.",
                         url_for("admin_profile", name=name))


@app.post("/admin/reconcile")
def admin_reconcile():
    def run(p, a):
        fixed = [f for f in p.reconcile(fix=True, actor=a) if f.fixed]
        flash(f"Đã dọn {len(fixed)} mục.", "success")
    return _admin_action(run, "Đối soát xong.")


@app.post("/admin/lock")
def admin_lock():
    on = request.form.get("on") == "1"
    return _admin_action(lambda p, a: p.set_lock(on, actor=a),
                         "Đã khóa khẩn cấp." if on else "Đã mở khóa.")


# ------------------------------------------------------------------ owner's link
def _owner(token: str):
    """The profile behind an owner's link, or a 404 (and a count of misses per address)."""
    ip = client_ip()
    if len([x for x in _manage_miss.get(ip, []) if time.time() - x < 600]) >= 30:
        abort(429)
    p = portal()
    c = p.by_manage_token(token)
    if c is None:
        _hit(_manage_miss, ip, 600)
        abort(Response(render_template("gone.html", manage=True), 404))
    return p, c


@app.get("/m/<token>")
def manage(token: str):
    p, c = _owner(token)
    sess = {s.name: s for s in (openvpn.sessions(SETTINGS) or [])}
    a = p.shown_access(c)
    return render_template("manage.html", client=c, access=a, token=token, locked=p.is_locked, policy=p.policy,
                           online=c.name in sess, seen=describe_seen(c, c.name in sess),
                           describe_expiry=describe_expiry, note_limit=NOTE_LIMIT,
                           max_label=format_duration(p.policy.max_hours(a)), renewable=a.breadth() != "full",
                           reissue_days=_reissue_default_days(p, a))


def _owner_action(token: str, fn, ok: str, back: bool = True):
    p, c = _owner(token)
    try:
        fn(p, c, f"owner:{client_ip()}")
        flash(ok, "success")
    except (PortalError, AccessError, ValueError) as e:
        flash(str(e), "error")
    except Exception as e:  # noqa: BLE001
        log.exception("owner action")
        flash(f"Lỗi: {type(e).__name__}. Báo quản trị.", "error")
    return redirect(url_for("manage", token=token) if back else url_for("index"))


@app.post("/m/<token>/renew")
def manage_renew(token: str):
    hours = _hours_from_form(request.form)

    def run(p, c, actor):
        if p.is_locked:
            raise PortalError("Hệ thống đang khóa khẩn cấp: tạm ngừng gia hạn.")
        p.renew(c.name, hours, actor=actor)
    return _owner_action(token, run, "Đã gia hạn.")


@app.post("/m/<token>/note")
def manage_note(token: str):
    return _owner_action(token, lambda p, c, a: p.set_note(c.name, request.form.get("note"), actor=a),
                         "Đã lưu ghi chú.")


@app.post("/m/<token>/revoke")
def manage_revoke(token: str):
    p, c = _owner(token)
    try:
        p.revoke(c.name, actor=f"owner:{client_ip()}", reason="chủ profile thu hồi")
        flash(f"Đã thu hồi «{c.name}». Link quản lý này không còn dùng được.", "success")
    except PortalError as e:
        flash(str(e), "error")
        return redirect(url_for("manage", token=token))
    return redirect(url_for("index"))


def _reissue_default_days(p: Portal, access) -> int:
    """What the reissue form proposes: the longest the breadth allows, 30 days for full."""
    return min(p.policy.max_days[access.breadth()], 365)


@app.post("/m/<token>/reissue")
def manage_reissue(token: str):
    ip = client_ip()
    if _hit(_rate, ip, RATE_WINDOW) > RATE_MAX:
        abort(429)
    p, c = _owner(token)
    try:
        issued = p.reissue(c.name, _hours_from_form(request.form), actor=f"owner:{ip}")
    except PortalError as e:
        flash(str(e), "error")
        return redirect(url_for("manage", token=token))
    return _render_issued(p, issued, reissued=True, back=url_for("manage", token=token))


@app.post("/admin/p/<name>/reissue")
def admin_reissue(name):
    admin_required()
    p = portal()
    try:
        issued = p.reissue(name, _hours_from_form(request.form), actor=f"web-admin:{client_ip()}")
    except PortalError as e:
        flash(str(e), "error")
        return redirect(url_for("admin_profile", name=name) if p.reg.by_name(name) else url_for("admin_dashboard"))
    return _render_issued(p, issued, reissued=True, back=url_for("admin_profile", name=name))


# ------------------------------------------------------------------ admin: more
@app.post("/admin/p/<name>/note")
def admin_note(name):
    return _admin_action(lambda p, a: p.set_note(name, request.form.get("note"), actor=a),
                         "Đã lưu ghi chú.", url_for("admin_profile", name=name))


@app.post("/admin/p/<name>/link")
def admin_link(name):
    """A new owner's link, shown once on the page (never put in a cookie)."""
    admin_required()
    p = portal()
    try:
        token = p.new_manage_link(name, actor=f"web-admin:{client_ip()}")
    except PortalError as e:
        flash(str(e), "error")
        return redirect(url_for("admin_dashboard"))
    c = p.reg.by_name(name)
    a = p.shown_access(c)
    state = _state(p.policy, name=c.name, rows=[t.to_dict() for t in a.targets], internet=a.internet,
                   everything=a.everything, preset=None)
    resp, status = _render_profile(p, c, state, new_link=url_for("manage", token=token))
    return resp, status


BULK_MAX = 200


@app.post("/admin/bulk")
def admin_bulk():
    admin_required()
    p = portal()
    actor = f"web-admin:{client_ip()}"
    names = list(dict.fromkeys(request.form.getlist("names")))[:BULK_MAX]
    action = request.form.get("action")
    if not names:
        flash("Chưa chọn profile nào.", "error")
        return redirect(url_for("admin_dashboard"))
    if action not in ("renew", "revoke"):
        abort(400)
    hours = _hours_from_form(request.form)
    done, failed = [], []
    for n in names:
        try:
            if p.reg.by_name(n) is None:
                # bulk acts on the register only; a certificate outside it is revoked one by one
                raise PortalError("không có trong sổ")
            if action == "renew":
                p.renew(n, hours, actor=actor)
            else:
                p.revoke(n, actor=actor, reason="quản trị thu hồi (hàng loạt)")
            done.append(n)
        except (PortalError, AccessError, ValueError) as e:
            failed.append(f"{n}: {e}")
        except Exception as e:  # noqa: BLE001
            log.exception("bulk %s %s", action, n)
            failed.append(f"{n}: lỗi {type(e).__name__}")
    verb = "gia hạn" if action == "renew" else "thu hồi"
    if done:
        flash(f"Đã {verb} {len(done)} profile: {', '.join(done)}.", "success")
    for f in failed[:10]:
        flash(f"Không {verb} được {f}", "error")
    if len(failed) > 10:
        flash(f"… và {len(failed) - 10} lỗi khác.", "error")
    return redirect(url_for("admin_dashboard"))


def _csv_cell(v) -> str:
    """Spreadsheets run cells that start like a formula: neutralise them (notes are user text)."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


@app.get("/admin/export.csv")
def admin_export():
    admin_required()
    p = portal()
    online = {s.name for s in (openvpn.sessions(SETTINGS) or [])}
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["profile", "quyen", "vao_duoc", "ip_vpn", "tao_luc", "tao_qua", "het_han",
                "lan_ket_noi_cuoi", "mien_khoa", "ghi_chu"])
    for c in p.reg.active():
        a = p.shown_access(c)
        seen = "dang ket noi" if c.name in online else (f"{c.last_seen:%Y-%m-%d %H:%M}Z" if c.last_seen else "")
        w.writerow([_csv_cell(x) for x in (
            c.name, a.label(), "; ".join(a.summary()), c.ip, f"{c.created_at:%Y-%m-%d %H:%M}Z", c.created_via,
            f"{c.expires_at:%Y-%m-%d %H:%M}Z", seen, "co" if c.lock_exempt else "", c.note or "")])
    p.reg.audit(f"web-admin:{client_ip()}", "export", None, f"{len(p.reg.active())} profile")
    data = "\ufeff" + out.getvalue()  # BOM: Excel reads it as UTF-8
    return Response(data, mimetype="text/csv; charset=utf-8", headers={
        "Content-Disposition": f"attachment; filename=vpn-profiles-{now():%Y%m%d}.csv"})


# ------------------------------------------------------------------ admin: quick fills
def _preset_state(p: Portal, pid: str | None):
    pr = p.policy.preset(pid) if pid else None
    if pr is None:
        return _state(p.policy), {"id": "", "title": "", "description": "", "replaces": ""}
    state = _state(p.policy, rows=[t.to_dict() for t in pr.access.targets], internet=pr.access.internet,
                   everything=pr.access.everything, hours=pr.hours)
    return state, {"id": pr.id, "title": pr.title, "description": pr.description, "replaces": pr.id}


def _render_presets(p: Portal, state, meta, status=200):
    return render_template("admin_presets.html", policy=p.policy, policy_client=p.policy.to_client(),
                           state=state, meta=meta, locked=p.is_locked,
                           counts=Counter(c.preset for c in p.reg.active() if c.preset)), status


@app.get("/admin/presets")
def admin_presets():
    admin_required()
    p = portal()
    state, meta = _preset_state(p, request.args.get("edit"))
    return _render_presets(p, state, meta)


@app.post("/admin/presets")
def admin_preset_save():
    admin_required()
    p = portal()
    access, errors, rows = access_from_form(request.form, p.policy)
    hours = _hours_from_form(request.form)
    meta = {k: request.form.get(k, "") for k in ("id", "title", "description", "replaces")}
    if not errors:
        try:
            p.save_preset(meta["id"], meta["title"], meta["description"], access, hours,
                          actor=f"web-admin:{client_ip()}", replaces=meta["replaces"] or None)
            flash(f"Đã lưu mẫu «{pol.clean_text(meta['title'], 60)}».", "success")
            return redirect(url_for("admin_presets"))
        except PortalError as e:
            flash(str(e), "error")
    state = _state(p.policy, rows=rows, internet=request.form.get("internet") == "1",
                   everything=access.everything, hours=hours, errors=errors,
                   duration_error=p.policy.check_hours(access, hours) if not errors else None)
    return _render_presets(p, state, meta, 422)


@app.post("/admin/presets/<pid>/delete")
def admin_preset_delete(pid):
    return _admin_action(lambda p, a: p.delete_preset(pid, actor=a), "Đã xoá mẫu.", url_for("admin_presets"))


@app.post("/admin/presets/<pid>/move")
def admin_preset_move(pid):
    delta = -1 if request.form.get("dir") == "up" else 1
    admin_required()
    portal().move_preset(pid, delta, actor=f"web-admin:{client_ip()}")
    return redirect(url_for("admin_presets"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, threaded=True)
