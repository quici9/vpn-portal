#!/usr/bin/env python3
"""VPN portal, web side: anyone who reaches the page issues a profile from a template;
the admin page manages profiles. Runs behind nginx on 127.0.0.1:5000."""

from __future__ import annotations

import hmac
import logging
import os
import secrets
import time
from collections import Counter
from datetime import timedelta
from io import BytesIO

from flask import (Flask, abort, flash, jsonify, redirect, render_template, request,
                   send_file, session, url_for)
from flask_wtf.csrf import CSRFError, CSRFProtect

from vpnportal import config, openvpn, templates
from vpnportal.lifecycle import Portal, PortalError, describe_expiry, recent_drops
from vpnportal.templates import format_duration

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("vpnportal.web")

SETTINGS = config.load()
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get("USE_HTTPS", "true").lower() == "true",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    WTF_CSRF_TIME_LIMIT=3600,
    MAX_CONTENT_LENGTH=16 * 1024,
)
CSRFProtect(app)

ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
RATE_MAX = int(os.environ.get("RATE_LIMIT_MAX", "10"))
RATE_WINDOW = int(os.environ.get("RATE_LIMIT_WINDOW", "600"))
_rate: dict[str, list[float]] = {}
_failed: dict[str, list[float]] = {}


def portal() -> Portal:
    # The templates file is read per request so an edit applies without a restart.
    return Portal(SETTINGS, templates.load(SETTINGS.templates_file))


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
        "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(CSRFError)
def csrf_error(e):
    flash("Phiên làm việc hết hạn. Vui lòng thử lại.", "error")
    return redirect(url_for("index"))


@app.template_filter("dur")
def _dur(hours: int) -> str:
    return format_duration(hours)


@app.template_filter("when")
def _when(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M") + " UTC" if dt else "-"


# ------------------------------------------------------------------ public
@app.get("/")
def index():
    p = portal()
    return render_template("index.html", catalog=p.catalog, locked=p.is_locked)


@app.post("/create")
def create():
    ip = client_ip()
    if _hit(_rate, ip, RATE_WINDOW) > RATE_MAX:
        log.warning("rate limit: %s", ip)
        abort(429)
    name = request.form.get("client_name", "").strip()
    choice = request.form.get("choice", "")
    tid, _, hours = choice.partition(":")
    p = portal()
    try:
        issued = p.issue(name=name, template_id=tid, hours=int(hours or 0), actor=f"web:{ip}",
                         via="web", origin=ip)
    except (PortalError, ValueError) as e:
        flash(str(e) if isinstance(e, PortalError) else "Lựa chọn không hợp lệ.", "error")
        return redirect(url_for("index"))
    log.info("issued %s (%s) for %s", name, tid, ip)
    # Rendered directly, not via a redirect: the password is never stored anywhere.
    return render_template("issued.html", issued=issued, template=p.template_of(issued.client),
                           catalog=p.catalog, ttl=p.catalog.ovpn_ttl_hours)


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


@app.get("/admin/dashboard")
def admin_dashboard():
    admin_required()
    p = portal()
    clients = p.reg.active()
    sess = openvpn.sessions(SETTINGS)
    online = {s.name: s for s in (sess or [])}
    by_ip = {str(c.ip): c.name for c in clients}
    drop_rows = Counter(
        (by_ip.get(d["src"], d["src"]), d["template"], d["dst"], d["proto"], d["dport"] or "")
        for d in recent_drops()).most_common(30)
    findings = p.reconcile(fix=False, actor=f"web:{client_ip()}")
    return render_template(
        "admin.html", p=p, clients=clients, online=online, sessions_known=sess is not None,
        ended=p.reg.recent_ended(30), audit=p.reg.audit_log(100), drops=drop_rows,
        findings=findings, describe_expiry=describe_expiry)


def _admin_action(fn, ok: str):
    admin_required()
    try:
        fn(portal(), f"web-admin:{client_ip()}")
        flash(ok, "success")
    except (PortalError, templates.TemplateError, ValueError) as e:
        flash(str(e), "error")
    except Exception as e:  # noqa: BLE001 - shown to the operator, details in the log
        log.exception("admin action")
        flash(f"Lỗi: {type(e).__name__}. Xem nhật ký dịch vụ.", "error")
    return redirect(url_for("admin_dashboard"))


@app.post("/admin/revoke/<name>")
def admin_revoke(name):
    return _admin_action(lambda p, a: p.revoke(name, actor=a, reason="quản trị thu hồi"),
                         f"Đã thu hồi {name}.")


@app.post("/admin/renew/<name>")
def admin_renew(name):
    hours = request.form.get("hours", "0")
    return _admin_action(lambda p, a: p.renew(name, int(hours), actor=a), f"Đã gia hạn {name}.")


@app.post("/admin/template/<name>")
def admin_template(name):
    tid = request.form.get("template", "")
    return _admin_action(lambda p, a: p.change_template(name, tid, actor=a),
                         f"Đã chuyển {name} sang mẫu {tid}.")


@app.post("/admin/register/<name>")
def admin_register(name):
    tid = request.form.get("template", "")
    return _admin_action(lambda p, a: p.register_existing(name, tid, actor=a),
                         f"Đã đưa {name} vào sổ với mẫu {tid}.")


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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, threaded=True)
