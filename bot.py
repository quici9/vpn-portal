#!/usr/bin/env python3
"""VPN portal, Telegram side. Same rules as the web page; the user writes what they need.

    /getvpn                          help with examples and the quick fills
    /getvpn [thời hạn] <đích>...     issue a profile (file and password by private message)
        đích:  192.168.1.26:443@app.lan   192.168.1.10:22   192.168.1.5:53/udp
               192.168.1.0/24 (mọi cổng)   internet   toanquyen   <mã điền nhanh>
    /myvpn                           my profiles
    /renew <tên> [thời hạn]          extend one of mine (not full access)
    /revoke <tên>                    revoke one of mine
"""

from __future__ import annotations

import asyncio
import logging
import os
import re

from telegram import Update
from telegram.constants import ChatType
from telegram.ext import Application, CommandHandler, ContextTypes

from vpnportal import config, policy as pol
from vpnportal.lifecycle import Portal, PortalError, describe_expiry, name_from_telegram
from vpnportal.policy import AccessError, format_duration, parse_duration

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines carry the bot token in URLs
log = logging.getLogger("vpnportal.bot")

SETTINGS = config.load()
ADMIN_USER_ID = int(os.environ.get("ADMIN_USER_ID", "0") or 0)
ALLOWED_GROUP_IDS = {int(x) for x in os.environ.get("ALLOWED_GROUP_IDS", "").split(",") if x.strip()}
DURATION_TOKEN = re.compile(r"\d{1,5}[hd]", re.I)  # with its unit: a bare number could be a port


def portal() -> Portal:
    return Portal(SETTINGS, pol.load_live(SETTINGS.policy_file, SETTINGS.state_dir))


def allowed(update: Update) -> bool:
    chat = update.effective_chat
    return (chat.type == ChatType.PRIVATE or chat.id in ALLOWED_GROUP_IDS
            or update.effective_user.id == ADMIN_USER_ID)


def who(user) -> str:
    return f"@{user.username}" if user.username else (user.first_name or f"user {user.id}")


async def reply(update: Update, text: str) -> None:
    await update.message.reply_text(text, disable_web_page_preview=True)


def parse_request(args: list[str], policy: pol.Policy) -> tuple[pol.Access, int, str | None]:
    """'/getvpn 30d 192.168.1.26:443@x.lan internet' -> (access, hours, preset id)."""
    targets, internet, everything, preset = [], False, False, None
    hours, preset_hours = None, None
    for a in args:
        low = a.lower()
        if DURATION_TOKEN.fullmatch(a):
            if hours is not None:
                raise AccessError("Chỉ ghi một thời hạn.")
            hours = parse_duration(a)
        elif re.fullmatch(r"\d+", a):
            raise AccessError(f"«{a}»: thời hạn ghi kèm đơn vị (vd {a}d hoặc {a}h); cổng ghi sau dấu hai chấm "
                              f"(vd 192.168.1.10:{a}).")
        elif low == "internet":
            internet = True
        elif low in ("toanquyen", "toàn-quyền", "toàn_quyền"):
            everything = True
        elif policy.preset(low):
            p = policy.preset(low)
            preset = p.id
            targets += list(p.access.targets)
            internet |= p.access.internet
            everything |= p.access.everything
            preset_hours = p.hours
        else:
            targets.append(pol.parse_target_token(a))
    access = pol.build_access(targets, internet, everything)
    limit = policy.max_hours(access)
    if hours is None:
        # what the user did not say: the quick fill's duration, else 30 days, within the limits
        hours = max(policy.min_hours, min(preset_hours or 30 * 24, limit))
    return access, hours, preset


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_chat.type in (ChatType.GROUP, ChatType.SUPERGROUP):
        log.info("in group %s (id %s)", update.effective_chat.title, update.effective_chat.id)
    if not allowed(update):
        return
    p = portal().policy
    quick = "\n".join(f"  {x.id} — {x.title} ({'; '.join(x.access.summary())})" for x in p.presets)
    limits = ", ".join(f"{pol.BREADTH_LABEL[k].lower()} {format_duration(v * 24)}" for k, v in p.max_days.items())
    addr, name, net = p.example_address, p.example_name, p.networks[0]
    await reply(update,
                "Bot cấp profile VPN. Viết những gì bạn cần vào:\n\n"
                f"/getvpn 30d {addr}:443@{name}\n"
                f"/getvpn 7d {addr}:22,80\n"
                "/getvpn 8h toanquyen\n\n"
                f"Đích: IP[:cổng][/udp][@tên.{p.domains[0]}], dải như {net} (mọi cổng), "
                "«internet» (Internet qua VPN), «toanquyen».\n"
                f"Thời hạn tối đa theo độ rộng: {limits}.\n"
                + (f"\nĐiền nhanh:\n{quick}\n" if quick else "") +
                "\n/myvpn — profile của bạn\n/renew <tên> [thời hạn] — gia hạn\n/revoke <tên> — thu hồi\n\n"
                "File và mật khẩu gửi qua tin nhắn riêng, mỗi thứ một lần: lưu lại ngay.")


async def getvpn(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    if not context.args:
        await help_cmd(update, context)
        return
    user, chat = update.effective_user, update.effective_chat
    p = portal()
    try:
        access, hours, preset = parse_request(list(context.args), p.policy)
    except AccessError as e:
        await reply(update, f"{e}\nGõ /getvpn để xem cách viết.")
        return
    name = name_from_telegram(user.id, user.username)
    msg = await update.message.reply_text(
        f"Đang tạo profile ({access.label()}, {format_duration(hours)})…")
    try:
        issued = await asyncio.to_thread(
            p.issue, name=name, access=access, hours=hours, actor=f"bot:{user.id}", via="bot",
            origin=f"tg:{user.id}:{user.username or ''}", tg_user_id=user.id, preset=preset)
    except PortalError as e:
        await msg.edit_text(str(e))
        return
    lines = "\n".join(f"• {x}" for x in p.policy.with_names(access).summary())
    try:
        with open(issued.path, "rb") as f:
            await context.bot.send_document(
                chat_id=user.id, document=f, filename=f"{name}.ovpn",
                caption=f"Profile «{name}» — {access.label()}\n{lines}\n"
                        f"Hết hạn {issued.client.expires_at:%d/%m/%Y %H:%M} UTC")
        await context.bot.send_message(
            chat_id=user.id,
            text=f"Mật khẩu của profile «{name}»:\n\n{issued.password}\n\nLưu lại ngay: không gửi lại được.")
        p.finish_download(issued.token)
        p.reg.audit(f"bot:{user.id}", "download", name, "sent by Telegram")
        await msg.edit_text(f"{who(user)}: đã gửi file qua tin nhắn riêng." if chat.type != ChatType.PRIVATE
                            else "Đã tạo profile.")
    except Exception as e:  # noqa: BLE001
        log.warning("cannot message %s: %s", user.id, type(e).__name__)
        # Nobody received the file: do not leave a profile that no one holds.
        try:
            await asyncio.to_thread(p.revoke, name, actor=f"bot:{user.id}", reason="không gửi được tin nhắn riêng")
        except PortalError as err:  # the timer retries the certificate
            log.warning("revoke %s after failed delivery: %s", name, err)
        await msg.edit_text(f"{who(user)}: bot chưa nhắn riêng được cho bạn. Mở @{context.bot.username}, "
                            "gửi /start rồi thử lại.")


async def myvpn(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    p = portal()
    mine = p.reg.by_tg_user(update.effective_user.id)
    if not mine:
        await reply(update, "Bạn chưa có profile nào đang hiệu lực. Gõ /getvpn để tạo.")
        return
    out = []
    for c in mine:
        a = p.shown_access(c)
        out.append(f"• {c.name} — {a.label()}, {describe_expiry(c)} (tới {c.expires_at:%d/%m/%Y %H:%M} UTC)\n  "
                   + "; ".join(a.summary()))
    await reply(update, "\n".join(out))


async def _own(update: Update, p: Portal, name: str):
    c = p.reg.by_name(name)
    if c is None or c.tg_user_id != update.effective_user.id:
        await reply(update, f"Bạn không có profile «{name}».")
        return None
    return c


async def renew(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    if not context.args:
        await reply(update, "Cách dùng: /renew <tên> [thời hạn]")
        return
    p = portal()
    c = await _own(update, p, context.args[0])
    if c is None:
        return
    try:
        hours = parse_duration(context.args[1]) if len(context.args) > 1 else p.policy.max_hours(p.access_of(c))
        c = await asyncio.to_thread(p.renew, c.name, hours, actor=f"bot:{update.effective_user.id}")
    except (PortalError, AccessError) as e:
        await reply(update, str(e))
        return
    await reply(update, f"Đã gia hạn «{c.name}» tới {c.expires_at:%d/%m/%Y %H:%M} UTC.")


async def revoke(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    if not context.args:
        await reply(update, "Cách dùng: /revoke <tên>")
        return
    p = portal()
    c = await _own(update, p, context.args[0])
    if c is None:
        return
    try:
        await asyncio.to_thread(p.revoke, c.name, actor=f"bot:{update.effective_user.id}",
                                reason="chủ profile thu hồi")
    except PortalError as e:
        await reply(update, str(e))
        return
    await reply(update, f"Đã thu hồi «{c.name}».")


def main() -> None:
    token = os.environ.get("BOT_TOKEN", "")
    if not token:
        log.error("BOT_TOKEN is not set")
        raise SystemExit(1)
    app = Application.builder().token(token).build()
    app.add_handler(CommandHandler(["start", "help"], help_cmd))
    app.add_handler(CommandHandler("getvpn", getvpn))
    app.add_handler(CommandHandler("myvpn", myvpn))
    app.add_handler(CommandHandler("renew", renew))
    app.add_handler(CommandHandler("revoke", revoke))
    log.info("bot running; %d allowed group(s)", len(ALLOWED_GROUP_IDS))
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
