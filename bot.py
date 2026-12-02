#!/usr/bin/env python3
"""VPN portal, Telegram side. Same templates and rules as the web page.

    /getvpn [mẫu] [thời hạn]   issue a profile (file and password by private message)
    /mau                        list templates
    /myvpn                      my profiles
    /renew <tên> [thời hạn]     extend one of my profiles (renewable templates)
    /revoke <tên>               revoke one of my profiles
"""

from __future__ import annotations

import asyncio
import logging
import os

from telegram import Update
from telegram.constants import ChatType
from telegram.ext import Application, CommandHandler, ContextTypes

from vpnportal import config, templates
from vpnportal.lifecycle import Portal, PortalError, describe_expiry, name_from_telegram
from vpnportal.templates import TemplateError, format_duration, parse_duration

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines carry the bot token in URLs
log = logging.getLogger("vpnportal.bot")

SETTINGS = config.load()
ADMIN_USER_ID = int(os.environ.get("ADMIN_USER_ID", "0") or 0)
ALLOWED_GROUP_IDS = {int(x) for x in os.environ.get("ALLOWED_GROUP_IDS", "").split(",") if x.strip()}


def portal() -> Portal:
    return Portal(SETTINGS, templates.load(SETTINGS.templates_file))


def allowed(update: Update) -> bool:
    chat = update.effective_chat
    return (chat.type == ChatType.PRIVATE or chat.id in ALLOWED_GROUP_IDS
            or update.effective_user.id == ADMIN_USER_ID)


def who(user) -> str:
    return f"@{user.username}" if user.username else (user.first_name or f"user {user.id}")


async def reply(update: Update, text: str) -> None:
    await update.message.reply_text(text, disable_web_page_preview=True)


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if update.effective_chat.type in (ChatType.GROUP, ChatType.SUPERGROUP):
        log.info("in group %s (id %s)", update.effective_chat.title, update.effective_chat.id)
    if not allowed(update):
        return
    p = portal()
    d = p.catalog.default
    await reply(update,
                "Bot cấp profile VPN.\n\n"
                f"/getvpn — mẫu «{d.title}», {format_duration(d.durations[0])}\n"
                "/getvpn <mẫu> <thời hạn> — ví dụ: /getvpn dev-short 8h\n"
                "/mau — các mẫu quyền\n"
                "/myvpn — profile của bạn\n"
                "/renew <tên> [thời hạn] — gia hạn (mẫu cho phép)\n"
                "/revoke <tên> — thu hồi profile của bạn\n\n"
                "File và mật khẩu gửi qua tin nhắn riêng, mỗi thứ một lần: lưu lại ngay.")


async def templates_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    lines = []
    for t in portal().catalog.templates.values():
        durs = ", ".join(_short(h) for h in t.durations)
        lines.append(f"• {t.id} — {t.title}\n  vào: {'; '.join(r.describe() for r in t.rules)}\n"
                     f"  thời hạn: {durs}{'; gia hạn được' if t.renewable else ''}")
    await reply(update, "Mẫu quyền:\n\n" + "\n".join(lines))


def _short(hours: int) -> str:
    return f"{hours // 24}d" if hours % 24 == 0 else f"{hours}h"


async def getvpn(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    user, chat = update.effective_user, update.effective_chat
    p = portal()
    args = list(context.args or [])
    tid = p.catalog.default_template
    if args and args[0] in p.catalog.templates:
        tid = args.pop(0)
    t = p.catalog.templates[tid]
    try:
        if not args:
            hours = t.durations[0]
        elif args[0].isdigit():  # old form: /getvpn 7 (days)
            hours = int(args[0]) * 24
        else:
            hours = parse_duration(args[0])
    except TemplateError:
        await reply(update, f"Thời hạn không hợp lệ. Mẫu {tid} nhận: {', '.join(_short(h) for h in t.durations)}")
        return
    if hours not in t.durations:
        await reply(update, f"Mẫu {tid} chỉ nhận: {', '.join(_short(h) for h in t.durations)}")
        return
    name = name_from_telegram(user.id, user.username, tid)
    existing = p.reg.by_name(name)
    if existing:
        await reply(update, f"{who(user)} đã có profile «{name}» ({describe_expiry(existing)}). "
                            f"Dùng /renew {name} hoặc /revoke {name} rồi tạo lại.")
        return
    msg = await update.message.reply_text(f"Đang tạo profile «{t.title}», {format_duration(hours)}...")
    try:
        issued = await asyncio.to_thread(
            p.issue, name=name, template_id=tid, hours=hours, actor=f"bot:{user.id}", via="bot",
            origin=f"tg:{user.id}:{user.username or ''}", tg_user_id=user.id)
    except PortalError as e:
        await msg.edit_text(str(e))
        return
    try:
        with open(issued.path, "rb") as f:
            await context.bot.send_document(
                chat_id=user.id, document=f, filename=f"{name}.ovpn",
                caption=f"Profile «{name}» — {t.title}\nHết hạn {issued.client.expires_at:%Y-%m-%d %H:%M} UTC")
        await context.bot.send_message(
            chat_id=user.id,
            text=f"Mật khẩu của profile «{name}»:\n\n{issued.password}\n\nLưu lại ngay: không gửi lại được.")
        p.finish_download(issued.token)
        p.reg.audit(f"bot:{user.id}", "download", name, "sent by Telegram")
        if chat.type != ChatType.PRIVATE:
            await msg.edit_text(f"{who(user)}: đã gửi file qua tin nhắn riêng.")
        else:
            await msg.edit_text("Đã tạo profile.")
    except Exception as e:  # noqa: BLE001
        log.warning("cannot message %s: %s", user.id, type(e).__name__)
        # Nobody received the file: do not leave a profile that no one holds.
        await asyncio.to_thread(p.revoke, name, actor=f"bot:{user.id}",
                                reason="không gửi được tin nhắn riêng")
        await msg.edit_text(f"{who(user)}: bot chưa nhắn riêng được cho bạn. Mở @{context.bot.username}, "
                            "gửi /start rồi thử lại.")


async def myvpn(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    p = portal()
    mine = p.reg.by_tg_user(update.effective_user.id)
    if not mine:
        await reply(update, "Bạn chưa có profile nào đang hiệu lực.")
        return
    lines = [f"• {c.name} — {p.template_of(c).title}, {describe_expiry(c)} "
             f"(tới {c.expires_at:%Y-%m-%d %H:%M} UTC)" for c in mine]
    await reply(update, "\n".join(lines))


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
    t = p.template_of(c)
    try:
        hours = parse_duration(context.args[1]) if len(context.args) > 1 else t.durations[-1]
        c = await asyncio.to_thread(p.renew, c.name, hours, actor=f"bot:{update.effective_user.id}")
    except (PortalError, TemplateError) as e:
        await reply(update, str(e))
        return
    await reply(update, f"Đã gia hạn «{c.name}» tới {c.expires_at:%Y-%m-%d %H:%M} UTC.")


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
    app.add_handler(CommandHandler(["mau", "templates"], templates_cmd))
    app.add_handler(CommandHandler("getvpn", getvpn))
    app.add_handler(CommandHandler("myvpn", myvpn))
    app.add_handler(CommandHandler("renew", renew))
    app.add_handler(CommandHandler("revoke", revoke))
    log.info("bot running; %d allowed group(s)", len(ALLOWED_GROUP_IDS))
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
