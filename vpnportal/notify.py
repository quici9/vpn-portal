"""Telegram messages sent by the timer (expiry reminders), without the bot library."""

from __future__ import annotations

import json
import logging
import urllib.parse
import urllib.request

log = logging.getLogger("vpnportal")


def telegram(token: str, chat_id: int, text: str) -> bool:
    if not token:
        return False
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": text}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return bool(json.load(r).get("ok"))
    except Exception as e:  # noqa: BLE001 - a missed reminder is retried next tick
        log.warning("telegram to %s failed: %s", chat_id, type(e).__name__)
        return False
