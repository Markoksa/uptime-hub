import asyncio
import smtplib
from email.message import EmailMessage

import httpx

from .config import Settings

DISCORD_PREFIXES = ("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/")
KINDS = ("discord", "telegram", "email")


def validate_target(kind: str, target: str, settings: Settings) -> str | None:
    """Return an error message when the target cannot work for this channel kind."""
    target = target.strip()
    if kind == "discord":
        return None if target.startswith(DISCORD_PREFIXES) else "Use a Discord webhook URL (https://discord.com/api/webhooks/...)"
    if kind == "telegram":
        if not settings.telegram_bot_token:
            return "Telegram alerts are not enabled on this server"
        return None if target.lstrip("-").isdigit() else "Use your numeric Telegram chat id"
    if kind == "email":
        if not settings.smtp_host:
            return "Email alerts are not enabled on this server"
        local, _, domain = target.partition("@")
        return None if local and "." in domain and " " not in target else "Enter a valid email address"
    return "Unknown channel type"


def _send_smtp(settings: Settings, to: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"] = settings.smtp_from or settings.smtp_user
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        if settings.smtp_starttls:
            smtp.starttls()
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(msg)


async def deliver(client: httpx.AsyncClient, settings: Settings, kind: str, target: str, subject: str, body: str) -> None:
    """Send one alert. Raises on failure so the caller can log it."""
    if kind == "discord":
        resp = await client.post(target, json={"content": f"**{subject}**\n{body}"})
        resp.raise_for_status()
    elif kind == "telegram":
        resp = await client.post(
            f"https://api.telegram.org/bot{settings.telegram_bot_token}/sendMessage",
            json={"chat_id": target, "text": f"{subject}\n{body}", "disable_web_page_preview": True},
        )
        resp.raise_for_status()
    elif kind == "email":
        await asyncio.to_thread(_send_smtp, settings, target, subject, body)
    else:
        raise ValueError(f"unknown channel kind {kind}")
