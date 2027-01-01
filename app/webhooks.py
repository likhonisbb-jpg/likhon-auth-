"""Async Discord webhook notifications for Likhon Auth events."""

from datetime import datetime, timezone
from typing import Optional
import httpx

COLOR_SUCCESS = 0x22C55E  # Green
COLOR_INFO = 0x3B82F6     # Blue
COLOR_WARNING = 0xF59E0B  # Amber
COLOR_ERROR = 0xEF4444    # Red


async def send_discord_webhook(
    webhook_url: Optional[str],
    app_name: str,
    event: str,
    message: str,
    success: bool = True,
    username: Optional[str] = None,
    ip: Optional[str] = None,
    hwid: Optional[str] = None,
    extra: Optional[dict] = None,
) -> None:
    """Send a formatted embed to a Discord webhook URL.

    Intended to be scheduled with FastAPI BackgroundTasks so it never blocks
    authentication responses. Silently ignores delivery failures.
    """
    if not webhook_url or not webhook_url.startswith(("http://", "https://")):
        return

    if not success:
        color = COLOR_ERROR
    elif event in ("register", "license_activate"):
        color = COLOR_INFO
    else:
        color = COLOR_SUCCESS

    fields = [
        {"name": "Application", "value": f"`{app_name}`", "inline": True},
        {"name": "Event", "value": f"`{event.upper()}`", "inline": True},
        {"name": "Status", "value": "Success" if success else "Failed", "inline": True},
    ]

    if username:
        fields.append({"name": "User / Key", "value": f"`{username}`", "inline": True})
    if ip:
        fields.append({"name": "IP Address", "value": f"`{ip}`", "inline": True})
    if hwid:
        short_hwid = hwid if len(hwid) <= 48 else f"{hwid[:45]}..."
        fields.append({"name": "HWID", "value": f"`{short_hwid}`", "inline": False})
    if extra:
        for k, v in extra.items():
            if v is not None:
                fields.append({"name": str(k), "value": f"`{v}`", "inline": True})

    payload = {
        "username": "Likhon Auth",
        "embeds": [
            {
                "title": f"Likhon Auth — {event.replace('_', ' ').title()}",
                "description": message,
                "color": color,
                "fields": fields,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "footer": {"text": "Likhon Auth Security Monitor"},
            }
        ],
    }

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(webhook_url, json=payload)
    except Exception:
        # Never fail or raise on webhook delivery issues
        pass
