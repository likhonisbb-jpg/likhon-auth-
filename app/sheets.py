"""Google Sheets integration helper for Likhon Auth.

Allows connecting any Google Sheet by pasting just the Sheet ID or full URL:
- Extracts Sheet ID from full Google Sheets URLs or raw IDs.
- Reads public/link-shared sheets via Google's CSV export endpoint (zero API key required).
- Supports optional 2-way write sync via a free Google Apps Script Web App URL.
"""

import csv
import io
import re
from typing import Optional

import httpx

SHEET_URL_RE = re.compile(r"/spreadsheets/d/([a-zA-Z0-9-_]+)")
RAW_SHEET_ID_RE = re.compile(r"^[a-zA-Z0-9-_]{15,80}$")


def extract_sheet_id(raw_input: str) -> Optional[str]:
    """Extract a Google Sheet ID from either a full URL or a raw Sheet ID."""
    val = (raw_input or "").strip()
    if not val:
        return None
    m = SHEET_URL_RE.search(val)
    if m:
        return m.group(1)
    if RAW_SHEET_ID_RE.match(val):
        return val
    return None


def fetch_public_sheet_rows(sheet_id: str) -> tuple[bool, list[dict], Optional[str]]:
    """Fetch rows from a link-shared Google Sheet via CSV export.

    Returns (ok, rows_as_dicts, error_message).
    """
    url = f"https://docs.google.com/spreadsheets/d/{sheet_id}/export?format=csv"
    try:
        with httpx.Client(timeout=10.0, follow_redirects=True) as client:
            resp = client.get(url)
        if resp.status_code != 200:
            return (
                False,
                [],
                f"Google Sheet returned HTTP {resp.status_code}. Make sure sharing is set to 'Anyone with the link'.",
            )
        content_type = resp.headers.get("content-type", "").lower()
        if "text/html" in content_type:
            return (
                False,
                [],
                "Sheet is private (login required). Set Share -> 'Anyone with the link (Viewer)' to sync rows.",
            )
        reader = csv.DictReader(io.StringIO(resp.text))
        rows = [dict(r) for r in reader if any((v or "").strip() for v in r.values())]
        return True, rows, None
    except Exception as exc:
        return False, [], f"Could not reach Google Sheets: {exc}"


async def push_to_apps_script(
    script_url: Optional[str],
    sheet_id: str,
    action: str,
    payload: dict,
) -> None:
    """Optional 2-way write-back to a user's Google Apps Script Web App."""
    if not script_url or not script_url.startswith(("http://", "https://")):
        return
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
            await client.post(
                script_url,
                json={"sheet_id": sheet_id, "action": action, **payload},
            )
    except Exception:
        pass
