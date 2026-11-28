"""Reputación externa opcional: Google Safe Browsing v4 (gratuita con clave de API)."""
from typing import Optional, Sequence, Union

import httpx

from . import config
from .net import SSL_CONTEXT

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


async def is_flagged(
    url_or_urls: Union[str, Sequence[str]],
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Optional[bool]:
    """True/False si hay veredicto; None si el servicio no está configurado o falla."""
    if not config.SAFE_BROWSING_API_KEY:
        return None
    raw = [url_or_urls] if isinstance(url_or_urls, str) else list(url_or_urls)
    seen: set[str] = set()
    urls = [u for u in raw if u and not (u in seen or seen.add(u))]
    if not urls:
        return False
    body = {
        "client": {"clientId": "proyecto-tasi", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls[:500]],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=5, transport=transport, verify=SSL_CONTEXT) as client:
            r = await client.post(ENDPOINT, params={"key": config.SAFE_BROWSING_API_KEY}, json=body)
            r.raise_for_status()
            return bool(r.json().get("matches"))
    except Exception:
        return None
