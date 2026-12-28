"""Official-API-only social media connector (Telegram, Discord, Reddit, X).

No password/cookie scraping. Tokens are read strictly from the OS vault or env vars.
Read, draft, and publish/DM actions are strictly separated.
"""
import uuid
from typing import Any, Dict, List, Optional
import requests
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.security.vault import get_secret

ALLOWED_PLATFORMS = ("telegram", "discord", "reddit", "x")
_SOCIAL_DRAFTS: Dict[str, Dict[str, Any]] = {}


class SocialReadArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    platform: str = Field(..., min_length=1, max_length=24)
    target: Optional[str] = Field(default=None, max_length=120)
    limit: int = Field(default=10, ge=1, le=25)

    @field_validator("platform")
    @classmethod
    def check_platform(cls, v: str) -> str:
        p = v.strip().lower()
        if p not in ALLOWED_PLATFORMS:
            raise ValueError(f"Unsupported platform '{p}'. Allowed: {', '.join(ALLOWED_PLATFORMS)}")
        return p


class SocialDraftArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    platform: str = Field(..., min_length=1, max_length=24)
    text: str = Field(..., min_length=1, max_length=2000)
    target: Optional[str] = Field(default=None, max_length=120)

    @field_validator("platform")
    @classmethod
    def check_platform(cls, v: str) -> str:
        p = v.strip().lower()
        if p not in ALLOWED_PLATFORMS:
            raise ValueError(f"Unsupported platform '{p}'. Allowed: {', '.join(ALLOWED_PLATFORMS)}")
        return p


class SocialPublishArgs(SocialDraftArgs):
    pass


class SocialDmArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    platform: str = Field(..., min_length=1, max_length=24)
    recipient_id: str = Field(..., min_length=1, max_length=120)
    message: str = Field(..., min_length=1, max_length=2000)

    @field_validator("platform")
    @classmethod
    def check_platform(cls, v: str) -> str:
        p = v.strip().lower()
        if p not in ALLOWED_PLATFORMS:
            raise ValueError(f"Unsupported platform '{p}'. Allowed: {', '.join(ALLOWED_PLATFORMS)}")
        return p


def _require_token(secret_name: str, label: str) -> str:
    tok = get_secret(secret_name)
    if not tok:
        raise RuntimeError(f"Missing {label} token. Save '{secret_name}' in the RAPHAEL Vault or .env.")
    return tok


def social_read_feed(platform: str, target: Optional[str] = None, limit: int = 10) -> Dict[str, Any]:
    p = platform.lower()
    if p == "telegram":
        tok = _require_token("TELEGRAM_BOT_TOKEN", "Telegram")
        r = requests.get(f"https://api.telegram.org/bot{tok}/getUpdates", params={"limit": limit}, timeout=15)
        r.raise_for_status()
        items = r.json().get("result") or []
        return {
            "status": "success",
            "platform": p,
            "items": [
                {
                    "update_id": it.get("update_id"),
                    "text": (it.get("message") or {}).get("text", ""),
                    "from": ((it.get("message") or {}).get("from") or {}).get("username", ""),
                }
                for it in items
            ],
        }
    if p == "discord":
        tok = _require_token("DISCORD_BOT_TOKEN", "Discord")
        if not target:
            raise ValueError("Discord requires target=channel_id.")
        r = requests.get(
            f"https://discord.com/api/v10/channels/{target}/messages",
            headers={"Authorization": f"Bot {tok}"},
            params={"limit": limit},
            timeout=15,
        )
        r.raise_for_status()
        return {
            "status": "success",
            "platform": p,
            "items": [
                {"id": m.get("id"), "author": (m.get("author") or {}).get("username", ""), "content": m.get("content", "")}
                for m in (r.json() or [])
            ],
        }
    if p == "reddit":
        tok = _require_token("REDDIT_ACCESS_TOKEN", "Reddit")
        sub = (target or "python").strip().lstrip("r/")
        r = requests.get(
            f"https://oauth.reddit.com/r/{sub}/hot",
            headers={"Authorization": f"Bearer {tok}", "User-Agent": "RAPHAEL-Agent/1.0"},
            params={"limit": limit},
            timeout=15,
        )
        r.raise_for_status()
        children = ((r.json().get("data") or {}).get("children")) or []
        return {
            "status": "success",
            "platform": p,
            "items": [
                {"title": (c.get("data") or {}).get("title", ""), "selftext": ((c.get("data") or {}).get("selftext", ""))[:600]}
                for c in children
            ],
        }
    # X / Twitter v2
    tok = _require_token("X_BEARER_TOKEN", "X")
    query = target or "from:OpenAI"
    r = requests.get(
        "https://api.twitter.com/2/tweets/search/recent",
        headers={"Authorization": f"Bearer {tok}"},
        params={"query": query, "max_results": max(10, min(limit, 25))},
        timeout=15,
    )
    r.raise_for_status()
    return {"status": "success", "platform": p, "items": r.json().get("data") or []}


def social_read_mentions(platform: str, target: Optional[str] = None, limit: int = 10) -> Dict[str, Any]:
    return social_read_feed(platform=platform, target=target, limit=limit)


def social_draft_post(platform: str, text: str, target: Optional[str] = None) -> Dict[str, Any]:
    did = f"sdraft_{uuid.uuid4().hex[:10]}"
    draft = {"draft_id": did, "platform": platform, "target": target, "text": text}
    _SOCIAL_DRAFTS[did] = draft
    return {"status": "success", "draft": draft, "note": "Draft saved locally. Use social_publish_post (requires approval) to publish."}


def social_publish_post(platform: str, text: str, target: Optional[str] = None) -> Dict[str, Any]:
    p = platform.lower()
    if p == "telegram":
        tok = _require_token("TELEGRAM_BOT_TOKEN", "Telegram")
        if not target:
            raise ValueError("Telegram publish requires target=chat_id.")
        r = requests.post(
            f"https://api.telegram.org/bot{tok}/sendMessage",
            json={"chat_id": target, "text": text},
            timeout=15,
        )
        r.raise_for_status()
        return {"status": "success", "platform": p, "target": target, "published": True}
    if p == "discord":
        tok = _require_token("DISCORD_BOT_TOKEN", "Discord")
        if not target:
            raise ValueError("Discord publish requires target=channel_id.")
        r = requests.post(
            f"https://discord.com/api/v10/channels/{target}/messages",
            headers={"Authorization": f"Bot {tok}"},
            json={"content": text},
            timeout=15,
        )
        r.raise_for_status()
        return {"status": "success", "platform": p, "target": target, "published": True}
    if p == "x":
        tok = _require_token("X_BEARER_TOKEN", "X")
        r = requests.post(
            "https://api.twitter.com/2/tweets",
            headers={"Authorization": f"Bearer {tok}"},
            json={"text": text},
            timeout=15,
        )
        r.raise_for_status()
        return {"status": "success", "platform": p, "published": True, "data": r.json().get("data")}
    raise RuntimeError(f"Publishing via official API is not enabled for '{p}' yet; draft saved locally instead.")


def social_send_dm(platform: str, recipient_id: str, message: str) -> Dict[str, Any]:
    p = platform.lower()
    if p == "telegram":
        return social_publish_post(platform="telegram", text=message, target=recipient_id)
    raise RuntimeError(f"Direct messaging via official API is not enabled for '{p}' yet.")
