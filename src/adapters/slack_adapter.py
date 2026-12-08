"""
Slack Adapter
=============
Async client for Slack Web API (`conversations.list`, `chat.postMessage`)
used when the AI agent itself invokes Slack tools.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

import httpx

_SLACK_API_BASE = "https://slack.com/api"
_MAX_RETRIES = 3


class SlackAdapter:
    def __init__(self, bot_token: str | None = None):
        self._token = bot_token or os.getenv("SLACK_BOT_TOKEN", "")
        if not self._token or "your_" in self._token:
            raise EnvironmentError(
                "SLACK_BOT_TOKEN is not configured. Add a Bot User OAuth Token (xoxb-...) to .env."
            )

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }

    async def _post_or_get(
        self, method: str, endpoint: str, *, params: dict | None = None, json_body: dict | None = None
    ) -> dict[str, Any]:
        url = f"{_SLACK_API_BASE}/{endpoint}"
        async with httpx.AsyncClient(timeout=15.0) as client:
            for attempt in range(_MAX_RETRIES):
                resp = await client.request(
                    method, url, headers=self._headers(), params=params, json=json_body
                )
                if resp.status_code == 429:
                    wait = min(int(resp.headers.get("Retry-After", "2")), 15)
                    await asyncio.sleep(wait)
                    continue
                if resp.status_code >= 500:
                    await asyncio.sleep(1.0 * (2 ** attempt))
                    continue
                data = resp.json()
                if not data.get("ok"):
                    raise RuntimeError(f"Slack API error ({endpoint}): {data.get('error', 'unknown_error')}")
                return data
        raise RuntimeError(f"Slack API ({endpoint}) failed after {_MAX_RETRIES} retries.")

    async def list_channels(self, limit: int = 50, types: str = "public_channel") -> list[dict[str, Any]]:
        data = await self._post_or_get(
            "GET",
            "conversations.list",
            params={"limit": limit, "types": types, "exclude_archived": "true"},
        )
        return [
            {
                "id": ch.get("id"),
                "name": ch.get("name"),
                "is_private": ch.get("is_private", False),
                "num_members": ch.get("num_members", 0),
            }
            for ch in data.get("channels", [])
        ]

    async def post_message(self, channel: str, text: str) -> dict[str, Any]:
        data = await self._post_or_get(
            "POST",
            "chat.postMessage",
            json_body={"channel": channel, "text": text},
        )
        return {
            "channel": data.get("channel"),
            "ts": data.get("ts"),
            "ok": True,
        }
