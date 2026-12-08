"""
Notion Adapter
==============
Async REST client for the Notion API (v2022-06-28) using httpx with
exponential backoff on 429/5xx responses.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

import httpx

_NOTION_API_BASE = "https://api.notion.com/v1"
_NOTION_VERSION = "2022-06-28"
_MAX_RETRIES = 3


class NotionAdapter:
    def __init__(self, token: str | None = None):
        self._token = token or os.getenv("NOTION_TOKEN", "")
        if not self._token or "your_" in self._token:
            raise EnvironmentError(
                "NOTION_TOKEN is not configured. Add an internal integration token to .env "
                "(https://www.notion.so/my-integrations)."
            )

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Notion-Version": _NOTION_VERSION,
            "Content-Type": "application/json",
        }

    async def _request(self, method: str, path: str, json_body: dict | None = None) -> dict[str, Any]:
        url = f"{_NOTION_API_BASE}{path}"
        last_err: Exception | None = None
        async with httpx.AsyncClient(timeout=15.0) as client:
            for attempt in range(_MAX_RETRIES):
                resp = await client.request(method, url, headers=self._headers(), json=json_body)
                if resp.status_code == 429:
                    retry_after = min(int(resp.headers.get("Retry-After", "2")), 15)
                    await asyncio.sleep(retry_after)
                    continue
                if resp.status_code >= 500:
                    await asyncio.sleep(1.0 * (2 ** attempt))
                    last_err = RuntimeError(f"Notion HTTP {resp.status_code}")
                    continue
                if resp.status_code >= 400:
                    detail = resp.json().get("message", resp.text[:200])
                    raise RuntimeError(f"Notion API error {resp.status_code}: {detail}")
                return resp.json()
        raise RuntimeError(f"Notion API failed after {_MAX_RETRIES} retries: {last_err}")

    async def read_page(self, page_id: str) -> dict[str, Any]:
        page = await self._request("GET", f"/pages/{page_id}")
        blocks_data = await self._request("GET", f"/blocks/{page_id}/children?page_size=50")

        paragraphs: list[str] = []
        for block in blocks_data.get("results", []):
            btype = block.get("type", "")
            rich_texts = block.get(btype, {}).get("rich_text", [])
            text = "".join(rt.get("plain_text", "") for rt in rich_texts).strip()
            if text:
                paragraphs.append(f"[{btype}] {text}")

        return {
            "page_id": page.get("id"),
            "url": page.get("url"),
            "created_time": page.get("created_time"),
            "last_edited_time": page.get("last_edited_time"),
            "blocks": paragraphs,
        }

    async def append_block(self, page_id: str, text: str, heading: str = "") -> dict[str, Any]:
        children: list[dict[str, Any]] = []
        if heading:
            children.append({
                "object": "block",
                "type": "heading_2",
                "heading_2": {"rich_text": [{"type": "text", "text": {"content": heading}}]},
            })
        children.append({
            "object": "block",
            "type": "paragraph",
            "paragraph": {"rich_text": [{"type": "text", "text": {"content": text}}]},
        })
        result = await self._request(
            "PATCH",
            f"/blocks/{page_id}/children",
            json_body={"children": children},
        )
        return {
            "page_id": page_id,
            "blocks_appended": len(result.get("results", [])),
        }
