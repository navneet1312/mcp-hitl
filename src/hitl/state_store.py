"""
Approval State Store (In-Memory + Multi-Worker Redis Backend)
==============================================================
When `REDIS_URL` is configured, stores pending/resolved approval requests
in Redis (`hitl:req:{id}` + sorted sets `hitl:pending_ids` / `hitl:recent_ids`)
and coordinates cross-worker resolution via Redis Pub/Sub so Worker B's
dashboard or webhook can inspect and approve/reject Worker A's paused tool call.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any

import redis.asyncio as aioredis

logger = logging.getLogger("mcp-hitl.state")

_PENDING_ZSET = "hitl:pending_ids"
_RECENT_ZSET = "hitl:recent_ids"


class ApprovalStateStore:
    """Tracks approval request state locally and optionally across workers in Redis."""

    def __init__(self, redis_url: str | None = None, ttl_seconds: int = 3600):
        raw_redis = redis_url if redis_url is not None else os.getenv("REDIS_URL", "")
        self._redis_url = raw_redis.strip() or None
        self._ttl = ttl_seconds
        self._redis: aioredis.Redis | None = None

    @property
    def backend(self) -> str:
        return "redis" if self._redis_url else "memory"

    async def connect(self) -> None:
        if self._redis_url and self._redis is None:
            self._redis = aioredis.from_url(self._redis_url, decode_responses=True)

    async def save(self, approval_id: str, payload: dict[str, Any]) -> None:
        if not self._redis_url:
            return
        await self.connect()
        assert self._redis is not None
        score = time.time()
        key = f"hitl:req:{approval_id}"
        pipe = self._redis.pipeline()
        pipe.set(key, json.dumps(payload), ex=self._ttl)
        pipe.zadd(_RECENT_ZSET, {approval_id: score})
        pipe.zremrangebyrank(_RECENT_ZSET, 0, -201)
        if payload.get("state") == "PENDING":
            pipe.zadd(_PENDING_ZSET, {approval_id: score})
        else:
            pipe.zrem(_PENDING_ZSET, approval_id)
        await pipe.execute()

    async def get(self, approval_id: str) -> dict[str, Any] | None:
        if not self._redis_url:
            return None
        await self.connect()
        assert self._redis is not None
        raw = await self._redis.get(f"hitl:req:{approval_id}")
        return json.loads(raw) if raw else None

    async def list_pending(self) -> list[dict[str, Any]]:
        if not self._redis_url:
            return []
        await self.connect()
        assert self._redis is not None
        ids = await self._redis.zrevrange(_PENDING_ZSET, 0, -1)
        if not ids:
            return []
        raw_values = await self._redis.mget([f"hitl:req:{aid}" for aid in ids])
        pending: list[dict[str, Any]] = []
        stale_ids: list[str] = []
        for aid, raw in zip(ids, raw_values):
            if not raw:
                stale_ids.append(aid)
                continue
            item = json.loads(raw)
            if item.get("state") == "PENDING":
                pending.append(item)
            else:
                stale_ids.append(aid)
        if stale_ids:
            await self._redis.zrem(_PENDING_ZSET, *stale_ids)
        return pending

    async def list_recent(self, limit: int = 20) -> list[dict[str, Any]]:
        if not self._redis_url:
            return []
        await self.connect()
        assert self._redis is not None
        ids = await self._redis.zrevrange(_RECENT_ZSET, 0, max(limit - 1, 0))
        if not ids:
            return []
        raw_values = await self._redis.mget([f"hitl:req:{aid}" for aid in ids])
        return [json.loads(raw) for raw in raw_values if raw]

    async def resolve_and_publish(
        self,
        approval_id: str,
        *,
        approved: bool,
        reason: str,
        approver_id: str,
        resolved_at_iso: str,
    ) -> bool:
        """
        Atomically validate PENDING state in Redis, update record, remove from
        pending index, and publish decision so the originating worker unblocks.
        """
        if not self._redis_url:
            return False
        await self.connect()
        assert self._redis is not None

        key = f"hitl:req:{approval_id}"
        raw = await self._redis.get(key)
        if not raw:
            return False
        payload = json.loads(raw)
        if payload.get("state") != "PENDING":
            return False

        payload["state"] = "APPROVED" if approved else "REJECTED"
        payload["reason"] = reason
        payload["approver_id"] = approver_id
        payload["resolved_at"] = resolved_at_iso

        msg = json.dumps({"approved": approved, "reason": reason, "approver_id": approver_id})
        pipe = self._redis.pipeline()
        pipe.set(key, json.dumps(payload), ex=self._ttl)
        pipe.zrem(_PENDING_ZSET, approval_id)
        pipe.publish(f"hitl:decision:{approval_id}", msg)
        await pipe.execute()
        return True

    async def subscribe_decision(self, approval_id: str) -> Any:
        """Subscribe BEFORE publishing the pending request to prevent pub/sub race."""
        await self.connect()
        assert self._redis is not None
        pubsub = self._redis.pubsub()
        await pubsub.subscribe(f"hitl:decision:{approval_id}")
        return pubsub

    async def wait_for_decision(
        self, pubsub: Any, approval_id: str, timeout: float
    ) -> tuple[bool, str, str]:
        channel = f"hitl:decision:{approval_id}"
        try:
            async def _listen() -> tuple[bool, str, str]:
                async for message in pubsub.listen():
                    if message.get("type") == "message":
                        data = json.loads(message["data"])
                        return (
                            bool(data["approved"]),
                            str(data.get("reason", "")),
                            str(data.get("approver_id", "redis_operator")),
                        )
                raise RuntimeError("PubSub stream closed unexpectedly")

            return await asyncio.wait_for(_listen(), timeout=timeout)
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.close()

    async def close(self) -> None:
        if self._redis is not None:
            await self._redis.close()
            self._redis = None
