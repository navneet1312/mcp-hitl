"""
Approval State Store (In-Memory + Optional Redis Distributed Backend)
=====================================================================
Stores pending/resolved approval requests and coordinates cross-process
resolution via Redis Pub/Sub when REDIS_URL is configured.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any

import redis.asyncio as aioredis

logger = logging.getLogger("mcp-hitl.state")


class ApprovalStateStore:
    """Tracks approval request metadata locally and optionally in Redis."""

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
        if self._redis_url:
            await self.connect()
            assert self._redis is not None
            await self._redis.set(f"hitl:req:{approval_id}", json.dumps(payload), ex=self._ttl)

    async def publish_decision(
        self,
        approval_id: str,
        *,
        approved: bool,
        reason: str,
        approver_id: str,
    ) -> None:
        if self._redis_url:
            await self.connect()
            assert self._redis is not None
            msg = json.dumps({"approved": approved, "reason": reason, "approver_id": approver_id})
            await self._redis.publish(f"hitl:decision:{approval_id}", msg)

    async def wait_for_redis_decision(
        self, approval_id: str, timeout: float
    ) -> tuple[bool, str, str] | None:
        """Subscribe to Redis Pub/Sub channel for distributed approval resolution."""
        if not self._redis_url:
            return None
        await self.connect()
        assert self._redis is not None
        pubsub = self._redis.pubsub()
        channel = f"hitl:decision:{approval_id}"
        await pubsub.subscribe(channel)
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
