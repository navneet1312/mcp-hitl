"""
AWS Adapter
===========
Wraps boto3 S3 and EC2 clients with asyncio.to_thread execution and
clean Botocore error normalization (never leaks raw credentials or tracebacks).
"""

from __future__ import annotations

import asyncio
import os
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError


class AwsAdapter:
    def __init__(self, default_region: str | None = None):
        self._default_region = default_region or os.getenv("AWS_DEFAULT_REGION", "us-east-1")

    def _list_s3_buckets_sync(self, region: str) -> list[dict[str, Any]]:
        try:
            client = boto3.client("s3", region_name=region)
            resp = client.list_buckets()
            return [
                {
                    "name": b["Name"],
                    "creation_date": b["CreationDate"].isoformat() if b.get("CreationDate") else None,
                }
                for b in resp.get("Buckets", [])
            ]
        except NoCredentialsError as e:
            raise EnvironmentError(
                "AWS credentials are not configured (set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY or AWS profile)."
            ) from e
        except (ClientError, BotoCoreError) as e:
            raise RuntimeError(f"AWS S3 error: {e}") from e

    def _describe_ec2_sync(self, region: str, instance_ids: list[str]) -> list[dict[str, Any]]:
        try:
            client = boto3.client("ec2", region_name=region)
            kwargs = {"InstanceIds": instance_ids} if instance_ids else {}
            resp = client.describe_instances(**kwargs)
            instances: list[dict[str, Any]] = []
            for res in resp.get("Reservations", []):
                for inst in res.get("Instances", []):
                    name_tag = next(
                        (t["Value"] for t in inst.get("Tags", []) if t.get("Key") == "Name"),
                        "",
                    )
                    instances.append({
                        "instance_id": inst.get("InstanceId"),
                        "name": name_tag,
                        "type": inst.get("InstanceType"),
                        "state": inst.get("State", {}).get("Name"),
                        "az": inst.get("Placement", {}).get("AvailabilityZone"),
                    })
            return instances
        except NoCredentialsError as e:
            raise EnvironmentError("AWS credentials are not configured.") from e
        except (ClientError, BotoCoreError) as e:
            raise RuntimeError(f"AWS EC2 describe error: {e}") from e

    def _terminate_ec2_sync(self, region: str, instance_id: str) -> dict[str, Any]:
        try:
            client = boto3.client("ec2", region_name=region)
            resp = client.terminate_instances(InstanceIds=[instance_id])
            terminating = resp.get("TerminatingInstances", [{}])[0]
            return {
                "instance_id": terminating.get("InstanceId", instance_id),
                "previous_state": terminating.get("PreviousState", {}).get("Name"),
                "current_state": terminating.get("CurrentState", {}).get("Name"),
            }
        except NoCredentialsError as e:
            raise EnvironmentError("AWS credentials are not configured.") from e
        except (ClientError, BotoCoreError) as e:
            raise RuntimeError(f"AWS EC2 terminate error: {e}") from e

    async def list_s3_buckets(self, region: str | None = None) -> list[dict[str, Any]]:
        return await asyncio.to_thread(self._list_s3_buckets_sync, region or self._default_region)

    async def describe_ec2_instances(
        self, region: str | None = None, instance_ids: list[str] | None = None
    ) -> list[dict[str, Any]]:
        return await asyncio.to_thread(
            self._describe_ec2_sync, region or self._default_region, instance_ids or []
        )

    async def terminate_ec2_instance(self, region: str, instance_id: str) -> dict[str, Any]:
        return await asyncio.to_thread(self._terminate_ec2_sync, region, instance_id)
