"""
AWS Cloud MCP Tools
===================
Tools:
  - aws_list_s3_buckets        [LOW]
  - aws_describe_ec2_instances [LOW, escalates to MODERATE in production]
  - aws_terminate_ec2_instance [HIGH]
"""

from __future__ import annotations

from pydantic import ValidationError

from src.adapters.aws_adapter import AwsAdapter
from src.adapters.pipeline import run_governed_tool
from src.validation.schemas import (
    AwsDescribeEc2Input,
    AwsListS3BucketsInput,
    AwsTerminateEc2Input,
)

_adapter: AwsAdapter | None = None


def _get_adapter() -> AwsAdapter:
    global _adapter
    if _adapter is None:
        _adapter = AwsAdapter()
    return _adapter


def register(mcp) -> None:
    """Register AWS cloud tools with FastMCP."""

    @mcp.tool(description="[LOW RISK] List AWS S3 buckets in the configured account.")
    async def aws_list_s3_buckets(region: str = "us-east-1") -> dict:
        try:
            validated = AwsListS3BucketsInput(region=region)
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="aws_list_s3_buckets",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().list_s3_buckets(validated.region),
        )

    @mcp.tool(
        description=(
            "[LOW/MODERATE RISK] Describe EC2 instances in an AWS region. "
            "Escalates to MODERATE when environment='production'."
        )
    )
    async def aws_describe_ec2_instances(
        region: str = "us-east-1",
        instance_ids: list[str] | None = None,
        environment: str = "development",
    ) -> dict:
        try:
            validated = AwsDescribeEc2Input(
                region=region,
                instance_ids=instance_ids or [],
                environment=environment,
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="aws_describe_ec2_instances",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().describe_ec2_instances(
                validated.region, validated.instance_ids
            ),
        )

    @mcp.tool(
        description="[HIGH RISK] Terminate an AWS EC2 instance. Destructive action requiring explicit human approval."
    )
    async def aws_terminate_ec2_instance(
        instance_id: str,
        reason: str,
        region: str = "us-east-1",
        environment: str = "development",
    ) -> dict:
        try:
            validated = AwsTerminateEc2Input(
                region=region,
                instance_id=instance_id,
                environment=environment,
                reason=reason,
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="aws_terminate_ec2_instance",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().terminate_ec2_instance(
                validated.region, validated.instance_id
            ),
        )
