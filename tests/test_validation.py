"""
Tests for Pydantic validation schemas (Stage 2)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from pydantic import ValidationError
from src.validation.schemas import (
    AwsDescribeEc2Input,
    AwsTerminateEc2Input,
    DatabaseSelectInput,
    DatabaseWriteInput,
    GithubListBranchesInput,
    GithubMergePullRequestInput,
    NotionAppendBlockInput,
    NotionReadPageInput,
    SlackPostMessageInput,
)


class TestGithubSchemas:
    def test_valid_list_branches(self):
        m = GithubListBranchesInput(owner="octocat", repo="hello-world")
        assert m.owner == "octocat"

    def test_path_traversal_in_owner_rejected(self):
        with pytest.raises(ValidationError) as exc_info:
            GithubListBranchesInput(owner="../evil", repo="repo")
        assert "Path traversal" in str(exc_info.value)

    def test_path_traversal_in_repo_rejected(self):
        with pytest.raises(ValidationError):
            GithubListBranchesInput(owner="owner", repo="foo/bar")

    def test_valid_merge_pr(self):
        m = GithubMergePullRequestInput(owner="o", repo="r", pull_number=5)
        assert m.merge_method == "merge"

    def test_invalid_merge_method(self):
        with pytest.raises(ValidationError):
            GithubMergePullRequestInput(owner="o", repo="r", pull_number=1, merge_method="fast-forward")


class TestDatabaseSchemas:
    def test_valid_select(self):
        m = DatabaseSelectInput(query="SELECT * FROM users", max_rows=10)
        assert m.max_rows == 10
        # Environment must NOT be an LLM-controllable schema field
        assert "environment" not in DatabaseSelectInput.model_fields

    def test_non_select_rejected(self):
        with pytest.raises(ValidationError) as exc_info:
            DatabaseSelectInput(query="DELETE FROM users")
        assert "Only SELECT" in str(exc_info.value)

    def test_destructive_keyword_rejected(self):
        with pytest.raises(ValidationError):
            DatabaseSelectInput(query="SELECT 1; DROP TABLE users;--")

    def test_restricted_audit_table_blocked(self):
        with pytest.raises(ValidationError, match="restricted"):
            DatabaseSelectInput(query="SELECT * FROM audit_log")
        with pytest.raises(ValidationError, match="restricted"):
            DatabaseWriteInput(query="DELETE FROM audit_log")

    def test_max_rows_out_of_bounds(self):
        with pytest.raises(ValidationError):
            DatabaseSelectInput(query="SELECT 1", max_rows=9999)

    def test_valid_write(self):
        m = DatabaseWriteInput(query="INSERT INTO logs (msg) VALUES ('test')")
        assert m.affected_rows_estimate == 1
        assert "environment" not in DatabaseWriteInput.model_fields

    def test_ddl_in_write_rejected(self):
        with pytest.raises(ValidationError):
            DatabaseWriteInput(query="DROP TABLE users")

    def test_multi_statement_write_rejected(self):
        with pytest.raises(ValidationError):
            DatabaseWriteInput(query="INSERT INTO a VALUES (1); DELETE FROM b")


class TestNotionSlackAwsSchemas:
    def test_valid_notion_uuid(self):
        m = NotionReadPageInput(page_id="12345678-1234-1234-1234-1234567890ab")
        assert m.page_id.startswith("12345678")

    def test_invalid_notion_page_id_rejected(self):
        with pytest.raises(ValidationError):
            NotionAppendBlockInput(page_id="not-a-uuid", text="hello")

    def test_slack_channel_strips_hash(self):
        m = SlackPostMessageInput(channel="#announcements", text="Deploy complete")
        assert m.channel == "announcements"

    def test_invalid_aws_region_rejected(self):
        with pytest.raises(ValidationError):
            AwsDescribeEc2Input(region="mars-central-1")
        assert "environment" not in AwsDescribeEc2Input.model_fields

    def test_invalid_ec2_instance_id_rejected(self):
        with pytest.raises(ValidationError):
            AwsTerminateEc2Input(instance_id="bad-id", reason="cleanup unused vm")

    def test_valid_ec2_terminate_input(self):
        m = AwsTerminateEc2Input(
            instance_id="i-0abc123def4567890",
            reason="Decommissioning zombie node",
        )
        assert m.instance_id == "i-0abc123def4567890"
        assert "environment" not in AwsTerminateEc2Input.model_fields
