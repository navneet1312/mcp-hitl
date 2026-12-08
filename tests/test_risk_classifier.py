"""
Tests for the Risk Classification Engine (Stage 3)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from src.risk.classifier import RiskClassifier, RiskTier


@pytest.fixture
def classifier():
    return RiskClassifier()


class TestRiskClassifier:
    def test_github_list_branches_is_low(self, classifier):
        result = classifier.classify("github_list_branches", {"owner": "foo", "repo": "bar"})
        assert result.risk_tier == RiskTier.LOW
        assert not result.risk_tier.requires_approval()

    def test_github_merge_pr_is_high(self, classifier):
        result = classifier.classify("github_merge_pull_request", {"pull_number": 42})
        assert result.risk_tier == RiskTier.HIGH
        assert result.risk_tier.requires_approval()

    def test_github_create_issue_is_moderate(self, classifier):
        result = classifier.classify("github_create_issue", {"title": "test"})
        assert result.risk_tier == RiskTier.MODERATE

    def test_database_list_tables_is_low(self, classifier):
        result = classifier.classify("database_list_tables", {})
        assert result.risk_tier == RiskTier.LOW

    def test_database_select_dev_is_low(self, classifier):
        result = classifier.classify("database_select", {"environment": "development", "max_rows": 10})
        assert result.risk_tier == RiskTier.LOW

    def test_database_select_production_escalates_to_high(self, classifier):
        result = classifier.classify("database_select", {"environment": "production", "max_rows": 10})
        assert result.risk_tier == RiskTier.HIGH
        assert result.escalation_reason is not None
        assert "PRODUCTION" in result.escalation_reason.upper()

    def test_database_select_large_result_escalates_to_moderate(self, classifier):
        result = classifier.classify("database_select", {"environment": "development", "max_rows": 600})
        assert result.risk_tier == RiskTier.MODERATE

    def test_database_write_bulk_escalates_to_high(self, classifier):
        result = classifier.classify("database_write", {"environment": "development", "affected_rows_estimate": 50})
        assert result.risk_tier == RiskTier.HIGH

    def test_database_write_production_escalates_to_high(self, classifier):
        result = classifier.classify("database_write", {"environment": "production", "affected_rows_estimate": 1})
        assert result.risk_tier == RiskTier.HIGH

    def test_notion_read_low_and_append_moderate(self, classifier):
        assert classifier.classify("notion_read_page", {}).risk_tier == RiskTier.LOW
        assert classifier.classify("notion_append_block", {}).risk_tier == RiskTier.MODERATE

    def test_slack_post_escalates_on_general_or_announcement(self, classifier):
        r_dev = classifier.classify("slack_post_message", {"channel": "dev-alerts", "is_announcement": False})
        r_ann = classifier.classify("slack_post_message", {"channel": "dev-alerts", "is_announcement": True})
        r_gen = classifier.classify("slack_post_message", {"channel": "general", "is_announcement": False})
        assert r_dev.risk_tier == RiskTier.MODERATE
        assert r_ann.risk_tier == RiskTier.HIGH
        assert r_gen.risk_tier == RiskTier.HIGH

    def test_aws_risk_tiers_and_prod_escalation(self, classifier):
        assert classifier.classify("aws_list_s3_buckets", {}).risk_tier == RiskTier.LOW
        assert classifier.classify("aws_describe_ec2_instances", {"environment": "development"}).risk_tier == RiskTier.LOW
        assert classifier.classify("aws_describe_ec2_instances", {"environment": "production"}).risk_tier == RiskTier.MODERATE
        assert classifier.classify("aws_terminate_ec2_instance", {}).risk_tier == RiskTier.HIGH

    def test_unknown_tool_defaults_to_high(self, classifier):
        result = classifier.classify("totally_unknown_tool", {})
        assert result.risk_tier == RiskTier.HIGH
