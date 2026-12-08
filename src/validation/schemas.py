"""
Pydantic validation schemas for every MCP tool (Stage 2: Validation).
Each schema enforces strict types, regex patterns, path/SQL sanitization,
and boundary constraints before any business logic or external API call runs.
"""

import re
from enum import Enum
from pydantic import BaseModel, Field, field_validator
import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError


# ── Enums ─────────────────────────────────────────────────────────────────────

class Environment(str, Enum):
    """Target deployment environment — inspected by the Risk Classification Engine."""
    development = "development"
    staging = "staging"
    production = "production"


# ── GitHub Tool Schemas ───────────────────────────────────────────────────────

class GithubListBranchesInput(BaseModel):
    owner: str = Field(..., min_length=1, max_length=100, description="GitHub repository owner (user or org)")
    repo: str = Field(..., min_length=1, max_length=100, description="Repository name")

    @field_validator("owner", "repo")
    @classmethod
    def no_path_traversal(cls, v: str) -> str:
        if ".." in v or "/" in v or "\\" in v:
            raise ValueError("Path traversal characters not allowed in owner/repo names.")
        return v.strip()


class GithubGetRepoInfoInput(BaseModel):
    owner: str = Field(..., min_length=1, max_length=100)
    repo: str = Field(..., min_length=1, max_length=100)

    @field_validator("owner", "repo")
    @classmethod
    def no_path_traversal(cls, v: str) -> str:
        if ".." in v or "/" in v or "\\" in v:
            raise ValueError("Path traversal characters not allowed.")
        return v.strip()


class GithubListCommitsInput(BaseModel):
    owner: str = Field(..., min_length=1, max_length=100)
    repo: str = Field(..., min_length=1, max_length=100)
    branch: str = Field(default="main", min_length=1, max_length=255)
    max_count: int = Field(default=10, ge=1, le=50, description="Max commits to return (1-50)")

    @field_validator("owner", "repo")
    @classmethod
    def no_path_traversal(cls, v: str) -> str:
        if ".." in v or "/" in v or "\\" in v:
            raise ValueError("Path traversal characters not allowed.")
        return v.strip()


class GithubCreateIssueInput(BaseModel):
    owner: str = Field(..., min_length=1, max_length=100)
    repo: str = Field(..., min_length=1, max_length=100)
    title: str = Field(..., min_length=1, max_length=256)
    body: str = Field(default="", max_length=65536)
    labels: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("owner", "repo")
    @classmethod
    def no_path_traversal(cls, v: str) -> str:
        if ".." in v or "/" in v or "\\" in v:
            raise ValueError("Path traversal characters not allowed.")
        return v.strip()


class GithubMergePullRequestInput(BaseModel):
    owner: str = Field(..., min_length=1, max_length=100)
    repo: str = Field(..., min_length=1, max_length=100)
    pull_number: int = Field(..., ge=1, description="PR number to merge")
    merge_method: str = Field(default="merge", pattern="^(merge|squash|rebase)$")
    commit_message: str = Field(default="", max_length=4096)

    @field_validator("owner", "repo")
    @classmethod
    def no_path_traversal(cls, v: str) -> str:
        if ".." in v or "/" in v or "\\" in v:
            raise ValueError("Path traversal characters not allowed.")
        return v.strip()


# ── Database Tool Schemas (AST-validated via sqlglot) ─────────────────────────

_DISALLOWED_AST_TYPES = tuple(
    t for t in (
        getattr(exp, "Insert", None),
        getattr(exp, "Update", None),
        getattr(exp, "Delete", None),
        getattr(exp, "Drop", None),
        getattr(exp, "Alter", None),
        getattr(exp, "Create", None),
        getattr(exp, "Command", None),
        getattr(exp, "Pragma", None),
        getattr(exp, "Attach", None),
        getattr(exp, "Detach", None),
        getattr(exp, "TruncateTable", None),
    )
    if t is not None
)

_RESTRICTED_TABLES = {"audit_log", "sqlite_master", "sqlite_schema", "pg_shadow", "pg_authid"}


def _parse_single_sql_ast(sql: str) -> exp.Expression:
    """Parse SQL with sqlglot and reject syntax errors or multi-statement payloads."""
    try:
        statements = sqlglot.parse(sql.strip())
    except ParseError as exc:
        raise ValueError(f"Invalid SQL syntax: {exc}") from exc

    non_empty = [s for s in statements if s is not None]
    if len(non_empty) > 1:
        raise ValueError("Multi-statement queries are not allowed (possible SQL injection).")
    if len(non_empty) == 0:
        raise ValueError("Query must contain a valid SQL statement.")
    return non_empty[0]


def _check_restricted_tables(ast: exp.Expression) -> None:
    for tbl in ast.find_all(exp.Table):
        name = (tbl.name or "").strip().lower()
        if name in _RESTRICTED_TABLES:
            raise ValueError(f"Access to restricted system/audit table '{name}' is prohibited.")


class DatabaseSelectInput(BaseModel):
    """Schema for read-only SELECT queries validated at the SQL AST level."""
    query: str = Field(..., min_length=8, max_length=4096, description="A single SELECT SQL query")
    max_rows: int = Field(default=100, ge=1, le=1000)

    @field_validator("query")
    @classmethod
    def must_be_select(cls, v: str) -> str:
        ast = _parse_single_sql_ast(v)
        if not isinstance(ast, (exp.Select, exp.Union)):
            raise ValueError("Only SELECT queries are allowed for this tool.")
        for node in ast.walk():
            if isinstance(node, _DISALLOWED_AST_TYPES):
                raise ValueError(
                    f"Query contains disallowed SQL AST operation ({type(node).__name__})."
                )
        _check_restricted_tables(ast)
        return v


class DatabaseWriteInput(BaseModel):
    """Schema for single-statement INSERT / UPDATE / DELETE operations."""
    query: str = Field(..., min_length=10, max_length=4096)
    affected_rows_estimate: int = Field(
        default=1,
        ge=1,
        le=10000,
        description="Estimated rows affected (verified server-side via dry-run before risk triage).",
    )

    @field_validator("query")
    @classmethod
    def no_drop_truncate(cls, v: str) -> str:
        ast = _parse_single_sql_ast(v)
        if not isinstance(ast, (exp.Insert, exp.Update, exp.Delete)):
            raise ValueError(
                "Only single-statement INSERT, UPDATE, or DELETE queries are permitted; "
                "DROP / TRUNCATE / DDL statements are blocked."
            )
        _check_restricted_tables(ast)
        return v


# ── Notion Tool Schemas ───────────────────────────────────────────────────────

_NOTION_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class NotionReadPageInput(BaseModel):
    page_id: str = Field(..., description="Notion page UUID (32 hex chars or hyphenated UUID)")

    @field_validator("page_id")
    @classmethod
    def valid_notion_id(cls, v: str) -> str:
        cleaned = v.strip()
        if not _NOTION_ID_RE.match(cleaned):
            raise ValueError("Invalid Notion page_id format. Expected 32-char hex or hyphenated UUID.")
        return cleaned


class NotionAppendBlockInput(BaseModel):
    page_id: str = Field(..., description="Notion page UUID")
    text: str = Field(..., min_length=1, max_length=2000, description="Paragraph text to append")
    heading: str = Field(default="", max_length=200, description="Optional section heading")

    @field_validator("page_id")
    @classmethod
    def valid_notion_id(cls, v: str) -> str:
        cleaned = v.strip()
        if not _NOTION_ID_RE.match(cleaned):
            raise ValueError("Invalid Notion page_id format. Expected 32-char hex or hyphenated UUID.")
        return cleaned


# ── Slack Tool Schemas ────────────────────────────────────────────────────────

_SLACK_CHANNEL_RE = re.compile(r"^[a-zA-Z0-9_-]{1,80}$|^C[A-Z0-9]{8,}$")


class SlackListChannelsInput(BaseModel):
    limit: int = Field(default=50, ge=1, le=200, description="Max Slack channels to list (1-200)")
    types: str = Field(default="public_channel", pattern="^(public_channel|private_channel|public_channel,private_channel)$")


class SlackPostMessageInput(BaseModel):
    channel: str = Field(..., description="Channel name (without #) or Slack channel ID (e.g. C01234567)")
    text: str = Field(..., min_length=1, max_length=4000, description="Message body to post")
    is_announcement: bool = Field(default=False, description="True if broadcasting an org/team-wide announcement")

    @field_validator("channel")
    @classmethod
    def valid_channel(cls, v: str) -> str:
        cleaned = v.strip().lstrip("#")
        if not _SLACK_CHANNEL_RE.match(cleaned):
            raise ValueError("Invalid Slack channel name or ID.")
        return cleaned


# ── AWS Tool Schemas ──────────────────────────────────────────────────────────

_AWS_REGION_RE = re.compile(r"^[a-z]{2}-[a-z]+-\d+$")
_EC2_INSTANCE_ID_RE = re.compile(r"^i-[0-9a-f]{8,17}$")


class AwsListS3BucketsInput(BaseModel):
    region: str = Field(default="us-east-1", description="AWS region")

    @field_validator("region")
    @classmethod
    def valid_region(cls, v: str) -> str:
        cleaned = v.strip()
        if not _AWS_REGION_RE.match(cleaned):
            raise ValueError("Invalid AWS region format (expected e.g. 'us-east-1').")
        return cleaned


class AwsDescribeEc2Input(BaseModel):
    region: str = Field(default="us-east-1", description="AWS region")
    instance_ids: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("region")
    @classmethod
    def valid_region(cls, v: str) -> str:
        cleaned = v.strip()
        if not _AWS_REGION_RE.match(cleaned):
            raise ValueError("Invalid AWS region format (expected e.g. 'us-east-1').")
        return cleaned

    @field_validator("instance_ids")
    @classmethod
    def valid_instance_ids(cls, ids: list[str]) -> list[str]:
        for iid in ids:
            if not _EC2_INSTANCE_ID_RE.match(iid.strip()):
                raise ValueError(f"Malformed EC2 instance ID '{iid}'. Expected format 'i-0123456789abcdef0'.")
        return [i.strip() for i in ids]


class AwsTerminateEc2Input(BaseModel):
    region: str = Field(default="us-east-1", description="AWS region")
    instance_id: str = Field(..., description="EC2 instance ID to terminate (e.g. i-0abc123def4567890)")
    reason: str = Field(..., min_length=5, max_length=500, description="Operational justification for termination")

    @field_validator("region")
    @classmethod
    def valid_region(cls, v: str) -> str:
        cleaned = v.strip()
        if not _AWS_REGION_RE.match(cleaned):
            raise ValueError("Invalid AWS region format (expected e.g. 'us-east-1').")
        return cleaned

    @field_validator("instance_id")
    @classmethod
    def valid_instance_id(cls, v: str) -> str:
        cleaned = v.strip()
        if not _EC2_INSTANCE_ID_RE.match(cleaned):
            raise ValueError(f"Malformed EC2 instance ID '{cleaned}'. Expected format 'i-0123456789abcdef0'.")
        return cleaned
