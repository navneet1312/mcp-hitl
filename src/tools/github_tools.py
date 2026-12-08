"""
GitHub MCP Tools
================
Registers GitHub tools with the FastMCP server.
Each tool:
  1. Validates input with Pydantic (Stage 2)
  2. Passes through the governance pipeline (Stages 3-6)

Tools:
  - github_list_branches   [LOW]
  - github_get_repo_info   [LOW]
  - github_list_commits    [LOW]
  - github_create_issue    [MODERATE]
  - github_merge_pull_request [HIGH]
"""

from __future__ import annotations

from pydantic import ValidationError

from src.adapters.github_adapter import GitHubAdapter
from src.adapters.pipeline import run_governed_tool
from src.validation.schemas import (
    GithubListBranchesInput,
    GithubGetRepoInfoInput,
    GithubListCommitsInput,
    GithubCreateIssueInput,
    GithubMergePullRequestInput,
)

# Lazy-initialized adapter (created on first use, uses GITHUB_TOKEN from env)
_adapter: GitHubAdapter | None = None


def _get_adapter() -> GitHubAdapter:
    global _adapter
    if _adapter is None:
        _adapter = GitHubAdapter()
    return _adapter


def register(mcp) -> None:
    """Register all GitHub tools with the FastMCP app."""

    @mcp.tool(description="[LOW RISK] List all branches in a GitHub repository.")
    async def github_list_branches(owner: str, repo: str) -> dict:
        try:
            validated = GithubListBranchesInput(owner=owner, repo=repo)
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="github_list_branches",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().list_branches(validated.owner, validated.repo),
        )

    @mcp.tool(description="[LOW RISK] Get metadata about a GitHub repository.")
    async def github_get_repo_info(owner: str, repo: str) -> dict:
        try:
            validated = GithubGetRepoInfoInput(owner=owner, repo=repo)
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="github_get_repo_info",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().get_repo_info(validated.owner, validated.repo),
        )

    @mcp.tool(description="[LOW RISK] List recent commits on a branch (max 50).")
    async def github_list_commits(
        owner: str, repo: str, branch: str = "main", max_count: int = 10
    ) -> dict:
        try:
            validated = GithubListCommitsInput(
                owner=owner, repo=repo, branch=branch, max_count=max_count
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="github_list_commits",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().list_commits(
                validated.owner, validated.repo, validated.branch, validated.max_count
            ),
        )

    @mcp.tool(description="[MODERATE RISK] Create a new GitHub issue. Requires human approval.")
    async def github_create_issue(
        owner: str, repo: str, title: str, body: str = "", labels: list[str] | None = None
    ) -> dict:
        try:
            validated = GithubCreateIssueInput(
                owner=owner, repo=repo, title=title, body=body, labels=labels or []
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="github_create_issue",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().create_issue(
                validated.owner, validated.repo,
                validated.title, validated.body, validated.labels
            ),
        )

    @mcp.tool(
        description="[HIGH RISK] Merge a GitHub pull request. This is irreversible and requires explicit human approval."
    )
    async def github_merge_pull_request(
        owner: str,
        repo: str,
        pull_number: int,
        merge_method: str = "merge",
        commit_message: str = "",
    ) -> dict:
        try:
            validated = GithubMergePullRequestInput(
                owner=owner,
                repo=repo,
                pull_number=pull_number,
                merge_method=merge_method,
                commit_message=commit_message,
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="github_merge_pull_request",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().merge_pull_request(
                validated.owner, validated.repo,
                validated.pull_number, validated.merge_method, validated.commit_message
            ),
        )

