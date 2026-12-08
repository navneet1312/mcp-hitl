"""
GitHub Adapter
==============
Wraps PyGithub with non-blocking asyncio.to_thread execution,
rate-limit awareness, and exponential backoff retries.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from functools import wraps
from typing import Callable, TypeVar

from github import Github, GithubException, RateLimitExceededException
from github.Repository import Repository

logger = logging.getLogger("mcp-hitl.github")
T = TypeVar("T")

_MAX_RETRIES = 3
_BACKOFF_BASE = 1.0


def _with_retry(fn: Callable[..., T]) -> Callable[..., T]:
    """Retry transient GitHub 5xx and rate-limit errors with exponential backoff."""
    @wraps(fn)
    def wrapper(*args, **kwargs) -> T:
        last_exc: Exception | None = None
        for attempt in range(_MAX_RETRIES):
            try:
                return fn(*args, **kwargs)
            except RateLimitExceededException as e:
                reset_ts = int(e.headers.get("x-ratelimit-reset", time.time() + 5))
                wait = min(max(reset_ts - int(time.time()), 1), 30)
                logger.warning("GitHub rate limit hit — sleeping %ss before retry.", wait)
                time.sleep(wait)
                last_exc = e
            except GithubException as e:
                if e.status and e.status < 500:
                    msg = e.data.get("message", str(e.data)) if isinstance(e.data, dict) else str(e.data)
                    raise RuntimeError(f"GitHub API error {e.status}: {msg}") from e
                backoff = _BACKOFF_BASE * (2 ** attempt)
                logger.warning(
                    "GitHub transient error (attempt %d/%d), retrying in %ss",
                    attempt + 1,
                    _MAX_RETRIES,
                    backoff,
                )
                time.sleep(backoff)
                last_exc = e
        raise RuntimeError(f"GitHub API failed after {_MAX_RETRIES} attempts: {last_exc}") from last_exc
    return wrapper


class GitHubAdapter:
    def __init__(self, token: str | None = None):
        _token = token or os.getenv("GITHUB_TOKEN", "")
        if not _token or "your_" in _token:
            raise EnvironmentError(
                "GITHUB_TOKEN is not configured. Set a real Personal Access Token in .env "
                "(https://github.com/settings/tokens)."
            )
        self._client = Github(_token)

    @_with_retry
    def _get_repo(self, owner: str, repo: str) -> Repository:
        return self._client.get_repo(f"{owner}/{repo}")

    @_with_retry
    def _list_branches_sync(self, owner: str, repo: str) -> list[dict]:
        r = self._get_repo(owner, repo)
        return [{"name": b.name, "sha": b.commit.sha[:8]} for b in r.get_branches()]

    @_with_retry
    def _get_repo_info_sync(self, owner: str, repo: str) -> dict:
        r = self._get_repo(owner, repo)
        return {
            "full_name": r.full_name,
            "description": r.description,
            "default_branch": r.default_branch,
            "stars": r.stargazers_count,
            "forks": r.forks_count,
            "open_issues": r.open_issues_count,
            "language": r.language,
            "private": r.private,
            "url": r.html_url,
        }

    @_with_retry
    def _list_commits_sync(self, owner: str, repo: str, branch: str, max_count: int) -> list[dict]:
        r = self._get_repo(owner, repo)
        results = []
        for i, c in enumerate(r.get_commits(sha=branch)):
            if i >= max_count:
                break
            results.append({
                "sha": c.sha[:8],
                "message": c.commit.message.split("\n")[0][:100],
                "author": c.commit.author.name,
                "date": c.commit.author.date.isoformat(),
            })
        return results

    @_with_retry
    def _create_issue_sync(self, owner: str, repo: str, title: str, body: str, labels: list[str]) -> dict:
        r = self._get_repo(owner, repo)
        issue = r.create_issue(title=title, body=body, labels=labels)
        return {"number": issue.number, "title": issue.title, "url": issue.html_url, "state": issue.state}

    @_with_retry
    def _merge_pr_sync(
        self, owner: str, repo: str, pull_number: int, merge_method: str, commit_message: str
    ) -> dict:
        r = self._get_repo(owner, repo)
        pr = r.get_pull(pull_number)
        result = pr.merge(
            merge_method=merge_method,
            commit_message=commit_message or f"Merge PR #{pull_number}",
        )
        return {"merged": result.merged, "sha": result.sha, "message": result.message}

    async def list_branches(self, owner: str, repo: str) -> list[dict]:
        return await asyncio.to_thread(self._list_branches_sync, owner, repo)

    async def get_repo_info(self, owner: str, repo: str) -> dict:
        return await asyncio.to_thread(self._get_repo_info_sync, owner, repo)

    async def list_commits(self, owner: str, repo: str, branch: str, max_count: int) -> list[dict]:
        return await asyncio.to_thread(self._list_commits_sync, owner, repo, branch, max_count)

    async def create_issue(self, owner: str, repo: str, title: str, body: str, labels: list[str]) -> dict:
        return await asyncio.to_thread(self._create_issue_sync, owner, repo, title, body, labels)

    async def merge_pull_request(
        self, owner: str, repo: str, pull_number: int, merge_method: str, commit_message: str
    ) -> dict:
        return await asyncio.to_thread(
            self._merge_pr_sync, owner, repo, pull_number, merge_method, commit_message
        )
