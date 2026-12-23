"""GitHub REST API client using GITHUB_TOKEN or `gh auth token` fallback."""

from __future__ import annotations

import os
import subprocess
from typing import Any, Optional

import httpx


class GitHubAPIError(RuntimeError):
    """Raised when a GitHub API request fails or cannot authenticate."""


def resolve_github_token() -> Optional[str]:
    """Resolve GitHub token from GITHUB_TOKEN env var or `gh auth token` CLI fallback."""
    env_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if env_token and env_token.strip():
        return env_token.strip()
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=5,
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return None


class GitHubClient:
    """Minimal GitHub REST client for issues and Actions workflow runs."""

    BASE_URL = "https://api.github.com"

    def __init__(self, token: Optional[str] = None, timeout: float = 10.0) -> None:
        self.token = token if token is not None else resolve_github_token()
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "repo-doctor/0.1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _get(self, path: str, params: Optional[dict[str, Any]] = None) -> Any:
        url = f"{self.BASE_URL}{path}"
        try:
            # GitHub answers 301 for a renamed repository; httpx drops the token if a redirect leaves the host.
            with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
                resp = client.get(url, headers=self._headers(), params=params)
        except httpx.HTTPError as exc:
            raise GitHubAPIError(f"GitHub network error: {exc}") from exc

        if resp.status_code == 401:
            raise GitHubAPIError("GitHub authentication failed (401 Unauthorized).")
        if resp.status_code == 403:
            raise GitHubAPIError("GitHub API rate limit or permission error (403 Forbidden).")
        if resp.status_code == 404:
            raise GitHubAPIError(f"GitHub resource not found (404): {path}")
        if resp.status_code >= 300:
            raise GitHubAPIError(f"GitHub API returned HTTP {resp.status_code}.")

        try:
            return resp.json()
        except ValueError as exc:
            raise GitHubAPIError("Invalid JSON response from GitHub API.") from exc

    def list_open_issues(self, owner: str, repo: str, max_pages: int = 3) -> list[dict[str, Any]]:
        """Fetch open issues (excluding pull requests) for owner/repo."""
        issues: list[dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            data = self._get(
                f"/repos/{owner}/{repo}/issues",
                params={"state": "open", "per_page": 100, "page": page},
            )
            if not isinstance(data, list) or not data:
                break
            for item in data:
                if isinstance(item, dict) and "pull_request" not in item:
                    issues.append(item)
            if len(data) < 100:
                break
        return issues

    def get_default_branch(self, owner: str, repo: str) -> Optional[str]:
        data = self._get(f"/repos/{owner}/{repo}")
        if isinstance(data, dict):
            branch = data.get("default_branch")
            if isinstance(branch, str) and branch:
                return branch
        return None

    def list_recent_workflow_runs(
        self, owner: str, repo: str, branch: Optional[str] = None, per_page: int = 10
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": per_page}
        if branch:
            params["branch"] = branch
        data = self._get(f"/repos/{owner}/{repo}/actions/runs", params=params)
        if isinstance(data, dict) and isinstance(data.get("workflow_runs"), list):
            return data["workflow_runs"]
        return []
