"""Abstract Check interface and shared AuditContext."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from repo_doctor.git_utils import list_repo_files
from repo_doctor.github_client import GitHubClient
from repo_doctor.models import AuditConfig, CheckResult


@dataclass
class AuditContext:
    repo_path: Path
    config: AuditConfig
    github_owner_repo: Optional[tuple[str, str]] = None
    is_git_repo: bool = False
    github_client: Optional[GitHubClient] = None
    _cached_files: Optional[list[Path]] = field(default=None, repr=False)

    def get_files(self) -> list[Path]:
        if self._cached_files is None:
            self._cached_files = list_repo_files(self.repo_path)
        return self._cached_files

    def get_github_client(self) -> GitHubClient:
        if self.github_client is None:
            self.github_client = GitHubClient()
        return self.github_client


class BaseCheck(ABC):
    name: str
    max_score: int
    description: str = ""

    @abstractmethod
    def run(self, context: AuditContext) -> CheckResult:
        """Execute this audit check against context and return a CheckResult."""
