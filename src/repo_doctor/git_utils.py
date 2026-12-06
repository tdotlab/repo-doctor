"""Git target resolution, shallow cloning with cleanup, and tracked-file enumeration."""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional


class TargetError(ValueError):
    """Raised when an audit target cannot be resolved or accessed."""


@dataclass
class ResolvedTarget:
    path: Path
    original_target: str
    repo_name: str
    commit_sha: Optional[str]
    remote_url: Optional[str]
    github_owner_repo: Optional[tuple[str, str]]
    is_git_repo: bool
    is_temporary: bool = False


_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_GITHUB_HTTPS_RE = re.compile(
    r"^https?://(?:[^@]+@)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_GITHUB_SSH_RE = re.compile(
    r"^(?:ssh://)?git@github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_REMOTE_URL_RE = re.compile(r"^(https?://|ssh://|git://|git@)")


def parse_github_owner_repo(value: Optional[str]) -> Optional[tuple[str, str]]:
    """Extract (owner, repo) from GitHub URL, SSH remote, or owner/repo shorthand."""
    if not value:
        return None
    cleaned = value.strip()
    m = _GITHUB_HTTPS_RE.match(cleaned)
    if m:
        return m.group(1), m.group(2)
    m = _GITHUB_SSH_RE.match(cleaned)
    if m:
        return m.group(1), m.group(2)
    if _OWNER_REPO_RE.match(cleaned) and not cleaned.startswith("."):
        owner, repo = cleaned.split("/", 1)
        return owner, repo.removesuffix(".git")
    return None


def is_git_repo_root(path: Path) -> bool:
    """Return True if path itself is the root of a Git repository."""
    return (path / ".git").exists()


def _run_git(path: Path, args: list[str], timeout: int = 15) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(path),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def _looks_like_remote_target(target: str) -> bool:
    if _REMOTE_URL_RE.match(target):
        return True
    if _OWNER_REPO_RE.match(target) and not target.startswith(".") and not target.startswith("/"):
        return True
    return False


def _to_clone_url(target: str) -> str:
    if _REMOTE_URL_RE.match(target):
        return target
    if _OWNER_REPO_RE.match(target):
        return f"https://github.com/{target}.git"
    return target


@contextmanager
def resolve_target(target: str, no_network: bool = False) -> Iterator[ResolvedTarget]:
    """Resolve a local directory, owner/repo shorthand, or Git URL into a local path."""
    if not target or not target.strip():
        raise TargetError("Target path or repository identifier cannot be empty.")

    raw = target.strip()
    local_candidate = Path(os.path.expanduser(raw))

    if local_candidate.exists():
        if not local_candidate.is_dir():
            raise TargetError(f"Target path is not a directory: {raw}")
        resolved_path = local_candidate.resolve()
        git_root = is_git_repo_root(resolved_path)
        commit_sha = _run_git(resolved_path, ["rev-parse", "HEAD"]) if git_root else None
        remote_url = _run_git(resolved_path, ["remote", "get-url", "origin"]) if git_root else None
        gh = parse_github_owner_repo(remote_url)
        repo_name = f"{gh[0]}/{gh[1]}" if gh else resolved_path.name
        yield ResolvedTarget(
            path=resolved_path,
            original_target=raw,
            repo_name=repo_name,
            commit_sha=commit_sha,
            remote_url=remote_url,
            github_owner_repo=gh,
            is_git_repo=git_root,
            is_temporary=False,
        )
        return

    if not _looks_like_remote_target(raw):
        raise TargetError(f"Target path does not exist: {raw}")

    if no_network:
        raise TargetError(
            f"Cannot clone remote target '{raw}' while offline mode (--no-network) is enabled."
        )

    clone_url = _to_clone_url(raw)
    gh = parse_github_owner_repo(raw) or parse_github_owner_repo(clone_url)

    with tempfile.TemporaryDirectory(prefix="repo_doctor_") as tmpdir:
        dest = Path(tmpdir) / "repo"
        try:
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", "--quiet", clone_url, str(dest)],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TargetError(f"Failed to clone remote repository '{raw}': {exc}") from exc

        if proc.returncode != 0 or not dest.is_dir():
            err = (proc.stderr or proc.stdout or "unknown git clone error").strip()
            raise TargetError(f"Failed to clone remote repository '{raw}': {err}")

        commit_sha = _run_git(dest, ["rev-parse", "HEAD"])
        remote_url = _run_git(dest, ["remote", "get-url", "origin"]) or clone_url
        gh = gh or parse_github_owner_repo(remote_url)
        repo_name = f"{gh[0]}/{gh[1]}" if gh else dest.name
        yield ResolvedTarget(
            path=dest,
            original_target=raw,
            repo_name=repo_name,
            commit_sha=commit_sha,
            remote_url=remote_url,
            github_owner_repo=gh,
            is_git_repo=True,
            is_temporary=True,
        )


def _load_gitignore_patterns(repo_path: Path) -> list[str]:
    gitignore = repo_path / ".gitignore"
    if not gitignore.is_file():
        return []
    patterns: list[str] = []
    try:
        for line in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("!"):
                continue
            patterns.append(stripped)
    except OSError:
        return []
    return patterns


def _matches_gitignore(rel_posix: str, patterns: list[str]) -> bool:
    parts = rel_posix.split("/")
    for pat in patterns:
        clean = pat.rstrip("/")
        if fnmatch.fnmatch(rel_posix, clean) or fnmatch.fnmatch(parts[-1], clean):
            return True
        if any(fnmatch.fnmatch(p, clean) for p in parts[:-1]):
            return True
    return False


_ALWAYS_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}


def list_repo_files(repo_path: Path, respect_gitignore: bool = True) -> list[Path]:
    """Return sorted relative Paths of tracked files (git repo root) or walked files."""
    if is_git_repo_root(repo_path):
        out = _run_git(repo_path, ["ls-files", "-z"])
        if out:
            files = [
                Path(item)
                for item in out.split("\x00")
                if item and (repo_path / item).is_file()
            ]
            if files:
                return sorted(files)

    patterns = _load_gitignore_patterns(repo_path) if respect_gitignore else []
    collected: list[Path] = []
    for root, dirs, filenames in os.walk(repo_path):
        rel_root = Path(root).relative_to(repo_path)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in _ALWAYS_SKIP_DIRS:
                continue
            rel_dir = (rel_root / d).as_posix() if rel_root != Path(".") else d
            if respect_gitignore and _matches_gitignore(rel_dir, patterns):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fname in sorted(filenames):
            rel_file = rel_root / fname if rel_root != Path(".") else Path(fname)
            rel_posix = rel_file.as_posix()
            if respect_gitignore and _matches_gitignore(rel_posix, patterns):
                continue
            collected.append(rel_file)
    return sorted(collected)
