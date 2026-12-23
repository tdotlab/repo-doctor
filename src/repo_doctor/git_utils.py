"""Git target resolution, shallow cloning with cleanup, and tracked-file enumeration."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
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


def git_env() -> dict[str, str]:
    """Environment for Git: never prompt, and never let a surrounding hook point it at another repository."""
    env = {k: v for k, v in os.environ.items() if k not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_PREFIX"}}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def hide_credentials(value: str) -> str:
    """Drop the user:password part of any URL, so a token in a clone URL never reaches a report."""
    return re.sub(r"(\b[a-z][a-z0-9+.-]*://)[^/\s@]+@", r"\1", value, flags=re.IGNORECASE)


def _run_git(path: Path, args: list[str], timeout: int = 15) -> Optional[str]:
    try:
        proc = subprocess.run(
            # An audited repository's own config may name a program for fsmonitor; do not start it.
            ["git", "-c", "core.fsmonitor=false", *args],
            cwd=str(path),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="surrogateescape",
            env=git_env(),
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
    shown = hide_credentials(raw)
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
            original_target=shown,
            repo_name=repo_name,
            commit_sha=commit_sha,
            remote_url=remote_url,
            github_owner_repo=gh,
            is_git_repo=git_root,
            is_temporary=False,
        )
        return

    if not _looks_like_remote_target(raw):
        raise TargetError(f"Target path does not exist: {shown}")

    if no_network:
        raise TargetError(
            f"Cannot clone remote target '{shown}' while offline mode (--no-network) is enabled."
        )

    clone_url = _to_clone_url(raw)
    gh = parse_github_owner_repo(raw) or parse_github_owner_repo(clone_url)

    with tempfile.TemporaryDirectory(prefix="repo_doctor_") as tmpdir:
        dest = Path(tmpdir) / "repo"
        try:
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", "--quiet", "--", clone_url, str(dest)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                env=git_env(),
                timeout=120,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            reason = "timed out" if isinstance(exc, subprocess.TimeoutExpired) else hide_credentials(str(exc))
            raise TargetError(f"Failed to clone remote repository '{shown}': {reason}") from None

        if proc.returncode != 0 or not dest.is_dir():
            err = (proc.stderr or proc.stdout or "unknown git clone error").strip()
            raise TargetError(f"Failed to clone remote repository '{shown}': {hide_credentials(err)}")

        commit_sha = _run_git(dest, ["rev-parse", "HEAD"])
        remote_url = _run_git(dest, ["remote", "get-url", "origin"]) or clone_url
        gh = gh or parse_github_owner_repo(remote_url)
        repo_name = f"{gh[0]}/{gh[1]}" if gh else dest.name
        yield ResolvedTarget(
            path=dest,
            original_target=shown,
            repo_name=repo_name,
            commit_sha=commit_sha,
            remote_url=remote_url,
            github_owner_repo=gh,
            is_git_repo=True,
            is_temporary=True,
        )


def _load_gitignore_patterns(repo_path: Path) -> list[str]:
    """Patterns of the root .gitignore in file order, negations included."""
    gitignore = repo_path / ".gitignore"
    if not gitignore.is_file():
        return []
    try:
        lines = gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


@lru_cache(maxsize=1024)
def _pattern_regex(pattern: str) -> re.Pattern[str]:
    body = pattern.strip("/")
    # A slash at the start or in the middle ties the pattern to the directory of the .gitignore.
    anchored = "/" in pattern.rstrip("/")
    out = "" if anchored else "(?:.*/)?"
    i = 0
    while i < len(body):
        if body.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif body.startswith("**", i):
            out, i = out + ".*", i + 2
        elif body[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif body[i] == "?":
            out, i = out + "[^/]", i + 1
        elif body[i] == "[" and "]" in body[i + 2 :]:
            end = body.index("]", i + 2)
            inner = body[i + 1 : end].replace("\\", "\\\\")
            out, i = out + "[" + ("^" + inner[1:] if inner[0] in "!^" else inner) + "]", end + 1
        else:
            if body[i] == "\\" and i + 1 < len(body):
                i += 1
            out, i = out + re.escape(body[i]), i + 1
    try:
        return re.compile(out + r"\Z")
    except re.error:
        return re.compile(re.escape(body) + r"\Z")


def _matches_gitignore(rel_posix: str, patterns: list[str], is_dir: bool = False) -> bool:
    """Whether Git would ignore the path: the last matching pattern wins, and an ignored directory hides its contents."""
    parts = rel_posix.split("/")
    for depth in range(1, len(parts) + 1):
        prefix = "/".join(parts[:depth])
        directory = is_dir or depth < len(parts)
        ignored = False
        for pat in patterns:
            negated = pat.startswith("!")
            rule = pat[1:] if negated else pat
            if rule.endswith("/") and not directory:
                continue
            if _pattern_regex(rule).match(prefix):
                ignored = not negated
        if ignored:
            return True
    return False


_ALWAYS_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}


def display_path(rel: Path) -> str:
    """A path that can always be printed and saved, even when its name is not valid UTF-8."""
    return rel.as_posix().encode("utf-8", "backslashreplace").decode("utf-8")


def list_repo_files(repo_path: Path, respect_gitignore: bool = True) -> list[Path]:
    """Return sorted relative Paths of tracked files (anywhere inside a Git work tree) or walked files.

    Symlinks are left out: they can point outside the repository being audited.
    """
    out = _run_git(repo_path, ["ls-files", "-z"], timeout=60)
    if out:
        files = [
            Path(item)
            for item in out.split("\x00")
            if item and (repo_path / item).is_file() and not (repo_path / item).is_symlink()
        ]
        if files:
            return sorted(set(files))

    patterns = _load_gitignore_patterns(repo_path) if respect_gitignore else []
    collected: list[Path] = []
    for root, dirs, filenames in os.walk(repo_path):
        rel_root = Path(root).relative_to(repo_path)
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in _ALWAYS_SKIP_DIRS
            and not (respect_gitignore and _matches_gitignore((rel_root / d).as_posix(), patterns, is_dir=True))
        ]
        for fname in sorted(filenames):
            rel_file = rel_root / fname
            if (Path(root) / fname).is_symlink():
                continue
            if respect_gitignore and _matches_gitignore(rel_file.as_posix(), patterns):
                continue
            collected.append(rel_file)
    return sorted(collected)
