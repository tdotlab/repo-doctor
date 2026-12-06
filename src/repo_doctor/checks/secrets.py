"""Secrets & .env hygiene audit check (max_score: 25) with strict redaction."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.models import CheckResult, CheckStatus, Finding, FixItem, Severity

_LOCKFILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "uv.lock",
    "poetry.lock",
    "cargo.lock",
    "gemfile.lock",
    "composer.lock",
    "pipfile.lock",
}

_BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".whl",
    ".pyc", ".pyo", ".so", ".dll", ".dylib", ".exe", ".bin",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".wav", ".avi", ".mov", ".sqlite", ".db",
}

_ENV_SAFE_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}

_SUPPRESSION_RE = re.compile(r"(#|//)\s*repo-doctor:\s*ignore\b", re.IGNORECASE)

_PROVIDER_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws-access-key", "AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    (
        "github-token",
        "GitHub Personal Access Token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("slack-token", "Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    ("stripe-live-key", "Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9A-Za-z]{16,})\b")),
    (
        "private-key",
        "Private Key Header",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
    ),
]

_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    \b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|SECRET|ACCESS_TOKEN|AUTH_TOKEN|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)[A-Z0-9_]*)\b
    \s*[:=]\s*
    ['"]([A-Za-z0-9_/+=-]{16,})['"]
    """
)

_PLACEHOLDER_HINTS = (
    "example",
    "changeme",
    "placeholder",
    "your_",
    "your-",
    "dummy",
    "fake",
    "sample",
    "replace_me",
    "todo",
    "xxxx",
    "00000000",
    "1234567890",
    "test_key",
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def redact_secret(raw: str) -> str:
    """Strictly mask a secret string so raw credentials never appear in any output."""
    if raw.startswith("-----BEGIN"):
        return f"{raw} [REDACTED]"
    if len(raw) <= 8:
        return "****"
    # Preserve short known prefix up to 4 chars (or up to '_'/'-' if <= 8 chars like sk_live_)
    prefix_len = 4
    for sep in ("_", "-"):
        idx = raw.find(sep)
        if 2 <= idx <= 7:
            prefix_len = idx + 1
            break
    prefix = raw[:prefix_len]
    suffix = raw[-4:] if len(raw) >= prefix_len + 8 else ""
    return f"{prefix}****{suffix}"


def _is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in _BINARY_EXTS:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(2048)
        return b"\x00" in chunk
    except OSError:
        return True


def _is_tracked_env_file(rel: Path) -> bool:
    name = rel.name.lower()
    if name in _ENV_SAFE_NAMES:
        return False
    return name == ".env" or name.startswith(".env.")


def _gitignore_covers_env(repo_path: Path) -> bool:
    gi = repo_path / ".gitignore"
    if not gi.is_file():
        return False
    lines = [
        ln.strip()
        for ln in gi.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    has_env = any(ln in {".env", "**/.env", "*.env"} for ln in lines)
    has_env_wild = any(ln in {".env.*", "**/.env.*", ".env*"} for ln in lines)
    return has_env and has_env_wild


class SecretsCheck(BaseCheck):
    name = "secrets"
    max_score = 25
    description = "Scans tracked files for high-confidence credentials, high-entropy secret assignments, and .env hygiene."

    def run(self, context: AuditContext) -> CheckResult:
        findings: list[Finding] = []
        fixes: list[FixItem] = []

        files = context.get_files()
        has_exposed_secret = False
        tracked_env_files: list[str] = []
        secret_hit_count = 0

        for rel in files:
            rel_posix = rel.as_posix()
            if rel.name.lower() in _LOCKFILES:
                continue

            if _is_tracked_env_file(rel):
                has_exposed_secret = True
                tracked_env_files.append(rel_posix)
                findings.append(
                    Finding(
                        id=f"secret-tracked-env-{len(tracked_env_files)}",
                        check=self.name,
                        severity=Severity.CRITICAL,
                        title="Tracked .env file detected",
                        message=f"Environment file '{rel_posix}' is committed/present in repository files and may contain credentials.",
                        file_path=rel_posix,
                        evidence="[REDACTED .env contents]",
                    )
                )
                continue

            full_path = context.repo_path / rel
            if not full_path.is_file() or _is_binary_file(full_path):
                continue

            try:
                lines = full_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            for line_no, line in enumerate(lines, start=1):
                if _SUPPRESSION_RE.search(line):
                    continue

                matched_on_line = False
                for rule_id, label, pattern in _PROVIDER_PATTERNS:
                    for match in pattern.finditer(line):
                        raw_val = match.group(1)
                        masked = redact_secret(raw_val)
                        has_exposed_secret = True
                        secret_hit_count += 1
                        matched_on_line = True
                        findings.append(
                            Finding(
                                id=f"secret-{rule_id}-{secret_hit_count}",
                                check=self.name,
                                severity=Severity.CRITICAL,
                                title=f"Potential {label} detected",
                                message=f"Detected {label} ({masked}) in {rel_posix} at line {line_no}.",
                                file_path=rel_posix,
                                line=line_no,
                                evidence=masked,
                            )
                        )

                if matched_on_line:
                    continue

                for match in _ASSIGNMENT_RE.finditer(line):
                    var_name, raw_val = match.group(1), match.group(2)
                    low_val = raw_val.lower()
                    if any(hint in low_val for hint in _PLACEHOLDER_HINTS):
                        continue
                    if shannon_entropy(raw_val) >= 3.5:
                        masked = redact_secret(raw_val)
                        has_exposed_secret = True
                        secret_hit_count += 1
                        findings.append(
                            Finding(
                                id=f"secret-high-entropy-{secret_hit_count}",
                                check=self.name,
                                severity=Severity.HIGH,
                                title="High-entropy secret assignment detected",
                                message=f"Suspicious high-entropy value for '{var_name}' ({masked}) in {rel_posix} at line {line_no}.",
                                file_path=rel_posix,
                                line=line_no,
                                evidence=f"{var_name}={masked}",
                            )
                        )

        if tracked_env_files:
            fixes.append(
                FixItem(
                    id="secrets-untrack-env",
                    check=self.name,
                    severity=Severity.CRITICAL,
                    title="Untrack committed .env file(s) and rotate secrets",
                    target=tracked_env_files[0],
                    rationale="Tracked .env files expose runtime credentials to anyone with repository access.",
                    action_steps=[
                        f"Remove from Git index: `git rm --cached {tracked_env_files[0]}`.",
                        "Rotate all credentials that appeared in the file.",
                        "Add `.env` and `.env.*` rules to `.gitignore`.",
                    ],
                    command_or_snippet=f"git rm --cached {tracked_env_files[0]}",
                    auto_fixable=False,
                )
            )

        if secret_hit_count > 0:
            fixes.append(
                FixItem(
                    id="secrets-rotate-and-remove",
                    check=self.name,
                    severity=Severity.CRITICAL,
                    title="Rotate exposed credentials and remove hardcoded secrets",
                    target="repository",
                    rationale="Hardcoded secrets in source control must be treated as compromised.",
                    action_steps=[
                        "Verify each finding (add `# repo-doctor: ignore` only for intentional dummy test fixtures).",
                        "Immediately revoke and rotate any real credentials with the provider.",
                        "Load secrets from environment variables or a secret manager instead of source files.",
                    ],
                    auto_fixable=False,
                )
            )

        env_ignored = _gitignore_covers_env(context.repo_path)
        if not env_ignored:
            findings.append(
                Finding(
                    id="secrets-gitignore-missing-env",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title=".gitignore missing .env rules",
                    message=".gitignore is missing `.env` and/or `.env.*` exclusion patterns.",
                    file_path=".gitignore",
                )
            )
            fixes.append(
                FixItem(
                    id="gitignore_env",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Add .env rules to .gitignore",
                    target=".gitignore",
                    rationale="Explicit .env exclusions prevent accidental commits of local secret files.",
                    action_steps=["Append `.env`, `.env.*`, and `!.env.example` to `.gitignore`."],
                    auto_fixable=True,
                )
            )

        if has_exposed_secret:
            score = 0
            status = CheckStatus.FAIL
        elif not env_ignored:
            score = 20
            status = CheckStatus.WARN
        else:
            score = self.max_score
            status = CheckStatus.PASS

        return CheckResult(
            name=self.name,
            status=status,
            raw_score=score,
            max_score=self.max_score,
            weight=float(self.max_score),
            findings=findings,
            fixes=fixes,
            metadata={
                "has_exposed_secret": has_exposed_secret,
                "secret_findings_count": secret_hit_count,
                "tracked_env_files": tracked_env_files,
                "gitignore_covers_env": env_ignored,
            },
        )
