"""Secrets & .env hygiene audit check (max_score: 25) with strict redaction."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.git_utils import _load_gitignore_patterns, _matches_gitignore, display_path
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

_ENV_SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist")

_SUPPRESSION_RE = re.compile(r"(#|//)\s*repo-doctor:\s*ignore\b", re.IGNORECASE)

_PROVIDER_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws-access-key", "AWS Access Key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    (
        "github-token",
        "GitHub Personal Access Token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("slack-token", "Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b")),
    ("stripe-live-key", "Stripe Live Secret Key", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{16,})\b")),
    (
        "private-key",
        "Private Key Header",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)"),
    ),
    ("gitlab-token", "GitLab Token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})")),
    ("google-api-key", "Google API Key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])")),
    ("google-oauth", "Google OAuth Secret", re.compile(r"\b(GOCSPX-[0-9A-Za-z_-]{28}|1//0[0-9A-Za-z_-]{40,})(?![0-9A-Za-z_-])")),
    ("telegram-token", "Telegram Bot Token", re.compile(r"(?<![0-9A-Za-z])([0-9]{8,10}:AA[0-9A-Za-z_-]{33})(?![0-9A-Za-z_-])")),
    ("anthropic-key", "Anthropic API Key", re.compile(r"\b(sk-ant-[0-9A-Za-z_-]{24,})")),
    ("openrouter-key", "OpenRouter API Key", re.compile(r"\b(sk-or-v1-[0-9a-f]{64})\b")),
    ("openai-key", "OpenAI API Key", re.compile(r"\b(sk-(?:proj|svcacct|admin)-[0-9A-Za-z_-]{40,}|sk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20})")),
    ("huggingface-token", "Hugging Face Token", re.compile(r"\b(hf_[0-9A-Za-z]{34})\b")),
    ("npm-token", "npm Token", re.compile(r"\b(npm_[0-9A-Za-z]{36})\b")),
    ("pypi-token", "PyPI Token", re.compile(r"\b(pypi-AgEI[0-9A-Za-z_-]{50,})")),
    ("sendgrid-key", "SendGrid API Key", re.compile(r"\b(SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43})(?![0-9A-Za-z_-])")),
    ("digitalocean-token", "DigitalOcean Token", re.compile(r"\b(do[opr]_v1_[0-9a-f]{64})\b")),
    ("slack-webhook", "Slack Webhook", re.compile(r"(https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]{20,})")),
]

# A database URL with its password written in, as hosted Postgres and Redis providers hand them out.
_DATABASE_URL_RE = re.compile(
    r"\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)(?:\+\w+)?://[^\s:/@'\"]*:([^\s@/'\"]{8,})@([^\s:/?'\"]+)", re.IGNORECASE
)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "db", "database", "postgres", "mysql", "redis", "mongo", "host"}

_SECRET_NAME = r"[A-Z0-9_]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY)[A-Z0-9_]*"
_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    \b(""" + _SECRET_NAME + r""")\b
    ['"]?\s*(?::=|=>|[:=])\s*              # NAME = "x", "name": "x", name := "x"
    ['"]([A-Za-z0-9_/+=-]{16,})['"]
    """
)

# NAME=value without quotes means something only in files made of settings.
_BARE_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    ^\s*(?:-\s+)?(?:(?:export|env|arg|set)\s+)?
    (""" + _SECRET_NAME + r""")
    \s*[:=]\s*
    ([A-Za-z0-9_+=-]{16,})\s*(?:\#.*)?$
    """
)
_SETTINGS_EXTS = {".env", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".properties", ".toml", ".sh", ".bash", ".zsh"}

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


# "access-token-required" and "passwordResetRequested" are words, not credentials.
_WORDS_RE = re.compile(r"(?:[A-Z]?[a-z]+|[A-Z]+)(?:[-_/.](?:[A-Z]?[a-z]+|[A-Z]+))+|[a-z]+(?:[A-Z][a-z]{2,})+")


# TOKEN_SHA256, secret_id or PASSWORD_URL name something about a credential rather than the credential.
_ABOUT_RE = re.compile(r"(?:sha_?\d*|md5|hash|digest|checksum|fingerprint|_id|_ur[li]|endpoint|_name|_path|_file|_type)$", re.IGNORECASE)


def _looks_random(name: str, value: str) -> bool:
    if _ABOUT_RE.search(name):
        return False
    if any(hint in value.lower() for hint in _PLACEHOLDER_HINTS) or _WORDS_RE.fullmatch(value):
        return False
    return shannon_entropy(value) >= 3.5


def _is_real_password(value: str) -> bool:
    if value[0] in "$<{[%*" or any(hint in value.lower() for hint in (*_PLACEHOLDER_HINTS, "password", "secret")):
        return False
    return shannon_entropy(value) >= 2.75


def _is_filler(token: str) -> bool:
    """Whether a provider-shaped token is documentation filler such as ghp_xxxxxxxx."""
    return not token.startswith("-----") and len(set(token[-16:].lower())) <= 3


def _is_settings_file(rel: Path) -> bool:
    name = rel.name.lower()
    return rel.suffix.lower() in _SETTINGS_EXTS or name.startswith((".env", "dockerfile")) or name == ".npmrc"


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


def mask_unknown(raw: str) -> str:
    """Mask a value of no known format. Half of a 16-character password would be too much to show."""
    return f"****{raw[-4:]}" if len(raw) >= 32 else "****"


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
    if name.endswith(_ENV_SAFE_SUFFIXES):
        return False
    return name == ".env" or name.startswith(".env.")


def _gitignore_covers_env(repo_path: Path) -> bool:
    patterns = _load_gitignore_patterns(repo_path)
    return all(_matches_gitignore(name, patterns) for name in (".env", ".env.local", ".env.production"))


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
            rel_posix = display_path(rel)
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

            settings_file = _is_settings_file(rel)
            for line_no, line in enumerate(lines, start=1):
                if _SUPPRESSION_RE.search(line):
                    continue

                matched_on_line = False
                for rule_id, label, pattern in _PROVIDER_PATTERNS:
                    for match in pattern.finditer(line):
                        raw_val = match.group(1)
                        if _is_filler(raw_val):
                            continue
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

                candidates = [(m.group(1), m.group(2)) for m in _ASSIGNMENT_RE.finditer(line) if _looks_random(m.group(1), m.group(2))]
                if not candidates and settings_file and (m := _BARE_ASSIGNMENT_RE.match(line)):
                    value = m.group(2)
                    if _looks_random(m.group(1), value) and re.search(r"\d", value) and re.search(r"[A-Za-z]", value):
                        candidates.append((m.group(1), value))
                for m in _DATABASE_URL_RE.finditer(line):
                    if m.group(3).lower() not in _LOCAL_HOSTS and "example" not in m.group(3).lower() and _is_real_password(m.group(2)):
                        candidates.append((f"{m.group(1)} URL password", m.group(2)))

                for var_name, raw_val in candidates:
                    masked = mask_unknown(raw_val)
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
