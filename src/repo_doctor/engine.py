"""Core audit engine: check orchestration, weight normalization, scoring, and safe fixes."""

from __future__ import annotations

import difflib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from repo_doctor.checks import ALL_CHECKS, CHECKS_BY_NAME, AuditContext
from repo_doctor.checks.license import can_add_mit
from repo_doctor.checks.readme import _find_readme
from repo_doctor.checks.secrets import _gitignore_covers_env
from repo_doctor.git_utils import TargetError, hide_credentials, resolve_target
from repo_doctor.models import (
    SEVERITY_ORDER,
    ApplyResult,
    AuditConfig,
    AuditReport,
    CheckResult,
    CheckStatus,
    FixItem,
    FixPatch,
    GradeBand,
)

ALLOWLISTED_SAFE_FIXES = {"gitignore_env", "scaffold_readme", "add_license"}

_ENV_GITIGNORE_BLOCK = """# Environment secrets (added by repo-doctor)
.env
.env.*
!.env.example
"""

_MIT_LICENSE_TEMPLATE = """MIT License

Copyright (c) {year} {repo_name} Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

_README_TEMPLATE = """# {repo_name}

Brief description of what `{repo_name}` does and who it is for.

## Installation

```bash
# Add installation instructions here
```

## Usage

```bash
# Add usage examples here
```

## Contributing & License

Contributions are welcome. See [LICENSE](LICENSE) for license details.
"""


def _grade_for_score(score: int) -> GradeBand:
    if score >= 85:
        return GradeBand.HEALTHY
    if score >= 60:
        return GradeBand.NEEDS_ATTENTION
    return GradeBand.CRITICAL


def compute_audit_score(
    checks: list[CheckResult],
) -> tuple[int, GradeBand, bool, list[FixItem]]:
    """Re-normalize active check weights, compute 0-100 score, apply safety cap, and sort fixes."""
    active = [c for c in checks if c.status != CheckStatus.SKIPPED]
    total_active_max = sum(c.max_score for c in active)

    for check in checks:
        if check.status == CheckStatus.SKIPPED or total_active_max <= 0:
            check.weight = 0.0
        else:
            check.weight = round((check.max_score / total_active_max) * 100.0, 2)

    if total_active_max <= 0:
        score = 0
    else:
        raw_total = sum(c.raw_score for c in active)
        score = round((raw_total / total_active_max) * 100)

    capped_by_secrets = any(
        c.name == "secrets" and bool(c.metadata.get("has_exposed_secret"))
        for c in active
    )

    if capped_by_secrets:
        score = min(score, 49)
        grade_band = GradeBand.CRITICAL
    else:
        grade_band = _grade_for_score(score)

    # Deduplicate and sort fixes by severity (CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO)
    seen: set[tuple[str, str]] = set()
    all_fixes: list[FixItem] = []
    for check in checks:
        for fix in check.fixes:
            key = (fix.id, fix.target)
            if key not in seen:
                seen.add(key)
                all_fixes.append(fix)

    all_fixes.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.check, f.id))
    return score, grade_band, capped_by_secrets, all_fixes


def _build_summary(
    repo_name: str,
    score: int,
    grade: GradeBand,
    capped: bool,
    checks: list[CheckResult],
    fixes: list[FixItem],
) -> str:
    skipped = [c.name for c in checks if c.status == CheckStatus.SKIPPED]
    failing = [c.name for c in checks if c.status == CheckStatus.FAIL]
    parts = [f"{repo_name} scored {score}/100 ({grade.value})."]
    if capped:
        parts.append("Score capped at 49 (Critical) due to exposed secrets or tracked .env files.")
    if failing:
        parts.append(f"Failing checks: {', '.join(failing)}.")
    if skipped:
        parts.append(f"Skipped checks (weights re-normalized): {', '.join(skipped)}.")
    if fixes:
        parts.append(f"{len(fixes)} prioritized fix item(s) identified.")
    else:
        parts.append("No remediation items required.")
    return " ".join(parts)


class AuditEngine:
    """Shared orchestration engine used by both the CLI and MCP server."""

    def run_audit(self, config: AuditConfig) -> AuditReport:
        if config.stale_days < 1:
            raise TargetError("stale_days must be >= 1.")

        with resolve_target(config.target, no_network=config.no_network) as resolved:
            ctx = AuditContext(
                repo_path=resolved.path,
                config=config,
                github_owner_repo=resolved.github_owner_repo,
                is_git_repo=resolved.is_git_repo,
            )
            results = [check_cls().run(ctx) for check_cls in ALL_CHECKS]
            score, grade, capped, fix_list = compute_audit_score(results)
            summary = _build_summary(resolved.repo_name, score, grade, capped, results, fix_list)
            return AuditReport(
                repo_name=resolved.repo_name,
                target=hide_credentials(config.target),
                commit_sha=resolved.commit_sha,
                audited_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                overall_score=score,
                grade_band=grade,
                capped_by_secrets=capped,
                checks=results,
                fix_list=fix_list,
                summary=summary,
            )

    def run_check(self, check_name: str, config: AuditConfig) -> CheckResult:
        if check_name not in CHECKS_BY_NAME:
            raise TargetError(f"Unknown check: {check_name}")
        if config.stale_days < 1:
            raise TargetError("stale_days must be >= 1.")

        with resolve_target(config.target, no_network=config.no_network) as resolved:
            ctx = AuditContext(
                repo_path=resolved.path,
                config=config,
                github_owner_repo=resolved.github_owner_repo,
                is_git_repo=resolved.is_git_repo,
            )
            return CHECKS_BY_NAME[check_name]().run(ctx)


def audit_repo(config: Optional[AuditConfig] = None) -> AuditReport:
    return AuditEngine().run_audit(config or AuditConfig())


def run_single_check(
    check_name: str,
    target: str = ".",
    stale_days: int = 90,
    no_network: bool = False,
    run_tests: bool = False,
) -> CheckResult:
    cfg = AuditConfig(
        target=target,
        stale_days=stale_days,
        no_network=no_network,
        run_tests=run_tests,
    )
    return AuditEngine().run_check(check_name, cfg)


def _make_unified_diff(filename: str, before: str, after: str) -> str:
    diff = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
    )
    return "".join(diff)


def _compute_safe_fix_plan(repo_path: Path, repo_name: str) -> dict[str, tuple[FixPatch, Path, str]]:
    plan: dict[str, tuple[FixPatch, Path, str]] = {}

    # 1. gitignore_env
    if not _gitignore_covers_env(repo_path):
        gi_path = repo_path / ".gitignore"
        # newline="" and surrogateescape keep the file's own line endings and any odd bytes exactly as they are.
        existing = ""
        if gi_path.is_file():
            with gi_path.open(encoding="utf-8", errors="surrogateescape", newline="") as fh:
                existing = fh.read()
        separator = "" if (not existing or existing.endswith("\n")) else "\n"
        extra_newline = "\n" if existing.strip() else ""
        addition = f"{separator}{extra_newline}{_ENV_GITIGNORE_BLOCK}"
        if "\r\n" in existing:
            addition = addition.replace("\n", "\r\n")
        new_content = existing + addition
        action = "append" if gi_path.is_file() else "create"
        patch = FixPatch(
            fix_id="gitignore_env",
            title="Add .env rules to .gitignore",
            file_path=".gitignore",
            action=action,
            diff_preview=_make_unified_diff(".gitignore", existing, new_content).encode("utf-8", "replace").decode("utf-8"),
            rationale="Prevents accidental commits of .env credential files while keeping .env.example allowed.",
            safe=True,
        )
        plan["gitignore_env"] = (patch, gi_path, new_content)

    # 2. scaffold_readme
    if _find_readme(repo_path) is None:
        readme_path = repo_path / "README.md"
        new_content = _README_TEMPLATE.format(repo_name=repo_name)
        patch = FixPatch(
            fix_id="scaffold_readme",
            title="Scaffold baseline README.md",
            file_path="README.md",
            action="create",
            diff_preview=_make_unified_diff("README.md", "", new_content),
            rationale="Creates a baseline README with title, installation, usage, and license sections.",
            safe=True,
        )
        plan["scaffold_readme"] = (patch, readme_path, new_content)

    # 3. add_license
    if can_add_mit(repo_path):
        lic_path = repo_path / "LICENSE"
        year = datetime.now(timezone.utc).year
        new_content = _MIT_LICENSE_TEMPLATE.format(year=year, repo_name=repo_name)
        patch = FixPatch(
            fix_id="add_license",
            title="Add MIT LICENSE template",
            file_path="LICENSE",
            action="create",
            diff_preview=_make_unified_diff("LICENSE", "", new_content),
            rationale="Adds a standard MIT LICENSE file at repository root.",
            safe=True,
        )
        plan["add_license"] = (patch, lic_path, new_content)

    return plan


def preview_safe_fixes(target: str = ".") -> list[FixPatch]:
    """Generate deterministic non-destructive patch previews without touching disk."""
    with resolve_target(target, no_network=True) as resolved:
        plan = _compute_safe_fix_plan(resolved.path, resolved.repo_name)
        return [entry[0] for entry in plan.values()]


def apply_safe_fixes(
    target: str = ".",
    fix_ids: Optional[list[str]] = None,
    confirm: bool = False,
) -> ApplyResult:
    """Apply allowlisted non-destructive fixes only when confirm=True."""
    requested = list(fix_ids or [])
    if not requested:
        return ApplyResult(
            applied=[],
            skipped=[],
            rejected=[],
            dry_run=not confirm,
            message="No fix_ids specified. Pass one or more of: gitignore_env, scaffold_readme, add_license.",
        )

    with resolve_target(target, no_network=True) as resolved:
        if resolved.is_temporary:
            raise TargetError("Cannot apply safe fixes to a temporary remote clone; clone locally first.")

        plan = _compute_safe_fix_plan(resolved.path, resolved.repo_name)
        applied: list[str] = []
        skipped: list[str] = []
        rejected: list[dict[str, str]] = []

        for fid in requested:
            if fid not in ALLOWLISTED_SAFE_FIXES:
                rejected.append(
                    {
                        "fix_id": fid,
                        "reason": (
                            f"Fix '{fid}' is not allowlisted for automated application. "
                            f"Allowed safe fixes: {', '.join(sorted(ALLOWLISTED_SAFE_FIXES))}."
                        ),
                    }
                )
                continue

            if fid not in plan:
                skipped.append(fid)
                continue

            if not confirm:
                skipped.append(fid)
                continue

            _, dest_path, new_content = plan[fid]
            # Extra safety guard: never overwrite existing README or LICENSE
            if fid in {"scaffold_readme", "add_license"} and dest_path.exists():
                skipped.append(fid)
                continue

            # A link could lead the write outside the repository.
            if dest_path.is_symlink():
                rejected.append({"fix_id": fid, "reason": f"{dest_path.name} is a symbolic link; edit its target yourself."})
                continue

            with dest_path.open("w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
                fh.write(new_content)
            applied.append(fid)

        if not confirm:
            msg = (
                "Dry run only (confirm=False). No files were modified. "
                "Re-run with confirm=True to apply allowlisted fixes."
            )
        elif applied:
            msg = f"Applied {len(applied)} safe fix(es): {', '.join(applied)}."
        else:
            msg = "No safe fixes were applied (already satisfied or rejected)."

        return ApplyResult(
            applied=applied,
            skipped=skipped,
            rejected=rejected,
            dry_run=not confirm,
            message=msg,
        )


def get_rubric() -> dict[str, Any]:
    """Return the structured scoring rubric for MCP resources and documentation."""
    return {
        "name": "repo-doctor-rubric",
        "version": "0.1.0",
        "formula": "round(sum(active_check.raw_score) / sum(active_check.max_score) * 100)",
        "weight_normalization": (
            "Checks with status SKIPPED are excluded and remaining active check weights "
            "are re-normalized proportionally to sum to 100."
        ),
        "grade_bands": [
            {"band": "Healthy", "min_score": 85, "max_score": 100},
            {"band": "Needs Attention", "min_score": 60, "max_score": 84},
            {"band": "Critical", "min_score": 0, "max_score": 59},
        ],
        "security_safety_cap": {
            "trigger": "Any un-ignored exposed secret or tracked .env file",
            "max_score_when_triggered": 49,
            "forced_grade_band": "Critical",
            "field": "capped_by_secrets",
        },
        "checks": [
            {
                "name": cls.name,
                "max_score": cls.max_score,
                "description": cls.description,
            }
            for cls in ALL_CHECKS
        ],
        "allowlisted_safe_fixes": sorted(ALLOWLISTED_SAFE_FIXES),
    }
