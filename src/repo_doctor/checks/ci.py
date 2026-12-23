"""CI audit check (max_score: 20)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.github_client import GitHubAPIError
from repo_doctor.models import CheckResult, CheckStatus, Finding, FixItem, Severity

_TEST_CMD_RE = re.compile(
    r"\b(pytest|unittest|npm\s+test|npm\s+run\s+test|yarn\s+test|pnpm\s+test|vitest|jest|"
    r"go\s+test|cargo\s+(?:nextest|test)|make\s+(?:test|check)|tox|nox|mvnw?\s+(?:test|verify)|gradlew?\s+(?:test|check|build)|"
    r"rspec|phpunit|bun\s+(?:run\s+)?test|deno\s+test|dotnet\s+test|swift\s+test|flutter\s+test|mix\s+test|ctest|node\s+--test)\b",
    re.IGNORECASE,
)
_LINT_CMD_RE = re.compile(
    r"\b(ruff|flake8|mypy|eslint|prettier|black|isort|pylint|clippy|golangci-lint|biome|"
    r"shellcheck|hadolint|repo-doctor|npm\s+run\s+lint|cargo\s+clippy)\b",
    re.IGNORECASE,
)


def _discover_ci_files(repo_path: Path) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    gh_dir = repo_path / ".github" / "workflows"
    if gh_dir.is_dir():
        for p in sorted(gh_dir.iterdir()):
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}:
                found.append((p, "github_actions"))
    other = [
        (".gitlab-ci.yml", "gitlab_ci"),
        (".circleci/config.yml", "circleci"),
        ("Jenkinsfile", "jenkins"),
        (".travis.yml", "travis"),
    ]
    for rel, provider in other:
        p = repo_path / rel
        if p.is_file():
            found.append((p, provider))
    return found


def _has_push_or_pr_trigger(doc: dict[str, Any]) -> bool:
    # PyYAML 1.1 parses bare `on:` as boolean True
    on_block = doc.get("on") if "on" in doc else doc.get(True)
    if on_block is None:
        return False
    if isinstance(on_block, str):
        return on_block in {"push", "pull_request", "pull_request_target"}
    if isinstance(on_block, list):
        return any(str(x) in {"push", "pull_request", "pull_request_target"} for x in on_block)
    if isinstance(on_block, dict):
        return any(k in {"push", "pull_request", "pull_request_target"} for k in on_block)
    return False


def _extract_run_strings(node: Any) -> list[str]:
    """Every string in the document. Each container is visited once, so aliases cannot loop or multiply."""
    out: list[str] = []
    seen: set[int] = set()
    stack = [node]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, (list, dict)) and id(item) not in seen:
            seen.add(id(item))
            stack.extend(item.values() if isinstance(item, dict) else item)
    return out


def _parse_ci_yaml(raw_text: str) -> Any:
    """The CI document, reading every scalar as text.

    BaseLoader keeps `on:` a string and accepts tags such as GitLab's !reference, which safe_load calls a syntax
    error. A GitLab file may also start with a separate `spec:` document; the last mapping holds the jobs.
    """
    docs = [d for d in yaml.load_all(raw_text, Loader=yaml.BaseLoader) if d not in (None, "")]
    return next((d for d in reversed(docs) if isinstance(d, dict)), docs[-1] if docs else None)


def _describe_yaml_error(exc: Exception) -> str:
    """Where and why parsing failed, without the source line, which could hold a credential."""
    mark = getattr(exc, "problem_mark", None)
    reason = getattr(exc, "problem", None) or type(exc).__name__
    return f"{reason} (line {mark.line + 1}, column {mark.column + 1})" if mark else str(reason)


class CiCheck(BaseCheck):
    name = "ci"
    max_score = 20
    description = "Validates CI configuration syntax, push/PR triggers, test/lint steps, and optional recent GitHub Actions status."

    def run(self, context: AuditContext) -> CheckResult:
        findings: list[Finding] = []
        fixes: list[FixItem] = []

        ci_files = _discover_ci_files(context.repo_path)
        if not ci_files:
            findings.append(
                Finding(
                    id="ci-missing",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="No CI configuration found",
                    message="No GitHub Actions, GitLab CI, CircleCI, Jenkinsfile, or Travis CI config found.",
                )
            )
            fixes.append(
                FixItem(
                    id="ci-add-workflow",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="Add automated CI workflow",
                    target=".github/workflows/ci.yml",
                    rationale="Continuous integration verifies every push and pull request automatically.",
                    action_steps=[
                        "Create .github/workflows/ci.yml triggered on push and pull_request.",
                        "Run your automated test suite, linter, and `repo-doctor . --no-network --fail-under 80`.",
                    ],
                    auto_fixable=False,
                )
            )
            return CheckResult(
                name=self.name,
                status=CheckStatus.FAIL,
                raw_score=0,
                max_score=self.max_score,
                weight=float(self.max_score),
                findings=findings,
                fixes=fixes,
                metadata={"ci_files": [], "runs_tests": False, "runs_linter": False},
            )

        yaml_errors = 0
        has_trigger = False
        runs_tests = False
        runs_linter = False

        for ci_path, provider in ci_files:
            rel_path = ci_path.relative_to(context.repo_path).as_posix()
            raw_text = ci_path.read_text(encoding="utf-8", errors="ignore")

            if provider == "jenkins":
                has_trigger = True
                if _TEST_CMD_RE.search(raw_text):
                    runs_tests = True
                if _LINT_CMD_RE.search(raw_text):
                    runs_linter = True
                continue

            try:
                doc = _parse_ci_yaml(raw_text)
            except (yaml.YAMLError, RecursionError, ValueError, TypeError) as exc:
                yaml_errors += 1
                findings.append(
                    Finding(
                        id=f"ci-invalid-yaml-{ci_path.name}",
                        check=self.name,
                        severity=Severity.HIGH,
                        title="Invalid YAML syntax in CI configuration",
                        message=f"Failed to parse {rel_path}: {_describe_yaml_error(exc)}",
                        file_path=rel_path,
                    )
                )
                fixes.append(
                    FixItem(
                        id=f"ci-fix-yaml-{ci_path.name}",
                        check=self.name,
                        severity=Severity.HIGH,
                        title=f"Fix YAML syntax error in {rel_path}",
                        target=rel_path,
                        rationale="Malformed CI YAML prevents workflows from running.",
                        action_steps=[f"Validate and repair YAML syntax in {rel_path}."],
                        auto_fixable=False,
                    )
                )
                continue

            if not isinstance(doc, dict):
                yaml_errors += 1
                findings.append(
                    Finding(
                        id=f"ci-empty-yaml-{ci_path.name}",
                        check=self.name,
                        severity=Severity.HIGH,
                        title="CI YAML file is empty or not a mapping",
                        message=f"{rel_path} did not parse to a YAML mapping.",
                        file_path=rel_path,
                    )
                )
                continue

            if provider == "github_actions":
                if _has_push_or_pr_trigger(doc):
                    has_trigger = True
            else:
                has_trigger = True

            corpus = "\n".join(_extract_run_strings(doc))
            if _TEST_CMD_RE.search(corpus):
                runs_tests = True
            if _LINT_CMD_RE.search(corpus):
                runs_linter = True

        score = 5  # CI config exists
        if yaml_errors == 0:
            score += 5
        if has_trigger:
            score += 4
        elif yaml_errors == 0:
            findings.append(
                Finding(
                    id="ci-no-push-pr-trigger",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="CI workflow missing push/pull_request trigger",
                    message="No GitHub Actions workflow is configured to trigger on push or pull_request.",
                )
            )
            fixes.append(
                FixItem(
                    id="ci-add-trigger",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Add push and pull_request triggers to CI",
                    target=".github/workflows/",
                    rationale="CI should run automatically on code changes and pull requests.",
                    action_steps=["Configure `on: [push, pull_request]` in your primary workflow."],
                    auto_fixable=False,
                )
            )

        if runs_tests:
            score += 4
        elif yaml_errors == 0:
            findings.append(
                Finding(
                    id="ci-no-test-step",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="CI workflow does not invoke automated tests",
                    message="No recognizable test runner command was detected in CI steps.",
                )
            )
            fixes.append(
                FixItem(
                    id="ci-add-test-step",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Invoke automated tests in CI workflow",
                    target=".github/workflows/",
                    rationale="CI without test execution cannot catch functional regressions.",
                    action_steps=["Add a step invoking your test suite (e.g., pytest, unittest, npm test, go test)."],
                    auto_fixable=False,
                )
            )

        if runs_linter:
            score += 2
        elif yaml_errors == 0:
            findings.append(
                Finding(
                    id="ci-no-lint-step",
                    check=self.name,
                    severity=Severity.LOW,
                    title="CI workflow does not invoke a linter",
                    message="Consider adding a linter or static check (e.g. ruff, eslint, golangci-lint) to CI.",
                )
            )

        remote_failing = False
        if not context.config.no_network and context.github_owner_repo is not None:
            owner, repo = context.github_owner_repo
            try:
                client = context.get_github_client()
                default_branch = client.get_default_branch(owner, repo)
                runs = client.list_recent_workflow_runs(owner, repo, branch=default_branch, per_page=5)
                completed = [r for r in runs if r.get("status") == "completed"]
                if completed and completed[0].get("conclusion") in {"failure", "timed_out"}:
                    remote_failing = True
                    run_url = completed[0].get("html_url")
                    run_name = completed[0].get("name", "CI")
                    findings.append(
                        Finding(
                            id="ci-default-branch-failing",
                            check=self.name,
                            severity=Severity.HIGH,
                            title="Default-branch CI workflow is failing",
                            message=f"Most recent completed workflow '{run_name}' on '{default_branch}' ended with '{completed[0].get('conclusion')}'.",
                            url=run_url,
                        )
                    )
                    fixes.append(
                        FixItem(
                            id="ci-fix-default-branch",
                            check=self.name,
                            severity=Severity.HIGH,
                            title="Repair failing default-branch CI run",
                            target=run_url or ".github/workflows/",
                            rationale="A broken default branch blocks clean merges and releases.",
                            action_steps=["Inspect failing workflow logs and restore a green default-branch build."],
                            auto_fixable=False,
                        )
                    )
                    score = max(0, score - 5)
            except GitHubAPIError:
                pass

        score = min(score, self.max_score)
        if yaml_errors > 0 or score < 10:
            status = CheckStatus.FAIL
        elif remote_failing or not runs_tests or not has_trigger:
            status = CheckStatus.WARN
        else:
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
                "ci_files": [p.relative_to(context.repo_path).as_posix() for p, _ in ci_files],
                "yaml_errors": yaml_errors,
                "has_trigger": has_trigger,
                "runs_tests": runs_tests,
                "runs_linter": runs_linter,
                "remote_default_branch_failing": remote_failing,
            },
        )
