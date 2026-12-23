"""Tests audit check (max_score: 20) with static detection and opt-in execution."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Optional

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.git_utils import display_path
from repo_doctor.models import CheckResult, CheckStatus, Finding, FixItem, Severity

_TEST_DIRS = {"tests", "test", "__tests__", "spec"}
_SOURCE_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".rb", ".java", ".kt", ".cs", ".php",
    ".c", ".cc", ".cpp", ".swift", ".lua", ".sh", ".ex", ".exs", ".dart",
}
_PYTEST_STYLE_RE = re.compile(r"^(?:async\s+)?def\s+test_|^\s*(?:import|from)\s+pytest\b", re.MULTILINE)


def _is_test_file(rel: Path) -> bool:
    parts = {p.lower() for p in rel.parts[:-1]}
    if "fixtures" in parts:
        return False
    name = rel.name
    lower = name.lower()
    if lower in {"__init__.py", "conftest.py"}:
        return False
    if lower.startswith("test_") and rel.suffix == ".py":
        return True
    if lower.endswith("_test.py") or lower.endswith("_test.go") or lower.endswith("_test.rs"):
        return True
    if ".test." in lower or ".spec." in lower:
        return True
    if parts & _TEST_DIRS and rel.suffix in _SOURCE_EXTS:
        return True
    return False


def _is_empty_test_file(path: Path) -> bool:
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    meaningful = [
        ln.strip()
        for ln in content.splitlines()
        if ln.strip() and not ln.strip().startswith(("#", "//", "/*", "*"))
    ]
    return len(meaningful) == 0


def _detect_test_configs(repo_path: Path) -> list[str]:
    configs: list[str] = []
    direct = [
        "pytest.ini",
        "tox.ini",
        "jest.config.js",
        "jest.config.ts",
        "jest.config.mjs",
        "jest.config.cjs",
        "vitest.config.ts",
        "vitest.config.js",
        "vitest.config.mts",
        "Cargo.toml",
        "go.mod",
        "phpunit.xml",
    ]
    for name in direct:
        if (repo_path / name).is_file():
            configs.append(name)

    pyproject = repo_path / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            if "pytest" in (data.get("tool") or {}):
                configs.append("pyproject.toml [tool.pytest]")
        except (OSError, ValueError, TypeError, RecursionError):
            pass

    setup_cfg = repo_path / "setup.cfg"
    if setup_cfg.is_file():
        if "[tool:pytest]" in setup_cfg.read_text(encoding="utf-8", errors="ignore"):
            configs.append("setup.cfg [tool:pytest]")

    pkg_json = repo_path / "package.json"
    if pkg_json.is_file():
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
            scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
            test_script = scripts.get("test", "") if isinstance(scripts, dict) else ""
            if isinstance(test_script, str) and test_script.strip() and "no test specified" not in test_script.lower():
                configs.append("package.json [scripts.test]")
        except (OSError, ValueError, RecursionError):
            pass

    return configs


def _select_test_command(repo_path: Path, configs: list[str], test_files: list[Path]) -> Optional[list[str]]:
    has_python_tests = any(f.suffix == ".py" for f in test_files)
    if has_python_tests:
        # unittest collects nothing from pytest-style functions and, before Python 3.12, still reports success.
        needs_pytest = any(
            _PYTEST_STYLE_RE.search((repo_path / f).read_text(encoding="utf-8", errors="ignore"))
            for f in test_files
            if f.suffix == ".py"
        )
        if shutil.which("pytest") and (needs_pytest or any("pytest" in c for c in configs)):
            return ["pytest"]
        if needs_pytest:
            return None
        return [sys.executable, "-m", "unittest", "discover", "-s", "tests"] if (repo_path / "tests").is_dir() else [sys.executable, "-m", "unittest", "discover"]
    if (repo_path / "package.json").is_file() and shutil.which("npm"):
        return ["npm", "test"]
    if (repo_path / "go.mod").is_file() and shutil.which("go"):
        return ["go", "test", "./..."]
    if (repo_path / "Cargo.toml").is_file() and shutil.which("cargo"):
        return ["cargo", "test"]
    return None


def _run_suite(cmd: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess[str]:
    """Run the suite in its own process group, so a timeout also ends whatever the suite started."""
    executable = shutil.which(cmd[0]) or cmd[0]  # npm is npm.cmd on Windows
    proc = subprocess.Popen(
        [executable, *cmd[1:]],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,  # never the MCP protocol stream
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        start_new_session=os.name != "nt",
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except BaseException:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        proc.kill()
        proc.wait()
        for pipe in (proc.stdout, proc.stderr):
            pipe.close()
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def _not_run(reason: str) -> Finding:
    return Finding(
        id="tests-not-executed",
        check="tests",
        severity=Severity.MEDIUM,
        title="Test suite was not executed",
        message=f"--run-tests was requested, but nothing ran. {reason}",
    )


class TestsCheck(BaseCheck):
    name = "tests"
    max_score = 20
    description = "Detects test files and runner configurations; supports opt-in test execution."

    def run(self, context: AuditContext) -> CheckResult:
        findings: list[Finding] = []
        fixes: list[FixItem] = []

        files = context.get_files()
        test_files = [f for f in files if _is_test_file(f)]
        empty_test_files = [f for f in test_files if _is_empty_test_file(context.repo_path / f)]
        non_empty_test_files = [f for f in test_files if f not in empty_test_files]
        configs = _detect_test_configs(context.repo_path)

        metadata: dict[str, object] = {
            "test_file_count": len(test_files),
            "non_empty_test_file_count": len(non_empty_test_files),
            "empty_test_files": [display_path(f) for f in empty_test_files],
            "runner_configs": configs,
            "executed": False,
        }

        if not test_files:
            findings.append(
                Finding(
                    id="tests-none-found",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="No test files found",
                    message="Repository contains zero detectable test files or test directories.",
                )
            )
            fixes.append(
                FixItem(
                    id="tests-add-suite",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="Add an automated test suite",
                    target="tests/",
                    rationale="Automated tests catch regressions early and enable safe refactoring.",
                    action_steps=[
                        "Create a tests/ directory with unit tests covering core modules.",
                        "Configure a test runner (e.g., pytest, unittest, jest, vitest, or go test).",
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
                metadata=metadata,
            )

        score = 0
        if non_empty_test_files:
            has_test_dir = any((context.repo_path / d).is_dir() for d in _TEST_DIRS)
            score += 10 if (len(non_empty_test_files) >= 2 or has_test_dir) else 7
        else:
            findings.append(
                Finding(
                    id="tests-all-empty",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="All detected test files are empty",
                    message="Test files exist, but none contain executable test assertions.",
                )
            )

        for ef in empty_test_files:
            findings.append(
                Finding(
                    id=f"tests-empty-{ef.name}",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Empty test file detected",
                    message=f"Test file '{display_path(ef)}' has no executable test code.",
                    file_path=display_path(ef),
                )
            )
        if empty_test_files:
            fixes.append(
                FixItem(
                    id="tests-fill-empty-files",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Implement or remove empty test files",
                    target=display_path(empty_test_files[0]),
                    rationale="Empty test files give a false sense of coverage.",
                    action_steps=[
                        f"Add real test cases to or delete empty test file '{display_path(ef)}'."
                        for ef in empty_test_files[:5]
                    ],
                    auto_fixable=False,
                )
            )

        score += max(0, 4 - 2 * len(empty_test_files))

        if configs:
            score += 6
        else:
            findings.append(
                Finding(
                    id="tests-no-runner-config",
                    check=self.name,
                    severity=Severity.LOW,
                    title="No test runner configuration detected",
                    message="No pytest.ini, pyproject.toml [tool.pytest], jest/vitest config, Cargo.toml, or go.mod found.",
                )
            )
            fixes.append(
                FixItem(
                    id="tests-add-runner-config",
                    check=self.name,
                    severity=Severity.LOW,
                    title="Add explicit test runner configuration",
                    target="pyproject.toml",
                    rationale="Explicit runner configuration ensures consistent local and CI test discovery.",
                    action_steps=["Add [tool.pytest.ini_options] in pyproject.toml or equivalent runner config."],
                    auto_fixable=False,
                )
            )

        run_failed = False
        if context.config.run_tests:
            cmd = _select_test_command(context.repo_path, configs, non_empty_test_files)
            if cmd:
                metadata["executed"] = True
                metadata["command"] = " ".join(cmd)
                try:
                    proc = _run_suite(cmd, context.repo_path, context.config.test_timeout)
                    metadata["exit_code"] = proc.returncode
                    metadata["passed"] = proc.returncode == 0
                    if proc.returncode != 0:
                        run_failed = True
                        tail = (proc.stderr or proc.stdout or "").strip()[-400:]
                        findings.append(
                            Finding(
                                id="tests-execution-failed",
                                check=self.name,
                                severity=Severity.HIGH,
                                title="Test suite execution failed",
                                message=f"Running `{' '.join(cmd)}` exited with code {proc.returncode}.",
                                evidence=tail or f"exit code {proc.returncode}",
                            )
                        )
                        fixes.append(
                            FixItem(
                                id="tests-fix-failures",
                                check=self.name,
                                severity=Severity.HIGH,
                                title="Fix failing automated tests",
                                target="tests/",
                                rationale="Failing tests block reliable releases and CI gates.",
                                action_steps=[f"Run `{' '.join(cmd)}` locally and resolve failing assertions."],
                                command_or_snippet=" ".join(cmd),
                                auto_fixable=False,
                            )
                        )
                        score = max(0, score - 8)
                except OSError as exc:
                    metadata["executed"] = False
                    findings.append(_not_run(f"`{cmd[0]}` could not be started: {exc.strerror or exc}."))
                except subprocess.TimeoutExpired:
                    run_failed = True
                    metadata["exit_code"] = -1
                    metadata["passed"] = False
                    findings.append(
                        Finding(
                            id="tests-execution-timeout",
                            check=self.name,
                            severity=Severity.HIGH,
                            title="Test suite timed out",
                            message=f"Test command timed out after {context.config.test_timeout}s.",
                        )
                    )
                    score = max(0, score - 8)
            else:
                findings.append(_not_run("No installed runner fits these tests (for example, pytest-style tests without pytest)."))

        score = min(score, self.max_score)
        if run_failed or not non_empty_test_files or score < 10:
            status = CheckStatus.FAIL
        elif score >= 16 and not empty_test_files:
            status = CheckStatus.PASS
        else:
            status = CheckStatus.WARN

        return CheckResult(
            name=self.name,
            status=status,
            raw_score=score,
            max_score=self.max_score,
            weight=float(self.max_score),
            findings=findings,
            fixes=fixes,
            metadata=metadata,
        )
