---
name: ci-and-test-hardening
description: Use when tests or CI audit checks fail or warn due to missing tests, empty test files, missing runner configs, invalid CI YAML, missing push/PR triggers, or failing default-branch workflows.
---

# CI and Test Hardening

## Overview

Diagnose missing or broken test suites and CI pipelines, repair syntax and trigger gaps, add a `repo-doctor` CI quality gate, and re-verify both checks cleanly.

## Tool Routing

| Action | Primary (MCP) | CLI Fallback |
| :--- | :--- | :--- |
| Inspect tests (static) | `check_tests(target, run_tests=False)` | `repo-doctor <target> --no-network --format json` |
| Execute tests (opt-in) | `check_tests(target, run_tests=True)` | `repo-doctor <target> --no-network --run-tests` |
| Inspect CI configs | `check_ci(target, no_network=False)` | `repo-doctor <target> --format json` |

## Step-by-Step Workflow

1. **Inspect both dimensions.** Call `check_tests(target)` and `check_ci(target)` (set `no_network=True` in offline environments).
2. **Fix test suite gaps.**
   - **Zero tests:** Create a `tests/` directory with meaningful unit tests covering core modules and add runner configuration (`pyproject.toml [tool.pytest.ini_options]`, `jest.config.*`, `vitest.config.*`, `go.mod`, or `Cargo.toml`).
   - **Empty test files:** Implement real assertions or delete unused placeholder test files.
   - **Opt-in verification:** Only run `check_tests(target, run_tests=True)` after confirming the environment is safe for test execution.
3. **Fix CI configuration gaps.**
   - **Invalid YAML (`HIGH`):** Repair syntax errors in `.github/workflows/*.yml`, `.gitlab-ci.yml`, or `.circleci/config.yml` and validate YAML parsing.
   - **Missing CI or triggers:** Add a workflow triggered on `push` and `pull_request` that runs both the automated test suite and a linter (e.g., `ruff`, `eslint`, `golangci-lint`).
   - **Failing default-branch runs:** Inspect the linked workflow run URL and fix root causes before adding new jobs.
4. **Recommend a `repo-doctor` CI gate.** Add a step in the CI workflow so regressions fail builds automatically:
   ```yaml
   - name: Repository Health Gate
     run: repo-doctor . --no-network --fail-under 80
   ```
5. **Re-verify.** Re-run `check_tests` and `check_ci` to confirm both return `PASS`.

## Guardrails

- Never run untrusted repository test suites (`run_tests=True`) without user awareness.
- Do not fabricate passing tests with empty stubs or `assert True` placeholders.

## Common Mistakes

- Adding a CI file without `push`/`pull_request` triggers or without an actual test command.
- Leaving empty `test_*.py` placeholder files that fail the empty-test check.
- Using `repo-doctor` in CI without `--no-network` when no `GITHUB_TOKEN` is configured.
