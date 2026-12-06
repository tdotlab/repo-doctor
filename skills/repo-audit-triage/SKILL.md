---
name: repo-audit-triage
description: Use when the user asks to audit, health-check, grade, or score a local or remote Git repository across documentation, tests, CI, license, secrets, and issue hygiene.
---

# Repository Audit Triage

## Overview

Run a single structured repository audit, surface security caps or skipped checks prominently, and prioritize remediation by severity before proposing file changes.

## Tool Routing

| Mode | Primary (MCP) | CLI Fallback |
| :--- | :--- | :--- |
| Full audit | `audit_repo(target, stale_days=90, no_network=False, run_tests=False)` | `repo-doctor <target> --format json` |
| Offline audit | `audit_repo(target, no_network=True)` | `repo-doctor <target> --no-network --format json` |
| Scoring rules | Read resource `repo-doctor://rubric` | `repo-doctor --help` |
| Patch preview | `preview_safe_fixes(target)` | Inspect `fix_list` (`auto_fixable: true`) |

## Step-by-Step Workflow

1. **Run the audit.** Call `audit_repo` via MCP (or `repo-doctor <target> --format json` when MCP is unavailable). Keep `run_tests=False` unless the user explicitly asks to execute tests.
2. **Check safety caps and skipped checks first.**
   - If `capped_by_secrets` is `true`, state immediately that the score is capped at `49` (`Critical`) because of exposed credentials or a tracked `.env` file.
   - If any check has `status: "SKIPPED"` (e.g., `stale_issues` offline or non-GitHub remote), note the `skip_reason` and that active check weights were re-normalized to 100.
3. **Present the structured summary.** Show `overall_score`, `grade_band` (`Healthy`, `Needs Attention`, `Critical`), per-check status/scores, and the severity-ordered `fix_list` (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW`).
4. **Route to specialized remediation skills.**
   - `secrets` FAIL/WARN -> Use **secret-hygiene-remediation** first.
   - `tests` or `ci` FAIL/WARN -> Use **ci-and-test-hardening**.
   - `readme` or `license` FAIL/WARN -> Use **docs-and-license-compliance**.
5. **Preview before writing.** When `auto_fixable` items exist, call `preview_safe_fixes(target)` to show non-destructive diffs and obtain explicit confirmation before calling `apply_safe_fixes(target, fix_ids=[...], confirm=True)`.

## Guardrails

- Never print raw secret values; quote only masked tokens, file paths, and line numbers.
- Never run `apply_safe_fixes(..., confirm=True)` without showing `preview_safe_fixes` output and getting explicit user confirmation.
- Never execute repository tests (`run_tests=True` / `--run-tests`) unless explicitly requested.

## Common Mistakes

- Burying `capped_by_secrets: true` below low-severity README nits instead of leading with it.
- Treating a `SKIPPED` offline check as a failure instead of noting weight re-normalization.
- Applying safe fixes directly before previewing diffs.
