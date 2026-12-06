# `repo-doctor` Implementation Plan

> **For agentic workers:** Implementing via TDD (`user:test-driven-development`), Skill Authoring (`user:writing-skills`), and Verification (`user:verification-before-completion`).

**Goal:** Build `repo-doctor`, a modular repository health auditing system with a shared Python core engine, CLI (`repo-doctor`), MCP server (`repo-doctor-mcp`), and 4-skill Agent Skills bundle (`skills/`).

**Architecture:** A single shared core in `src/repo_doctor/` owns typed Pydantic schemas, target resolution/git inspection, GitHub API access, six pluggable check modules, weight-normalized scoring with secret safety capping, deterministic safe-fix patching, and reporters. Both `cli.py` and `mcp_server.py` delegate all audit and fix logic directly to `engine.py` and `checks/` without duplicating rules.

**Tech Stack:** Python 3.11+, `pydantic` (v1/v2 compatible serialization helpers), `click`, `rich`, `PyYAML`, `httpx`, `starlette` + `uvicorn` (for `streamable-http` MCP transport), stdlib `tomllib` & `unittest` (pytest-compatible test suite), and pure JSON-RPC 2.0 MCP server implementation supporting `stdio` and `streamable-http`.

## Global Constraints

- Single shared core engine; CLI and MCP server never duplicate audit logic.
- Python 3.11+, minimal dependencies (`click`, `rich`, `pydantic`, `pyyaml`, `httpx`, `starlette`, `uvicorn`).
- Strict secret redaction: never emit raw secret strings in any CLI, JSON, Markdown, or MCP output (mask e.g. `ghp_****1234`, report only `file_path` + `line`).
- Security safety cap: any un-ignored secret or committed `.env` caps `overall_score` at `49` and forces `grade_band = "Critical"` (`capped_by_secrets = True`).
- Graceful degradation: offline/non-GitHub/auth-failure in `stale_issues` returns `SKIPPED` and re-normalizes remaining active check weights to 100.
- Safe by default: `tests` check is static unless `run_tests=True` (`--run-tests`) is passed; `apply_safe_fixes` only writes allowlisted fixes (`gitignore_env`, `scaffold_readme`, `add_license`) when `confirm=True`.
- MCP stdio cleanliness: zero non-protocol bytes on `stdout`; all diagnostics go to `stderr`.
- All 4 `skills/*/SKILL.md` files must have valid YAML frontmatter (`name`, `description` starting with `"Use when..."`, trigger-only without workflow summary) and reference valid MCP tools and CLI commands.

## Review Focus

1. **PyYAML `on:` boolean coercion**: PyYAML 1.1 parses bare `on:` in `.github/workflows/*.yml` as Python `True`; `ci.py` must check both `"on"` and `True` keys so valid GitHub Actions triggers are not missed.
2. **Secret redaction completeness**: Raw secret substrings must never appear anywhere in `Finding.message`, `Finding.evidence`, `FixItem`, terminal/JSON/Markdown output, or MCP responses — even for multiline private keys or high-entropy variable assignments.
3. **Inline suppression & `.env.example` false positives**: Lines with `# repo-doctor: ignore` or `// repo-doctor: ignore` must be suppressed, and `.env.example` / `.env.sample` / `.env.template` must not be flagged as committed `.env` secrets.
4. **Remote target cleanup & invalid targets**: Non-existent local paths or malformed targets must raise a clean target error (CLI exit code `2`, MCP `isError=True`), and temporary shallow clones must always be cleaned up via context manager.
5. **Safe-fix safety boundaries**: `apply_safe_fixes` must refuse unknown/destructive `fix_ids`, must perform zero writes when `confirm=False`, and must never overwrite an existing `README.md` or `LICENSE`.

---

## Tasks & Interfaces

### Task 1: Package Scaffolding, Models, Git Utilities, GitHub Client & Test Fixtures
- **Files:** `pyproject.toml`, `src/repo_doctor/__init__.py`, `src/repo_doctor/models.py`, `src/repo_doctor/git_utils.py`, `src/repo_doctor/github_client.py`, `tests/fixtures/healthy_repo/`, `tests/fixtures/broken_repo/`
- **Produces:** `Severity`, `CheckStatus`, `GradeBand`, `AuditConfig`, `Finding`, `FixItem`, `CheckResult`, `AuditReport`, `FixPatch`, `ApplyResult`, `model_to_dict`, `model_to_json`, `TargetError`, `ResolvedTarget`, `resolve_target`, `list_repo_files`, `parse_github_owner_repo`, `GitHubClient`.

### Task 2: Six Pluggable Audit Checks
- **Files:** `src/repo_doctor/checks/base.py`, `readme.py`, `tests.py`, `ci.py`, `license.py`, `secrets.py`, `stale_issues.py`, `tests/test_checks/test_*.py`
- **Consumes:** `models.py`, `git_utils.py`, `github_client.py`.
- **Produces:** `BaseCheck`, `AuditContext`, `ReadmeCheck`, `TestsCheck`, `CiCheck`, `LicenseCheck`, `SecretsCheck`, `StaleIssuesCheck`, `ALL_CHECKS`, `redact_secret`.

### Task 3: Core Engine, Scoring, Weight Normalization & Safe Fixes
- **Files:** `src/repo_doctor/engine.py`, `tests/test_scoring.py`
- **Consumes:** `models.py`, `git_utils.py`, `checks/*`.
- **Produces:** `AuditEngine`, `audit_repo`, `run_single_check`, `preview_safe_fixes`, `apply_safe_fixes`, `get_rubric`.

### Task 4: Reporters & CLI
- **Files:** `src/repo_doctor/reporters/terminal.py`, `json_reporter.py`, `markdown.py`, `src/repo_doctor/cli.py`, `tests/test_cli.py`
- **Consumes:** `models.py`, `engine.py`, `git_utils.TargetError`.
- **Produces:** `render_terminal`, `render_json`, `render_markdown`, `main` (`repo-doctor` Click entrypoint).

### Task 5: MCP Server (`stdio` + `streamable-http`)
- **Files:** `src/repo_doctor/mcp_server.py`, `tests/test_mcp_server.py`
- **Consumes:** `models.py`, `engine.py`.
- **Produces:** `RepoDoctorMCPServer`, `create_http_app`, `main` (`repo-doctor-mcp` entrypoint).

### Task 6: Agent Skills Bundle & Validation
- **Files:** `skills/README.md`, `skills/repo-audit-triage/SKILL.md`, `skills/secret-hygiene-remediation/SKILL.md`, `skills/secret-hygiene-remediation/references/rotation-checklist.md`, `skills/ci-and-test-hardening/SKILL.md`, `skills/docs-and-license-compliance/SKILL.md`, `tests/test_skills.py`
- **Produces:** Validated `SKILL.md` packages + automated YAML/reference validation tests.

### Task 7: Repo Polish, Editable Install, End-to-End Verification & Packaging
- **Files:** `README.md`, `LICENSE`, `.gitignore`, `.github/workflows/ci.yml`
- **Verification:** Full `unittest` suite, `repo-doctor . --no-network --format terminal`, `repo-doctor tests/fixtures/broken_repo --no-network --format json`, MCP stdio cleanliness test, and `.zip` archive in `artifacts/file_generation/ttl=63d/output/repo-doctor.zip`.
