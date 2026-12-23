# repo-doctor

A modular repository health auditing system featuring a single shared Python core engine, a developer/CI CLI (`repo-doctor`), a Model Context Protocol server (`repo-doctor-mcp`), and an installable Agent Skills bundle (`skills/`).

## Overview

`repo-doctor` inspects any local directory, GitHub `owner/repo`, or Git URL across six dimensions and produces a normalized `0–100` score, grade band (`Healthy`, `Needs Attention`, `Critical`), and severity-ordered fix list:

| Check | Max Score | Focus |
| :--- | :---: | :--- |
| `readme` | 15 | Root README presence, length (`> 100` chars), core sections, and broken relative Markdown links |
| `tests` | 20 | Test files, runner configs, empty test detection, and opt-in execution (`--run-tests`) |
| `ci` | 20 | CI configs, YAML syntax validation, `push`/`pull_request` triggers, test/lint steps, and optional GitHub run status |
| `license` | 10 | Root LICENSE detection, SPDX fingerprinting, and manifest (`package.json`, `pyproject.toml`, `Cargo.toml`) cross-checks |
| `secrets` | 25 | Provider tokens (AWS, GitHub, GitLab, Google, Slack, Stripe, Telegram, Anthropic, OpenAI, Hugging Face, npm, PyPI and more), private keys, database URLs with a password, high-entropy assignments, `.env` hygiene, inline suppressions, and strict redaction |
| `stale_issues` | 10 | Open GitHub issues (excluding PRs) older than `--stale-days`, gracefully skipped offline with weight re-normalization |

Any un-ignored exposed secret or tracked `.env` file activates the **Security Safety Cap**, capping `overall_score` at `49` (`Critical`, `capped_by_secrets: true`).

## Installation

Requires Python 3.11+:

```bash
pip install -e .
```

This installs both entrypoints: `repo-doctor` and `repo-doctor-mcp`.

## Usage

### CLI (`repo-doctor`)

```bash
# Audit current directory offline with terminal output
repo-doctor . --no-network --format terminal

# Audit a fixture or repository as JSON and fail CI below 80
repo-doctor tests/fixtures/healthy_repo --no-network --format json --fail-under 80

# Write a verbose Markdown report to disk
repo-doctor . --no-network --format markdown --verbose --out audit-report.md
```

Secrets are looked for in the files Git tracks now, not in earlier commits.

Exit codes: `0` = success (and score >= `--fail-under`), `1` = score below `--fail-under`, `2` = invalid target or configuration error.

### MCP Server (`repo-doctor-mcp`)

Run over `stdio` (default, zero non-protocol bytes on `stdout`) or optional `streamable-http`:

```bash
repo-doctor-mcp --transport stdio
repo-doctor-mcp --transport streamable-http --host 127.0.0.1 --port 8080
```

The HTTP transport answers only requests that name this computer (`localhost`, `127.0.0.1`), come from no other website, and are sent as `application/json`; otherwise any page open in your browser could make it run a repository's tests. Binding to another address turns the name check off and there is no sign-in, so do that only on a network you trust.

Exposes 9 tools (`audit_repo`, `check_readme`, `check_tests`, `check_ci`, `check_license`, `check_secrets`, `check_stale_issues`, `preview_safe_fixes`, `apply_safe_fixes`), 2 resources (`repo-doctor://rubric`, `repo-doctor://report/latest`), and 2 prompts (`triage-repo-health`, `remediate-secrets`).

### Agent Skills Bundle

See [skills/README.md](skills/README.md) for installing the four `SKILL.md` packages (`repo-audit-triage`, `secret-hygiene-remediation`, `ci-and-test-hardening`, and `docs-and-license-compliance`) into Codex, Claude Code, or other skill-enabled hosts.

## Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Note: `tests/fixtures/broken_repo/` intentionally contains synthetic, un-suppressed dummy secret patterns and a dummy `.env` file to validate end-to-end secret detection, redaction, and safety-cap behavior.

## Contributing & License

Pull requests and issues are welcome. Distributed under the [MIT License](LICENSE).
