---
name: secret-hygiene-remediation
description: Use when a repository audit flags exposed API keys, tokens, private keys, high-entropy credentials, tracked .env files, missing .env .gitignore rules, or capped_by_secrets.
---

# Secret Hygiene Remediation

## Overview

Contain and eliminate leaked credentials without ever echoing raw secret values, verify true exposures vs. test fixtures, guide immediate rotation, and harden `.gitignore` safely.

## Tool Routing

| Action | Primary (MCP) | CLI Fallback |
| :--- | :--- | :--- |
| Inspect findings | `check_secrets(target)` | `repo-doctor <target> --no-network --format json` |
| Preview `.gitignore` fix | `preview_safe_fixes(target)` | Inspect `.gitignore` for `.env` and `.env.*` |
| Apply `.gitignore` fix | `apply_safe_fixes(target, fix_ids=["gitignore_env"], confirm=True)` | Append `.env`, `.env.*`, `!.env.example` to `.gitignore` |

## Step-by-Step Workflow

1. **Inspect secret findings.** Call `check_secrets(target)` (or CLI fallback) and list each finding by `file_path`, `line`, `severity`, and masked `evidence` only.
2. **Classify each hit before editing.**
   - **Intentional dummy test fixture:** Confirm the value is synthetic and not live. Add an inline suppression comment (`# repo-doctor: ignore` or `// repo-doctor: ignore`) on that exact line.
   - **Real or uncertain credential:** Treat as compromised immediately. Follow `references/rotation-checklist.md` for provider-specific revocation and rotation steps.
3. **Remove hardcoded secrets from source.** Replace literals with environment variable lookups or secret manager references.
4. **Untrack committed `.env` files.** If a `.env` file is tracked in Git:
   - Guide the user to run `git rm --cached <env-file>` (keeps the local copy while removing it from the index).
   - Provide a clean `.env.example` with placeholder values only.
   - Warn that removing from HEAD does not purge Git history; rotation is mandatory (never rewrite shared Git history without explicit maintainer approval).
5. **Harden `.gitignore`.** Call `preview_safe_fixes(target)` to inspect the `gitignore_env` diff, then after confirmation call `apply_safe_fixes(target, fix_ids=["gitignore_env"], confirm=True)`.
6. **Re-verify.** Re-run `check_secrets(target)` and confirm `status: "PASS"` and `has_exposed_secret: false`.

## Guardrails

- **STRICT REDACTION:** Never echo, copy, quote, or commit raw secret values in chat, logs, or patches.
- Never add `# repo-doctor: ignore` to suppress a real or uncertain credential.
- Never run destructive Git history rewrites (`git filter-repo`, `git push --force`) automatically.

## Common Mistakes

- Echoing the raw secret string from disk while explaining the finding.
- Deleting `.env` locally instead of `git rm --cached .env`, or skipping key rotation after removing the file from Git.
- Silencing real keys with `# repo-doctor: ignore` to raise the score.
