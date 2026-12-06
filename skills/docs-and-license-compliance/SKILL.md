---
name: docs-and-license-compliance
description: Use when README or license audit checks fail or warn due to missing documentation, short READMEs, missing core sections, broken relative Markdown links, missing LICENSE files, or manifest license mismatches.
---

# Docs and License Compliance

## Overview

Bring root documentation and licensing into alignment by repairing broken relative links, filling missing README sections, reconciling manifest license declarations, and re-verifying both checks.

## Tool Routing

| Action | Primary (MCP) | CLI Fallback |
| :--- | :--- | :--- |
| Inspect README | `check_readme(target)` | `repo-doctor <target> --no-network --format json` |
| Inspect license | `check_license(target)` | `repo-doctor <target> --no-network --format json` |
| Preview baseline scaffolding | `preview_safe_fixes(target)` | Inspect `scaffold_readme` / `add_license` in `fix_list` |
| Apply safe scaffolding | `apply_safe_fixes(target, fix_ids=[...], confirm=True)` | Create `README.md` or `LICENSE` manually |

## Step-by-Step Workflow

1. **Inspect findings.** Call `check_readme(target)` and `check_license(target)` (or CLI fallback).
2. **Scaffold missing files safely (if absent).**
   - When `README.md` or `LICENSE` is missing, call `preview_safe_fixes(target)` first.
   - Ask the user to confirm the license choice (default template is MIT) before calling `apply_safe_fixes(target, fix_ids=["scaffold_readme", "add_license"], confirm=True)`.
3. **Repair README findings.**
   - Expand short READMEs (`<= 100` chars) to cover all four core sections: title & description, installation/setup, usage/examples, and license/contributing reference.
   - Fix every broken relative Markdown link or image path reported with file and line numbers by updating the path, creating the missing doc, or removing stale links.
4. **Resolve license compliance findings.**
   - Ensure the root `LICENSE` file contains recognized SPDX license text (MIT, Apache-2.0, GPL-3.0, BSD-2-Clause, BSD-3-Clause, ISC, or MPL-2.0).
   - Cross-check `package.json`, `pyproject.toml`, and `Cargo.toml`: add missing license fields or reconcile mismatches so all manifests match the root `LICENSE` SPDX identifier.
5. **Re-verify.** Re-run `check_readme(target)` and `check_license(target)` and confirm both return `PASS`.

## Guardrails

- Never overwrite an existing `README.md` or `LICENSE` with boilerplate templates.
- Never silently change a project's license type (e.g., GPL-3.0 to MIT) when resolving a manifest mismatch—confirm the author's intended license first.

## Common Mistakes

- Changing the root `LICENSE` instead of asking which license is authoritative during a manifest mismatch.
- Adding relative links in `README.md` pointing to files that do not exist yet.
- Forgetting to update `pyproject.toml`, `package.json`, or `Cargo.toml` after adding a root `LICENSE`.
