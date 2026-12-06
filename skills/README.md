# repo-doctor Agent Skills Bundle

This directory contains four self-contained Agent Skills (`SKILL.md` packages) that teach AI coding agents how to run repository health audits, triage findings, and remediate issues safely using either the `repo-doctor-mcp` server or the `repo-doctor` CLI fallback.

## Included Skills

| Skill | Purpose |
| :--- | :--- |
| `repo-audit-triage` | Run full audits, surface `capped_by_secrets` and `SKIPPED` checks, and prioritize fixes. |
| `secret-hygiene-remediation` | Triage exposed secrets with strict redaction, guide credential rotation (`references/rotation-checklist.md`), untrack `.env`, and harden `.gitignore`. |
| `ci-and-test-hardening` | Repair broken CI YAML, missing triggers/tests, empty test files, and add a `repo-doctor --fail-under 80` CI gate. |
| `docs-and-license-compliance` | Fix broken relative README links, missing core sections, missing `LICENSE` files, and manifest mismatches. |

## Installing the Skills Bundle

### Codex / Cross-Runtime (`~/.codex/skills/` or `~/.agents/skills/`)

Symlink (recommended for staying in sync) or copy each skill directory:

```bash
mkdir -p ~/.codex/skills
for s in repo-audit-triage secret-hygiene-remediation ci-and-test-hardening docs-and-license-compliance; do
  ln -sfn "$(pwd)/skills/$s" "$HOME/.codex/skills/$s"
done
```

### Claude Code (`.claude/skills/` or `~/.claude/skills/`)

```bash
mkdir -p ~/.claude/skills
for s in repo-audit-triage secret-hygiene-remediation ci-and-test-hardening docs-and-license-compliance; do
  ln -sfn "$(pwd)/skills/$s" "$HOME/.claude/skills/$s"
done
```

For project-scoped skills, target `.claude/skills/` inside your repository instead of `~/.claude/skills/`.

## Configuring `repo-doctor-mcp`

First install the package so both `repo-doctor` and `repo-doctor-mcp` are on your `PATH`:

```bash
pip install -e .
```

### `stdio` Transport (Default for Claude Code, Cursor, Codex, and MCP Hosts)

Add `repo-doctor` to your MCP client configuration (e.g., `.mcp.json` or `~/.claude.json`):

```json
{
  "mcpServers": {
    "repo-doctor": {
      "command": "repo-doctor-mcp",
      "args": ["--transport", "stdio"]
    }
  }
}
```

### `streamable-http` Transport (Optional Remote / Local Service)

```bash
repo-doctor-mcp --transport streamable-http --host 127.0.0.1 --port 8080
```

Point HTTP-capable MCP clients to `http://127.0.0.1:8080/mcp`.
