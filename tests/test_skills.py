import re
import unittest
from pathlib import Path

import yaml

from repo_doctor.mcp_server import TOOL_DEFINITIONS

REPO_ROOT = Path(__file__).parent.parent
SKILLS_DIR = REPO_ROOT / "skills"
VALID_MCP_TOOLS = {t["name"] for t in TOOL_DEFINITIONS}
EXPECTED_SKILLS = [
    "repo-audit-triage",
    "secret-hygiene-remediation",
    "ci-and-test-hardening",
    "docs-and-license-compliance",
]


def _parse_frontmatter(md_text: str) -> tuple[dict, str]:
    match = re.match(r"^---\n(.*?)\n---\n(.*)$", md_text, re.DOTALL)
    if not match:
        raise AssertionError("SKILL.md is missing valid YAML frontmatter delimited by ---")
    fm = yaml.safe_load(match.group(1))
    return fm, match.group(2)


class TestAgentSkillsBundle(unittest.TestCase):
    def test_all_expected_skills_and_docs_exist(self):
        self.assertTrue((SKILLS_DIR / "README.md").is_file(), "skills/README.md missing")
        self.assertTrue(
            (SKILLS_DIR / "secret-hygiene-remediation" / "references" / "rotation-checklist.md").is_file(),
            "rotation-checklist.md missing",
        )
        for name in EXPECTED_SKILLS:
            self.assertTrue((SKILLS_DIR / name / "SKILL.md").is_file(), f"Missing {name}/SKILL.md")

    def test_frontmatter_rules_and_valid_tool_references(self):
        name_re = re.compile(r"^[a-z0-9-]+$")
        tool_call_re = re.compile(
            r"\b(audit_repo|check_[a-z_]+|preview_safe_fixes|apply_safe_fixes)\b"
        )

        for folder in EXPECTED_SKILLS:
            skill_path = SKILLS_DIR / folder / "SKILL.md"
            text = skill_path.read_text(encoding="utf-8")
            fm, body = _parse_frontmatter(text)

            self.assertIsInstance(fm, dict)
            self.assertEqual(fm.get("name"), folder)
            self.assertRegex(fm["name"], name_re)

            desc = fm.get("description", "")
            self.assertIsInstance(desc, str)
            self.assertTrue(
                desc.startswith("Use when "),
                f"{folder} description must start with 'Use when ': {desc!r}",
            )
            self.assertLessEqual(len(desc), 500)

            # Verify every referenced MCP tool name actually exists in TOOL_DEFINITIONS
            referenced_tools = set(tool_call_re.findall(body))
            self.assertTrue(referenced_tools, f"{folder} should reference at least one MCP tool")
            unknown = referenced_tools - VALID_MCP_TOOLS
            self.assertEqual(unknown, set(), f"{folder} references unknown MCP tools: {unknown}")

            # Verify CLI fallback is mentioned
            self.assertIn("repo-doctor", body)

    def test_skills_readme_covers_install_and_mcp_config(self):
        readme = (SKILLS_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("repo-doctor-mcp", readme)
        self.assertIn(".codex/skills", readme)
        self.assertIn(".claude/skills", readme)
        for name in EXPECTED_SKILLS:
            self.assertIn(name, readme)


if __name__ == "__main__":
    unittest.main()
