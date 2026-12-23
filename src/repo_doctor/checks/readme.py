"""README audit check (max_score: 15)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional
from urllib.parse import unquote

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.models import CheckResult, CheckStatus, Finding, FixItem, Severity

_README_CANDIDATES = ("README.md", "README.rst", "README.txt", "README")
# [text](target "title"), where the target may be <in brackets> or hold one pair of parentheses.
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(\s*(<[^>]*>|(?:[^()\s]|\([^()\s]*\))+)(?:\s+[^)]*)?\)")
_CODE_SPAN_RE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")
_CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
_EXTERNAL_PREFIXES = ("http://", "https://", "mailto:", "tel:", "data:", "#")


def _find_readme(repo_path: Path) -> Optional[Path]:
    for name in _README_CANDIDATES:
        candidate = repo_path / name
        if candidate.is_file():
            return candidate
    for child in sorted(repo_path.iterdir()):
        if child.is_file() and child.name.lower() in {c.lower() for c in _README_CANDIDATES}:
            return child
    return None


def _has_title_and_description(text: str) -> bool:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    has_heading = any(ln.startswith("#") or re.search(r"<h1\b", ln, re.I) for ln in lines[:5]) or (
        len(lines) >= 2 and set(lines[1]) <= {"=", "-"} and len(lines[1]) >= 3
    )
    body_lines = [ln for ln in lines if not ln.startswith("#") and not set(ln) <= {"=", "-"}]
    return has_heading and len(" ".join(body_lines)) >= 30


def _has_section(text: str, keywords: tuple[str, ...]) -> bool:
    lowered = text.lower()
    for kw in keywords:
        if re.search(rf"(^|\n)#+\s+.*{re.escape(kw)}", lowered):
            return True
        if re.search(rf"(^|\n){re.escape(kw)}\s*\n[=\-]+", lowered):
            return True
    return any(re.search(rf"\b{re.escape(kw)}\b", lowered) for kw in keywords)


def _find_broken_relative_links(repo_path: Path, readme_path: Path, text: str) -> list[tuple[int, str]]:
    broken: list[tuple[int, str]] = []
    # Strip fenced code blocks while preserving line offsets
    lines = text.splitlines()
    in_fence = False
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        # Blank out inline code: `[text](path)` there is an example, not a link.
        for match in _MD_LINK_RE.finditer(_CODE_SPAN_RE.sub(lambda m: " " * len(m.group()), line)):
            raw_target = match.group(1).strip()
            if not raw_target:
                continue
            target = raw_target.strip("<>").strip()
            if target.startswith(_EXTERNAL_PREFIXES):
                continue
            # Strip query and anchor fragment
            clean_path = target.split("#", 1)[0].split("?", 1)[0]
            if not clean_path:
                continue
            # A leading slash means the repository root on GitHub, and %20 stands for a space.
            decoded = unquote(clean_path)
            base = repo_path if decoded.startswith("/") else readme_path.parent
            try:
                resolved = (base / decoded.lstrip("/")).resolve()
                if not resolved.is_relative_to(repo_path.resolve()):
                    continue  # ../../issues and the like point at GitHub pages, not files
                missing = not resolved.exists()
            except (OSError, ValueError):
                missing = True
            if missing:
                broken.append((idx, target))
    return broken


class ReadmeCheck(BaseCheck):
    name = "readme"
    max_score = 15
    description = "Checks for root README presence, core sections, and valid relative Markdown links."

    def run(self, context: AuditContext) -> CheckResult:
        findings: list[Finding] = []
        fixes: list[FixItem] = []
        readme_path = _find_readme(context.repo_path)

        if readme_path is None:
            findings.append(
                Finding(
                    id="readme-missing",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="Missing README file",
                    message="No README.md, README.rst, README.txt, or README found at repository root.",
                    file_path="README.md",
                )
            )
            fixes.append(
                FixItem(
                    id="scaffold_readme",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="Create baseline README.md",
                    target="README.md",
                    rationale="A clear README accelerates onboarding and documents setup, usage, and licensing.",
                    action_steps=[
                        "Create README.md at the repository root.",
                        "Document project purpose, installation steps, usage examples, and license.",
                    ],
                    auto_fixable=True,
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
                metadata={"readme_file": None},
            )

        rel_name = readme_path.relative_to(context.repo_path).as_posix()
        text = readme_path.read_text(encoding="utf-8", errors="ignore")
        char_count = len(text.strip())

        score = 0
        if char_count > 100:
            score += 5
        else:
            score += 2 if char_count > 0 else 0
            findings.append(
                Finding(
                    id="readme-too-short",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="README is too short",
                    message=f"{rel_name} contains only {char_count} characters (minimum recommended: >100).",
                    file_path=rel_name,
                    evidence=f"{char_count} chars",
                )
            )

        sections = {
            "title_description": _has_title_and_description(text),
            "installation": _has_section(
                text, ("install", "installation", "setup", "getting started", "quick start", "prerequisites")
            ),
            "usage": _has_section(
                text, ("usage", "example", "examples", "how to use", "quickstart", "cli")
            )
            or bool(_CODE_FENCE_RE.search(text)),
            "license_contributing": _has_section(
                text, ("license", "contributing", "contribution", "mit", "apache", "gpl", "bsd")
            ),
        }

        missing_sections = [k for k, ok in sections.items() if not ok]
        score += sum(2 for ok in sections.values() if ok)

        if missing_sections:
            readable = ", ".join(s.replace("_", "/") for s in missing_sections)
            findings.append(
                Finding(
                    id="readme-missing-sections",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="README missing core sections",
                    message=f"{rel_name} is missing recommended section(s): {readable}.",
                    file_path=rel_name,
                    evidence=readable,
                )
            )
            fixes.append(
                FixItem(
                    id="readme-add-sections",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Expand README with missing core sections",
                    target=rel_name,
                    rationale="Complete documentation reduces onboarding friction and support questions.",
                    action_steps=[f"Add or expand section(s): {readable} in {rel_name}."],
                    auto_fixable=False,
                )
            )

        broken_links = (
            _find_broken_relative_links(context.repo_path, readme_path, text)
            if readme_path.suffix.lower() in {".md", ""}
            else []
        )
        link_points = max(0, 2 - len(broken_links))
        score += link_points

        for line_no, link_target in broken_links:
            findings.append(
                Finding(
                    id=f"readme-broken-link-{line_no}",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Broken relative link in README",
                    message=f"Relative path '{link_target}' does not exist in the repository.",
                    file_path=rel_name,
                    line=line_no,
                    evidence=link_target,
                )
            )
        if broken_links:
            fixes.append(
                FixItem(
                    id="readme-fix-broken-links",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Fix broken relative links in README",
                    target=rel_name,
                    rationale="Broken documentation links mislead contributors and users.",
                    action_steps=[
                        f"Update or remove broken link '{t}' at {rel_name}:{ln}."
                        for ln, t in broken_links[:5]
                    ],
                    auto_fixable=False,
                )
            )

        score = min(score, self.max_score)
        if score >= 12 and not broken_links and char_count > 100:
            status = CheckStatus.PASS
        elif score >= 7:
            status = CheckStatus.WARN
        else:
            status = CheckStatus.FAIL

        return CheckResult(
            name=self.name,
            status=status,
            raw_score=score,
            max_score=self.max_score,
            weight=float(self.max_score),
            findings=findings,
            fixes=fixes,
            metadata={
                "readme_file": rel_name,
                "char_count": char_count,
                "sections": sections,
                "broken_links": [t for _, t in broken_links],
            },
        )
