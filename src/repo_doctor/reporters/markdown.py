"""Markdown report renderer."""

from __future__ import annotations

from repo_doctor.models import AuditReport, CheckStatus


def render_markdown(report: AuditReport, verbose: bool = False) -> str:
    """Render an AuditReport as structured Markdown."""
    lines: list[str] = [
        f"# repo-doctor Report: {report.repo_name}",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Score:** **{report.overall_score}/100** ({report.grade_band.value})",
        f"- **Audited At:** `{report.audited_at}`",
    ]
    if report.commit_sha:
        lines.append(f"- **Commit SHA:** `{report.commit_sha[:12]}`")
    if report.capped_by_secrets:
        lines.append(
            "- **Security Safety Cap:** Active (score capped at 49 / Critical due to exposed secrets or tracked `.env`)."
        )
    lines.extend(["", report.summary, "", "## Check Breakdown", ""])
    lines.append("| Check | Status | Score | Weight | Notes |")
    lines.append("| :--- | :---: | :---: | :---: | :--- |")

    for chk in report.checks:
        score_str = f"{chk.raw_score}/{chk.max_score}" if chk.status != CheckStatus.SKIPPED else "—"
        weight_str = f"{chk.weight:.1f}%"
        if chk.status == CheckStatus.SKIPPED:
            note = chk.skip_reason or "Skipped"
        elif chk.findings:
            note = f"{len(chk.findings)} finding(s)"
        else:
            note = "Clean"
        lines.append(f"| `{chk.name}` | {chk.status.value} | {score_str} | {weight_str} | {note} |")

    all_findings = [f for chk in report.checks for f in chk.findings]
    if all_findings:
        lines.extend(["", "## Findings", ""])
        for f in all_findings:
            loc = f" (`{f.file_path}:{f.line}`)" if f.file_path and f.line else (
                f" (`{f.file_path}`)" if f.file_path else ""
            )
            lines.append(f"- **[{f.severity.value}]** `{f.check}` — {f.title}{loc}: {f.message}")
            if verbose and f.evidence:
                lines.append(f"  - Evidence: `{f.evidence}`")
            if verbose and f.url:
                lines.append(f"  - URL: {f.url}")

    if report.fix_list:
        lines.extend(["", "## Prioritized Fix List", ""])
        for idx, fix in enumerate(report.fix_list, start=1):
            badge = " (auto-fixable)" if fix.auto_fixable else ""
            lines.append(
                f"{idx}. **[{fix.severity.value}] {fix.title}**{badge} — `{fix.target}` (`{fix.id}`)"
            )
            lines.append(f"   - Rationale: {fix.rationale}")
            for step in fix.action_steps:
                lines.append(f"   - Action: {step}")

    return "\n".join(lines) + "\n"
