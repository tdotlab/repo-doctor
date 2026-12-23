"""Rich terminal report renderer with --no-color and --verbose support."""

from __future__ import annotations

from io import StringIO

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from repo_doctor.models import AuditReport, CheckStatus, GradeBand, Severity

_STATUS_STYLE = {
    CheckStatus.PASS: "bold green",
    CheckStatus.WARN: "bold yellow",
    CheckStatus.FAIL: "bold red",
    CheckStatus.SKIPPED: "dim",
}

_GRADE_STYLE = {
    GradeBand.HEALTHY: "bold green",
    GradeBand.NEEDS_ATTENTION: "bold yellow",
    GradeBand.CRITICAL: "bold red",
}

_SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render_terminal(
    report: AuditReport,
    no_color: bool = False,
    verbose: bool = False,
) -> str:
    """Render an AuditReport into a formatted Rich terminal string."""
    buf = StringIO()
    console = Console(
        file=buf,
        force_terminal=not no_color,
        no_color=no_color,
        color_system=None if no_color else "standard",
        width=100,
    )

    grade_style = _GRADE_STYLE[report.grade_band]
    header_lines = [
        f"Repository: {escape(report.repo_name)}",
        f"Target: {escape(report.target)}",
        f"Score: [{grade_style}]{report.overall_score}/100 ({report.grade_band.value})[/{grade_style}]",
    ]
    if report.commit_sha:
        header_lines.append(f"Commit: {report.commit_sha[:12]}")
    if report.capped_by_secrets:
        header_lines.append(
            "[bold red]SECURITY CAP ACTIVE: Score capped at 49 (Critical) due to exposed secrets or tracked .env.[/bold red]"
        )

    console.print(Panel("\n".join(header_lines), title="repo-doctor audit", expand=False))

    table = Table(title="Check Breakdown", show_lines=False)
    table.add_column("Check", style="bold")
    table.add_column("Status", justify="center")
    table.add_column("Score", justify="right")
    table.add_column("Weight", justify="right")
    table.add_column("Details")

    for chk in report.checks:
        st_style = _STATUS_STYLE[chk.status]
        score_str = f"{chk.raw_score}/{chk.max_score}" if chk.status != CheckStatus.SKIPPED else "-"
        weight_str = f"{chk.weight:.1f}%"
        if chk.status == CheckStatus.SKIPPED:
            detail = chk.skip_reason if verbose else "Skipped"
        elif chk.findings:
            detail = f"{len(chk.findings)} finding(s)"
        else:
            detail = "OK"
        table.add_row(
            chk.name,
            f"[{st_style}]{chk.status.value}[/{st_style}]",
            score_str,
            weight_str,
            escape(detail or ""),
        )

    console.print(table)

    all_findings = [f for chk in report.checks for f in chk.findings]
    if all_findings:
        console.print("\n[bold]Findings[/bold]")
        for f in all_findings:
            loc = ""
            if f.file_path:
                loc = f" ({f.file_path}:{f.line})" if f.line else f" ({f.file_path})"
            sev_style = _SEV_STYLE[f.severity]
            detail = f"{f.title}{loc} — {f.message}"
            console.print(
                f"  [{sev_style}][{f.severity.value}][/{sev_style}] {f.check}: {escape(detail)}"
            )
            if verbose and f.evidence:
                console.print(f"      evidence: {escape(f.evidence)}")
            if verbose and f.url:
                console.print(f"      url: {escape(f.url)}")

    if report.fix_list:
        console.print("\n[bold]Prioritized Fix List[/bold]")
        for idx, fix in enumerate(report.fix_list, start=1):
            sev_style = _SEV_STYLE[fix.severity]
            auto_tag = " [green](auto-fixable)[/green]" if fix.auto_fixable else ""
            console.print(
                f"  {idx}. [{sev_style}][{fix.severity.value}][/{sev_style}] {escape(fix.title)}{auto_tag} -> {escape(fix.target)} ({escape(fix.id)})"
            )
            if verbose:
                console.print(f"      rationale: {escape(fix.rationale)}")
                for step in fix.action_steps:
                    console.print(f"      step: {escape(step)}")

    return buf.getvalue()
