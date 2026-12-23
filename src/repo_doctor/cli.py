"""CLI entrypoint (`repo-doctor`) built with Click + Rich."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click

from repo_doctor.engine import audit_repo
from repo_doctor.git_utils import TargetError
from repo_doctor.models import AuditConfig
from repo_doctor.reporters import render_json, render_markdown, render_terminal


@click.command(name="repo-doctor")
@click.argument("target", default=".", required=False)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["terminal", "json", "markdown"], case_sensitive=False),
    default="terminal",
    show_default=True,
    help="Output report format.",
)
@click.option(
    "--out",
    "out_path",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    default=None,
    help="Write formatted report to a file.",
)
@click.option(
    "--stale-days",
    type=int,
    default=90,
    show_default=True,
    help="Days of inactivity before an open GitHub issue is considered stale.",
)
@click.option(
    "--run-tests",
    is_flag=True,
    default=False,
    help="Opt-in execution of the repository's detected test suite.",
)
@click.option(
    "--fail-under",
    type=int,
    default=None,
    help="Exit with code 1 if overall_score is below this threshold (0-100).",
)
@click.option(
    "--no-network",
    is_flag=True,
    default=False,
    help="Disable network calls (skips GitHub API checks and re-normalizes weights).",
)
@click.option(
    "--no-color",
    is_flag=True,
    default=False,
    help="Disable ANSI color formatting in terminal output.",
)
@click.option(
    "--verbose",
    is_flag=True,
    default=False,
    help="Show full finding evidence, URLs, rationale, and skip reasons.",
)
def cli(
    target: str,
    output_format: str,
    out_path: Optional[Path],
    stale_days: int,
    run_tests: bool,
    fail_under: Optional[int],
    no_network: bool,
    no_color: bool,
    verbose: bool,
) -> None:
    """Audit a local or remote Git repository across six health dimensions."""
    if stale_days < 1:
        click.echo("Error: --stale-days must be >= 1.", err=True)
        sys.exit(2)
    if fail_under is not None and not (0 <= fail_under <= 100):
        click.echo("Error: --fail-under must be between 0 and 100.", err=True)
        sys.exit(2)

    config = AuditConfig(
        target=target,
        stale_days=stale_days,
        no_network=no_network,
        run_tests=run_tests,
    )

    try:
        report = audit_repo(config)
    except (TargetError, OSError) as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(2)

    fmt = output_format.lower()
    if fmt == "json":
        rendered = render_json(report)
    elif fmt == "markdown":
        rendered = render_markdown(report, verbose=verbose)
    else:
        rendered = render_terminal(report, no_color=no_color, verbose=verbose)

    if out_path is not None:
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            click.echo(f"Error: could not write {out_path}: {exc.strerror or exc}", err=True)
            sys.exit(2)
    else:
        click.echo(rendered, nl=False if rendered.endswith("\n") else True)

    if fail_under is not None and report.overall_score < fail_under:
        sys.exit(1)


def main() -> None:
    # A redirected Windows console uses a code page without the box-drawing characters in the report.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    cli(prog_name="repo-doctor")


if __name__ == "__main__":
    main()
