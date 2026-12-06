"""Stale GitHub Issues audit check (max_score: 10) with graceful offline degradation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.github_client import GitHubAPIError
from repo_doctor.models import CheckResult, CheckStatus, Finding, FixItem, Severity


def _parse_iso_utc(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)


class StaleIssuesCheck(BaseCheck):
    name = "stale_issues"
    max_score = 10
    description = "Checks GitHub open issues (excluding PRs) for staleness beyond stale_days."

    def _skipped(self, reason: str) -> CheckResult:
        return CheckResult(
            name=self.name,
            status=CheckStatus.SKIPPED,
            raw_score=0,
            max_score=self.max_score,
            weight=0.0,
            skip_reason=reason,
            metadata={"skipped": True},
        )

    def run(self, context: AuditContext) -> CheckResult:
        if context.config.no_network:
            return self._skipped("Offline mode (--no-network)")

        if context.github_owner_repo is None:
            return self._skipped("No GitHub repository remote detected")

        owner, repo = context.github_owner_repo
        try:
            issues = context.get_github_client().list_open_issues(owner, repo)
        except GitHubAPIError as exc:
            return self._skipped(f"GitHub API unavailable: {exc}")

        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=context.config.stale_days)

        stale: list[tuple[datetime, dict]] = []
        for issue in issues:
            updated_raw = issue.get("updated_at")
            if not isinstance(updated_raw, str):
                continue
            try:
                updated_dt = _parse_iso_utc(updated_raw)
            except ValueError:
                continue
            if updated_dt < cutoff:
                stale.append((updated_dt, issue))

        stale.sort(key=lambda pair: pair[0])
        total_open = len(issues)
        stale_count = len(stale)
        stale_pct = round((stale_count / total_open) * 100, 1) if total_open > 0 else 0.0

        oldest_top5 = [
            {
                "number": item.get("number"),
                "title": item.get("title", ""),
                "updated_at": item.get("updated_at"),
                "url": item.get("html_url"),
            }
            for _, item in stale[:5]
        ]

        findings: list[Finding] = []
        fixes: list[FixItem] = []

        if stale_count == 0:
            score = self.max_score
            status = CheckStatus.PASS
        elif stale_pct <= 15.0:
            score = 8
            status = CheckStatus.PASS
        elif stale_pct <= 40.0:
            score = 5
            status = CheckStatus.WARN
        elif stale_pct < 75.0:
            score = 2
            status = CheckStatus.FAIL
        else:
            score = 0
            status = CheckStatus.FAIL

        if stale_count > 0:
            sev = (
                Severity.HIGH
                if stale_pct > 40.0
                else (Severity.MEDIUM if stale_pct > 15.0 else Severity.LOW)
            )
            findings.append(
                Finding(
                    id="stale-issues-backlog",
                    check=self.name,
                    severity=sev,
                    title=f"{stale_count} stale open issue(s) (> {context.config.stale_days} days)",
                    message=(
                        f"{stale_count} of {total_open} open issues ({stale_pct}%) have not been updated "
                        f"in over {context.config.stale_days} days."
                    ),
                    url=oldest_top5[0]["url"] if oldest_top5 else None,
                    evidence=", ".join(f"#{i['number']}" for i in oldest_top5),
                )
            )
            fixes.append(
                FixItem(
                    id="stale-issues-triage",
                    check=self.name,
                    severity=sev,
                    title="Triage oldest stale GitHub issues",
                    target=f"{owner}/{repo}",
                    rationale="Unattended issue backlogs discourage contributors and obscure active bugs.",
                    action_steps=[
                        f"Review oldest stale issue #{i['number']}: {i['title']} ({i['url']})"
                        for i in oldest_top5
                    ],
                    auto_fixable=False,
                )
            )

        return CheckResult(
            name=self.name,
            status=status,
            raw_score=score,
            max_score=self.max_score,
            weight=float(self.max_score),
            findings=findings,
            fixes=fixes,
            metadata={
                "total_open_issues": total_open,
                "stale_count": stale_count,
                "stale_percentage": stale_pct,
                "stale_days": context.config.stale_days,
                "oldest_stale_issues": oldest_top5,
            },
        )
