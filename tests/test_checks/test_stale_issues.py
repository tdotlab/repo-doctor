import unittest
from pathlib import Path
from unittest.mock import MagicMock

from repo_doctor.checks.base import AuditContext
from repo_doctor.checks.stale_issues import StaleIssuesCheck
from repo_doctor.github_client import GitHubAPIError
from repo_doctor.models import AuditConfig, CheckStatus

FIXTURES = Path(__file__).parent.parent / "fixtures"


class TestStaleIssuesCheck(unittest.TestCase):
    def test_offline_mode_skips_gracefully(self):
        ctx = AuditContext(
            repo_path=FIXTURES / "healthy_repo",
            config=AuditConfig(target="acme/demo", no_network=True),
            github_owner_repo=("acme", "demo"),
        )
        res = StaleIssuesCheck().run(ctx)
        self.assertEqual(res.name, "stale_issues")
        self.assertEqual(res.status, CheckStatus.SKIPPED)
        self.assertIsNotNone(res.skip_reason)

    def test_non_github_remote_skips_gracefully(self):
        ctx = AuditContext(
            repo_path=FIXTURES / "healthy_repo",
            config=AuditConfig(target=str(FIXTURES / "healthy_repo"), no_network=False),
            github_owner_repo=None,
        )
        res = StaleIssuesCheck().run(ctx)
        self.assertEqual(res.status, CheckStatus.SKIPPED)

    def test_api_failure_skips_gracefully(self):
        gh = MagicMock()
        gh.list_open_issues.side_effect = GitHubAPIError("403 rate limit")
        ctx = AuditContext(
            repo_path=FIXTURES / "healthy_repo",
            config=AuditConfig(target="acme/demo", no_network=False),
            github_owner_repo=("acme", "demo"),
            github_client=gh,
        )
        res = StaleIssuesCheck().run(ctx)
        self.assertEqual(res.status, CheckStatus.SKIPPED)
        self.assertIn("403", res.skip_reason or "")

    def test_stale_issues_scoring_and_top_5_oldest(self):
        gh = MagicMock()
        gh.list_open_issues.return_value = [
            {
                "number": i,
                "title": f"Old issue {i}",
                "updated_at": f"2025-0{i}-01T00:00:00Z",
                "html_url": f"https://github.com/acme/demo/issues/{i}",
            }
            for i in range(1, 7)
        ] + [
            {
                "number": 99,
                "title": "Fresh issue",
                "updated_at": "2026-12-01T00:00:00Z",
                "html_url": "https://github.com/acme/demo/issues/99",
            }
        ]
        ctx = AuditContext(
            repo_path=FIXTURES / "healthy_repo",
            config=AuditConfig(target="acme/demo", stale_days=90, no_network=False),
            github_owner_repo=("acme", "demo"),
            github_client=gh,
        )
        res = StaleIssuesCheck().run(ctx)
        self.assertEqual(res.status, CheckStatus.FAIL)
        self.assertEqual(res.metadata["total_open_issues"], 7)
        self.assertEqual(res.metadata["stale_count"], 6)
        self.assertEqual(len(res.metadata["oldest_stale_issues"]), 5)
        self.assertEqual(res.metadata["oldest_stale_issues"][0]["number"], 1)


if __name__ == "__main__":
    unittest.main()
