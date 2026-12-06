import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from repo_doctor.checks.base import AuditContext
from repo_doctor.checks.ci import CiCheck
from repo_doctor.models import AuditConfig, CheckStatus, Severity

FIXTURES = Path(__file__).parent.parent / "fixtures"


class TestCiCheck(unittest.TestCase):
    def test_healthy_repo_parses_yaml_on_key_and_passes(self):
        ctx = AuditContext(
            repo_path=FIXTURES / "healthy_repo",
            config=AuditConfig(target=str(FIXTURES / "healthy_repo"), no_network=True),
        )
        res = CiCheck().run(ctx)
        self.assertEqual(res.name, "ci")
        self.assertEqual(res.max_score, 20)
        self.assertEqual(res.status, CheckStatus.PASS)
        self.assertEqual(res.raw_score, 20)
        self.assertTrue(res.metadata.get("runs_tests"))
        self.assertTrue(res.metadata.get("runs_linter"))

    def test_broken_repo_flags_invalid_yaml_as_high(self):
        ctx = AuditContext(
            repo_path=FIXTURES / "broken_repo",
            config=AuditConfig(target=str(FIXTURES / "broken_repo"), no_network=True),
        )
        res = CiCheck().run(ctx)
        self.assertEqual(res.status, CheckStatus.FAIL)
        self.assertTrue(
            any(f.severity == Severity.HIGH and "yaml" in f.title.lower() for f in res.findings)
        )

    def test_missing_ci_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = AuditContext(
                repo_path=Path(tmp),
                config=AuditConfig(target=tmp, no_network=True),
            )
            res = CiCheck().run(ctx)
            self.assertEqual(res.status, CheckStatus.FAIL)
            self.assertEqual(res.raw_score, 0)

    def test_failing_remote_default_branch_run_is_flagged(self):
        gh = MagicMock()
        gh.get_default_branch.return_value = "main"
        gh.list_recent_workflow_runs.return_value = [
            {
                "name": "CI",
                "conclusion": "failure",
                "status": "completed",
                "html_url": "https://github.com/acme/demo/actions/runs/123",
            }
        ]
        ctx = AuditContext(
            repo_path=FIXTURES / "healthy_repo",
            config=AuditConfig(target="acme/demo", no_network=False),
            github_owner_repo=("acme", "demo"),
            github_client=gh,
        )
        res = CiCheck().run(ctx)
        self.assertTrue(any("failing" in f.title.lower() for f in res.findings))
        self.assertLess(res.raw_score, 20)


if __name__ == "__main__":
    unittest.main()
