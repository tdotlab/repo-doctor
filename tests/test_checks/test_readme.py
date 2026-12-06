import tempfile
import unittest
from pathlib import Path

from repo_doctor.checks.base import AuditContext
from repo_doctor.checks.readme import ReadmeCheck
from repo_doctor.models import AuditConfig, CheckStatus, Severity

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _ctx(path: Path) -> AuditContext:
    return AuditContext(repo_path=path, config=AuditConfig(target=str(path), no_network=True))


class TestReadmeCheck(unittest.TestCase):
    def test_healthy_repo_passes(self):
        res = ReadmeCheck().run(_ctx(FIXTURES / "healthy_repo"))
        self.assertEqual(res.name, "readme")
        self.assertEqual(res.max_score, 15)
        self.assertEqual(res.status, CheckStatus.PASS)
        self.assertEqual(res.raw_score, 15)
        self.assertEqual(res.findings, [])

    def test_broken_repo_flags_short_and_broken_link(self):
        res = ReadmeCheck().run(_ctx(FIXTURES / "broken_repo"))
        self.assertEqual(res.status, CheckStatus.FAIL)
        self.assertLess(res.raw_score, 10)
        ids = {f.id for f in res.findings}
        self.assertIn("readme-too-short", ids)
        self.assertTrue(any("docs/missing.md" in (f.evidence or f.message) for f in res.findings))

    def test_missing_readme_offers_autofix(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = ReadmeCheck().run(_ctx(Path(tmp)))
            self.assertEqual(res.status, CheckStatus.FAIL)
            self.assertEqual(res.raw_score, 0)
            self.assertEqual(res.findings[0].severity, Severity.HIGH)
            self.assertTrue(any(fx.id == "scaffold_readme" and fx.auto_fixable for fx in res.fixes))


if __name__ == "__main__":
    unittest.main()
