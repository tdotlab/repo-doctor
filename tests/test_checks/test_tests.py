import tempfile
import unittest
from pathlib import Path

from repo_doctor.checks.base import AuditContext
from repo_doctor.checks.tests import TestsCheck
from repo_doctor.models import AuditConfig, CheckStatus

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _ctx(path: Path, run_tests: bool = False) -> AuditContext:
    return AuditContext(
        repo_path=path,
        config=AuditConfig(target=str(path), no_network=True, run_tests=run_tests),
    )


class TestTestsCheck(unittest.TestCase):
    def test_healthy_repo_static_passes(self):
        res = TestsCheck().run(_ctx(FIXTURES / "healthy_repo", run_tests=False))
        self.assertEqual(res.name, "tests")
        self.assertEqual(res.max_score, 20)
        self.assertEqual(res.status, CheckStatus.PASS)
        self.assertEqual(res.raw_score, 20)
        self.assertFalse(res.metadata.get("executed"))

    def test_healthy_repo_opt_in_run_tests_executes(self):
        res = TestsCheck().run(_ctx(FIXTURES / "healthy_repo", run_tests=True))
        self.assertTrue(res.metadata.get("executed"))
        self.assertEqual(res.metadata.get("exit_code"), 0)
        self.assertEqual(res.status, CheckStatus.PASS)

    def test_broken_repo_flags_empty_test_file(self):
        res = TestsCheck().run(_ctx(FIXTURES / "broken_repo"))
        self.assertEqual(res.status, CheckStatus.FAIL)
        self.assertTrue(any("empty" in f.title.lower() for f in res.findings))

    def test_zero_tests_repo_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "main.py").write_text("print('hi')\n", encoding="utf-8")
            res = TestsCheck().run(_ctx(Path(tmp)))
            self.assertEqual(res.status, CheckStatus.FAIL)
            self.assertEqual(res.raw_score, 0)

    def test_empty_fixture_test_file_under_fixtures_dir_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text("[tool.pytest.ini_options]\ntestpaths=['tests']\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_real.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
            fixture_tests = root / "tests" / "fixtures" / "sample" / "tests"
            fixture_tests.mkdir(parents=True)
            (fixture_tests / "test_empty.py").write_text("", encoding="utf-8")
            res = TestsCheck().run(_ctx(root))
            self.assertEqual(res.status, CheckStatus.PASS)
            self.assertEqual(res.metadata["empty_test_files"], [])


if __name__ == "__main__":
    unittest.main()
