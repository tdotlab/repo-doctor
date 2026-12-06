import json
import tempfile
import unittest
from pathlib import Path

from repo_doctor.checks.base import AuditContext
from repo_doctor.checks.license import LicenseCheck
from repo_doctor.models import AuditConfig, CheckStatus, Severity

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _ctx(path: Path) -> AuditContext:
    return AuditContext(repo_path=path, config=AuditConfig(target=str(path), no_network=True))


class TestLicenseCheck(unittest.TestCase):
    def test_healthy_repo_detects_mit_and_matches_manifest(self):
        res = LicenseCheck().run(_ctx(FIXTURES / "healthy_repo"))
        self.assertEqual(res.name, "license")
        self.assertEqual(res.max_score, 10)
        self.assertEqual(res.status, CheckStatus.PASS)
        self.assertEqual(res.raw_score, 10)
        self.assertEqual(res.metadata.get("detected_spdx"), "MIT")

    def test_broken_repo_flags_missing_license_with_autofix(self):
        res = LicenseCheck().run(_ctx(FIXTURES / "broken_repo"))
        self.assertEqual(res.status, CheckStatus.FAIL)
        self.assertEqual(res.raw_score, 0)
        self.assertTrue(any(fx.id == "add_license" and fx.auto_fixable for fx in res.fixes))

    def test_license_manifest_mismatch_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LICENSE").write_text(
                "Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/\n",
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps({"name": "demo", "license": "MIT"}), encoding="utf-8"
            )
            res = LicenseCheck().run(_ctx(root))
            self.assertEqual(res.metadata.get("detected_spdx"), "Apache-2.0")
            self.assertTrue(
                any(
                    f.severity == Severity.HIGH and "mismatch" in f.title.lower()
                    for f in res.findings
                )
            )
            self.assertLess(res.raw_score, 10)


if __name__ == "__main__":
    unittest.main()
