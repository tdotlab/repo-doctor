import shutil
import tempfile
import unittest
from pathlib import Path

from repo_doctor.engine import (
    apply_safe_fixes,
    audit_repo,
    compute_audit_score,
    get_rubric,
    preview_safe_fixes,
    run_single_check,
)
from repo_doctor.models import (
    AuditConfig,
    CheckResult,
    CheckStatus,
    FixItem,
    GradeBand,
    Severity,
)

FIXTURES = Path(__file__).parent / "fixtures"


class TestScoringAndEngine(unittest.TestCase):
    def test_healthy_repo_offline_renormalizes_to_100(self):
        report = audit_repo(AuditConfig(target=str(FIXTURES / "healthy_repo"), no_network=True))
        self.assertEqual(report.overall_score, 100)
        self.assertEqual(report.grade_band, GradeBand.HEALTHY)
        self.assertFalse(report.capped_by_secrets)

        stale = next(c for c in report.checks if c.name == "stale_issues")
        self.assertEqual(stale.status, CheckStatus.SKIPPED)
        self.assertEqual(stale.weight, 0.0)

        active_weight_sum = sum(c.weight for c in report.checks if c.status != CheckStatus.SKIPPED)
        self.assertAlmostEqual(active_weight_sum, 100.0, places=1)

    def test_broken_repo_capped_by_secrets_and_sorted_fixes(self):
        report = audit_repo(AuditConfig(target=str(FIXTURES / "broken_repo"), no_network=True))
        self.assertTrue(report.capped_by_secrets)
        self.assertLessEqual(report.overall_score, 49)
        self.assertEqual(report.grade_band, GradeBand.CRITICAL)

        severities = [f.severity for f in report.fix_list]
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        self.assertEqual(severities, sorted(severities, key=lambda s: order[s]))

    def test_safety_cap_forces_49_critical_even_when_other_checks_high(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "repo"
            shutil.copytree(FIXTURES / "healthy_repo", dest)
            # Inject one un-ignored AWS dummy key into an otherwise 100/100 healthy repo
            (dest / "src" / "leak.py").write_text(
                'KEY = "' + "AKIA" + 'IOSFODNN7EXAMPLE"\n', encoding="utf-8"
            )
            report = audit_repo(AuditConfig(target=str(dest), no_network=True))
            # Without cap: (15+20+20+10+0)/90 * 100 = 72 (Needs Attention)
            # With cap: 49 (Critical)
            self.assertTrue(report.capped_by_secrets)
            self.assertEqual(report.overall_score, 49)
            self.assertEqual(report.grade_band, GradeBand.CRITICAL)

    def test_grade_bands_and_fix_deduplication(self):
        fix_a = FixItem(
            id="dup",
            check="readme",
            severity=Severity.LOW,
            title="Low fix",
            target="README.md",
            rationale="r",
            action_steps=["s"],
        )
        fix_b = FixItem(
            id="high",
            check="ci",
            severity=Severity.HIGH,
            title="High fix",
            target="ci.yml",
            rationale="r",
            action_steps=["s"],
        )
        checks = [
            CheckResult(
                name="readme", status=CheckStatus.PASS, raw_score=15, max_score=15, weight=15.0, fixes=[fix_a, fix_a]
            ),
            CheckResult(
                name="ci", status=CheckStatus.WARN, raw_score=12, max_score=20, weight=20.0, fixes=[fix_b]
            ),
        ]
        score, band, capped, fixes = compute_audit_score(checks)
        self.assertEqual(score, 77)
        self.assertEqual(band, GradeBand.NEEDS_ATTENTION)
        self.assertFalse(capped)
        self.assertEqual([f.id for f in fixes], ["high", "dup"])

    def test_preview_and_apply_safe_fixes_guardrails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            patches = preview_safe_fixes(str(root))
            patch_ids = {p.fix_id for p in patches}
            self.assertEqual(patch_ids, {"gitignore_env", "scaffold_readme", "add_license"})
            # Preview must not write any files
            self.assertFalse((root / "README.md").exists())
            self.assertFalse((root / "LICENSE").exists())
            self.assertFalse((root / ".gitignore").exists())

            # confirm=False must be dry run
            dry = apply_safe_fixes(str(root), fix_ids=["gitignore_env", "scaffold_readme"], confirm=False)
            self.assertTrue(dry.dry_run)
            self.assertEqual(dry.applied, [])
            self.assertFalse((root / "README.md").exists())

            # Reject destructive / non-allowlisted fixes while applying allowlisted ones
            res = apply_safe_fixes(
                str(root),
                fix_ids=["gitignore_env", "scaffold_readme", "add_license", "rewrite_git_history"],
                confirm=True,
            )
            self.assertFalse(res.dry_run)
            self.assertEqual(set(res.applied), {"gitignore_env", "scaffold_readme", "add_license"})
            self.assertEqual(len(res.rejected), 1)
            self.assertEqual(res.rejected[0]["fix_id"], "rewrite_git_history")
            self.assertTrue((root / ".gitignore").is_file())
            self.assertTrue((root / "README.md").is_file())
            self.assertTrue((root / "LICENSE").is_file())

            # Re-running does not overwrite existing README/LICENSE
            (root / "README.md").write_text("# Custom README\n", encoding="utf-8")
            res2 = apply_safe_fixes(str(root), fix_ids=["scaffold_readme", "add_license"], confirm=True)
            self.assertEqual(res2.applied, [])
            self.assertEqual((root / "README.md").read_text(encoding="utf-8"), "# Custom README\n")

    def test_single_check_and_rubric(self):
        res = run_single_check("readme", target=str(FIXTURES / "healthy_repo"))
        self.assertEqual(res.name, "readme")
        self.assertEqual(res.status, CheckStatus.PASS)
        rubric = get_rubric()
        self.assertEqual(len(rubric["checks"]), 6)
        self.assertEqual(rubric["security_safety_cap"]["max_score_when_triggered"], 49)


if __name__ == "__main__":
    unittest.main()
