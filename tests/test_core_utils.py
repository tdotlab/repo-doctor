import json
import unittest
from pathlib import Path
from unittest.mock import patch

from repo_doctor.git_utils import (
    TargetError,
    list_repo_files,
    parse_github_owner_repo,
    resolve_target,
)
from repo_doctor.github_client import GitHubClient, resolve_github_token
from repo_doctor.models import (
    ApplyResult,
    AuditConfig,
    AuditReport,
    CheckResult,
    CheckStatus,
    Finding,
    FixItem,
    FixPatch,
    GradeBand,
    Severity,
    model_to_dict,
    model_to_json,
)


class TestModelsAndUtils(unittest.TestCase):
    def test_models_serialize_cleanly(self):
        finding = Finding(
            id="readme-missing",
            check="readme",
            severity=Severity.HIGH,
            title="Missing README",
            message="No README found.",
            file_path="README.md",
            line=1,
        )
        fix = FixItem(
            id="scaffold_readme",
            check="readme",
            severity=Severity.HIGH,
            title="Create README.md",
            target="README.md",
            rationale="Helps onboarding",
            action_steps=["Add README.md"],
            auto_fixable=True,
        )
        check = CheckResult(
            name="readme",
            status=CheckStatus.FAIL,
            raw_score=0,
            max_score=15,
            weight=15.0,
            findings=[finding],
            fixes=[fix],
        )
        report = AuditReport(
            repo_name="demo",
            target=".",
            audited_at="2026-12-06T00:00:00Z",
            overall_score=0,
            grade_band=GradeBand.CRITICAL,
            capped_by_secrets=False,
            checks=[check],
            fix_list=[fix],
            summary="Needs work",
        )
        data = model_to_dict(report)
        self.assertEqual(data["grade_band"], "Critical")
        self.assertEqual(data["checks"][0]["status"], "FAIL")
        self.assertEqual(data["checks"][0]["findings"][0]["severity"], "HIGH")
        parsed = json.loads(model_to_json(report))
        self.assertEqual(parsed["repo_name"], "demo")

        patch_item = FixPatch(
            fix_id="gitignore_env",
            title="Ignore .env",
            file_path=".gitignore",
            action="append",
            diff_preview="+ .env",
            rationale="Prevent credential leaks",
        )
        apply_res = ApplyResult(applied=["gitignore_env"], message="Applied 1 fix")
        self.assertEqual(model_to_dict(patch_item)["fix_id"], "gitignore_env")
        self.assertEqual(model_to_dict(apply_res)["applied"], ["gitignore_env"])
        self.assertEqual(AuditConfig().stale_days, 90)

    def test_parse_github_owner_repo(self):
        self.assertEqual(
            parse_github_owner_repo("octocat/hello-world"),
            ("octocat", "hello-world"),
        )
        self.assertEqual(
            parse_github_owner_repo("https://github.com/octocat/hello-world.git"),
            ("octocat", "hello-world"),
        )
        self.assertEqual(
            parse_github_owner_repo("git@github.com:octocat/hello-world.git"),
            ("octocat", "hello-world"),
        )
        self.assertIsNone(parse_github_owner_repo("https://gitlab.com/group/proj.git"))

    def test_resolve_local_target_and_invalid_target(self):
        fixture_dir = Path(__file__).parent / "fixtures" / "healthy_repo"
        with resolve_target(str(fixture_dir), no_network=True) as resolved:
            self.assertEqual(resolved.path.resolve(), fixture_dir.resolve())
            self.assertEqual(resolved.repo_name, "healthy_repo")
            files = list_repo_files(resolved.path)
            rel_paths = {f.as_posix() for f in files}
            self.assertIn("README.md", rel_paths)
            self.assertIn("tests/test_app.py", rel_paths)

        with self.assertRaises(TargetError):
            with resolve_target("/nonexistent/path/definitely/missing", no_network=True):
                pass

    def test_github_token_resolution(self):
        with patch.dict("os.environ", {"GITHUB_TOKEN": "tok_env_test"}, clear=True):
            self.assertEqual(resolve_github_token(), "tok_env_test")
        client = GitHubClient(token="tok_env_test")
        self.assertEqual(client.token, "tok_env_test")


if __name__ == "__main__":
    unittest.main()
