import tempfile
import unittest
from pathlib import Path

from repo_doctor.checks.base import AuditContext
from repo_doctor.checks.secrets import SecretsCheck, redact_secret
from repo_doctor.models import AuditConfig, CheckStatus, model_to_json

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _ctx(path: Path) -> AuditContext:
    return AuditContext(repo_path=path, config=AuditConfig(target=str(path), no_network=True))


class TestSecretsCheck(unittest.TestCase):
    def test_healthy_repo_passes_with_inline_suppressed_fixture(self):
        res = SecretsCheck().run(_ctx(FIXTURES / "healthy_repo"))
        self.assertEqual(res.name, "secrets")
        self.assertEqual(res.max_score, 25)
        self.assertEqual(res.status, CheckStatus.PASS)
        self.assertEqual(res.raw_score, 25)
        self.assertFalse(res.metadata.get("has_exposed_secret"))

    def test_broken_repo_detects_and_strictly_redacts_secrets(self):
        res = SecretsCheck().run(_ctx(FIXTURES / "broken_repo"))
        self.assertEqual(res.status, CheckStatus.FAIL)
        self.assertTrue(res.metadata.get("has_exposed_secret"))

        # Verify raw secrets NEVER leak into any serialized field
        raw_json = model_to_json(res)
        raw_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        raw_gh = "ghp_" + "1234567890abcdef1234567890abcdef1234"
        # 16 chars after the prefix: matches repo-doctor's 16+ detector but not
        # GitHub's 24+ push-protection signature
        raw_suppressed = "sk_live_" + "DummyTestKey1234"
        self.assertNotIn(raw_aws, raw_json)
        self.assertNotIn(raw_gh, raw_json)
        self.assertNotIn(raw_suppressed, raw_json)

        # Verify masked redactions & .env hygiene detection
        self.assertIn("****", raw_json)
        self.assertTrue(any(f.file_path == ".env" for f in res.findings))
        self.assertTrue(any(fx.id == "gitignore_env" and fx.auto_fixable for fx in res.fixes))
        # Suppressed stripe key should not produce a finding
        self.assertFalse(any("stripe" in f.title.lower() for f in res.findings))

    def test_env_example_is_not_flagged_as_exposed_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n.env.*\n!.env.example\n", encoding="utf-8")
            (root / ".env.example").write_text("API_KEY=your_api_key_here\n", encoding="utf-8")
            res = SecretsCheck().run(_ctx(root))
            self.assertEqual(res.status, CheckStatus.PASS)
            self.assertFalse(res.metadata.get("has_exposed_secret"))

    def test_high_entropy_assignment_and_private_key_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n.env.*\n", encoding="utf-8")
            ent_secret = "9xK2mP7qR4vW8zB3nL6jT1cF5hY0dS"  # repo-doctor: ignore
            (root / "settings.py").write_text(
                f'API_KEY = "{ent_secret}"\n'
                "KEY = '-----BEGIN " + "RSA PRIVATE KEY-----'\n",
                encoding="utf-8",
            )
            res = SecretsCheck().run(_ctx(root))
            self.assertTrue(res.metadata.get("has_exposed_secret"))
            serialized = model_to_json(res)
            self.assertNotIn(ent_secret, serialized)
            self.assertGreaterEqual(len(res.findings), 2)

    def test_redact_secret_helper(self):
        masked = redact_secret("ghp_" + "1234567890abcdef1234567890abcdef1234")
        self.assertEqual(masked, "ghp_****1234")


if __name__ == "__main__":
    unittest.main()
