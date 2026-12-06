import json
import tempfile
import unittest
from pathlib import Path

from click.testing import CliRunner

from repo_doctor.cli import cli

FIXTURES = Path(__file__).parent / "fixtures"


class TestCliAndReporters(unittest.TestCase):
    def setUp(self):
        self.runner = CliRunner()

    def test_json_output_and_exit_zero_for_healthy_repo(self):
        result = self.runner.invoke(
            cli,
            [str(FIXTURES / "healthy_repo"), "--no-network", "--format", "json", "--fail-under", "85"],
        )
        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.output)
        self.assertEqual(payload["overall_score"], 100)
        self.assertEqual(payload["grade_band"], "Healthy")
        self.assertFalse(payload["capped_by_secrets"])

    def test_fail_under_returns_exit_code_1(self):
        result = self.runner.invoke(
            cli,
            [str(FIXTURES / "broken_repo"), "--no-network", "--format", "json", "--fail-under", "80"],
        )
        self.assertEqual(result.exit_code, 1)
        payload = json.loads(result.output)
        self.assertTrue(payload["capped_by_secrets"])
        self.assertLessEqual(payload["overall_score"], 49)
        # Ensure raw dummy secrets are strictly redacted in CLI JSON output
        self.assertNotIn("AKIA" + "IOSFODNN7EXAMPLE", result.output)
        self.assertNotIn("ghp_" + "1234567890abcdef1234567890abcdef1234", result.output)

    def test_invalid_target_returns_exit_code_2(self):
        result = self.runner.invoke(
            cli,
            ["/does/not/exist/repo_doctor_test", "--no-network"],
        )
        self.assertEqual(result.exit_code, 2)

    def test_markdown_and_out_file_and_terminal_no_color(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.md"
            res_md = self.runner.invoke(
                cli,
                [
                    str(FIXTURES / "broken_repo"),
                    "--no-network",
                    "--format",
                    "markdown",
                    "--verbose",
                    "--out",
                    str(out_path),
                ],
            )
            self.assertEqual(res_md.exit_code, 0, res_md.output)
            md_text = out_path.read_text(encoding="utf-8")
            self.assertIn("# repo-doctor Report:", md_text)
            self.assertIn("capped", md_text.lower())
            self.assertNotIn("AKIA" + "IOSFODNN7EXAMPLE", md_text)

            res_term = self.runner.invoke(
                cli,
                [
                    str(FIXTURES / "healthy_repo"),
                    "--no-network",
                    "--format",
                    "terminal",
                    "--no-color",
                    "--verbose",
                ],
            )
            self.assertEqual(res_term.exit_code, 0, res_term.output)
            self.assertIn("100/100", res_term.output)
            self.assertIn("Healthy", res_term.output)
            self.assertIn("Offline mode", res_term.output)


if __name__ == "__main__":
    unittest.main()
