import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from starlette.testclient import TestClient

from repo_doctor.mcp_server import RepoDoctorMCPServer, create_http_app

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent


class TestMcpServer(unittest.TestCase):
    def setUp(self):
        self.server = RepoDoctorMCPServer()

    def test_tool_resource_prompt_registration(self):
        init = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}},
            }
        )
        self.assertEqual(init["result"]["serverInfo"]["name"], "repo-doctor-mcp")

        tools_resp = self.server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {
                "audit_repo",
                "check_readme",
                "check_tests",
                "check_ci",
                "check_license",
                "check_secrets",
                "check_stale_issues",
                "preview_safe_fixes",
                "apply_safe_fixes",
            },
        )

        res_resp = self.server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
        uris = {r["uri"] for r in res_resp["result"]["resources"]}
        self.assertEqual(uris, {"repo-doctor://rubric", "repo-doctor://report/latest"})

        prompts_resp = self.server.handle_message({"jsonrpc": "2.0", "id": 4, "method": "prompts/list"})
        prompt_names = {p["name"] for p in prompts_resp["result"]["prompts"]}
        self.assertEqual(prompt_names, {"triage-repo-health", "remediate-secrets"})

    def test_audit_repo_updates_latest_resource_and_redacts_secrets(self):
        # Before any audit, report/latest returns valid JSON stating no audit run yet
        before = self.server.handle_message(
            {"jsonrpc": "2.0", "id": 10, "method": "resources/read", "params": {"uri": "repo-doctor://report/latest"}}
        )
        before_data = json.loads(before["result"]["contents"][0]["text"])
        self.assertIsNone(before_data.get("report"))

        call = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "audit_repo",
                    "arguments": {"target": str(FIXTURES / "broken_repo"), "no_network": True},
                },
            }
        )
        self.assertFalse(call["result"].get("isError", False))
        raw_text = call["result"]["content"][0]["text"]
        self.assertNotIn("AKIA" + "IOSFODNN7EXAMPLE", raw_text)
        self.assertNotIn("ghp_" + "1234567890abcdef1234567890abcdef1234", raw_text)
        report = json.loads(raw_text)
        self.assertTrue(report["capped_by_secrets"])
        self.assertLessEqual(report["overall_score"], 49)

        # Latest resource now reflects the completed audit
        after = self.server.handle_message(
            {"jsonrpc": "2.0", "id": 12, "method": "resources/read", "params": {"uri": "repo-doctor://report/latest"}}
        )
        latest = json.loads(after["result"]["contents"][0]["text"])
        self.assertEqual(latest["repo_name"], "broken_repo")

        # Rubric resource returns scoring rules
        rubric_resp = self.server.handle_message(
            {"jsonrpc": "2.0", "id": 13, "method": "resources/read", "params": {"uri": "repo-doctor://rubric"}}
        )
        rubric = json.loads(rubric_resp["result"]["contents"][0]["text"])
        self.assertEqual(len(rubric["checks"]), 6)

    def test_preview_and_apply_safe_fixes_via_mcp_and_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            prev = self.server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {"name": "preview_safe_fixes", "arguments": {"target": tmp}},
                }
            )
            patches = json.loads(prev["result"]["content"][0]["text"])
            self.assertEqual({p["fix_id"] for p in patches}, {"gitignore_env", "scaffold_readme", "add_license"})

            applied = self.server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {
                        "name": "apply_safe_fixes",
                        "arguments": {"target": tmp, "fix_ids": ["gitignore_env"], "confirm": True},
                    },
                }
            )
            apply_data = json.loads(applied["result"]["content"][0]["text"])
            self.assertEqual(apply_data["applied"], ["gitignore_env"])
            self.assertTrue((Path(tmp) / ".gitignore").is_file())

        p1 = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "prompts/get",
                "params": {"name": "triage-repo-health", "arguments": {"target": "."}},
            }
        )
        self.assertIn("audit_repo", p1["result"]["messages"][0]["content"]["text"])

        p2 = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 23,
                "method": "prompts/get",
                "params": {"name": "remediate-secrets", "arguments": {"target": "."}},
            }
        )
        self.assertIn("check_secrets", p2["result"]["messages"][0]["content"]["text"])

    def test_stdio_subprocess_has_zero_non_protocol_bytes_on_stdout(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        requests = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "stdio-test", "version": "1.0"}}}),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "check_readme", "arguments": {"target": str(FIXTURES / "healthy_repo")}}}),
            ]
        ) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "repo_doctor.mcp_server", "--transport", "stdio"],
            input=requests,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 3, f"Unexpected stdout lines: {lines}")
        for ln in lines:
            msg = json.loads(ln)
            self.assertEqual(msg["jsonrpc"], "2.0")
        readme_res = json.loads(json.loads(lines[2])["result"]["content"][0]["text"])
        self.assertEqual(readme_res["status"], "PASS")

    def test_streamable_http_transport(self):
        app = create_http_app()
        client = TestClient(app, base_url="http://127.0.0.1:8080")
        resp = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(len(body["result"]["tools"]), 9)


if __name__ == "__main__":
    unittest.main()
