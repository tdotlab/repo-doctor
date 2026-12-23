"""Regression tests: drive-by requests, missed credentials, unsafe fixes, and inputs that ended a run."""

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import httpx
from click.testing import CliRunner
from starlette.testclient import TestClient

from repo_doctor.checks.base import AuditContext
from repo_doctor.checks.ci import CiCheck
from repo_doctor.checks.license import LicenseCheck, identify_spdx
from repo_doctor.checks.readme import ReadmeCheck
from repo_doctor.checks.secrets import SecretsCheck
from repo_doctor.checks.tests import TestsCheck
from repo_doctor.cli import cli
from repo_doctor.engine import apply_safe_fixes, audit_repo, preview_safe_fixes
from repo_doctor.git_utils import TargetError, _matches_gitignore, list_repo_files, resolve_target
from repo_doctor.github_client import GitHubClient
from repo_doctor.mcp_server import RepoDoctorMCPServer, create_http_app, run_stdio
from repo_doctor.models import AuditConfig, CheckStatus, model_to_json

IGNORE_ENV = ".env\n.env.*\n"


def git(path, *args):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
    subprocess.run(["git", "-C", str(path), *args], env=env, check=True, capture_output=True)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "repo"
        self.root.mkdir()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def check(self, cls, **config):
        return cls().run(AuditContext(repo_path=self.root, config=AuditConfig(target=str(self.root), no_network=True, **config)))


class HttpTransport(Base):
    def setUp(self):
        super().setUp()
        self.ran = self.root.parent / "ran"
        self.write("tests/test_x.py", f"import pathlib, unittest\npathlib.Path({str(self.ran)!r}).touch()\n")
        self.body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                     "params": {"name": "check_tests", "arguments": {"target": str(self.root), "run_tests": True}}}

    def test_another_sites_page_cannot_run_tools(self):
        client = TestClient(create_http_app(), base_url="http://127.0.0.1:8080")
        text = json.dumps(self.body)
        for headers, status in (
            ({"content-type": "text/plain"}, 415),
            ({"content-type": "application/json", "origin": "https://evil.example"}, 403),
            ({"content-type": "application/json", "origin": "null"}, 403),
            ({"content-type": "application/json", "host": "evil.example:8080"}, 403),
        ):
            with self.subTest(headers=headers):
                self.assertEqual(client.post("/mcp", content=text, headers=headers).status_code, status)
        self.assertFalse(self.ran.exists())
        self.assertEqual(client.post("/mcp", json=self.body, headers={"origin": "http://localhost:3000"}).status_code, 200)
        self.assertTrue(self.ran.exists())

    def test_sessions_do_not_share_the_latest_report(self):
        client = TestClient(create_http_app(), base_url="http://127.0.0.1:8080")

        def send(method, sid=None, **params):
            return client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                               headers={"mcp-session-id": sid} if sid else {})

        a, b = (send("initialize").headers["mcp-session-id"] for _ in range(2))
        send("tools/call", a, name="audit_repo", arguments={"target": str(self.root), "no_network": True})
        for sid, expected in ((a, "repo"), (b, None)):
            text = send("resources/read", sid, uri="repo-doctor://report/latest").json()["result"]["contents"][0]["text"]
            self.assertEqual(json.loads(text).get("repo_name"), expected)
        self.assertEqual(send("tools/list", "gone").status_code, 404)


class McpArguments(Base):
    def call(self, name, **arguments):
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        return RepoDoctorMCPServer().handle_message(message)["result"]

    def test_the_word_false_is_not_consent(self):
        res = self.call("apply_safe_fixes", target=str(self.root), fix_ids=["scaffold_readme"], confirm="false")
        self.assertTrue(res["isError"])
        self.assertFalse((self.root / "README.md").exists())
        self.assertTrue(self.call("check_tests", target=str(self.root), run_tests="false")["isError"])
        self.assertTrue(self.call("audit_repo", target=str(self.root), surprise=1)["isError"])

    def test_single_checks_accept_remote_targets_as_documented(self):
        with patch("repo_doctor.git_utils.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 1, "", "no such repository")
            for name in ("check_readme", "check_tests", "check_license", "check_secrets"):
                self.assertIn("no such repository", self.call(name, target="octo/missing")["content"][0]["text"])

    def test_odd_messages_do_not_end_the_server(self):
        lines = [
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[1]}',
            "[" * 100_000,
            '{"jsonrpc":"2.0","method":"no/such/notification"}',
            '[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/x"}]',
            '{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}',
        ]
        out = io.StringIO()
        with patch("sys.stdin", io.StringIO("\n".join(lines) + "\n")), redirect_stdout(out):
            run_stdio()
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(replies), 4)
        self.assertEqual(replies[0]["error"]["code"], -32602)
        self.assertEqual(replies[2], [{"jsonrpc": "2.0", "id": 2, "result": {}}])
        self.assertEqual(replies[3]["result"]["protocolVersion"], "2025-06-18")

    def test_unexpected_failure_in_a_tool_is_reported(self):
        with patch("repo_doctor.mcp_server.audit_repo", side_effect=PermissionError("denied")), self.assertLogs("repo_doctor.mcp_server", "ERROR"):
            self.assertTrue(self.call("audit_repo", target=".")["isError"])


# Built from pieces so that neither this scanner nor GitHub's sees a credential in this file.
R = "Zx8Kq2Vb7Nw4Rt9Lm3Hs6Jd1Fg5PcYaUeTi0oWqXv7Bn2Mk4Zr9Tq"
TOKENS = {
    "telegram": "123456789" + ":AA" + R[:33],
    "google key": "AIza" + R[:35],
    "google secret": "GOCSPX" + "-" + R[:28],
    "anthropic": "sk-" + "ant-" + R[:40],
    "openai": "sk-" + "proj-" + R[:44],
    "gitlab": "glpat" + "-" + R[:20],
    "hugging face": "hf" + "_" + R[:34],
    "npm": "npm" + "_" + R[:36],
    "github refresh": "ghr" + "_" + R[:36],
    "aws temporary": "ASIA" + "Q3EGJ7KLMNOPX8YZ",
    "stripe restricted": "rk" + "_live_" + R[:20],
    "pgp key": "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----",
}


class Credentials(Base):
    def scan(self, rel, text):
        for old in self.root.rglob("*"):
            if old.is_file():
                old.unlink()
        self.write(".gitignore", IGNORE_ENV)
        self.write(rel, text)
        return self.check(SecretsCheck)

    def test_provider_tokens_are_found_and_masked(self):
        for label, token in TOKENS.items():
            with self.subTest(label):
                res = self.scan("notes.md", f"use {token} here\n")
                self.assertTrue(res.metadata["has_exposed_secret"])
                if "BEGIN" not in token:
                    self.assertNotIn(token[4:-4], model_to_json(res))

    def test_secrets_in_the_forms_config_files_use(self):
        value = "q7Rk2ZpX9vLm4TnB8sWd"
        for rel, text in {
            "config.json": f'{{"api_key": "{value}"}}',
            "app.js": f"const cfg = {{ apiKey: '{value}' }}",
            "main.go": f'token := "{value}"',
            "deploy.yml": f"env:\n  AUTH_TOKEN: {value}\n",
            "prod.env": f"export DB_PASSWORD={value}  # live\n",
            "Dockerfile": f"ENV API_KEY={value}\n",
            "db.py": f'connect("postgresql://app:{value}@ep-cool.neon.tech/main")',
        }.items():
            with self.subTest(rel):
                res = self.scan(rel, text)
                self.assertTrue(res.metadata["has_exposed_secret"], rel)
                self.assertNotIn(value[-4:], model_to_json(res))

    def test_ordinary_values_are_not_credentials(self):
        for rel, text in {
            "docs.md": "export GITHUB_TOKEN=" + "ghp" + "_" + "x" * 36,
            "ci.yml": "token: ${{ secrets.DEPLOY_TOKEN_2024_LONG }}\n",
            "strings.json": '{"passwordHint": "password-must-be-long", "tokenLabel": "accessTokenRequired"}',
            "db.py": 'connect("postgresql://postgres:postgres1@localhost/test"); connect("postgres://user:${DB_PASS}@db.host.com/x")',
            "app.py": "token = compute_session_token_v2(user1)\n",
            "values.yml": "max_tokens: 200000\n",
            "case.json": '{"token_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}',
        }.items():
            with self.subTest(rel):
                self.assertFalse(self.scan(rel, text).metadata["has_exposed_secret"], rel)

    def test_env_templates_with_a_stage_name_are_templates(self):
        self.assertFalse(self.scan(".env.production.example", "API_KEY=\n").metadata["tracked_env_files"])

    def test_token_in_a_clone_url_never_reaches_output(self):
        secret = "hunter2hunter2"
        with patch("repo_doctor.git_utils.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 128, "", f"fatal: https://me:{secret}@github.com/o/r not found")
            result = CliRunner().invoke(cli, [f"https://me:{secret}@github.com/o/r"])
        self.assertEqual(result.exit_code, 2)
        self.assertNotIn(secret, result.output)

    def test_yaml_error_does_not_quote_the_line(self):
        self.write(".github/workflows/ci.yml", "env:\n  KEY: 'hunter2hunter2\n")
        res = self.check(CiCheck)
        self.assertTrue(any("line" in f.message for f in res.findings))
        self.assertNotIn("hunter2", model_to_json(res))


class FileListing(Base):
    def test_ignored_env_below_a_subdirectory_target_is_not_tracked(self):
        self.write(".gitignore", IGNORE_ENV)
        self.write("app/main.py", "x = 1\n")
        git(self.root, "init", "-q")
        git(self.root, "add", "-A")
        self.write("app/.env", "A=1\n")
        self.assertEqual([p.as_posix() for p in list_repo_files(self.root / "app")], ["main.py"])

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlinks_are_not_followed_out_of_the_repository(self):
        outside = self.root.parent / "outside.txt"
        outside.write_text("private")
        (self.root / "link.txt").symlink_to(outside)
        (self.root / "README.md").symlink_to(self.root.parent / "written-elsewhere.md")
        self.assertEqual(list_repo_files(self.root), [])
        res = apply_safe_fixes(str(self.root), ["scaffold_readme"], confirm=True)
        self.assertEqual(res.applied, [])
        self.assertFalse((self.root.parent / "written-elsewhere.md").exists())

    @unittest.skipIf(sys.platform in {"win32", "darwin"}, "filesystem requires Unicode names")
    def test_filename_that_is_not_utf8(self):
        with open(os.fsencode(self.root) + b"/caf\xe9.py", "w") as fh:
            fh.write('API_KEY = "q7Rk2ZpX9vLm4TnB8sWd"\n')
        git(self.root, "init", "-q")
        git(self.root, "add", "-A")
        report = audit_repo(AuditConfig(target=str(self.root), no_network=True))
        self.assertTrue(report.capped_by_secrets)
        model_to_json(report).encode("utf-8")

    def test_gitignore_rules(self):
        for path, patterns, expected in (
            ("dist/a.js", ["/dist"], True),
            ("src/dist/a.js", ["/dist"], False),
            ("src/dist/a.js", ["dist/"], True),
            ("dist", ["dist/"], False),
            ("keep/a.txt", ["*.txt", "!a.txt"], False),
            ("src/a.py", ["/*", "!/src"], False),
            ("lib/a.py", ["/*", "!/src"], True),
            ("a/b/c.log", ["a/**/*.log"], True),
            ("a/b.log", ["a*.log"], False),
            ("x1.o", ["x[0-9].o"], True),
        ):
            with self.subTest(path=path, patterns=patterns):
                self.assertEqual(_matches_gitignore(path, patterns), expected)

    def test_git_dir_from_a_surrounding_hook_is_ignored(self):
        self.write("a.txt", "a")
        git(self.root, "init", "-q")
        git(self.root, "add", "-A")
        with patch.dict(os.environ, {"GIT_DIR": "/nonexistent"}), resolve_target(str(self.root)) as target:
            self.assertEqual([p.name for p in list_repo_files(target.path)], ["a.txt"])


class SafeFixes(Base):
    def test_gitignore_is_appended_without_touching_what_is_there(self):
        original = b"# caf\xe9\r\n*.log\r\n"
        (self.root / ".gitignore").write_bytes(original)
        self.assertIn("gitignore_env", {p.fix_id for p in preview_safe_fixes(str(self.root))})
        apply_safe_fixes(str(self.root), ["gitignore_env"], confirm=True)
        after = (self.root / ".gitignore").read_bytes()
        self.assertTrue(after.startswith(original))
        self.assertNotIn(b"\n", after.replace(b"\r\n", b""))
        self.assertNotIn("gitignore_env", {p.fix_id for p in preview_safe_fixes(str(self.root))})

    def test_mit_is_never_added_beside_another_license(self):
        for rel, text in (("LICENCE", "All rights reserved."), ("LICENSE-APACHE", "x"), ("package.json", '{"license": "GPL-3.0"}')):
            with self.subTest(rel):
                path = self.write(rel, text)
                self.assertNotIn("add_license", {p.fix_id for p in preview_safe_fixes(str(self.root))})
                path.unlink()


class Licenses(Base):
    def test_gnu_and_mozilla_texts_that_mention_each_other(self):
        for text, expected in (
            ("GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007", "AGPL-3.0"),
            ("GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999", "LGPL-2.1"),
            ("GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991", "GPL-2.0"),
            ("Mozilla Public License Version 2.0\n" + "text " * 100 + "GNU General Public License, Version 2.0, or the GNU Affero General Public License, Version 3.0", "MPL-2.0"),
        ):
            with self.subTest(expected):
                self.assertEqual(identify_spdx(text), expected)

    def test_expressions_and_manifests_that_declare_no_package(self):
        self.write("LICENSE-MIT", 'MIT License\nPermission is hereby granted, free of charge\nTHE SOFTWARE IS PROVIDED "AS IS"')
        self.write("LICENSE-APACHE", "Apache License\nVersion 2.0")
        self.write("Cargo.toml", '[package]\nname = "x"\nlicense = "MIT OR Apache-2.0"\n')
        self.write("pyproject.toml", "[tool.ruff]\nline-length = 100\n")
        res = self.check(LicenseCheck)
        self.assertEqual((res.status, res.findings), (CheckStatus.PASS, []))
        self.write("Cargo.toml", '[package]\nname = "x"\nlicense = "GPL-3.0-only"\n')
        self.assertEqual(self.check(LicenseCheck).status, CheckStatus.FAIL)


class Parsing(Base):
    def test_manifests_with_unexpected_shapes(self):
        for package in ("[]", '{"scripts": null, "license": {}}', "[" * 100_000):
            self.write("package.json", package)
            self.write("pyproject.toml", 'project = 1\ntool = 2\n')
            audit_repo(AuditConfig(target=str(self.root), no_network=True))

    def test_valid_ci_files_that_safe_load_rejects(self):
        self.write(".gitlab-ci.yml", "spec:\n  inputs: {}\n---\njob:\n  released: 2026-99-99\n  script:\n    - !reference [.setup, script]\n    - ./gradlew test\n")
        res = self.check(CiCheck)
        self.assertEqual(res.metadata["yaml_errors"], 0)
        self.assertTrue(res.metadata["runs_tests"])

    def test_yaml_aliases_cannot_multiply(self):
        text = "a0: &a0 [x, x]\n" + "".join(f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 9)}]\n" for i in range(1, 12)) + "loop: &l [*l]\n"
        self.write(".github/workflows/ci.yml", "on: push\n" + text)
        started = time.monotonic()
        self.check(CiCheck)
        self.assertLess(time.monotonic() - started, 5)

    def test_links_that_work_on_github_are_not_broken(self):
        self.write("docs/user guide.md", "x")
        self.write("docs/a_(b).md", "x")
        self.write("README.md", "# T\n[a](docs/user%20guide.md) [b](/docs) [c](<docs/user guide.md>) [d](docs/a_(b).md) `[e](nope.md)` [f](../../issues) [g](docs \"t\")\n[bad](gone.md)\n")
        self.assertEqual(self.check(ReadmeCheck).metadata["broken_links"], ["gone.md"])

    def test_terminal_report_prints_square_brackets(self):
        self.write("README.md", "# T\n[a](app/[id]/page.tsx) [b](x/[/bold]/y)\n")
        self.write("tests/test_x.py", "x = 1\n")
        result = CliRunner().invoke(cli, [str(self.root), "--no-network", "--no-color"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("[id]", result.output)
        self.assertIn("[tool.pytest]", result.output)


class RunningTests(Base):
    def test_pytest_style_tests_are_not_reported_as_passed_without_pytest(self):
        self.write("tests/test_a.py", "def test_fails():\n    assert False\n")
        with patch("repo_doctor.checks.tests.shutil.which", return_value=None):
            res = self.check(TestsCheck, run_tests=True)
        self.assertFalse(res.metadata["executed"])
        self.assertIn("tests-not-executed", {f.id for f in res.findings})

    @unittest.skipIf(os.name == "nt", "process groups are POSIX")
    def test_timeout_ends_what_the_suite_started(self):
        marker = self.root / "still-running"
        child = f"import time, pathlib; time.sleep(3); pathlib.Path({str(marker)!r}).touch()"
        self.write("tests/test_a.py", f"import subprocess, sys, time, unittest\nsubprocess.Popen([sys.executable, '-c', {child!r}])\ntime.sleep(60)\n")
        res = self.check(TestsCheck, run_tests=True, test_timeout=1)
        self.assertEqual(res.metadata["exit_code"], -1)
        time.sleep(3.5)
        self.assertFalse(marker.exists())


class GitHubRequests(unittest.TestCase):
    def test_renamed_repository_is_followed(self):
        def answer(request):
            if request.url.path == "/repos/old/name/issues":
                return httpx.Response(301, headers={"location": "https://api.github.com/repositories/1/issues"}, json={"message": "Moved"})
            return httpx.Response(200, json=[{"number": 1, "updated_at": "2020-01-01T00:00:00Z"}])

        real = httpx.Client
        with patch("repo_doctor.github_client.httpx.Client", lambda **kw: real(transport=httpx.MockTransport(answer), **kw)):
            self.assertEqual(len(GitHubClient(token="t").list_open_issues("old", "name")), 1)


if __name__ == "__main__":
    unittest.main()
