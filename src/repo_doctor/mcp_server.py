"""MCP Server entrypoint (`repo-doctor-mcp`) supporting stdio and streamable-http transports."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import uuid
from typing import Any, Optional
from urllib.parse import urlsplit

from repo_doctor import __version__
from repo_doctor.engine import (
    apply_safe_fixes,
    audit_repo,
    get_rubric,
    preview_safe_fixes,
    run_single_check,
)
from repo_doctor.git_utils import TargetError
from repo_doctor.models import AuditConfig, AuditReport, model_to_dict, model_to_json

# Critical MCP rule: never log to stdout in stdio mode; route all diagnostics to stderr.
logger = logging.getLogger("repo_doctor.mcp_server")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(logging.Formatter("[repo-doctor-mcp] %(levelname)s: %(message)s"))
    logger.addHandler(_handler)
logger.setLevel(logging.INFO)
logger.propagate = False

SUPPORTED_PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
MAX_HTTP_SESSIONS = 64

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "audit_repo",
        "description": "Run the full 6-dimension repository health audit and return a structured AuditReport JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": ".", "description": "Local path, owner/repo, or Git URL."},
                "stale_days": {"type": "integer", "default": 90, "minimum": 1},
                "no_network": {"type": "boolean", "default": False},
                "run_tests": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "check_readme",
        "description": "Inspect root README presence, length, core sections, and relative Markdown links.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string", "default": "."}},
            "additionalProperties": False,
        },
    },
    {
        "name": "check_tests",
        "description": "Detect test files and test runner configs; optionally execute tests when run_tests=True.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": "."},
                "run_tests": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "check_ci",
        "description": "Validate CI YAML syntax, triggers, test/lint steps, and optional default-branch run status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": "."},
                "no_network": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "check_license",
        "description": "Detect root LICENSE file, identify SPDX type, and cross-check package manifests.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string", "default": "."}},
            "additionalProperties": False,
        },
    },
    {
        "name": "check_secrets",
        "description": "Scan tracked files for hardcoded secrets, high-entropy assignments, and .env hygiene (strictly redacted).",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string", "default": "."}},
            "additionalProperties": False,
        },
    },
    {
        "name": "check_stale_issues",
        "description": "Check open GitHub issues (excluding PRs) for staleness beyond stale_days.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": "."},
                "stale_days": {"type": "integer", "default": 90, "minimum": 1},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "preview_safe_fixes",
        "description": "Generate deterministic, non-destructive patch previews for allowlisted safe fixes without modifying disk.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string", "default": "."}},
            "additionalProperties": False,
        },
    },
    {
        "name": "apply_safe_fixes",
        "description": "Apply allowlisted safe fixes (gitignore_env, scaffold_readme, add_license) only when confirm=True.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "default": "."},
                "fix_ids": {"type": "array", "items": {"type": "string"}, "default": []},
                "confirm": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
]

RESOURCE_DEFINITIONS: list[dict[str, Any]] = [
    {
        "uri": "repo-doctor://rubric",
        "name": "repo-doctor Scoring Rubric",
        "description": "Structured description of all 6 checks, max scores, weight normalization, grade bands, and security safety cap.",
        "mimeType": "application/json",
    },
    {
        "uri": "repo-doctor://report/latest",
        "name": "Latest Audit Report",
        "description": "Most recent AuditReport produced by audit_repo in the current MCP session.",
        "mimeType": "application/json",
    },
]

PROMPT_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "triage-repo-health",
        "description": "Run a full repository audit, summarize score/grade/safety caps, and propose a phased remediation plan.",
        "arguments": [
            {
                "name": "target",
                "description": "Local path, owner/repo, or Git URL to audit.",
                "required": True,
            }
        ],
    },
    {
        "name": "remediate-secrets",
        "description": "Investigate secret hygiene findings, verify false positives, rotate real credentials, and harden .gitignore safely.",
        "arguments": [
            {
                "name": "target",
                "description": "Local path or repository target to remediate.",
                "required": True,
            }
        ],
    },
]


_JSON_TYPES: dict[str, type | tuple[type, ...]] = {"string": str, "boolean": bool, "integer": int, "array": list}


def _check_arguments(name: str, args: dict[str, Any]) -> None:
    """Hold arguments to the tool's own schema. bool("false") is True, which once ran tests and wrote files."""
    schema = next((t["inputSchema"]["properties"] for t in TOOL_DEFINITIONS if t["name"] == name), {})
    for key, value in args.items():
        if key not in schema:
            raise ValueError(f"Unknown argument for {name}: {key}")
        kind = schema[key]["type"]
        if not isinstance(value, _JSON_TYPES[kind]) or (kind == "integer" and isinstance(value, bool)):
            raise ValueError(f"Argument '{key}' of {name} must be of type {kind}.")
        if kind == "array" and not all(isinstance(v, str) for v in value):
            raise ValueError(f"Argument '{key}' of {name} must be a list of strings.")


class RepoDoctorMCPServer:
    """Stateful MCP JSON-RPC 2.0 handler wrapping the shared repo-doctor core engine."""

    def __init__(self) -> None:
        self.latest_report: Optional[AuditReport] = None

    def _error(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }

    def _ok(self, req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            _check_arguments(name, args)
            if name == "audit_repo":
                cfg = AuditConfig(
                    target=str(args.get("target", ".")),
                    stale_days=int(args.get("stale_days", 90)),
                    no_network=bool(args.get("no_network", False)),
                    run_tests=bool(args.get("run_tests", False)),
                )
                report = audit_repo(cfg)
                self.latest_report = report
                return {
                    "content": [{"type": "text", "text": model_to_json(report)}],
                    "structuredContent": model_to_dict(report),
                    "isError": False,
                }

            if name == "check_readme":
                res = run_single_check("readme", target=str(args.get("target", ".")))
            elif name == "check_tests":
                res = run_single_check(
                    "tests",
                    target=str(args.get("target", ".")),
                    run_tests=bool(args.get("run_tests", False)),
                )
            elif name == "check_ci":
                res = run_single_check(
                    "ci",
                    target=str(args.get("target", ".")),
                    no_network=bool(args.get("no_network", False)),
                )
            elif name == "check_license":
                res = run_single_check("license", target=str(args.get("target", ".")))
            elif name == "check_secrets":
                res = run_single_check("secrets", target=str(args.get("target", ".")))
            elif name == "check_stale_issues":
                res = run_single_check(
                    "stale_issues",
                    target=str(args.get("target", ".")),
                    stale_days=int(args.get("stale_days", 90)),
                    no_network=False,
                )
            elif name == "preview_safe_fixes":
                patches = preview_safe_fixes(target=str(args.get("target", ".")))
                return {
                    "content": [{"type": "text", "text": model_to_json(patches)}],
                    "isError": False,
                }
            elif name == "apply_safe_fixes":
                res = apply_safe_fixes(
                    target=str(args.get("target", ".")),
                    fix_ids=list(args.get("fix_ids") or []),
                    confirm=bool(args.get("confirm", False)),
                )
            else:
                return {
                    "content": [{"type": "text", "text": json.dumps({"error": f"Unknown tool: {name}"})}],
                    "isError": True,
                }

            return {
                "content": [{"type": "text", "text": model_to_json(res)}],
                "structuredContent": model_to_dict(res),
                "isError": False,
            }
        except Exception as exc:  # one failed call must not end the server for the client
            if not isinstance(exc, (TargetError, ValueError, TypeError)):
                logger.exception("Tool %s failed", name)
            return {
                "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                "isError": True,
            }

    def _read_resource(self, uri: str) -> Optional[dict[str, Any]]:
        if uri == "repo-doctor://rubric":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(get_rubric(), indent=2),
                    }
                ]
            }
        if uri == "repo-doctor://report/latest":
            if self.latest_report is None:
                payload = json.dumps(
                    {"report": None, "message": "No audit_repo run has completed in this MCP session yet."},
                    indent=2,
                )
            else:
                payload = model_to_json(self.latest_report)
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": payload,
                    }
                ]
            }
        return None

    def _get_prompt(self, name: str, args: dict[str, Any]) -> Optional[dict[str, Any]]:
        target = str(args.get("target", "."))
        if name == "triage-repo-health":
            text = (
                f"Audit repository `{target}` using `audit_repo(target=\"{target}\")`.\n"
                "1. Report the overall 0-100 score, grade band (Healthy / Needs Attention / Critical), "
                "whether `capped_by_secrets` is active, and any `SKIPPED` checks.\n"
                "2. Present the severity-ordered fix list (CRITICAL -> HIGH -> MEDIUM -> LOW) with file paths.\n"
                "3. Propose a phased remediation plan starting with any CRITICAL secret findings, "
                "then CI/test stability, then documentation and license compliance.\n"
                "4. Before writing files, inspect non-destructive diffs via `preview_safe_fixes` and ask for confirmation before calling `apply_safe_fixes(confirm=True)`."
            )
            return {
                "description": "Guided repository health triage workflow.",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }
        if name == "remediate-secrets":
            text = (
                f"Remediate secret hygiene issues in `{target}`:\n"
                f"1. Call `check_secrets(target=\"{target}\")` and review every finding.\n"
                "2. STRICT RULE: Never echo, print, or copy raw secret values — reference only masked identifiers, file paths, and line numbers.\n"
                "3. Distinguish real credentials from intentional dummy test fixtures (fixtures may use `# repo-doctor: ignore` or `// repo-doctor: ignore`).\n"
                "4. For real leaked credentials: guide immediate key revocation/rotation with the provider and move values to environment variables or a secret manager.\n"
                "5. For tracked `.env` files: guide untracking via `git rm --cached .env`, then preview and apply `.gitignore` hardening with `preview_safe_fixes` and `apply_safe_fixes(fix_ids=[\"gitignore_env\"], confirm=True)`.\n"
                "6. Re-run `check_secrets` to confirm PASS."
            )
            return {
                "description": "Guided secret hygiene remediation workflow.",
                "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
            }
        return None

    def handle_message(self, message: dict[str, Any]) -> Optional[dict[str, Any]]:
        """Process a single MCP JSON-RPC 2.0 request/notification."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return self._error(None, -32600, "Invalid JSON-RPC 2.0 request.")

        method = message.get("method")
        req_id = message.get("id")
        params = message.get("params") or {}

        # Notifications have no `id` and never get a response
        if "id" not in message:
            return None
        if not isinstance(params, dict):
            return self._error(req_id, -32602, "Parameters must be an object.")

        if method == "initialize":
            asked = params.get("protocolVersion")
            return self._ok(
                req_id,
                {
                    "protocolVersion": asked if asked in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {"name": "repo-doctor-mcp", "version": __version__},
                },
            )

        if method == "ping":
            return self._ok(req_id, {})

        if method == "tools/list":
            return self._ok(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                return self._error(req_id, -32602, "Invalid tools/call parameters.")
            return self._ok(req_id, self._call_tool(tool_name, tool_args))

        if method == "resources/list":
            return self._ok(req_id, {"resources": RESOURCE_DEFINITIONS})

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str):
                return self._error(req_id, -32602, "Missing resource uri.")
            res = self._read_resource(uri)
            if res is None:
                return self._error(req_id, -32002, f"Resource not found: {uri}")
            return self._ok(req_id, res)

        if method == "prompts/list":
            return self._ok(req_id, {"prompts": PROMPT_DEFINITIONS})

        if method == "prompts/get":
            prompt_name = params.get("name")
            prompt_args = params.get("arguments") or {}
            if not isinstance(prompt_name, str) or not isinstance(prompt_args, dict):
                return self._error(req_id, -32602, "Invalid prompts/get parameters.")
            prompt = self._get_prompt(prompt_name, prompt_args)
            if prompt is None:
                return self._error(req_id, -32602, f"Unknown prompt: {prompt_name}")
            return self._ok(req_id, prompt)

        return self._error(req_id, -32601, f"Method not found: {method}")


def _handle_body(server: RepoDoctorMCPServer, body: Any) -> Any:
    """Answer one message or a batch; None when nothing in it expects an answer."""
    if isinstance(body, list) and body:
        return [r for item in body if (r := server.handle_message(item)) is not None] or None
    return server.handle_message(body)


def run_stdio(server: Optional[RepoDoctorMCPServer] = None) -> None:
    """Run MCP server over newline-delimited JSON-RPC 2.0 on stdin/stdout."""
    srv = server or RepoDoctorMCPServer()
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")  # the protocol is UTF-8 on every platform
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        resp = _handle_body(srv, msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def _host_name(value: str) -> str:
    """The host of an Origin or Host header, without scheme or port."""
    try:
        return (urlsplit(value if "://" in value else "//" + value).hostname or "").lower()
    except ValueError:
        return ""


def create_http_app(server: Optional[RepoDoctorMCPServer] = None, allowed_hosts: Optional[set[str]] = None) -> Any:
    """Create a Starlette ASGI app implementing MCP Streamable HTTP on /mcp.

    Any web page can send requests to a server on this computer, and a tool here can run a repository's tests. So a
    request must name an allowed host, must not come from another site's page, and must be declared as JSON, which a
    page cannot do across sites without permission. allowed_hosts=None allows loopback names only; an empty set
    turns the host check off, for a server bound to a network address on purpose.
    """
    from starlette.applications import Starlette
    from starlette.concurrency import run_in_threadpool
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    srv = server or RepoDoctorMCPServer()
    sessions: dict[str, RepoDoctorMCPServer] = {}
    hosts = LOOPBACK_HOSTS if allowed_hosts is None else allowed_hosts

    def refuse(status: int, message: str) -> Response:
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": message}}, status_code=status)

    async def mcp_endpoint(request: Request) -> Response:
        host, origin = _host_name(request.headers.get("host", "")), request.headers.get("origin")
        if hosts and host not in hosts:
            return refuse(403, "Host not allowed.")
        if origin is not None and _host_name(origin) not in LOOPBACK_HOSTS | hosts:
            return refuse(403, "Origin not allowed.")
        if request.method == "POST" and request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
            return refuse(415, "Content-Type must be application/json.")
        if request.method == "GET":
            return JSONResponse(
                {"server": "repo-doctor-mcp", "version": __version__, "transport": "streamable-http"}
            )
        if request.method == "DELETE":
            sid = request.headers.get("Mcp-Session-Id")
            if sid and sid in sessions:
                del sessions[sid]
            return Response(status_code=204)

        try:
            body = await request.json()
        except (ValueError, RecursionError):
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON body."}},
                status_code=400,
            )

        sid = request.headers.get("Mcp-Session-Id")
        if isinstance(body, dict) and body.get("method") == "initialize":
            # Each session keeps its own latest report.
            sid, active_srv = uuid.uuid4().hex, RepoDoctorMCPServer()
            sessions[sid] = active_srv
            while len(sessions) > MAX_HTTP_SESSIONS:
                del sessions[next(iter(sessions))]
        elif sid is None:
            active_srv = srv
        elif sid in sessions:
            active_srv = sessions[sid]
        else:
            return refuse(404, "Unknown session; initialize again.")

        headers = {"Mcp-Session-Id": sid} if sid else {}
        # An audit can take minutes; other sessions keep working meanwhile.
        resp = await run_in_threadpool(_handle_body, active_srv, body)
        if resp is None:
            return Response(status_code=202, headers=headers)
        return JSONResponse(resp, headers=headers)

    return Starlette(routes=[Route("/mcp", mcp_endpoint, methods=["GET", "POST", "DELETE"])])


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        prog="repo-doctor-mcp",
        description="Run the repo-doctor Model Context Protocol (MCP) server.",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport mode (default: stdio).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for streamable-http.")
    parser.add_argument("--port", type=int, default=8080, help="Bind port for streamable-http.")
    args = parser.parse_args(argv)

    if args.transport == "stdio":
        run_stdio()
    else:
        import uvicorn

        logger.info("Starting repo-doctor-mcp streamable-http on http://%s:%d/mcp", args.host, args.port)
        app = create_http_app(allowed_hosts=None if args.host in LOOPBACK_HOSTS else set())
        if args.host not in LOOPBACK_HOSTS:
            logger.warning("Listening on %s: anyone who can reach it can audit files and run tests here. There is no sign-in.", args.host)
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
