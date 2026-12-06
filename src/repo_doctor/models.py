"""Typed Pydantic data models for repo-doctor audits and safe fixes."""

from __future__ import annotations

import json
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class CheckStatus(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"


class GradeBand(str, Enum):
    HEALTHY = "Healthy"
    NEEDS_ATTENTION = "Needs Attention"
    CRITICAL = "Critical"


class AuditConfig(BaseModel):
    target: str = "."
    stale_days: int = 90
    no_network: bool = False
    run_tests: bool = False
    test_timeout: int = 120


class Finding(BaseModel):
    id: str
    check: str
    severity: Severity
    title: str
    message: str
    file_path: Optional[str] = None
    line: Optional[int] = None
    url: Optional[str] = None
    evidence: Optional[str] = None


class FixItem(BaseModel):
    id: str
    check: str
    severity: Severity
    title: str
    target: str
    rationale: str
    action_steps: list[str]
    command_or_snippet: Optional[str] = None
    auto_fixable: bool = False


class CheckResult(BaseModel):
    name: str
    status: CheckStatus
    raw_score: int
    max_score: int
    weight: float
    skip_reason: Optional[str] = None
    findings: list[Finding] = Field(default_factory=list)
    fixes: list[FixItem] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditReport(BaseModel):
    repo_name: str
    target: str
    commit_sha: Optional[str] = None
    audited_at: str
    overall_score: int
    grade_band: GradeBand
    capped_by_secrets: bool = False
    checks: list[CheckResult]
    fix_list: list[FixItem]
    summary: str


class FixPatch(BaseModel):
    fix_id: str
    title: str
    file_path: str
    action: str
    diff_preview: str
    rationale: str
    safe: bool = True


class ApplyResult(BaseModel):
    applied: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)
    rejected: list[dict[str, str]] = Field(default_factory=list)
    dry_run: bool = False
    message: str


def _normalize_primitives(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, BaseModel):
        if hasattr(obj, "model_dump"):
            return _normalize_primitives(obj.model_dump())
        return _normalize_primitives(obj.dict())
    if isinstance(obj, dict):
        return {k: _normalize_primitives(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalize_primitives(v) for v in obj]
    return obj


def model_to_dict(obj: Any) -> Any:
    """Serialize Pydantic v1 or v2 models (or lists of models) into plain JSON-ready primitives."""
    return _normalize_primitives(obj)


def model_to_json(obj: Any, indent: int = 2) -> str:
    """Serialize Pydantic v1 or v2 models into a formatted JSON string."""
    return json.dumps(model_to_dict(obj), indent=indent)
