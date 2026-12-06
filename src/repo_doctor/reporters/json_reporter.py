"""JSON report renderer."""

from __future__ import annotations

from repo_doctor.models import AuditReport, model_to_json


def render_json(report: AuditReport) -> str:
    """Serialize an AuditReport into indented JSON."""
    return model_to_json(report, indent=2)
