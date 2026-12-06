"""Output reporters for terminal, JSON, and Markdown formats."""

from repo_doctor.reporters.json_reporter import render_json
from repo_doctor.reporters.markdown import render_markdown
from repo_doctor.reporters.terminal import render_terminal

__all__ = ["render_json", "render_markdown", "render_terminal"]
