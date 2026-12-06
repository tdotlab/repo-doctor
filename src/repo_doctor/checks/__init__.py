"""Registry of all six repo-doctor audit checks."""

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.checks.ci import CiCheck
from repo_doctor.checks.license import LicenseCheck
from repo_doctor.checks.readme import ReadmeCheck
from repo_doctor.checks.secrets import SecretsCheck
from repo_doctor.checks.stale_issues import StaleIssuesCheck
from repo_doctor.checks.tests import TestsCheck

ALL_CHECKS: list[type[BaseCheck]] = [
    ReadmeCheck,
    TestsCheck,
    CiCheck,
    LicenseCheck,
    SecretsCheck,
    StaleIssuesCheck,
]

CHECKS_BY_NAME: dict[str, type[BaseCheck]] = {cls.name: cls for cls in ALL_CHECKS}

__all__ = [
    "ALL_CHECKS",
    "AuditContext",
    "BaseCheck",
    "CHECKS_BY_NAME",
    "CiCheck",
    "LicenseCheck",
    "ReadmeCheck",
    "SecretsCheck",
    "StaleIssuesCheck",
    "TestsCheck",
]
