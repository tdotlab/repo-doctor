"""License audit check (max_score: 10)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Optional

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.models import CheckResult, CheckStatus, Finding, FixItem, Severity

_LICENSE_CANDIDATES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")


def _find_license_file(repo_path: Path) -> Optional[Path]:
    for name in _LICENSE_CANDIDATES:
        candidate = repo_path / name
        if candidate.is_file():
            return candidate
    lowered = {c.lower() for c in _LICENSE_CANDIDATES}
    for child in sorted(repo_path.iterdir()):
        if child.is_file() and child.name.lower() in lowered:
            return child
    return None


def identify_spdx(text: str) -> Optional[str]:
    low = text.lower()
    if "permission is hereby granted, free of charge" in low and (
        "mit license" in low or 'the software is provided "as is"' in low
    ):
        return "MIT"
    if "apache license" in low and "version 2.0" in low:
        return "Apache-2.0"
    if "gnu general public license" in low and "version 3" in low:
        return "GPL-3.0"
    if "mozilla public license" in low and "version 2.0" in low:
        return "MPL-2.0"
    if "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee" in low:
        return "ISC"
    if "redistribution and use in source and binary forms" in low:
        if "neither the name of" in low:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    return None


def _normalize_spdx(raw: str) -> str:
    cleaned = raw.strip()
    aliases = {
        "mit": "MIT",
        "mit license": "MIT",
        "apache-2.0": "Apache-2.0",
        "apache 2.0": "Apache-2.0",
        "apache license 2.0": "Apache-2.0",
        "gpl-3.0": "GPL-3.0",
        "gpl-3.0-only": "GPL-3.0",
        "gpl-3.0-or-later": "GPL-3.0",
        "gplv3": "GPL-3.0",
        "bsd-2-clause": "BSD-2-Clause",
        "bsd-3-clause": "BSD-3-Clause",
        "isc": "ISC",
        "mpl-2.0": "MPL-2.0",
    }
    return aliases.get(cleaned.lower(), cleaned)


def _extract_manifest_licenses(repo_path: Path) -> list[tuple[str, Optional[str]]]:
    results: list[tuple[str, Optional[str]]] = []

    pkg_json = repo_path / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            lic = data.get("license")
            results.append(("package.json", lic if isinstance(lic, str) and lic.strip() else None))
        except (OSError, ValueError):
            results.append(("package.json", None))

    pyproject = repo_path / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            lic = data.get("project", {}).get("license")
            parsed: Optional[str] = None
            if isinstance(lic, str) and lic.strip():
                parsed = lic.strip()
            elif isinstance(lic, dict):
                if isinstance(lic.get("text"), str) and lic["text"].strip():
                    parsed = lic["text"].strip()
                elif isinstance(lic.get("file"), str):
                    parsed = "__FILE_REF__"
            if parsed is None:
                poetry_lic = data.get("tool", {}).get("poetry", {}).get("license")
                if isinstance(poetry_lic, str) and poetry_lic.strip():
                    parsed = poetry_lic.strip()
            results.append(("pyproject.toml", parsed))
        except (OSError, ValueError):
            results.append(("pyproject.toml", None))

    cargo = repo_path / "Cargo.toml"
    if cargo.is_file():
        try:
            data = tomllib.loads(cargo.read_text(encoding="utf-8"))
            lic = data.get("package", {}).get("license")
            results.append(("Cargo.toml", lic if isinstance(lic, str) and lic.strip() else None))
        except (OSError, ValueError):
            results.append(("Cargo.toml", None))

    return results


class LicenseCheck(BaseCheck):
    name = "license"
    max_score = 10
    description = "Detects root LICENSE file, identifies SPDX type, and cross-checks package manifests."

    def run(self, context: AuditContext) -> CheckResult:
        findings: list[Finding] = []
        fixes: list[FixItem] = []

        lic_path = _find_license_file(context.repo_path)
        manifests = _extract_manifest_licenses(context.repo_path)

        if lic_path is None:
            findings.append(
                Finding(
                    id="license-missing",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="Missing LICENSE file",
                    message="No LICENSE, LICENSE.md, LICENSE.txt, or COPYING file found at repository root.",
                    file_path="LICENSE",
                )
            )
            fixes.append(
                FixItem(
                    id="add_license",
                    check=self.name,
                    severity=Severity.HIGH,
                    title="Add a LICENSE file at repository root",
                    target="LICENSE",
                    rationale="Without a LICENSE file, downstream users have no legal permission to use or redistribute the code.",
                    action_steps=[
                        "Add a LICENSE file matching your intended open-source or proprietary terms.",
                        "Ensure package manifests declare the same SPDX identifier.",
                    ],
                    auto_fixable=True,
                )
            )
            return CheckResult(
                name=self.name,
                status=CheckStatus.FAIL,
                raw_score=0,
                max_score=self.max_score,
                weight=float(self.max_score),
                findings=findings,
                fixes=fixes,
                metadata={"license_file": None, "detected_spdx": None, "manifests": dict(manifests)},
            )

        rel_lic = lic_path.relative_to(context.repo_path).as_posix()
        lic_text = lic_path.read_text(encoding="utf-8", errors="ignore")
        detected_spdx = identify_spdx(lic_text)

        score = 4  # file exists
        if detected_spdx:
            score += 3
        else:
            findings.append(
                Finding(
                    id="license-unrecognized",
                    check=self.name,
                    severity=Severity.MEDIUM,
                    title="Unrecognized license text",
                    message=f"{rel_lic} does not match a standard SPDX license fingerprint (MIT, Apache-2.0, GPL-3.0, BSD-2/3-Clause, ISC, MPL-2.0).",
                    file_path=rel_lic,
                )
            )

        manifest_score = 3
        mismatch_found = False
        for manifest_name, declared in manifests:
            if declared == "__FILE_REF__":
                continue
            if declared is None:
                manifest_score = max(0, manifest_score - 1)
                findings.append(
                    Finding(
                        id=f"license-manifest-missing-{manifest_name}",
                        check=self.name,
                        severity=Severity.LOW,
                        title=f"License field missing in {manifest_name}",
                        message=f"{manifest_name} does not declare a license matching {rel_lic}.",
                        file_path=manifest_name,
                    )
                )
                fixes.append(
                    FixItem(
                        id=f"license-declare-{manifest_name}",
                        check=self.name,
                        severity=Severity.LOW,
                        title=f"Declare license metadata in {manifest_name}",
                        target=manifest_name,
                        rationale="Package registries and compliance scanners read license metadata from manifests.",
                        action_steps=[f"Add SPDX license '{detected_spdx or 'MIT'}' to {manifest_name}."],
                        auto_fixable=False,
                    )
                )
            elif detected_spdx and _normalize_spdx(declared) != detected_spdx:
                mismatch_found = True
                manifest_score = 0
                findings.append(
                    Finding(
                        id=f"license-mismatch-{manifest_name}",
                        check=self.name,
                        severity=Severity.HIGH,
                        title=f"License mismatch between {rel_lic} and {manifest_name}",
                        message=f"{rel_lic} identifies as {detected_spdx}, but {manifest_name} declares '{declared}'.",
                        file_path=manifest_name,
                        evidence=f"LICENSE={detected_spdx}, {manifest_name}={declared}",
                    )
                )
                fixes.append(
                    FixItem(
                        id=f"license-align-{manifest_name}",
                        check=self.name,
                        severity=Severity.HIGH,
                        title=f"Reconcile license mismatch in {manifest_name}",
                        target=manifest_name,
                        rationale="Conflicting license declarations create legal ambiguity for consumers.",
                        action_steps=[
                            f"Align {manifest_name} license field ('{declared}') with {rel_lic} ('{detected_spdx}')."
                        ],
                        auto_fixable=False,
                    )
                )

        score = min(self.max_score, score + manifest_score)
        if mismatch_found or score < 5:
            status = CheckStatus.FAIL
        elif score >= 8:
            status = CheckStatus.PASS
        else:
            status = CheckStatus.WARN

        return CheckResult(
            name=self.name,
            status=status,
            raw_score=score,
            max_score=self.max_score,
            weight=float(self.max_score),
            findings=findings,
            fixes=fixes,
            metadata={
                "license_file": rel_lic,
                "detected_spdx": detected_spdx,
                "manifests": dict(manifests),
            },
        )
