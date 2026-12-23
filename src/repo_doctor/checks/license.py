"""License audit check (max_score: 10)."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Optional

from repo_doctor.checks.base import AuditContext, BaseCheck
from repo_doctor.models import CheckResult, CheckStatus, Finding, FixItem, Severity

_LICENSE_CANDIDATES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")
# LICENCE, LICENSE-MIT, LICENSE.rst, UNLICENSE, COPYING.LESSER and friends.
_LICENSE_NAME_RE = re.compile(r"(?:un)?licen[cs]e(?:[-_.].*)?|copying(?:[-_.].*)?", re.IGNORECASE)


def _find_license_files(repo_path: Path) -> list[Path]:
    """Every license file at the root, conventional names first."""
    found = [p for p in sorted(repo_path.iterdir()) if _LICENSE_NAME_RE.fullmatch(p.name) and p.is_file()]
    order = {name.lower(): i for i, name in enumerate(_LICENSE_CANDIDATES)}
    return sorted(found, key=lambda p: (order.get(p.name.lower(), len(order)), p.name))


def _find_license_file(repo_path: Path) -> Optional[Path]:
    return next(iter(_find_license_files(repo_path)), None)


def identify_spdx(text: str) -> Optional[str]:
    low = " ".join(text.lower().split())
    # GNU and Mozilla licenses name one another in their bodies, so only the title identifies them.
    head = low[:400]
    for name, spdx in (("affero general public license", "AGPL"), ("lesser general public license", "LGPL"), ("general public license", "GPL")):
        if name in head and (m := re.search(r"version (\d)(?:\.(\d))?", head)):
            return f"{spdx}-{m.group(1)}.{m.group(2) or 0}"
    if "mozilla public license" in head and "2.0" in head:
        return "MPL-2.0"
    if "permission is hereby granted, free of charge" in low and (
        "mit license" in low or 'the software is provided "as is"' in low
    ):
        return "MIT"
    if "apache license" in low and "version 2.0" in low:
        return "Apache-2.0"
    if "permission to use, copy, modify, and/or distribute this software for any purpose with or without fee" in low:
        return "ISC" if "provided that the above copyright notice" in low else "0BSD"
    if "redistribution and use in source and binary forms" in low:
        if "neither the name of" in low:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "this is free and unencumbered software released into the public domain" in low:
        return "Unlicense"
    if "cc0 1.0 universal" in head:
        return "CC0-1.0"
    if "boost software license - version 1.0" in head:
        return "BSL-1.0"
    return None


_ALIASES = {
    "mit license": "mit",
    "the mit license": "mit",
    "apache 2.0": "apache-2.0",
    "apache 2": "apache-2.0",
    "apache license 2.0": "apache-2.0",
    "apache license, version 2.0": "apache-2.0",
    "gplv2": "gpl-2.0",
    "gplv3": "gpl-3.0",
    "lgplv3": "lgpl-3.0",
    "agplv3": "agpl-3.0",
}


def _normalize_spdx(raw: str) -> str:
    cleaned = " ".join(raw.strip().lower().split())
    cleaned = _ALIASES.get(cleaned, cleaned)
    return re.sub(r"(?:-only|-or-later|\+)$", "", cleaned)


def _declared_ids(raw: str) -> set[str]:
    """The licenses named by an SPDX expression ("MIT OR Apache-2.0") or an older slash list ("MIT/Apache-2.0")."""
    terms = re.split(r"\s+(?:OR|AND)\s+|/", raw.strip("() "), flags=re.IGNORECASE)
    return {_normalize_spdx(re.split(r"\s+WITH\s+", t.strip("() "), flags=re.IGNORECASE)[0]) for t in terms if t.strip("() ")}


def _matches(declared: str, detected: str) -> bool:
    ids = _declared_ids(declared)
    return _normalize_spdx(detected) in ids or ("bsd" in ids and detected.startswith("BSD"))


def can_add_mit(repo_path: Path) -> bool:
    """MIT may be offered only where nothing in the repository already says otherwise."""
    if _find_license_file(repo_path) is not None or (repo_path / "LICENSES").is_dir():
        return False
    return all(d is None or (d != _FILE_REF and _matches(d, "MIT")) for _, d in _extract_manifest_licenses(repo_path))


_FILE_REF = "__FILE_REF__"
_CLASSIFIERS = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
}


def _table(data: object, key: str) -> dict:
    value = data.get(key) if isinstance(data, dict) else None
    return value if isinstance(value, dict) else {}


def _extract_manifest_licenses(repo_path: Path) -> list[tuple[str, Optional[str]]]:
    results: list[tuple[str, Optional[str]]] = []

    pkg_json = repo_path / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            lic = data.get("license") if isinstance(data, dict) else None
            if isinstance(lic, str) and lic.upper().startswith("SEE LICENSE IN"):
                lic = _FILE_REF
            results.append(("package.json", lic if isinstance(lic, str) and lic.strip() else None))
        except (OSError, ValueError, RecursionError):
            results.append(("package.json", None))

    pyproject = repo_path / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            project, poetry = _table(data, "project"), _table(_table(data, "tool"), "poetry")
            lic = project.get("license")
            parsed: Optional[str] = None
            if isinstance(lic, str) and lic.strip():
                parsed = lic.strip()
            elif isinstance(lic, dict):
                if isinstance(lic.get("text"), str) and lic["text"].strip():
                    # Some projects paste the whole license here instead of its name.
                    parsed = identify_spdx(lic["text"]) or lic["text"].strip()
                elif isinstance(lic.get("file"), str):
                    parsed = _FILE_REF
            if parsed is None and isinstance(project.get("classifiers"), list):
                parsed = next((_CLASSIFIERS[c] for c in project["classifiers"] if isinstance(c, str) and c in _CLASSIFIERS), None)
            if parsed is None:
                poetry_lic = poetry.get("license")
                if isinstance(poetry_lic, str) and poetry_lic.strip():
                    parsed = poetry_lic.strip()
            # A pyproject.toml that only configures tools describes no package, so it has no license to declare.
            if project or poetry:
                results.append(("pyproject.toml", parsed))
        except (OSError, ValueError, RecursionError):
            results.append(("pyproject.toml", None))

    cargo = repo_path / "Cargo.toml"
    if cargo.is_file():
        try:
            data = tomllib.loads(cargo.read_text(encoding="utf-8"))
            package = _table(data, "package")
            lic = package.get("license")
            if isinstance(lic, dict):  # license = { workspace = true }
                lic = _table(_table(data, "workspace"), "package").get("license")
            if lic is None and isinstance(package.get("license-file"), str):
                lic = _FILE_REF
            if package:
                results.append(("Cargo.toml", lic if isinstance(lic, str) and lic.strip() else None))
        except (OSError, ValueError, RecursionError):
            results.append(("Cargo.toml", None))

    return results


class LicenseCheck(BaseCheck):
    name = "license"
    max_score = 10
    description = "Detects root LICENSE file, identifies SPDX type, and cross-checks package manifests."

    def run(self, context: AuditContext) -> CheckResult:
        findings: list[Finding] = []
        fixes: list[FixItem] = []

        lic_files = _find_license_files(context.repo_path)
        lic_path = lic_files[0] if lic_files else None
        manifests = _extract_manifest_licenses(context.repo_path)

        if lic_path is None:
            other = [f"{d} ({name})" for name, d in manifests if d not in (None, _FILE_REF) and not _matches(d, "MIT")]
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
                        f"Add the text of the license your manifest already declares: {', '.join(other)}."
                        if other
                        else "Add a LICENSE file matching your intended open-source or proprietary terms.",
                        "Ensure package manifests declare the same SPDX identifier.",
                    ],
                    auto_fixable=can_add_mit(context.repo_path),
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
        # A dual-licensed project keeps one file per license.
        all_spdx = [x for p in lic_files if (x := identify_spdx(p.read_text(encoding="utf-8", errors="ignore")))]
        detected_spdx = detected_spdx or next(iter(all_spdx), None)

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
            if declared == _FILE_REF:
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
            elif all_spdx and not any(_matches(declared, x) for x in all_spdx):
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
