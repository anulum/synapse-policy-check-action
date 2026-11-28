# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE policy check — repository security policy and release-integrity contract tests

"""Contract tests for ``SECURITY.md`` and release-integrity metadata alignment."""

from __future__ import annotations

import re
import subprocess
import tomllib
from pathlib import Path
from typing import Any, cast

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
LOCK = ROOT / "requirements.txt"
README = ROOT / "README.md"
SECURITY = ROOT / "SECURITY.md"
CHANGELOG = ROOT / "CHANGELOG.md"
GITIGNORE = ROOT / ".gitignore"
PYPROJECT = ROOT / "pyproject.toml"

REQUIRED_DISPOSITION_ROWS = (
    "release-workflow",
    "package-identity",
    "release-notes",
    "supply-chain",
    "repro-build",
    "citation",
    "security-response",
)


def _pinned_core_metadata() -> tuple[str, str, list[str]]:
    """Return ``(version, commit, sha256_hashes)`` for the pinned Core release."""
    action = cast("dict[str, Any]", yaml.safe_load(ACTION.read_text(encoding="utf-8")))
    attest_step = next(
        step
        for step in action["runs"]["steps"]
        if step.get("name") == "Verify the synapse-channel build attestation"
    )
    env = cast("dict[str, str]", attest_step["env"])
    tag = env["CORE_TAG"]
    assert tag.startswith("v"), tag
    version = tag.removeprefix("v")
    commit = env["CORE_COMMIT"]

    lock_text = LOCK.read_text(encoding="utf-8")
    pattern = rf"^synapse-channel=={re.escape(version)}[^\n]*(?:\n[ \t]+[^\n]*)*"
    match = re.search(pattern, lock_text, re.MULTILINE)
    assert match is not None, f"synapse-channel=={version} not found in requirements.txt"
    hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", match.group(0))
    assert hashes, "no SHA-256 hashes found for synapse-channel in requirements.txt"
    return version, commit, hashes


def _readme_wheel_sha256() -> str:
    """Extract the pinned wheel SHA-256 recorded in ``README.md``."""
    match = re.search(
        r"\|\s*unreleased\s*\|[^|]+\|\s*`([0-9a-f]{64})`\s*\|",
        README.read_text(encoding="utf-8"),
    )
    assert match is not None, "pinned wheel SHA-256 row missing from README.md"
    return match.group(1)


def test_security_policy_documents_private_reporting_and_consumer_verification() -> None:
    """Verify ``SECURITY.md`` carries SPDX metadata, private reporting, and verification steps."""
    text = SECURITY.read_text(encoding="utf-8")
    assert ("SPDX-License-" + "Identifier: AGPL-3.0-or-later") in text
    assert "protoscience@anulum.li" in text
    assert "[SECURITY]" in text
    assert "GitHub Security Advisory" in text
    assert "--require-hashes" in text
    assert "--no-index" in text
    assert 'verify-attestation: "true"' in text
    assert "gh attestation verify" in text
    assert "git cat-file -p <tag>" in text
    assert "not** claimed as published" in text


def test_security_policy_records_all_release_integrity_dispositions() -> None:
    """Verify every required release-integrity row has an explicit disposition and activation."""
    text = SECURITY.read_text(encoding="utf-8")
    for row in REQUIRED_DISPOSITION_ROWS:
        pattern = rf"^\|\s*`{re.escape(row)}`\s*\|[^|\n]+\|[^|\n]+\|[^|\n]+\|$"
        assert re.search(pattern, text, re.MULTILINE) is not None, (
            f"missing release-integrity disposition row for {row!r}"
        )


def test_security_policy_aligns_with_action_lock_and_readme_pin() -> None:
    """Verify ``SECURITY.md`` names the exact locked Core version, wheel SHA-256, and commit."""
    version, commit, hashes = _pinned_core_metadata()
    wheel_sha = _readme_wheel_sha256()
    assert wheel_sha in hashes

    security_text = SECURITY.read_text(encoding="utf-8")
    assert f"synapse-channel[encryption]=={version}" in security_text
    assert f"synapse-channel=={version}" in security_text
    assert f"synapse_channel-{version}-py3-none-any.whl" in security_text
    assert f"refs/tags/v{version}" in security_text
    assert f"source commit `{commit}`" in security_text
    assert f"--source-digest {commit}" in security_text
    assert wheel_sha in security_text


def test_unreleased_changelog_records_no_fabricated_release_tag() -> None:
    """Verify ``CHANGELOG.md`` stays unreleased until the first signed release tag is cut."""
    headings = re.findall(
        r"^##\s+\[([^\]]+)\]",
        CHANGELOG.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert headings == ["Unreleased"]


def test_docs_internal_is_ignored_without_negation_and_never_tracked() -> None:
    """Verify ``docs/internal/`` stays ignored in ``.gitignore`` and absent from the Git index."""
    lines = [line.strip() for line in GITIGNORE.read_text(encoding="utf-8").splitlines()]
    assert "docs/internal/" in lines
    assert "docs/internal/**" in lines
    assert not any(line.startswith("!") and "docs/internal" in line for line in lines)

    tracked = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "--", "docs/internal"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert tracked.stdout.strip() == ""

    for probe in ("docs/internal/TODO.md", "docs/internal/nested/review.md"):
        ignored = subprocess.run(
            ["git", "-C", str(ROOT), "check-ignore", "-v", "--no-index", probe],
            capture_output=True,
            text=True,
            check=True,
        )
        assert ".gitignore:" in ignored.stdout, ignored.stdout


def test_pyproject_enforces_strict_typing_and_full_numpy_docstrings() -> None:
    """Verify ``pyproject.toml`` enforces strict mypy and NumPy docstrings without D exemptions."""
    config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    ruff_lint = config["tool"]["ruff"]["lint"]
    assert "D" in ruff_lint["select"]
    assert ruff_lint["pydocstyle"]["convention"] == "numpy"
    test_ignores = set(ruff_lint["per-file-ignores"].get("tests/*", ()))
    assert not any(rule.startswith("D") for rule in test_ignores), test_ignores
    assert config["tool"]["mypy"]["strict"] is True
