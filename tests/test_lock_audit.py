# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE policy check — every committed lock has a blocking advisory audit in CI

"""Policy tests for the ``audit`` job in ``.github/workflows/ci.yml``.

The job audits every committed lock against the advisory database on every
push and pull request to ``main``. These tests pin what can be weakened
without a visible failure: the exact audit command, the set of audited locks,
the triggers, and the Python legs.

The legs matter because ``pip-audit`` skips a pin whose environment marker is
false on the running interpreter. A universal lock holds pins for several
interpreters, so one leg audits only part of it. The tests read the real
locks and check that the legs together reach every pin.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
import yaml
from packaging.markers import Marker

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
ACTION = ROOT / "action.yml"
AUDIT_LOCK = ".github/requirements/requirements-audit.txt"
CONTROL = "tests/fixtures/advisory-control.lock"
INSTALL = f"python -m pip install --disable-pip-version-check --require-hashes -r {AUDIT_LOCK}"
AUDIT = "python -m pip_audit --strict --require-hashes --disable-pip --progress-spinner=off -r "
OTHER_ECOSYSTEM_LOCKS = frozenset(
    {
        "Cargo.lock",
        "Pipfile.lock",
        "go.sum",
        "package-lock.json",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "yarn.lock",
    }
)
HASH_LINE = re.compile(r"^\s+--hash=sha256:[0-9a-f]{64}", re.MULTILINE)
PIN = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[^\s;\\]+)"
    r"(?:\s*;\s*(?P<marker>[^\\]+?))?\s*\\?$"
)


def _tracked() -> list[str]:
    """Return every Git-tracked relative path in the repository."""
    listed = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True
    )
    return [name for name in listed.stdout.decode("utf-8").split("\0") if name]


def _locks() -> list[str]:
    """Return every tracked file that pins distributions by hash, except the control."""
    locks: list[str] = []
    for name in _tracked():
        path = ROOT / name
        if name == CONTROL or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if HASH_LINE.search(text):
            locks.append(name)
    return sorted(locks)


def _pins(text: str) -> list[tuple[str, str | None]]:
    """Return ``(requirement, marker)`` for every pinned distribution in a lock."""
    pins: list[tuple[str, str | None]] = []
    for line in text.splitlines():
        if not line or line.startswith(("#", " ")):
            continue
        match = PIN.match(line)
        assert match is not None, line
        pins.append((f"{match['name']}=={match['version']}", match["marker"]))
    return pins


def _environments(python: str) -> list[dict[str, str]]:
    """Marker environments for an early and a late patch of one CPython on the Linux runner."""
    base = {
        "implementation_name": "cpython",
        "os_name": "posix",
        "platform_machine": "x86_64",
        "platform_python_implementation": "CPython",
        "platform_system": "Linux",
        "python_version": python,
        "sys_platform": "linux",
    }
    return [{**base, "python_full_version": f"{python}.{patch}"} for patch in ("0", "99")]


def _reached(marker: str | None, legs: list[str]) -> bool:
    """Tell whether at least one leg audits a pin that carries ``marker``."""
    if marker is None:
        return True
    parsed = Marker(marker)
    for leg in legs:
        verdicts = {parsed.evaluate(environment) for environment in _environments(leg)}
        assert len(verdicts) == 1, f"{marker!r} depends on the patch release of Python {leg}"
        if verdicts == {True}:
            return True
    return False


def _workflow() -> dict[Any, Any]:
    """Load and return the parsed CI workflow mapping."""
    return cast("dict[Any, Any]", yaml.safe_load(WORKFLOW.read_text(encoding="utf-8")))


def _job() -> dict[str, Any]:
    """Return the ``audit`` job configuration from the CI workflow."""
    return cast("dict[str, Any]", _workflow()["jobs"]["audit"])


def _legs() -> list[str]:
    """Return the configured Python version matrix legs for the ``audit`` job."""
    return cast("list[str]", _job()["strategy"]["matrix"]["python-version"])


def test_the_workflow_runs_on_every_push_and_pull_request_to_main() -> None:
    """Verify CI triggers unconditionally on pushes to ``main`` and pull requests."""
    workflow = _workflow()
    # YAML 1.1 reads the bare key ``on`` as the boolean true.
    triggers = workflow[True]
    assert triggers["push"]["branches"] == ["main"]
    assert not {"paths", "paths-ignore", "branches-ignore"} & set(triggers["push"])
    assert "pull_request" in triggers
    assert triggers["pull_request"] is None


def test_the_audit_job_cannot_pass_without_running() -> None:
    """Verify the ``audit`` job and its steps cannot be skipped or allowed to fail."""
    job = _job()
    assert not {"if", "continue-on-error", "needs"} & set(job)
    # The marker environments in this module describe the Linux runner.
    assert job["runs-on"] == "ubuntu-latest"
    assert job["strategy"]["fail-fast"] is False
    for step in job["steps"]:
        assert not {"if", "continue-on-error"} & set(step), step


def test_every_committed_lock_is_audited_by_the_pinned_command() -> None:
    """Verify every hash-pinned lock file has an exact blocking ``pip-audit`` step."""
    locks = _locks()
    assert AUDIT_LOCK in locks
    assert "requirements.txt" in locks
    plain = [step["run"] for step in _job()["steps"] if "run" in step and "name" not in step]
    assert plain[0] == INSTALL
    assert sorted(plain[1:]) == [AUDIT + lock for lock in locks]


def test_no_lock_of_another_ecosystem_is_left_without_an_audit() -> None:
    """Verify no foreign-ecosystem lock file is committed without audit coverage."""
    names = {Path(name).name for name in _tracked()}
    assert not names & OTHER_ECOSYSTEM_LOCKS


def test_the_legs_reach_every_pin_of_every_lock() -> None:
    """Verify every hash-pinned requirement across all locks is covered by at least one leg."""
    legs = _legs()
    assert legs == ["3.11", "3.13"]
    for lock in _locks():
        text = (ROOT / lock).read_text(encoding="utf-8")
        pins = _pins(text)
        assert pins, lock
        for requirement, marker in pins:
            assert _reached(marker, legs), f"{lock}: no leg audits {requirement} ; {marker}"


def test_one_leg_alone_would_miss_a_pin_of_a_committed_lock() -> None:
    """Verify the multi-leg matrix is necessary: Python 3.13 alone misses a version-gated pin."""
    pins = _pins((ROOT / AUDIT_LOCK).read_text(encoding="utf-8"))
    missed_on_latest = [pin for pin, marker in pins if not _reached(marker, [_legs()[-1]])]
    assert missed_on_latest
    # Synthetic split markers at both ends of the 3.11..3.13 range require both legs.
    [(early_req, early_marker)] = _pins("example==1.0 ; python_full_version < '3.12' \\\n")
    [(late_req, late_marker)] = _pins("example==2.0 ; python_full_version >= '3.12' \\\n")
    assert (early_req, late_req) == ("example==1.0", "example==2.0")
    assert not _reached(early_marker, ["3.13"])
    assert not _reached(late_marker, ["3.11"])
    assert _reached(early_marker, ["3.11", "3.13"])
    assert _reached(late_marker, ["3.11", "3.13"])


def test_a_pin_outside_the_legs_is_reported() -> None:
    """Verify platform-mismatched, patch-dependent, and unpinned requirements are rejected."""
    [(requirement, marker)] = _pins("colorama==0.4.6 ; sys_platform == 'win32' \\\n")
    assert requirement == "colorama==0.4.6"
    assert not _reached(marker, ["3.11", "3.13"])
    with pytest.raises(AssertionError, match="depends on the patch release"):
        _reached("python_full_version >= '3.13.4'", ["3.13"])
    with pytest.raises(AssertionError):
        _pins("requests>=2\n")


def test_the_control_proves_that_the_audit_can_fail() -> None:
    """Verify the advisory control lock is audited fail-closed and never installed."""
    assert _pins((ROOT / CONTROL).read_text(encoding="utf-8")) == [("urllib3==1.26.4", None)]
    [control] = [step for step in _job()["steps"] if "name" in step]
    script = control["run"]
    assert f"{AUDIT.removesuffix(' -r ')} \\\n" in script
    assert f"-r {CONTROL} || status=$?" in script
    assert 'test "$status" -eq 1' in script
    assert 'assert dependencies[0]["vulns"]' in script
    # The control is only ever audited. Nothing installs it.
    assert CONTROL not in ACTION.read_text(encoding="utf-8")
    assert WORKFLOW.read_text(encoding="utf-8").count(CONTROL) == 1
