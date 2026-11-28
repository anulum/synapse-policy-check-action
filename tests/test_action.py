# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# SYNAPSE policy check — the Action installs only the pinned, hash-verified Core release

"""Tests for the composite Action in ``action.yml``.

The contract tests pin what can drift silently: inputs reach bash only through
``env``, every input is consumed, every run step enforces ``set -euo pipefail``,
the lock pins exactly one Core release plus its runtime and signature-verification
dependencies by hash, and the attestation constants name that same release.

The end-to-end tests run the Action's own bash steps, in order, the way a
GitHub runner does (``bash --noprofile --norc -eo pipefail``), with the
runner's ``RUNNER_TEMP``, ``GITHUB_ACTION_PATH`` and ``GITHUB_OUTPUT``
contract. They download the real release from PyPI by hash, verify its real
GitHub build attestation with the GitHub CLI, install it into an isolated
environment and run the real ``synapse policy-check`` across enforcement,
advisory, Merkle-commitment, signed-receipt, signed-policy and hostile-input
cases.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
LOCK = ROOT / "requirements.txt"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
CORE = "synapse-channel"
LOCKED_DISTRIBUTIONS = frozenset({CORE, "websockets", "cryptography", "cffi", "pycparser"})
WHEEL_PREFIXES = sorted(name.replace("-", "_") for name in LOCKED_DISTRIBUTIONS)


def _action() -> dict[str, Any]:
    """Load and return the parsed ``action.yml`` mapping."""
    return cast("dict[str, Any]", yaml.safe_load(ACTION.read_text(encoding="utf-8")))


def _steps() -> list[dict[str, Any]]:
    """Return the ordered list of composite steps in ``action.yml``."""
    return cast("list[dict[str, Any]]", _action()["runs"]["steps"])


def _run_steps() -> list[dict[str, Any]]:
    """Return every bash ``run`` step declared in ``action.yml``."""
    return [step for step in _steps() if "run" in step]


def _step(name: str) -> dict[str, Any]:
    """Return the composite step with exact ``name``."""
    return next(step for step in _steps() if step["name"] == name)


def _lock_entries() -> dict[str, list[tuple[str, list[str]]]]:
    """Map each locked distribution to its ``(version, hashes)`` entries."""
    entries: dict[str, list[tuple[str, list[str]]]] = {}
    text = LOCK.read_text(encoding="utf-8")
    for block in re.split(r"\n(?=[a-z])", text):
        lines = [line for line in block.splitlines() if not line.startswith("#")]
        if not lines:
            continue
        head = re.match(r"([a-z0-9-]+)==([^ ;\\]+)", lines[0])
        assert head is not None, lines[0]
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", "\n".join(lines))
        entries.setdefault(head[1], []).append((head[2], hashes))
    return entries


def _core_pin() -> tuple[str, list[str]]:
    """Return the single pinned ``synapse-channel`` version and its SHA-256 hashes."""
    [(version, hashes)] = _lock_entries()[CORE]
    return version, hashes


def _installed_python(installed: Installed) -> Path:
    """Return the Python executable inside the Action's isolated virtual environment."""
    synapse_dir = Path(installed.synapse).parent
    posix_python = synapse_dir / "python"
    return posix_python if posix_python.exists() else synapse_dir / "python.exe"


# -- contract -----------------------------------------------------------------


def test_the_action_is_composite_with_required_inputs() -> None:
    """Verify composite runner type, required/optional inputs, and safe defaults."""
    action = _action()
    assert action["runs"]["using"] == "composite"
    assert len(action["description"]) < 125
    inputs = action["inputs"]
    for name in ("task", "policy", "receipt-json"):
        assert inputs[name]["required"] is True, name
    for name in (
        "enforce",
        "merkle-db",
        "trusted-signing-keys",
        "policy-trust-bundle",
        "min-policy-version",
        "verify-attestation",
        "python-version",
    ):
        assert inputs[name]["required"] is False, name
    assert inputs["enforce"]["default"] == "true"
    assert inputs["verify-attestation"]["default"] == "false"
    assert "version" not in inputs  # the Core release is pinned by this Action's own version


def test_run_bodies_never_interpolate_expressions() -> None:
    """Values reach bash through env, never via ``${{ }}``, and every step sets strict bash."""
    for step in _run_steps():
        assert "${{" not in step["run"], step["name"]
        assert step["shell"] == "bash"
        first_line = step["run"].lstrip().splitlines()[0]
        assert first_line == "set -euo pipefail", step["name"]


def test_every_input_is_consumed() -> None:
    """Verify every declared Action input is wired into a step ``env`` or ``with`` block."""
    consumed: set[str] = set()
    for step in _steps():
        for value in list(step.get("env", {}).values()) + list(step.get("with", {}).values()):
            consumed.update(re.findall(r"inputs\.([a-z-]+)", str(value)))
    assert consumed == set(_action()["inputs"])


def test_the_only_external_action_is_pinned_by_commit() -> None:
    """Verify ``setup-python`` is the sole external action, SHA-pinned and isolated."""
    uses = [step["uses"] for step in _steps() if "uses" in step]
    assert len(uses) == 1
    assert re.fullmatch(r"actions/setup-python@[0-9a-f]{40}", uses[0])
    # the job's own Python stays untouched: the check runs from an isolated venv
    assert _step("Set up Python")["with"]["update-environment"] is False


def test_every_pip_call_requires_hashes_and_no_dependency_resolution() -> None:
    """Verify both pip invocations enforce hash-locked, binary-only offline installation."""
    pip_calls = [
        call
        for step in _run_steps()
        for call in re.findall(
            r"-m pip (?:download|install)[^\n]*", re.sub(r"\\\n\s*", " ", step["run"])
        )
    ]
    assert len(pip_calls) == 2
    for call in pip_calls:
        assert "--require-hashes" in call
        assert "--no-deps" in call
        assert '-r "$GITHUB_ACTION_PATH/requirements.txt"' in call
    download, install = pip_calls
    assert "--only-binary=:all:" in download
    assert "--no-index" in install  # the install reads only the verified download


def test_the_lock_pins_every_file_by_hash() -> None:
    """Verify ``requirements.txt`` locks Core plus Ed25519 verification dependencies by hash."""
    entries = _lock_entries()
    assert set(entries) == LOCKED_DISTRIBUTIONS
    for name, versions in entries.items():
        for version, hashes in versions:
            assert re.fullmatch(r"[0-9][0-9a-z.]*", version), (name, version)
            assert hashes, (name, version)
    version, hashes = _core_pin()
    assert len(hashes) == 2  # the wheel and the sdist
    assert (ROOT / "requirements.in").read_text(encoding="utf-8") == (
        f"{CORE}[encryption]=={version}\n"
    )


def test_the_attestation_constants_name_the_locked_release() -> None:
    """Verify attestation step constants match the locked ``synapse-channel`` version."""
    env = _step("Verify the synapse-channel build attestation")["env"]
    version, _hashes = _core_pin()
    assert env["CORE_TAG"] == f"v{version}"
    assert re.fullmatch(r"[0-9a-f]{40}", env["CORE_COMMIT"])
    assert env["CORE_REPOSITORY"] == "anulum/synapse-channel"
    assert env["GH_TOKEN"].replace(" ", "") == "${{github.token}}"  # the job token, never a literal


def test_the_report_output_keeps_the_cli_exit_status_and_safe_cli_binding() -> None:
    """Verify option-value binding, ``--`` separator, dynamic heredoc delimiter, and exit code."""
    action = _action()
    assert action["outputs"]["report"]["value"] == "${{ steps.check.outputs.report }}"
    check = _step("Run synapse policy-check")
    script = check["run"]
    assert "GITHUB_OUTPUT" in script
    assert 'exit "$status"' in script
    assert '"--policy=$CHECK_POLICY"' in script
    assert '"--receipt-json=$CHECK_RECEIPT"' in script
    assert '"--merkle-db=$CHECK_MERKLE_DB"' in script
    assert '"--trusted-signing-key=$key"' in script
    assert '"--policy-trust-bundle=$CHECK_POLICY_TRUST_BUNDLE"' in script
    assert '"--min-policy-version=$CHECK_MIN_POLICY_VERSION"' in script
    assert 'args+=(-- "$CHECK_TASK")' in script
    assert "<<SYNAPSE_POLICY_REPORT" not in script


# -- published release --------------------------------------------------------


def _get_json(url: str) -> Any:
    """GET a JSON document over HTTPS only, without redirects."""
    parts = urllib.parse.urlsplit(url)
    assert parts.scheme == "https", url
    connection = http.client.HTTPSConnection(parts.netloc, timeout=60)
    try:
        connection.request(
            "GET",
            f"{parts.path}?{parts.query}" if parts.query else parts.path,
            headers={"Accept": "application/json", "User-Agent": "synapse-policy-check-tests"},
        )
        response = connection.getresponse()
        assert response.status == 200, (url, response.status)
        return json.loads(response.read())
    finally:
        connection.close()


def test_the_lock_hashes_are_the_published_release_files() -> None:
    """Verify locked ``synapse-channel`` hashes equal the published PyPI wheel and sdist."""
    version, hashes = _core_pin()
    release = _get_json(f"https://pypi.org/pypi/{CORE}/{version}/json")
    published = {item["packagetype"]: item["digests"]["sha256"] for item in release["urls"]}
    assert set(published) == {"bdist_wheel", "sdist"}
    assert sorted(published.values()) == sorted(hashes)


def test_the_attested_commit_is_the_release_tag() -> None:
    """Verify ``CORE_COMMIT`` matches the commit referenced by GitHub tag ``CORE_TAG``."""
    env = _step("Verify the synapse-channel build attestation")["env"]
    ref = _get_json(
        f"https://api.github.com/repos/{env['CORE_REPOSITORY']}/git/ref/tags/{env['CORE_TAG']}"
    )
    target = ref["object"]
    if target["type"] == "tag":  # an annotated tag points at its tag object first
        target = _get_json(target["url"])["object"]
    assert target["type"] == "commit"
    assert target["sha"] == env["CORE_COMMIT"]


# -- end to end ---------------------------------------------------------------


@dataclass
class StepResult:
    """What one bash step returned and wrote to ``GITHUB_OUTPUT``."""

    code: int
    stdout: str
    stderr: str
    outputs: dict[str, str]


def _parse_outputs(text: str) -> dict[str, str]:
    """Parse a GitHub Actions ``GITHUB_OUTPUT`` file into key/value strings."""
    outputs: dict[str, str] = {}
    lines = iter(text.splitlines())
    for line in lines:
        if "<<" in line and "=" not in line.split("<<", 1)[0]:
            key, marker = line.split("<<", 1)
            body = []
            for inner in lines:
                if inner == marker:
                    break
                body.append(inner)
            outputs[key] = "\n".join(body)
        elif "=" in line:
            key, value = line.split("=", 1)
            outputs[key] = value
    return outputs


class Runner:
    """Run the Action's bash steps against one runner temp directory."""

    def __init__(self, temp: Path) -> None:
        """Initialise runner directories and base environment variables."""
        self.temp = temp
        self.base_env = {
            "PATH": os.environ["PATH"],
            "HOME": os.environ.get("HOME", str(temp)),
            "RUNNER_TEMP": str(temp),
            "GITHUB_ACTION_PATH": str(ROOT),
        }

    def run(self, name: str, env: Mapping[str, str]) -> StepResult:
        """Run the named step's bash body with the runner contract and ``env``."""
        step = _step(name)
        output = self.temp / f"output-{len(list(self.temp.glob('output-*')))}"
        output.write_text("", encoding="utf-8")
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
            env={**self.base_env, **env, "GITHUB_OUTPUT": str(output)},
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        return StepResult(
            result.returncode,
            result.stdout,
            result.stderr,
            _parse_outputs(output.read_text(encoding="utf-8")),
        )


def _gh_token() -> str:
    """Return a GitHub token from the environment or local ``gh`` authentication."""
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        return token
    gh = shutil.which("gh")
    assert gh is not None, "the attestation tests need the GitHub CLI"
    return subprocess.run(
        [gh, "auth", "token"], capture_output=True, text=True, check=True
    ).stdout.strip()


@dataclass
class Installed:
    """The runner state after the download and install steps."""

    runner: Runner
    wheels: str
    synapse: str


@pytest.fixture(scope="module")
def installed(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Installed]:
    """Download and install the hash-pinned release once per test module."""
    runner = Runner(tmp_path_factory.mktemp("runner"))
    downloaded = runner.run(
        "Download the pinned synapse-channel release", {"BASE_PYTHON": sys.executable}
    )
    assert downloaded.code == 0, downloaded.stderr
    wheels = downloaded.outputs["wheels"]
    install = runner.run(
        "Install synapse-channel into an isolated environment",
        {"BASE_PYTHON": sys.executable, "WHEELS": wheels},
    )
    assert install.code == 0, install.stderr
    yield Installed(runner, wheels, install.outputs["synapse"])


def _attestation_env(installed: Installed, **overrides: str) -> dict[str, str]:
    """Build step environment variables for attestation verification tests."""
    env = {
        key: value
        for key, value in _step("Verify the synapse-channel build attestation")["env"].items()
        if "${{" not in value
    }
    token = overrides["GH_TOKEN"] if "GH_TOKEN" in overrides else _gh_token()
    env.update(WHEELS=installed.wheels, GH_TOKEN=token, VERIFY_ATTESTATION="true")
    env.update(overrides)
    return env


def test_the_download_holds_only_the_locked_files(installed: Installed) -> None:
    """Verify the download step retrieves only the exact hash-locked binary wheels."""
    version, _hashes = _core_pin()
    files = sorted(path.name for path in Path(installed.wheels).iterdir())
    assert f"synapse_channel-{version}-py3-none-any.whl" in files
    assert sorted(name.split("-")[0] for name in files) == WHEEL_PREFIXES
    assert all(name.endswith(".whl") for name in files)


def test_the_isolated_install_is_the_pinned_release(installed: Installed) -> None:
    """Verify the isolated virtual environment installs the exact pinned Core version."""
    version, _hashes = _core_pin()
    python = _installed_python(installed)
    shown = subprocess.run(
        [
            str(python),
            "-c",
            "import cryptography, synapse_channel; print(synapse_channel.__version__)",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert shown.stdout.strip() == version
    assert str(installed.runner.temp) in installed.synapse


def test_the_real_attestation_verifies(installed: Installed) -> None:
    """Verify the real GitHub SLSA build attestation for the pinned Core wheel."""
    result = installed.runner.run(
        "Verify the synapse-channel build attestation", _attestation_env(installed)
    )
    assert result.code == 0, result.stderr


def test_an_attestation_from_another_tag_is_refused(installed: Installed) -> None:
    """Verify attestation verification refuses a mismatched release tag."""
    result = installed.runner.run(
        "Verify the synapse-channel build attestation",
        _attestation_env(installed, CORE_TAG="v0.99.31"),
    )
    assert result.code != 0


def test_an_attestation_from_another_commit_is_refused(installed: Installed) -> None:
    """Verify attestation verification refuses a mismatched source commit digest."""
    result = installed.runner.run(
        "Verify the synapse-channel build attestation",
        _attestation_env(installed, CORE_COMMIT="0" * 40),
    )
    assert result.code != 0


def test_the_attestation_step_is_skipped_unless_requested(installed: Installed) -> None:
    """Verify ``verify-attestation: false`` exits zero without calling ``gh``."""
    result = installed.runner.run(
        "Verify the synapse-channel build attestation",
        _attestation_env(installed, VERIFY_ATTESTATION="false", GH_TOKEN=""),
    )
    assert result.code == 0
    assert "hash-verified" in result.stdout


def test_an_unknown_attestation_switch_fails_closed(installed: Installed) -> None:
    """Verify non-boolean ``verify-attestation`` values fail closed with exit 2."""
    result = installed.runner.run(
        "Verify the synapse-channel build attestation",
        _attestation_env(installed, VERIFY_ATTESTATION="yes", GH_TOKEN=""),
    )
    assert result.code == 2
    assert "must be" in result.stderr


def test_the_attestation_step_needs_exactly_one_core_wheel(
    installed: Installed, tmp_path: Path
) -> None:
    """Verify attestation verification fails when zero Core wheels are present."""
    result = installed.runner.run(
        "Verify the synapse-channel build attestation",
        _attestation_env(installed, WHEELS=str(tmp_path), GH_TOKEN=""),
    )
    assert result.code == 1
    assert "found 0" in result.stderr


def _check(installed: Installed, receipt: str | Path, **overrides: str) -> StepResult:
    """Run the ``Run synapse policy-check`` bash step with default fixture inputs."""
    receipt_path = Path(receipt)
    if not receipt_path.is_absolute():
        receipt_path = FIXTURES / receipt_path
    env = {
        "BASE_PYTHON": sys.executable,
        "SYNAPSE": installed.synapse,
        "CHECK_TASK": "T1",
        "CHECK_POLICY": str(FIXTURES / "policy.json"),
        "CHECK_RECEIPT": str(receipt_path),
        "CHECK_ENFORCE": "true",
        "CHECK_MERKLE_DB": "",
        "CHECK_TRUSTED_KEYS": "",
        "CHECK_POLICY_TRUST_BUNDLE": "",
        "CHECK_MIN_POLICY_VERSION": "",
    }
    env.update(overrides)
    return installed.runner.run("Run synapse policy-check", env)


def test_a_passing_receipt_passes_and_reports(installed: Installed) -> None:
    """Verify a passing receipt exits 0 and emits identical stdout and output reports."""
    result = _check(installed, "receipt-pass.json")
    assert result.code == 0, result.stderr
    report = json.loads(result.outputs["report"])
    assert json.loads(result.stdout) == report
    assert report["overall"] == "pass"
    assert report["blocked"] is False


def test_a_failing_receipt_gates_the_job_when_enforced(installed: Installed) -> None:
    """Verify a failing receipt exits 1 with ``blocked: true`` under enforcement."""
    result = _check(installed, "receipt-fail.json")
    assert result.code == 1
    report = json.loads(result.outputs["report"])
    assert report["overall"] == "fail"
    assert report["blocked"] is True


def test_an_advisory_run_reports_without_gating(installed: Installed) -> None:
    """Verify ``enforce: false`` exits 0 while still reporting the failing outcome."""
    result = _check(installed, "receipt-fail.json", CHECK_ENFORCE="false")
    assert result.code == 0
    assert json.loads(result.outputs["report"])["overall"] == "fail"


@pytest.mark.parametrize("bad_enforce", ["True", "TRUE", "1", "yes", "true ", "false ", ""])
def test_non_canonical_enforce_values_fail_closed(installed: Installed, bad_enforce: str) -> None:
    """Verify any ``enforce`` value other than exact ``true`` or ``false`` exits 2."""
    result = _check(installed, "receipt-fail.json", CHECK_ENFORCE=bad_enforce)
    assert result.code == 2
    assert "must be" in result.stderr
    assert "report" not in result.outputs


@pytest.mark.parametrize("flag_like_task", ["--help", "-h", "--json", "--enforce", "-x"])
def test_option_like_task_cannot_bypass_enforcement(
    installed: Installed, flag_like_task: str
) -> None:
    """Verify option-like ``task`` values are passed after ``--`` and still gate failures."""
    result = _check(installed, "receipt-fail.json", CHECK_TASK=flag_like_task)
    assert result.code == 1, result.stdout + result.stderr
    report = json.loads(result.outputs["report"])
    assert report["subject"] == flag_like_task
    assert report["overall"] == "fail"
    assert report["blocked"] is True


@pytest.mark.parametrize(
    "env_key",
    [
        "CHECK_POLICY",
        "CHECK_RECEIPT",
        "CHECK_MERKLE_DB",
        "CHECK_TRUSTED_KEYS",
        "CHECK_POLICY_TRUST_BUNDLE",
        "CHECK_MIN_POLICY_VERSION",
    ],
)
def test_option_like_optional_or_path_inputs_cannot_invoke_help(
    installed: Installed, env_key: str
) -> None:
    """Verify ``--help`` in any option value never exits 0 via argparse help."""
    result = _check(installed, "receipt-fail.json", **{env_key: "--help"})
    assert result.code in (1, 2), result.stdout + result.stderr
    assert "usage:" not in result.stdout.lower()


def test_leading_hyphen_policy_path_is_bound_as_value(installed: Installed, tmp_path: Path) -> None:
    """Verify a relative policy filename starting with ``-`` works via ``--policy=...``."""
    hyphen_policy = tmp_path / "-policy.json"
    hyphen_policy.write_text(
        (FIXTURES / "policy.json").read_text(encoding="utf-8"), encoding="utf-8"
    )
    rel_name = hyphen_policy.name
    step = _step("Run synapse policy-check")
    output = tmp_path / "output-hyphen"
    output.write_text("", encoding="utf-8")
    env = {
        **installed.runner.base_env,
        "BASE_PYTHON": sys.executable,
        "SYNAPSE": installed.synapse,
        "CHECK_TASK": "T1",
        "CHECK_POLICY": rel_name,
        "CHECK_RECEIPT": str(FIXTURES / "receipt-pass.json"),
        "CHECK_ENFORCE": "true",
        "CHECK_MERKLE_DB": "",
        "CHECK_TRUSTED_KEYS": "",
        "CHECK_POLICY_TRUST_BUNDLE": "",
        "CHECK_MIN_POLICY_VERSION": "",
        "GITHUB_OUTPUT": str(output),
    }
    res = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert json.loads(_parse_outputs(output.read_text(encoding="utf-8"))["report"])["overall"] == (
        "pass"
    )


@pytest.mark.parametrize("empty_key", ["CHECK_TASK", "CHECK_POLICY", "CHECK_RECEIPT"])
def test_empty_required_inputs_fail_closed(installed: Installed, empty_key: str) -> None:
    """Verify empty required inputs fail closed with exit 2 before invoking the CLI."""
    result = _check(installed, "receipt-pass.json", **{empty_key: ""})
    assert result.code == 2
    assert "must not be empty" in result.stderr


def test_static_heredoc_sentinel_in_cli_output_cannot_inject_github_output(
    installed: Installed,
) -> None:
    """Verify the old static delimiter cannot close the ``report`` heredoc or inject keys."""
    poison = "missing\nSYNAPSE_POLICY_REPORT\ninjected=pwned"
    result = _check(installed, "receipt-pass.json", CHECK_POLICY=poison)
    assert result.code == 2
    assert set(result.outputs) == {"report"}
    assert "injected" not in result.outputs
    assert "SYNAPSE_POLICY_REPORT" in result.outputs["report"]
    assert "injected=pwned" in result.outputs["report"]


def test_each_trusted_key_line_reaches_the_cli(installed: Installed, tmp_path: Path) -> None:
    """Verify missing trusted-key paths reach ``synapse policy-check`` and fail closed."""
    missing = tmp_path / "absent.pub"
    result = _check(
        installed,
        "receipt-pass.json",
        CHECK_TRUSTED_KEYS=f"\n{missing}\n",
        CHECK_ENFORCE="false",
    )
    # the CLI received the key path: it refuses the unreadable key by name
    assert result.code == 2
    assert str(missing) in result.stdout + result.stderr


def test_merkle_db_and_signed_receipt_verify_and_reject_tampering(
    installed: Installed, tmp_path: Path
) -> None:
    """Verify real Merkle-commitment and Ed25519 receipt-signature checks end to end."""
    python = _installed_python(installed)
    db_path = tmp_path / "hub.db"
    key_path = tmp_path / "hub-signing.key"
    other_path = tmp_path / "other-signing.key"
    signed_receipt = tmp_path / "signed-receipt.json"
    tampered_receipt = tmp_path / "tampered-receipt.json"

    for private_path in (key_path, other_path):
        keygen = subprocess.run(
            [installed.synapse, "merkle", "keygen", str(private_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert keygen.returncode == 0, keygen.stderr

    builder = """
import json, sys
from pathlib import Path
from synapse_channel.core.merkle import build_root, root_to_json
from synapse_channel.core.persistence import EventStore
from synapse_channel.core.receipt_signing import load_receipt_signing_key, sign_merkle_commitment

db_path, key_path, signed_out, tampered_out = (Path(arg) for arg in sys.argv[1:5])
store = EventStore(db_path)
store.append("chat", {"actor": "alice", "text": "release verified"})
root = build_root(store.read_since(0))
store.close()
commitment = root_to_json(root)
signing_key = load_receipt_signing_key(key_path)
signature = sign_merkle_commitment(commitment, key=signing_key)
base = {
    "task_id": "T1",
    "owner": "alice",
    "evidence": ["pytest -q passed"],
    "changed_files": [],
    "verification": {
        "merkle": commitment,
        "merkle_signature": signature,
    },
}
signed_out.write_text(json.dumps(base), encoding="utf-8")
tampered = json.loads(json.dumps(base))
tampered["verification"]["merkle"]["root"] = "0" * 64
tampered_out.write_text(json.dumps(tampered), encoding="utf-8")
"""
    built = subprocess.run(
        [
            str(python),
            "-c",
            builder,
            str(db_path),
            str(key_path),
            str(signed_receipt),
            str(tampered_receipt),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stderr

    pub_path = Path(f"{key_path}.pub")
    other_pub = Path(f"{other_path}.pub")

    # Valid signed receipt + matching Merkle DB + CRLF-separated trusted keys passes.
    passed = _check(
        installed,
        signed_receipt,
        CHECK_MERKLE_DB=str(db_path),
        CHECK_TRUSTED_KEYS=f"\r\n{pub_path}\r\n\r\n",
    )
    assert passed.code == 0, passed.stdout + passed.stderr
    report = json.loads(passed.outputs["report"])
    decisions = {entry["rule"]: entry["status"] for entry in report["decisions"]}
    assert decisions["merkle_commitment"] == "pass"
    assert decisions["merkle_signature"] == "pass"
    assert report["overall"] == "pass"
    assert report["blocked"] is False

    # Tampered Merkle root fails both commitment and signature and blocks under enforcement.
    tampered = _check(
        installed,
        tampered_receipt,
        CHECK_MERKLE_DB=str(db_path),
        CHECK_TRUSTED_KEYS=str(pub_path),
    )
    assert tampered.code == 1, tampered.stdout + tampered.stderr
    tampered_report = json.loads(tampered.outputs["report"])
    tampered_decisions = {entry["rule"]: entry["status"] for entry in tampered_report["decisions"]}
    assert tampered_decisions["merkle_commitment"] == "fail"
    assert tampered_decisions["merkle_signature"] == "fail"
    assert tampered_report["blocked"] is True

    # Valid receipt checked against an untrusted hub key fails signature verification.
    untrusted = _check(
        installed,
        signed_receipt,
        CHECK_TRUSTED_KEYS=str(other_pub),
    )
    assert untrusted.code == 1, untrusted.stdout + untrusted.stderr
    untrusted_decisions = {
        entry["rule"]: entry["status"]
        for entry in json.loads(untrusted.outputs["report"])["decisions"]
    }
    assert untrusted_decisions["merkle_signature"] == "fail"


def test_signed_policy_trust_bundle_and_min_version_enforcement(
    installed: Installed, tmp_path: Path
) -> None:
    """Verify signed policies, trust bundles, key revocation, and version floors end to end."""
    python = _installed_python(installed)
    unsigned_policy = tmp_path / "policy-v2.json"
    signed_policy = tmp_path / "policy-v2.signed.json"
    tampered_policy = tmp_path / "policy-v2.tampered.json"
    trust_bundle = tmp_path / "trust-bundle.json"
    revoked_bundle = tmp_path / "revoked-bundle.json"
    private_key = tmp_path / "policy-key.pem"

    unsigned_policy.write_text(
        json.dumps(
            {
                "version": 1,
                "policy_version": 2,
                "mode": "enforcement",
                "rules": {"required_tests": {"commands": ["pytest"]}},
            }
        ),
        encoding="utf-8",
    )

    keygen_script = """
import base64, json, os, sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key_out, trust_out, revoked_out = (Path(arg) for arg in sys.argv[1:4])
key = Ed25519PrivateKey.generate()
pem = key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption(),
)
fd = os.open(key_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    os.write(fd, pem)
finally:
    os.close(fd)
pub_b64 = base64.b64encode(
    key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
).decode("ascii")
trust_out.write_text(
    json.dumps({"version": 1, "keys": [{"key_id": "policy-k1", "public_key": pub_b64}]}),
    encoding="utf-8",
)
revoked_out.write_text(
    json.dumps(
        {
            "version": 1,
            "keys": [{"key_id": "policy-k1", "public_key": pub_b64, "revoked": True}],
        }
    ),
    encoding="utf-8",
)
"""
    generated = subprocess.run(
        [
            str(python),
            "-c",
            keygen_script,
            str(private_key),
            str(trust_bundle),
            str(revoked_bundle),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert generated.returncode == 0, generated.stderr

    signed = subprocess.run(
        [
            installed.synapse,
            "policy",
            "sign",
            str(unsigned_policy),
            "--key",
            str(private_key),
            "--key-id",
            "policy-k1",
            "--out",
            str(signed_policy),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert signed.returncode == 0, signed.stderr

    # Valid signed policy at version 2 passes with min-policy-version=2.
    verified = _check(
        installed,
        "receipt-pass.json",
        CHECK_POLICY=str(signed_policy),
        CHECK_POLICY_TRUST_BUNDLE=str(trust_bundle),
        CHECK_MIN_POLICY_VERSION="2",
    )
    assert verified.code == 0, verified.stdout + verified.stderr
    report = json.loads(verified.outputs["report"])
    assert report["policy"]["verified"] is True
    assert report["policy"]["key_id"] == "policy-k1"
    assert report["policy"]["policy_version"] == 2

    # Rollback protection refuses policy_version 2 when min-policy-version=3.
    rollback = _check(
        installed,
        "receipt-pass.json",
        CHECK_POLICY=str(signed_policy),
        CHECK_POLICY_TRUST_BUNDLE=str(trust_bundle),
        CHECK_MIN_POLICY_VERSION="3",
    )
    assert rollback.code == 2, rollback.stdout + rollback.stderr
    assert "below the required minimum" in rollback.stdout + rollback.stderr

    # Tampered signed policy is rejected before rule evaluation.
    tampered_doc = json.loads(signed_policy.read_text(encoding="utf-8"))
    tampered_doc["mode"] = "advisory"
    tampered_policy.write_text(json.dumps(tampered_doc), encoding="utf-8")
    tampered = _check(
        installed,
        "receipt-pass.json",
        CHECK_POLICY=str(tampered_policy),
        CHECK_POLICY_TRUST_BUNDLE=str(trust_bundle),
    )
    assert tampered.code == 2, tampered.stdout + tampered.stderr

    # Revoked trust-bundle key is rejected.
    revoked = _check(
        installed,
        "receipt-pass.json",
        CHECK_POLICY=str(signed_policy),
        CHECK_POLICY_TRUST_BUNDLE=str(revoked_bundle),
    )
    assert revoked.code == 2, revoked.stdout + revoked.stderr

    # min-policy-version without policy-trust-bundle is refused fail-closed.
    floor_without_trust = _check(
        installed,
        "receipt-pass.json",
        CHECK_POLICY=str(signed_policy),
        CHECK_MIN_POLICY_VERSION="2",
    )
    assert floor_without_trust.code == 2, floor_without_trust.stdout + floor_without_trust.stderr
