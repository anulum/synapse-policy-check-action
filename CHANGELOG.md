<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
-->

# Changelog

## [Unreleased]

### Documentation

- The README ends with the PROTOSCIENCE, ANULUM and Fortis Studio logos at fixed
  heights. `docs/assets/brand/` carries the owner's brand kit (PROTOSCIENCE, the
  ANULUM "aaa" mark and the AGENTIC emblem and logo) as byte-identical copies
  with `SHA256SUMS`, licensed as owner-supplied marks.

### Added

- The `SYNAPSE policy check` composite Action, moved out of the SYNAPSE CHANNEL repository so it can
  be listed on its own. It keeps the inputs and the `report` output of the in-repo Action, with
  these changes:
  - **Pinned release.** It installs the pinned SYNAPSE CHANNEL 0.99.67 (`[encryption]`) from a hash
    lock (`--require-hashes`, binary only, installed with `--no-index` from the verified download)
    so commitment-signature and signed-policy verification work inside the isolated environment.
    The `version` input is gone: this Action's version decides the SYNAPSE CHANNEL version.
  - **Isolated environment.** The check runs from its own virtual environment. `setup-python` no
    longer changes the job's Python or `PATH`.
  - **Opt-in attestation check.** `verify-attestation: "true"` verifies the wheel's GitHub build
    attestation against the release workflow, tag and commit, on GitHub-hosted runners only.
  - **Signed policy inputs.** Optional `policy-trust-bundle` and `min-policy-version` inputs expose
    Ed25519 signed-policy verification and anti-rollback version floors from SYNAPSE CHANNEL.
- A blocking advisory audit of every committed lock in CI (`audit` job, `pip-audit` on Python 3.11
  and 3.13). `pip-audit` skips a pin whose environment marker is false on the running interpreter,
  so the two legs together cover the supported Python range, and `tests/test_lock_audit.py` checks
  that. A control lock with published advisories must fail the audit, which shows that the job can
  fail and that the advisory database answered.
- Root `SECURITY.md` documenting private vulnerability reporting, consumer verification of the
  hash-pinned and attested `synapse-channel` release, and explicit pre-release integrity
  dispositions with first-release activation conditions.

### Security

- Pass positional `task` after `--` and bind every option with `--option=value` so option-like
  inputs (such as `task: "--help"`) cannot invoke CLI flags and bypass policy enforcement.
- Fail closed (exit `2`) when `enforce` is neither `"true"` nor `"false"`, or when required inputs
  (`task`, `policy`, `receipt-json`) are empty.
- Enable `set -euo pipefail` in the policy-check step, strip trailing carriage returns from
  `trusted-signing-keys`, and write the `report` step output with a cryptographically random
  per-invocation heredoc delimiter instead of a static sentinel.
- Refresh the pinned advisory-audit tool lock (`.github/requirements/requirements-audit.txt`) to
  resolve published advisories in transitive audit dependencies (`certifi`, `filelock`).
- Enforce `docs/internal/` and `docs/internal/**` ignore boundaries in `.gitignore` with policy
  tests verifying no internal operational records are tracked.

### Changed

- Remove the `D103` lint exemption for `tests/*` in `pyproject.toml` and complete NumPy docstrings
  across all test modules.
