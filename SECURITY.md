<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
SYNAPSE policy check — security policy and release-integrity dispositions
-->

# Security Policy

## Supported versions

This repository has no tagged release yet; the `main` branch carries the current
unreleased Action pinning `synapse-channel[encryption]==0.99.67`.

Python 3.11 or newer is required. CI qualifies Python 3.11 and 3.13 across Linux,
macOS, and Windows runners, and audits every committed hash lock on both ends of
the supported Python range.

## Reporting a vulnerability

Please report security issues privately — do **not** open a public issue.

- Preferred: open a [GitHub Security Advisory](https://docs.github.com/en/code-security/security-advisories)
  on this repository.
- Or email `protoscience@anulum.li` with `[SECURITY]` in the subject.

Expect an acknowledgement within 72 hours and, for a confirmed vulnerability, a
remediation plan and target timeline aligned with severity.

A live `/.well-known/security.txt` endpoint is **not** claimed as published for
this repository.

## Consumer verification

Consumers running this composite Action verify both the Action reference and the
pinned `synapse-channel` release it installs:

1. **Pin this Action by full commit SHA.** Reference the Action by immutable
   40-hex commit digest (`uses: anulum/synapse-policy-check-action@<commit-sha>`)
   rather than a mutable branch name.
2. **Hash-locked offline installation.** Every runtime dependency in
   `requirements.txt` is downloaded with `--require-hashes --no-deps --only-binary=:all:`
   and installed offline with `--no-index` into an isolated virtual environment
   under `RUNNER_TEMP`. The current lock pins `synapse-channel==0.99.67` (wheel
   SHA-256 `6f20be963c4e6a36ef625561ce607d1b86f27fe388e7e85fe8f5367d6dbca7c1`,
   source commit `e30cc01a7163e02da9df3b43a4d15b30b7f5199a`).
3. **GitHub SLSA build attestation verification.** Enable
   `verify-attestation: "true"` with `permissions: { contents: read, attestations: read }`
   so the Action runs `gh attestation verify` against the pinned release wheel
   before installation:

   ```bash
   gh attestation verify synapse_channel-0.99.67-py3-none-any.whl \
     --repo anulum/synapse-channel \
     --signer-workflow anulum/synapse-channel/.github/workflows/publish.yml \
     --source-ref refs/tags/v0.99.67 \
     --source-digest e30cc01a7163e02da9df3b43a4d15b30b7f5199a \
     --deny-self-hosted-runners
   ```

4. **Receipt and policy verification.** Supply `merkle-db` and
   `trusted-signing-keys` to verify receipt Merkle commitments and Ed25519
   signatures, and supply `policy-trust-bundle` with `min-policy-version` to
   require signed JSON policies and anti-rollback version floors.
5. **Signed release tags (from the first tagged release).** Every release tag
   will be annotated and SSH-signed with the release-signing key supplied per
   command (never stored in shared Git configuration). Verify the signature
   block with `git cat-file -p <tag>` before publishing or trusting a tag.

## Release-integrity dispositions

Every standard repository release-integrity row is accounted for explicitly
below; no row is silently omitted.

| Checklist row | Disposition | Reason | Activation condition |
| --- | --- | --- | --- |
| `release-workflow` | Not yet applicable (unreleased) | No release tag or publication workflow exists yet; `.github/workflows/ci.yml` tests, self-runs, and audits every committed lock under least-privilege permissions. | First tagged release (`v*`), using an annotated SSH-signed tag verified via `git cat-file -p <tag>` under explicit owner authorisation. |
| `package-identity` | Not yet applicable (source-only Action) | `pyproject.toml` configures test and lint tooling only and does not build or publish a package to PyPI or npm; consumers pin this repository directly. | First tagged release (`v*`) or Marketplace listing under explicit owner authorisation. |
| `release-notes` | Not yet applicable (unreleased) | `CHANGELOG.md` records `## [Unreleased]` only because no tagged release has been cut yet. | First tagged release (`v*`), aligning version headers and release dates across `CHANGELOG.md`, `README.md`, `SECURITY.md`, and the signed tag. |
| `supply-chain` | Active (hash locks + opt-in SLSA attestation + blocking audits) | `requirements.txt` enforces SHA-256 hash-locked binary-only downloads and offline installation; `verify-attestation: "true"` verifies upstream GitHub SLSA provenance; CI audits all three committed locks on Python 3.11 and 3.13 with an advisory negative control. | Attestation verification planned to become the default at the next major release (`v1.0.0`). |
| `repro-build` | Not applicable (source-only composite Action) | The composite Action executes `action.yml` directly from Git source and emits no compiled build artefact of its own; runtime wheels are verified against pinned SHA-256 digests. | Reassessed only if this repository begins building and publishing packaged distribution artefacts. |
| `citation` | Not yet applicable (unreleased) | No `CITATION.cff` or `.zenodo.json` is committed while no tagged release or archival DOI exists, avoiding unverified version or date claims. | First tagged release if archival citation metadata is authorised by the owner. |
| `security-response` | Active (repository policy) | Private vulnerability disclosure (`protoscience@anulum.li` with `[SECURITY]` or GitHub Security Advisory), supported posture, and consumer verification instructions are maintained in this file; no live `/.well-known/security.txt` is claimed. | Owner authorisation to publish a live web `/.well-known/security.txt` endpoint. |
