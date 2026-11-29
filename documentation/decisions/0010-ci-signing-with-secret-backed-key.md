# 0010. Sign packages in CI with a secret-backed Ed25519 key

- Status: Accepted
- Date: 2026-11-02
- Source: Recorded (https://github.com/xila-project/package_manager/pull/35, https://github.com/xila-project/package_manager/pull/37, https://github.com/xila-project/package_manager/pull/39, https://github.com/xila-project/package_manager/pull/43)
- Crates: all
- Review trigger: OpenBao becomes reachable and new keys are provisioned

## Context

Signed packages are needed on `main` and on releases, but the planned HSM (OpenBao Transit over NetBird) never became reachable from CI: every signing job timed out at the Vault login. Release signing never worked.

## Decision

One GitHub Actions secret, `XILA_DEV_SIGNING_SEED_B64`, holds a base64-encoded raw 32-byte Ed25519 seed. It signs both `main` development artifacts and release packages through `tools/sign_with_seed.py`, and every artifact ships the `.pub` file next to the `.xpk` and its `.sha256`. Pull request builds stay unsigned, and the signer rejects requests from pull requests, manual runs and other refs. The NetBird and OpenBao steps, the `id-token: write` permission and the `NETBIRD_SETUP_KEY` secret are removed. `publish-release` also runs on pushes to `main`, because release-plz creates tags from the `main` push and tags made with `GITHUB_TOKEN` start no workflow. The seed is temporary until an HSM works; it is never printed, never committed and never reused for a trust anchor.

## Impact on the design priorities

- RAM: no runtime impact; this is a build-time decision.
- Flash memory: no impact.
- CPU time: no impact.
- Security and stability: the key never leaves the secret store. The `.pub` beside each artifact is not an independent trust anchor; devices must still distinguish an unrecognized key from an invalid signature. OpenBao is dropped because it is unavailable, not because secret-backed signing is preferred.
- Maintainability: one signing path for development and release instead of two.

## Alternatives that were rejected

- OpenBao Transit with OIDC and NetBird: rejected because the Vault endpoint was unreachable from CI (pull requests #35 to #38). It can return with new keys later.
- Committing a development key pair to the repository: rejected outright; a public key in Git is not a secret, but the matching private key would be.

## Consequences

The signing identity is stable until the seed is rotated, which is a deliberate maintainer action. The registry's repository key uses the same pattern (`XILA_REGISTRY_SIGNING_SEED_B64` in the registry repository).

## References

- `tools/sign_with_seed.py`
- `.github/workflows/` packaging workflow
- https://github.com/xila-project/package_manager/pull/43
