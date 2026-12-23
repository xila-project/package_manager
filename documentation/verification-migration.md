# Verification crate migration

Copied existing SHA-256 and strict Ed25519 sources, tests and examples unchanged from `xila/core/libraries/verification`. The shared crate has been renamed to `xila-package-verification` and its `no_std` interfaces.

The extraction is complete. Xila Core no longer holds a copy of the sources. Its `tools/verification_probe` depends on the shared crate and keeps the `verification` import path:

```toml
verification = { package = "xila-package-verification", git = "https://github.com/xila-project/package_manager", branch = "main", default-features = false }
```

The `Cargo.lock` file of the probe holds the exact commit. Tracking: https://github.com/xila-project/core/issues/536.
