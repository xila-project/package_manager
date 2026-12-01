# 0020. Keep named shortcuts in the signed file inventory

- Status: Accepted
- Date: 2026-11-29
- Source: https://github.com/xila-project/package_manager/issues/33 and https://github.com/xila-project/tools/issues/21
- Review trigger: the launcher requires an index for measured discovery costs

## Decision

Format 3 removes the application object from both manifests. The format 4 registry
entry no longer carries a launcher name. A registry can display the package
identifier and its catalog summary.

A package supplies zero or more `shortcuts/<name>.json` descriptors. The
builder preserves the filename and the exact bytes. It checks the descriptor
and the presence of each bundle-relative reference. The same executable can be
referenced by multiple descriptors. Each descriptor is authenticated through
the signed inventory. The Applications repository owns its schema.

## Alternatives

A package-level entrypoint would repeat information in the shortcuts and
could not represent several independent launch commands. A separate shortcut
index would repeat the filenames already in the bundle. The Shell enumerates
the directory and reads one descriptor at a time.

## Consequences

Rebuild and sign archives, then regenerate and sign registry entries. Update
the device installer and seed tools together with the format. The signature
domain and archive envelope stay the same. The shared manifest validator checks the shortcut filename and size. The
builder also checks the descriptor contents and bundle references.
