//! Host-side check of the capabilities of a package.
//!
//! A device ignores an optional name that it does not know. The builder refuses
//! it, because it is more often an error in the name.

use xila_package_manifest::{CAPABILITIES, Manifest, capability::NETWORK_PREFIX, is_webassembly};

use crate::{Result, invalid};

pub fn validate(manifest: &Manifest) -> Result<()> {
    let webassembly = is_webassembly(&manifest.target);
    for entry in &manifest.capabilities {
        let name = entry.strip_suffix('?').unwrap_or(entry);
        if !CAPABILITIES.contains(&name) {
            return Err(invalid(&format!(
                "unknown capability {name}, expected one of: {}",
                CAPABILITIES.join(", ")
            ))
            .into());
        }
        // Nothing limits native code, so the other names would promise a limit
        // that does not exist.
        if !webassembly && !name.starts_with(NETWORK_PREFIX) {
            return Err(invalid(&format!(
                "a native package has access to all directories and devices: remove the capability {name}"
            ))
            .into());
        }
    }
    Ok(())
}
