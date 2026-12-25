//! Unsigned summary catalog for the website package list.
//!
//! Devices never read `catalog.json` or `catalog/<page>.json`. Neither file is
//! signed or trusted.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use miniserde::{Deserialize, Serialize};
use xila_package_manifest::{
    Presentation, RegistryEntry, SemanticVersion, XilaVersion, identifier_namespace,
    presentation::Icon,
};

use crate::{Result, invalid, registry::write_new_file};

/// Editor-facing JSON Schema; a tooling hint, never a trust anchor.
pub const CATALOG_SCHEMA_URL: &str = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/registry-catalog.schema.json";
/// Current experimental format version of `catalog.json` and `catalog/<page>.json`.
pub const CATALOG_FORMAT_VERSION: u32 = 1;
/// Relative path of the top-level catalog file.
pub const CATALOG_PATH: &str = "catalog.json";
/// Maximum number of packages in a single catalog file before splitting into
/// `catalog/<page>.json` pages.
///
/// At roughly 300 bytes of JSON per package summary, 500 packages keep each
/// file around 150 KiB uncompressed (~50 KiB compressed), well within a single
/// browser fetch while bounding download and parse cost as the registry grows.
pub const CATALOG_PAGE_SIZE: usize = 500;

/// One withdrawn version of a package.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WithdrawnVersion {
    pub version: String,
    pub reason: String,
}

/// One package summary in the unsigned website catalog.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogPackage {
    pub name: String,
    pub namespace: String,
    pub author: Option<String>,
    pub summary: Option<String>,
    pub license: Option<String>,
    pub targets: Vec<String>,
    pub xila_version: XilaVersion,
    pub capabilities: Vec<String>,
    /// Newest version that is not withdrawn. When all versions are withdrawn,
    /// the newest one.
    pub latest_version: String,
    pub versions: Vec<String>,
    pub entry_path: String,
    /// Archive size of the latest version, in bytes.
    pub archive_size: u64,
    /// Signed presentation document of the latest version, if the registry
    /// has one (decision record 0027).
    pub presentation_path: Option<String>,
    /// Desk icon copied from that presentation document.
    pub icon: Option<Icon>,
    /// Withdrawn versions, newest first. A device refuses to install them.
    pub withdrawn: Vec<WithdrawnVersion>,
}

/// Unpaged `catalog.json` or one `catalog/<page>.json` page.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    pub index_version: u64,
    pub packages: Vec<CatalogPackage>,
}

/// Top-level `catalog.json` when the package list is split across pages.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogPages {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    pub index_version: u64,
    pub pages: Vec<String>,
}

fn compare_versions_descending(left: &str, right: &str) -> Ordering {
    match (SemanticVersion::parse(left), SemanticVersion::parse(right)) {
        (Some(a), Some(b)) => b.cmp(&a).then_with(|| right.cmp(left)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => right.cmp(left),
    }
}

/// Build deterministic catalog package summaries sorted by identifier.
///
/// `presentations` holds the checked presentation documents with their
/// registry paths. `withdrawals` holds the reason of each withdrawn version by
/// the path of its entry.
pub fn summarize(
    entries: &[(String, RegistryEntry)],
    presentations: &[(String, Presentation)],
    withdrawals: &BTreeMap<String, String>,
) -> Result<Vec<CatalogPackage>> {
    let mut grouped: BTreeMap<&str, Vec<(&str, &RegistryEntry)>> = BTreeMap::new();
    for (path, entry) in entries {
        grouped
            .entry(entry.name.as_str())
            .or_default()
            .push((path.as_str(), entry));
    }

    let mut packages = Vec::with_capacity(grouped.len());
    for (name, mut versions) in grouped {
        versions.sort_by(|(path_a, entry_a), (path_b, entry_b)| {
            compare_versions_descending(&entry_a.version, &entry_b.version)
                .then_with(|| path_a.cmp(path_b))
        });

        let (latest_path, latest) = versions
            .iter()
            .find(|(path, _)| !withdrawals.contains_key(*path))
            .copied()
            .unwrap_or(versions[0]);
        let presentation = presentations.iter().find(|(_, presentation)| {
            presentation.name == latest.name && presentation.version == latest.version
        });
        let namespace = identifier_namespace(name)
            .ok_or_else(|| invalid(&format!("{name}: invalid package identifier")))?;
        let targets: Vec<String> = versions
            .iter()
            .map(|(_, entry)| entry.target.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let version_strings: Vec<String> = versions
            .iter()
            .map(|(_, entry)| entry.version.clone())
            .collect();

        packages.push(CatalogPackage {
            name: latest.name.clone(),
            namespace: namespace.into(),
            author: latest
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.author.clone()),
            summary: latest
                .metadata
                .as_ref()
                .map(|metadata| metadata.summary.clone()),
            license: latest
                .metadata
                .as_ref()
                .map(|metadata| metadata.license.clone()),
            targets,
            xila_version: latest.xila_version,
            capabilities: latest.capabilities.clone(),
            latest_version: latest.version.clone(),
            versions: version_strings,
            entry_path: latest_path.to_owned(),
            archive_size: latest.archive.size,
            presentation_path: presentation.map(|(path, _)| path.clone()),
            icon: presentation.and_then(|(_, presentation)| presentation.icon.clone()),
            withdrawn: versions
                .iter()
                .filter_map(|(path, entry)| {
                    Some(WithdrawnVersion {
                        version: entry.version.clone(),
                        reason: withdrawals.get(*path)?.clone(),
                    })
                })
                .collect(),
        });
    }

    Ok(packages)
}

/// Write `catalog.json` (and `catalog/<page>.json` when `packages` exceeds
/// [`CATALOG_PAGE_SIZE`]) into `output`.
pub fn write(
    output: &Path,
    index_version: u64,
    entries: &[(String, RegistryEntry)],
    presentations: &[(String, Presentation)],
    withdrawals: &BTreeMap<String, String>,
) -> Result<()> {
    write_with_page_size(
        output,
        index_version,
        entries,
        presentations,
        withdrawals,
        CATALOG_PAGE_SIZE,
    )
}

fn write_with_page_size(
    output: &Path,
    index_version: u64,
    entries: &[(String, RegistryEntry)],
    presentations: &[(String, Presentation)],
    withdrawals: &BTreeMap<String, String>,
    page_size: usize,
) -> Result<()> {
    if page_size == 0 {
        return Err(invalid("catalog page size must be at least 1").into());
    }
    let packages = summarize(entries, presentations, withdrawals)?;
    if packages.len() <= page_size {
        let catalog = Catalog {
            schema: Some(CATALOG_SCHEMA_URL.into()),
            format_version: CATALOG_FORMAT_VERSION,
            index_version,
            packages,
        };
        let text = miniserde::json::to_string(&catalog);
        return write_new_file(&output.join(CATALOG_PATH), text.as_bytes());
    }

    fs::create_dir(output.join("catalog"))?;
    let mut pages = Vec::new();
    for (index, chunk) in packages.chunks(page_size).enumerate() {
        let page_number = index + 1;
        let relative = format!("catalog/{page_number}.json");
        let page = Catalog {
            schema: Some(CATALOG_SCHEMA_URL.into()),
            format_version: CATALOG_FORMAT_VERSION,
            index_version,
            packages: chunk.to_vec(),
        };
        let text = miniserde::json::to_string(&page);
        write_new_file(&output.join(&relative), text.as_bytes())?;
        pages.push(relative);
    }

    let index = CatalogPages {
        schema: Some(CATALOG_SCHEMA_URL.into()),
        format_version: CATALOG_FORMAT_VERSION,
        index_version,
        pages,
    };
    let text = miniserde::json::to_string(&index);
    write_new_file(&output.join(CATALOG_PATH), text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xila_package_manifest::{
        Archive, Metadata, PackageKey, REGISTRY_ENTRY_SCHEMA_URL, REGISTRY_FORMAT_VERSION,
    };

    fn sample_entry(
        name: &str,
        version: &str,
        target: &str,
        metadata: Option<Metadata>,
        capabilities: Vec<&str>,
    ) -> (String, RegistryEntry) {
        let path = xila_package_manager::trust::entry_path(name, version);
        let entry = RegistryEntry {
            schema: Some(REGISTRY_ENTRY_SCHEMA_URL.into()),
            format_version: REGISTRY_FORMAT_VERSION,
            name: name.into(),
            version: version.into(),
            target: target.into(),
            xila_version: XilaVersion::new(0, 1),
            capabilities: capabilities.into_iter().map(str::to_owned).collect(),
            metadata,
            package_key: PackageKey::new(
                1,
                &xila_package_manifest::SuitePublicKey::from_ed25519(&[42; 32]),
            )
            .unwrap(),
            archive: Archive {
                url: format!("https://xila.example/{name}-{version}.xpk"),
                sha256: "a".repeat(64),
                size: 1024,
            },
        };
        (path, entry)
    }

    fn metadata(summary: &str, license: &str, author: Option<&str>) -> Metadata {
        Metadata {
            summary: summary.into(),
            license: license.into(),
            source: "https://github.com/xila-project/applications".into(),
            homepage: None,
            author: author.map(str::to_owned),
        }
    }

    #[test]
    fn empty_registry_produces_empty_catalog() {
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), 1_800_000_000, &[], &[], &BTreeMap::new()).unwrap();
        assert!(!temp.path().join("catalog").exists());
        let raw = fs::read_to_string(temp.path().join(CATALOG_PATH)).unwrap();
        let decoded: Catalog = miniserde::json::from_str(&raw).unwrap();
        assert_eq!(decoded.schema.as_deref(), Some(CATALOG_SCHEMA_URL));
        assert_eq!(decoded.format_version, CATALOG_FORMAT_VERSION);
        assert_eq!(decoded.index_version, 1_800_000_000);
        assert!(decoded.packages.is_empty());
    }

    #[test]
    fn selects_latest_version_by_semantic_version_ordering() {
        let mut entries = vec![
            sample_entry(
                "dev.xila.clock",
                "0.2.0",
                "wasm32-wasip1",
                Some(metadata("Old", "MIT", None)),
                vec![],
            ),
            sample_entry(
                "dev.xila.clock",
                "0.10.0",
                "riscv32imc-unknown-none-elf",
                Some(metadata("Latest", "Apache-2.0", Some("Xila Project"))),
                vec!["display"],
            ),
            sample_entry(
                "dev.xila.clock",
                "1.0.0-rc.1",
                "wasm32-wasip1",
                Some(metadata(
                    "Release candidate",
                    "Apache-2.0",
                    Some("Xila Project"),
                )),
                vec!["display", "clock"],
            ),
            sample_entry("dev.xila.clock", "0.1.0", "wasm32-wasip1", None, vec![]),
        ];
        // The size comes from the latest version, here the third entry.
        entries[2].1.archive.size = 4096;

        let packages = summarize(&entries, &[], &BTreeMap::new()).unwrap();
        assert_eq!(packages.len(), 1);
        let clock = &packages[0];
        assert_eq!(clock.name, "dev.xila.clock");
        assert_eq!(clock.namespace, "dev.xila");
        assert_eq!(clock.author.as_deref(), Some("Xila Project"));
        assert_eq!(clock.summary.as_deref(), Some("Release candidate"));
        assert_eq!(clock.license.as_deref(), Some("Apache-2.0"));
        assert_eq!(
            clock.targets,
            vec!["riscv32imc-unknown-none-elf", "wasm32-wasip1"]
        );
        assert_eq!(clock.capabilities, vec!["display", "clock"]);
        assert_eq!(clock.latest_version, "1.0.0-rc.1");
        assert_eq!(
            clock.versions,
            vec!["1.0.0-rc.1", "0.10.0", "0.2.0", "0.1.0"]
        );
        assert_eq!(clock.entry_path, "packages/dev/xila/clock/1.0.0-rc.1.json");
        assert_eq!(clock.archive_size, 4096);
    }

    #[test]
    fn the_latest_version_is_not_a_withdrawn_one() {
        let entries = ["0.1.0", "0.2.0", "0.3.0"]
            .map(|version| sample_entry("dev.xila.clock", version, "wasm32-wasip1", None, vec![]));
        let withdraw = |indices: &[usize]| {
            let withdrawals = indices
                .iter()
                .map(|index| (entries[*index].0.clone(), format!("reason {index}")))
                .collect();
            summarize(&entries, &[], &withdrawals).unwrap().remove(0)
        };
        let clock = withdraw(&[2]);
        assert_eq!(clock.latest_version, "0.2.0");
        assert_eq!(clock.entry_path, "packages/dev/xila/clock/0.2.0.json");
        assert_eq!(clock.versions, ["0.3.0", "0.2.0", "0.1.0"]);
        assert_eq!(clock.withdrawn.len(), 1);
        assert_eq!(clock.withdrawn[0].version, "0.3.0");
        assert_eq!(clock.withdrawn[0].reason, "reason 2");
        let clock = withdraw(&[0, 1, 2]);
        assert_eq!(clock.latest_version, "0.3.0");
        assert_eq!(clock.withdrawn.len(), 3);
        assert!(withdraw(&[]).withdrawn.is_empty());
    }

    #[test]
    fn copies_the_presentation_of_the_latest_version_only() {
        let entries = [
            sample_entry("dev.xila.clock", "0.1.0", "wasm32-wasip1", None, vec![]),
            sample_entry("dev.xila.clock", "0.2.0", "wasm32-wasip1", None, vec![]),
            sample_entry("dev.xila.notes", "1.0.0", "wasm32-wasip1", None, vec![]),
        ];
        let presentation = |name: &str, version: &str, text: &str| {
            (
                xila_package_manifest::presentation_path(name, version),
                Presentation {
                    schema: None,
                    format_version: xila_package_manifest::PRESENTATION_FORMAT_VERSION,
                    name: name.into(),
                    version: version.into(),
                    readme: None,
                    icon: Some(Icon {
                        text: text.into(),
                        color: vec![1, 2, 3],
                    }),
                },
            )
        };
        let packages = summarize(
            &entries,
            &[
                presentation("dev.xila.clock", "0.2.0", "Cl"),
                presentation("dev.xila.notes", "0.9.0", "No"),
            ],
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            packages[0].presentation_path.as_deref(),
            Some("presentation/dev/xila/clock/0.2.0.json")
        );
        assert_eq!(packages[0].icon.as_ref().unwrap().text, "Cl");
        assert_eq!(packages[1].presentation_path, None);
        assert_eq!(packages[1].icon, None);
    }

    #[test]
    fn output_is_deterministic_regardless_of_input_order() {
        let a1 = sample_entry("dev.xila.alpha", "0.1.0", "wasm32-wasip1", None, vec![]);
        let b1 = sample_entry(
            "dev.xila.beta",
            "0.1.0",
            "wasm32-wasip1",
            Some(metadata("Beta 1", "MIT", None)),
            vec![],
        );
        let b2 = sample_entry(
            "dev.xila.beta",
            "0.2.0",
            "riscv32imac-unknown-none-elf",
            Some(metadata("Beta 2", "MIT", Some("Alice"))),
            vec!["network"],
        );
        let c1 = sample_entry(
            "io.github.alice.notes",
            "1.0.0",
            "wasm32-wasip1",
            Some(metadata("Notes", "MIT", Some("Alice"))),
            vec![],
        );

        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        write(
            first.path(),
            42,
            &[c1.clone(), b2.clone(), a1.clone(), b1.clone()],
            &[],
            &BTreeMap::new(),
        )
        .unwrap();
        write(second.path(), 42, &[a1, b1, b2, c1], &[], &BTreeMap::new()).unwrap();

        let bytes_first = fs::read(first.path().join(CATALOG_PATH)).unwrap();
        let bytes_second = fs::read(second.path().join(CATALOG_PATH)).unwrap();
        assert_eq!(bytes_first, bytes_second);

        let decoded: Catalog =
            miniserde::json::from_str(core::str::from_utf8(&bytes_first).unwrap()).unwrap();
        let names: Vec<_> = decoded
            .packages
            .iter()
            .map(|pkg| pkg.name.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["dev.xila.alpha", "dev.xila.beta", "io.github.alice.notes"]
        );
    }

    #[test]
    fn splits_into_pages_when_exceeding_page_size() {
        let entries: Vec<_> = (0..5)
            .map(|i| {
                sample_entry(
                    &format!("dev.xila.app{i}"),
                    "0.1.0",
                    "wasm32-wasip1",
                    None,
                    vec![],
                )
            })
            .collect();

        let temp = tempfile::tempdir().unwrap();
        write_with_page_size(temp.path(), 99, &entries, &[], &BTreeMap::new(), 2).unwrap();

        let top_raw = fs::read_to_string(temp.path().join(CATALOG_PATH)).unwrap();
        let top: CatalogPages = miniserde::json::from_str(&top_raw).unwrap();
        assert_eq!(top.schema.as_deref(), Some(CATALOG_SCHEMA_URL));
        assert_eq!(top.format_version, CATALOG_FORMAT_VERSION);
        assert_eq!(top.index_version, 99);
        assert_eq!(
            top.pages,
            vec!["catalog/1.json", "catalog/2.json", "catalog/3.json"]
        );

        let page1: Catalog = miniserde::json::from_str(
            &fs::read_to_string(temp.path().join("catalog/1.json")).unwrap(),
        )
        .unwrap();
        let page2: Catalog = miniserde::json::from_str(
            &fs::read_to_string(temp.path().join("catalog/2.json")).unwrap(),
        )
        .unwrap();
        let page3: Catalog = miniserde::json::from_str(
            &fs::read_to_string(temp.path().join("catalog/3.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(page1.packages.len(), 2);
        assert_eq!(page2.packages.len(), 2);
        assert_eq!(page3.packages.len(), 1);
        assert_eq!(page1.packages[0].name, "dev.xila.app0");
        assert_eq!(page3.packages[0].name, "dev.xila.app4");
    }
}
