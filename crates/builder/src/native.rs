//! Host-side check of the ELF files of a native package.
//!
//! The installer trusts the target of the manifest, and the loader of Core
//! refuses a wrong program only when a user starts it. The builder therefore
//! compares the ELF header and the Xila version note of each native file with
//! the manifest. The rules are the ones of `xila-native-loader` in Core.

use std::path::Path;

use xila_package_manifest::{
    Manifest, PYTHON_TARGET, XilaVersion, compatible, is_bundle_executable, is_webassembly,
};

use crate::{Result, invalid, safe_file};

const MAGIC: &[u8] = b"\x7fELF";
/// `ET_DYN`, the type of a position-independent program and of a library.
const POSITION_INDEPENDENT: usize = 3;
const PROGRAM_HEADER_NOTE: usize = 4;
/// The limit of the loader in Core (`MAX_PROGRAM_HEADERS`).
const MAXIMUM_PROGRAM_HEADERS: usize = 32;
const TRUNCATED: &str = "the ELF file is truncated or damaged";

const ARM: usize = 40;
const X86_64: usize = 62;
const XTENSA: usize = 94;
const AARCH64: usize = 183;
const RISCV: usize = 243;

/// Files that the package holds as data.
const RESOURCES: &str = "resources/";

pub fn validate_bundle(root: &Path, manifest: &Manifest) -> Result<()> {
    let files = manifest.files.iter();
    for file in files.filter(|file| !file.path.starts_with(RESOURCES)) {
        validate_file(
            &file.path,
            &std::fs::read(safe_file(root, &file.path)?)?,
            manifest,
        )?;
    }
    Ok(())
}

/// Check one file of a package: each executable of a native package, and each
/// other ELF file, such as a library, that is not a resource.
pub fn validate_file(path: &str, bytes: &[u8], manifest: &Manifest) -> Result<()> {
    let native = !is_webassembly(&manifest.target)
        && manifest.target != PYTHON_TARGET
        && is_bundle_executable(path)
        && !path.ends_with(".wasm");
    if path.starts_with(RESOURCES) || !(native || bytes.starts_with(MAGIC)) {
        return Ok(());
    }
    check(bytes, &manifest.target, manifest.xila_version)
        .map_err(|message| invalid(&format!("{path}: {message}")).into())
}

/// The ELF format of the programs of a target.
struct Format {
    wide: bool,
    machine: usize,
    /// The bits of `e_flags` for the floating-point calling convention, when the
    /// target defines it.
    convention: Option<usize>,
}

/// The format for a Rust target triple, or `None` for an unknown architecture.
fn format(target: &str) -> Option<Format> {
    let (architecture, rest) = target.split_once('-')?;
    let (wide, machine, convention) = match architecture {
        "x86_64" => (true, X86_64, None),
        "aarch64" => (true, AARCH64, None),
        "xtensa" => (false, XTENSA, None),
        // `armeb` and `thumbeb` are big-endian.
        _ if architecture.contains("eb") || architecture.starts_with("arm64") => return None,
        _ if architecture.starts_with("arm") || architecture.starts_with("thumb") => {
            let convention = if rest.ends_with("eabihf") {
                Some(0x400)
            } else if rest.ends_with("eabi") {
                Some(0x200)
            } else {
                None
            };
            (false, ARM, convention)
        }
        _ => {
            let (width, extensions) = architecture.strip_prefix("riscv")?.split_at_checked(2)?;
            let wide = match width {
                "32" => false,
                "64" => true,
                _ => return None,
            };
            // Do not guess the convention from another form, such as a profile name.
            if !extensions.starts_with(['i', 'e', 'g'])
                || !extensions.bytes().all(|letter| letter.is_ascii_lowercase())
            {
                return None;
            }
            let convention = if extensions.contains('q') {
                6
            } else if extensions.contains(['d', 'g']) {
                4
            } else if extensions.contains('f') {
                2
            } else {
                0
            };
            (wide, RISCV, Some(convention))
        }
    };
    Some(Format {
        wide,
        machine,
        convention,
    })
}

fn describe(wide: bool, big: bool, machine: usize) -> String {
    let name = match machine {
        3 => "x86",
        ARM => "Arm",
        X86_64 => "x86-64",
        XTENSA => "Xtensa",
        AARCH64 => "AArch64",
        RISCV => "RISC-V",
        _ => "",
    };
    let bits = if wide { 64 } else { 32 };
    let order = if big { "big" } else { "little" };
    if name.is_empty() {
        format!("{bits}-bit {order}-endian, unknown machine {machine}")
    } else {
        format!("{bits}-bit {order}-endian {name}")
    }
}

fn describe_convention(machine: usize, convention: usize) -> &'static str {
    match (machine, convention) {
        (ARM, 0x200) | (RISCV, 0) => "soft-float",
        (ARM, 0x400) => "hard-float",
        (RISCV, 2) => "single-float",
        (RISCV, 4) => "double-float",
        (RISCV, 6) => "quad-float",
        _ => "invalid",
    }
}

/// Read a little-endian number.
fn read(bytes: &[u8], offset: usize, size: usize) -> Option<usize> {
    let field = bytes.get(offset..offset.checked_add(size)?)?;
    let value = field
        .iter()
        .rev()
        .fold(0, |value, &byte| value << 8 | u64::from(byte));
    usize::try_from(value).ok()
}

fn check(bytes: &[u8], target: &str, version: XilaVersion) -> core::result::Result<(), String> {
    if !bytes.starts_with(MAGIC) {
        return Err(format!(
            "expected an ELF program for the target {target}, but this is not an ELF file"
        ));
    }
    let (wide, big) = match (bytes.get(4), bytes.get(5)) {
        (Some(class @ 1..=2), Some(order @ 1..=2)) => (*class == 2, *order == 2),
        _ => return Err(TRUNCATED.into()),
    };
    let mut machine = read(bytes, 18, 2).ok_or(TRUNCATED)?;
    if big {
        machine = usize::from((machine as u16).swap_bytes());
    }
    let found = describe(wide, big, machine);
    let format = format(target).ok_or_else(|| {
        format!(
            "found an ELF file for {found}, but the target {target} has no ELF format \
             that the builder knows"
        )
    })?;
    if (wide, big, machine) != (format.wide, false, format.machine) {
        let expected = describe(format.wide, false, format.machine);
        return Err(format!(
            "found an ELF file for {found}, but the target {target} needs {expected}"
        ));
    }
    let kind = read(bytes, 16, 2).ok_or(TRUNCATED)?;
    if kind != POSITION_INDEPENDENT {
        return Err(format!(
            "the ELF file type is {kind}, but Xila needs a position-independent file \
             (type {POSITION_INDEPENDENT}); link it as a static PIE or a library"
        ));
    }

    let word = if wide { 8 } else { 4 };
    let flags = read(bytes, 24 + 3 * word, 4).ok_or(TRUNCATED)?;
    if let Some(expected) = format.convention {
        let convention = flags & if machine == ARM { 0x600 } else { 0x6 };
        // An Arm file without a mark does not pass floating-point values.
        if convention != expected && !(machine == ARM && convention == 0) {
            return Err(format!(
                "the ELF file uses the {} calling convention, but the target {target} needs {}",
                describe_convention(machine, convention),
                describe_convention(machine, expected)
            ));
        }
    }

    let built_for = xila_version(bytes, word)?;
    // The program must run on each system that accepts the manifest.
    if !compatible(built_for, version) {
        return Err(format!(
            "the program was built for Xila {built_for}, but the manifest declares {version}"
        ));
    }
    Ok(())
}

/// The version in the only Xila note of type 1, the note that the loader requires.
fn xila_version(bytes: &[u8], word: usize) -> core::result::Result<XilaVersion, String> {
    // `e_phentsize` and `e_phnum` follow `e_flags` and `e_ehsize`.
    let sizes = 24 + 3 * word + 6;
    let table = read(bytes, 24 + word, word).ok_or(TRUNCATED)?;
    let size = read(bytes, sizes, 2).ok_or(TRUNCATED)?;
    let count = read(bytes, sizes + 2, 2).ok_or(TRUNCATED)?;
    let expected = if word == 8 { 56 } else { 32 };
    if size != expected {
        return Err(TRUNCATED.into());
    }
    if count > MAXIMUM_PROGRAM_HEADERS {
        return Err(format!(
            "the ELF file has {count} program headers, but the loader accepts at most \
             {MAXIMUM_PROGRAM_HEADERS}"
        ));
    }
    let headers = table
        .checked_add(size * count)
        .and_then(|end| bytes.get(table..end))
        .ok_or(TRUNCATED)?;

    let mut version = None;
    for header in headers.chunks_exact(size) {
        if read(header, 0, 4) != Some(PROGRAM_HEADER_NOTE) {
            continue;
        }
        let offset = read(header, word, word).ok_or(TRUNCATED)?;
        let length = read(header, 4 * word, word).ok_or(TRUNCATED)?;
        let mut notes = offset
            .checked_add(length)
            .and_then(|end| bytes.get(offset..end))
            .ok_or(TRUNCATED)?;
        while !notes.is_empty() {
            let field = |offset| read(notes, offset, 4).ok_or(TRUNCATED);
            let (name_size, descriptor_size, kind) = (field(0)?, field(4)?, field(8)?);
            let padded = |size: usize| size.checked_next_multiple_of(4).ok_or(TRUNCATED);
            let descriptor = padded(name_size)?.checked_add(12).ok_or(TRUNCATED)?;
            let end = descriptor
                .checked_add(padded(descriptor_size)?)
                .ok_or(TRUNCATED)?;
            let next = notes.get(end..).ok_or(TRUNCATED)?;
            if kind == 1 && name_size == 5 && notes.get(12..17) == Some(b"XILA\0") {
                if descriptor_size != 4 || version.is_some() {
                    return Err("the ELF file has an invalid Xila version note".into());
                }
                let minor = read(notes, descriptor, 2).ok_or(TRUNCATED)?;
                let major = read(notes, descriptor + 2, 2).ok_or(TRUNCATED)?;
                version = Some(XilaVersion::new(major as u16, minor as u16));
            }
            notes = next;
        }
    }
    version
        .ok_or_else(|| "the ELF file has no Xila version note; build it with the Xila SDK".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{self, InitOptions};

    const VERSION: XilaVersion = XilaVersion::new(0, 1);
    const RISCV_TARGET: &str = "riscv32imac-unknown-none-elf";

    fn note(name: &[u8; 8], kind: u32, descriptor: u32) -> Vec<u8> {
        let mut note = Vec::new();
        for word in [5, 4, kind] {
            note.extend(u32::to_le_bytes(word));
        }
        note.extend(name);
        note.extend(descriptor.to_le_bytes());
        note
    }

    /// An ELF file with one program header, which holds the notes.
    fn image(wide: bool, machine: usize, flags: u32, notes: &[u8]) -> Vec<u8> {
        let word = if wide { 8 } else { 4 };
        let (header, program_header) = if wide { (64, 56) } else { (52, 32) };
        let mut bytes = vec![0; header + program_header];
        let mut set = |offset: usize, size: usize, value: usize| {
            bytes[offset..][..size].copy_from_slice(&(value as u64).to_le_bytes()[..size]);
        };
        set(4, 1, if wide { 2 } else { 1 });
        set(5, 1, 1);
        set(16, 2, POSITION_INDEPENDENT);
        set(18, 2, machine);
        set(24 + word, word, header);
        set(24 + 3 * word, 4, flags as usize);
        set(24 + 3 * word + 6, 2, program_header);
        set(24 + 3 * word + 8, 2, 1);
        set(header, 4, PROGRAM_HEADER_NOTE);
        set(header + word, word, header + program_header);
        set(header + 4 * word, word, notes.len());
        bytes[..4].copy_from_slice(MAGIC);
        bytes.extend(notes);
        bytes
    }

    fn program(wide: bool, machine: usize, flags: u32) -> Vec<u8> {
        image(wide, machine, flags, &note(b"XILA\0\0\0\0", 1, 1))
    }

    #[test]
    fn accepts_the_format_of_each_architecture() {
        for (target, wide, machine, flags) in [
            ("x86_64-unknown-linux-gnu", true, X86_64, 0),
            ("aarch64-unknown-linux-gnu", true, AARCH64, 0),
            ("xtensa-esp32s3-none-elf", false, XTENSA, 0x300),
            ("thumbv7em-none-eabihf", false, ARM, 0x0500_0400),
            ("thumbv7em-none-eabihf", false, ARM, 0x0500_0000),
            ("thumbv8m.main-none-eabi", false, ARM, 0x0500_0200),
            (RISCV_TARGET, false, RISCV, 1),
            ("riscv32imafc-unknown-none-elf", false, RISCV, 3),
            ("riscv64gc-unknown-linux-gnu", true, RISCV, 5),
        ] {
            assert_eq!(
                check(&program(wide, machine, flags), target, VERSION),
                Ok(()),
                "{target}"
            );
        }
    }

    /// A RISC-V program with a table of `count` program headers at the end of
    /// the file: the note header, then unused headers.
    fn program_with_headers(count: u16) -> Vec<u8> {
        let mut bytes = program(false, RISCV, 1);
        let table = bytes.len();
        bytes.extend_from_within(52..52 + 32);
        bytes.resize(table + usize::from(count) * 32, 0);
        bytes[28..32].copy_from_slice(&(table as u32).to_le_bytes());
        bytes[44..46].copy_from_slice(&count.to_le_bytes());
        bytes
    }

    #[test]
    fn accepts_the_program_header_limit_of_the_loader() {
        assert_eq!(
            check(&program_with_headers(32), RISCV_TARGET, VERSION),
            Ok(())
        );
    }

    #[test]
    fn names_the_difference() {
        let riscv = program(false, RISCV, 1);
        let mut executable = riscv.clone();
        executable[16] = 2;
        let mut big = riscv.clone();
        big[5] = 2;
        big[18..20].reverse();
        let version = note(b"XILA\0\0\0\0", 1, 1);
        for (bytes, target, expected) in [
            (
                program(true, X86_64, 0),
                RISCV_TARGET,
                "found an ELF file for 64-bit little-endian x86-64, but the target \
                 riscv32imac-unknown-none-elf needs 32-bit little-endian RISC-V",
            ),
            (
                program(true, RISCV, 1),
                RISCV_TARGET,
                "for 64-bit little-endian RISC-V",
            ),
            (big, RISCV_TARGET, "for 32-bit big-endian RISC-V"),
            (program(false, 8, 0), RISCV_TARGET, "unknown machine 8"),
            (
                riscv.clone(),
                "powerpc-unknown-linux-gnu",
                "found an ELF file for 32-bit little-endian RISC-V, but the target \
                 powerpc-unknown-linux-gnu has no ELF format that the builder knows",
            ),
            (
                riscv.clone(),
                "riscv64a23-unknown-linux-gnu",
                "has no ELF format",
            ),
            (riscv.clone(), "armebv7r-none-eabihf", "has no ELF format"),
            (executable, RISCV_TARGET, "the ELF file type is 2"),
            (
                program_with_headers(33),
                RISCV_TARGET,
                "has 33 program headers",
            ),
            (
                riscv,
                "riscv32imafc-unknown-none-elf",
                "uses the soft-float calling convention, but the target \
                 riscv32imafc-unknown-none-elf needs single-float",
            ),
            (
                program(false, ARM, 0x0500_0400),
                "thumbv7em-none-eabi",
                "uses the hard-float calling convention, but the target \
                 thumbv7em-none-eabi needs soft-float",
            ),
            (b"text".to_vec(), RISCV_TARGET, "this is not an ELF file"),
            (
                image(false, RISCV, 1, &note(b"GNU\0\0\0\0\0", 1, 1)),
                RISCV_TARGET,
                "has no Xila version note",
            ),
            (
                image(false, RISCV, 1, &[version.clone(), version].concat()),
                RISCV_TARGET,
                "invalid Xila version note",
            ),
        ] {
            let error = check(&bytes, target, VERSION).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn the_program_runs_on_each_system_that_accepts_the_manifest() {
        for (built_for, declared, accepted) in [
            ((0_u16, 1_u16), (0, 1), true),
            ((0, 2), (0, 1), false),
            ((0, 1), (0, 2), false),
            ((1, 2), (1, 3), true),
            ((1, 4), (1, 3), false),
        ] {
            let packed = u32::from(built_for.0) << 16 | u32::from(built_for.1);
            let bytes = image(false, RISCV, 1, &note(b"XILA\0\0\0\0", 1, packed));
            let declared = XilaVersion::new(declared.0, declared.1);
            let result: core::result::Result<(), String> = check(&bytes, RISCV_TARGET, declared);
            assert_eq!(result.is_ok(), accepted, "{built_for:?} {result:?}");
        }
    }

    #[test]
    fn damaged_files_give_an_error() {
        for (target, bytes) in [
            (RISCV_TARGET, program(false, RISCV, 1)),
            ("x86_64-unknown-linux-gnu", program(true, X86_64, 0)),
        ] {
            for length in 0..bytes.len() {
                assert!(
                    check(&bytes[..length], target, VERSION).is_err(),
                    "{length}"
                );
            }
            // Large sizes and offsets must not cause a panic.
            for index in 0..bytes.len() {
                for size in [1, 2, 4, 8] {
                    for value in [0, 0x7f, 0xff] {
                        let mut damaged = bytes.clone();
                        damaged[index..]
                            .iter_mut()
                            .take(size)
                            .for_each(|byte| *byte = value);
                        let _ = check(&damaged, target, VERSION);
                    }
                }
            }
        }
    }

    fn build(target: &str, path: &str, bytes: &[u8]) -> Result<()> {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("source");
        bundle::init(InitOptions {
            directory: &source,
            name: "example.xila.tool",
            version: "1.0.0",
            target,
            xila_version: VERSION,
            entrypoint: None,
            display_name: None,
            standalone: true,
        })?;
        let file = source.join(path);
        std::fs::create_dir_all(file.parent().unwrap())?;
        std::fs::write(file, bytes)?;
        let output = temporary.path().join("tool.app");
        let result = bundle::build(&source, &output, None);
        assert_eq!(output.exists(), result.is_ok());

        // The commands `manifest generate` and `pack` do not use a bundle.
        std::fs::remove_file(source.join("xila-package.json"))?;
        let manifest = temporary.path().join("manifest.json");
        crate::generate(
            &source,
            &manifest,
            "example.xila.tool",
            "1.0.0",
            target,
            VERSION,
        )?;
        let archive = temporary.path().join("tool.xpk");
        let packed = crate::pack(&source, &manifest, &archive, None);
        assert_eq!(packed.is_ok(), result.is_ok());
        assert_eq!(archive.exists(), result.is_ok());
        result
    }

    #[test]
    fn a_package_with_a_wrong_native_file_is_not_built() {
        let host = program(true, X86_64, 0);
        for (target, path) in [
            (RISCV_TARGET, "executables/tool"),
            (RISCV_TARGET, "libraries/libtool.so"),
            ("wasm32-wasip1", "executables/tool.wasm"),
        ] {
            let error = build(target, path, &host).unwrap_err().to_string();
            assert!(error.starts_with(path), "{error}");
            assert!(
                error.contains(target) && error.contains("x86-64"),
                "{error}"
            );
        }
        assert!(build(RISCV_TARGET, "executables/tool", b"text").is_err());

        build(RISCV_TARGET, "executables/tool", &program(false, RISCV, 1)).unwrap();
        // A resource is data. A native package can also hold a Wasm module.
        build(RISCV_TARGET, "resources/other.elf", &host).unwrap();
        build(RISCV_TARGET, "executables/tool.wasm", b"\0asm").unwrap();
    }
}
