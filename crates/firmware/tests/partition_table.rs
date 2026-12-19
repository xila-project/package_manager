use sha2::{Digest, Sha256};
use xila_firmware_manifest::{Error, PARTITION_TABLE_LENGTH, partition_table_sha256};

/// One ESP-IDF partition entry.
fn entry(kind: u8, subtype: u8, offset: u32, size: u32, label: &str) -> [u8; 32] {
    let mut entry = [0; 32];
    entry[..4].copy_from_slice(&[0xAA, 0x50, kind, subtype]);
    entry[4..8].copy_from_slice(&offset.to_le_bytes());
    entry[8..12].copy_from_slice(&size.to_le_bytes());
    entry[12..12 + label.len()].copy_from_slice(label.as_bytes());
    entry
}

/// The two-slot table of the WT32-SC01 Plus, with or without the MD5 entry.
fn table(with_digest: bool) -> Vec<u8> {
    let mut table = [
        entry(1, 0, 0x11000, 0x2000, "update-state"),
        entry(0, 0x10, 0x20000, 0x60_0000, "firmware-a"),
        entry(0, 0x11, 0x62_0000, 0x60_0000, "firmware-b"),
        entry(1, 0x83, 0xC2_0000, 0x3E_0000, "storage"),
    ]
    .concat();
    if with_digest {
        table.extend([0xEB, 0xEB]);
        table.extend([0xFF; 14]);
        table.extend([0x5A; 16]);
    }
    table.resize(PARTITION_TABLE_LENGTH, 0xFF);
    table
}

#[test]
fn hashes_a_partition_table_with_and_without_the_digest_entry() {
    for table in [table(true), table(false)] {
        let expected: [u8; 32] = Sha256::digest(&table).into();
        assert_eq!(partition_table_sha256(&table), Ok(expected));
    }
}

#[test]
fn refuses_bytes_that_are_not_a_partition_table() {
    let mut text =
        b"# Name, Type, SubType, Offset, Size\nfactory, app, factory, 0x10000, 1M\n".to_vec();
    text.resize(PARTITION_TABLE_LENGTH, b' ');
    let mut garbage_after_end = table(false);
    garbage_after_end[PARTITION_TABLE_LENGTH - 1] = 0;
    let mut bad_entry = table(true);
    bad_entry[32] = 0;
    let mut bad_digest_entry = table(true);
    bad_digest_entry[4 * 32 + 5] = 0;
    let cases: [(&str, Vec<u8>); 7] = [
        ("empty file", Vec::new()),
        ("erased flash", vec![0xFF; PARTITION_TABLE_LENGTH]),
        ("text file", text),
        (
            "short table",
            table(true)[..PARTITION_TABLE_LENGTH - 1].to_vec(),
        ),
        ("bytes after the end marker", garbage_after_end),
        ("entry without the magic", bad_entry),
        ("damaged digest entry", bad_digest_entry),
    ];
    for (name, bytes) in cases {
        assert_eq!(
            partition_table_sha256(&bytes),
            Err(Error::PartitionTable),
            "{name}"
        );
    }
}
