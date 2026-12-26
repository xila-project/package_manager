#![no_main]

use libfuzzer_sys::fuzz_target;
use xila_package_manifest::{
    decode_sha256,
    fleet_report::{
        FleetReportEncoder, FleetReportReason, FleetReportResult, SavedFleetList,
        decode_fleet_report,
    },
};

// The encoder of the device can write each accepted report that has known words.
fuzz_target!(|data: &[u8]| {
    let Ok(report) = decode_fleet_report(data) else {
        return;
    };
    let digest = report
        .list
        .as_ref()
        .map(|list| decode_sha256(&list.sha256).unwrap());
    let list = report.list.as_ref().zip(digest.as_ref());
    let list = list.map(|(list, sha256)| SavedFleetList {
        key_generation: list.key_generation,
        version: list.version,
        sha256,
    });
    let (fleet, group) = (&report.fleet, &report.group);
    let (target, version) = (&report.target, &report.version);
    let mut encoder = FleetReportEncoder::new(fleet, group, target, version, list).unwrap();
    for package in &report.packages {
        let Some(reason) = FleetReportReason::from_word(&package.reason) else {
            return;
        };
        let (name, version) = (&package.name, &package.version);
        encoder.difference(name, version, reason).unwrap();
    }
    let Some(result) = FleetReportResult::from_word(&report.result) else {
        return;
    };
    let text = encoder.finish(result).unwrap();
    let decoded = decode_fleet_report(text.as_bytes()).unwrap();
    // The encoder counts the differences itself, and keeps space for its end.
    if report.more_packages == 0 && decoded.more_packages == 0 {
        assert_eq!(decoded, report);
    }
});
