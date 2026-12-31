//! Separate debug file discovery tests
//! (docs/design-debuglink-discovery.md §9).
//!
//! Fixtures are built at runtime with gcc/objcopy, Linux-gated like
//! the other runtime-compilation tests. Behaviour-changing items are
//! fail-first; items pinning existing behaviour are labelled
//! regression.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use kawim::{compare_contracts, extract, extract_with_options, ExtractOptions};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kawim-discovery-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(cmd: &mut Command) {
    let status = cmd.status().unwrap();
    assert!(status.success(), "command failed: {cmd:?}");
}

fn kawim() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kawim"))
}

const SOURCE: &str = "struct point { int x; int y; };\n\
int add_point(struct point p) { return p.x + p.y; }\n\
int scale(int v, int f) { return v * f; }\n";

/// Build a stripped library plus its separate debug file in a staging
/// directory. The stripped binary carries a `.gnu_debuglink` naming
/// `libtest.so.debug` unless `debuglink` is false. Returns
/// (stripped, debug_file, build_id).
#[cfg(target_os = "linux")]
fn build_split(dir: &Path, build_id: bool, debuglink: bool) -> (PathBuf, PathBuf, Option<String>) {
    let src = dir.join("lib.c");
    std::fs::write(&src, SOURCE).unwrap();
    let full = dir.join("full.so");
    let mut gcc = Command::new("gcc");
    gcc.args(["-g", "-O2", "-fPIC", "-shared"]);
    if build_id {
        gcc.arg("-Wl,--build-id=sha1");
    } else {
        gcc.arg("-Wl,--build-id=none");
    }
    run(gcc.arg(&src).arg("-o").arg(&full));
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).unwrap();
    let debug_file = staging.join("libtest.so.debug");
    run(Command::new("objcopy")
        .arg("--only-keep-debug")
        .arg(&full)
        .arg(&debug_file));
    let stripped = dir.join("libtest.so");
    std::fs::copy(&full, &stripped).unwrap();
    let mut objcopy = Command::new("objcopy");
    objcopy.arg("--strip-all");
    if debuglink {
        objcopy.arg(format!("--add-gnu-debuglink={}", debug_file.display()));
    }
    run(objcopy.arg(&stripped));
    let id = if build_id {
        let out = Command::new("readelf")
            .args(["-n"])
            .arg(&stripped)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let id = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("Build ID:"))
            .map(|s| s.trim().to_string())
            .expect("build-id present");
        Some(id)
    } else {
        None
    };
    (stripped, debug_file, id)
}

#[cfg(target_os = "linux")]
fn coverage(contract: &kawim::Contract) -> (usize, usize) {
    let c = kawim::contract_coverage(contract);
    (c.signatures, c.functions)
}

#[cfg(target_os = "linux")]
fn warnings_of(contract: &kawim::Contract) -> Vec<String> {
    contract
        .source
        .debug_info
        .as_ref()
        .map(|d| d.warnings.clone())
        .unwrap_or_default()
}

// §9 item 1: sibling debug file discovered; self-verify exit 0.
#[cfg(target_os = "linux")]
#[test]
fn sibling_debug_file_discovered() {
    let dir = temp_dir("sibling");
    let (stripped, debug_file, _) = build_split(&dir, true, true);
    std::fs::copy(&debug_file, dir.join("libtest.so.debug")).unwrap();
    let contract = extract(&stripped, None).unwrap();
    assert_eq!(coverage(&contract), (2, 2));
    let debug = contract.source.debug_info.as_ref().unwrap();
    assert_eq!(debug.kind, "dwarf");
    assert_eq!(debug.origin, "debuglink");
    let report = compare_contracts(&contract, &contract);
    assert_eq!(report.exit_code(), 0, "{:?}", report.unverified);
    // CLI self-verify exits 0 too.
    let contract_path = dir.join("c.yaml");
    std::fs::write(&contract_path, contract.to_yaml().unwrap()).unwrap();
    let out = kawim()
        .arg("verify")
        .arg(&stripped)
        .arg("--against")
        .arg(&contract_path)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 2: .debug subdirectory discovered.
#[cfg(target_os = "linux")]
#[test]
fn dot_debug_subdir_discovered() {
    let dir = temp_dir("dotdebug");
    let (stripped, debug_file, _) = build_split(&dir, true, true);
    let sub = dir.join(".debug");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::copy(&debug_file, sub.join("libtest.so.debug")).unwrap();
    let contract = extract(&stripped, None).unwrap();
    assert_eq!(coverage(&contract), (2, 2));
    assert_eq!(
        contract.source.debug_info.as_ref().unwrap().origin,
        "debuglink"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 3: --debug-dir .build-id layout, symlinked entry.
#[cfg(target_os = "linux")]
#[test]
fn debug_dir_build_id_layout_discovered() {
    let dir = temp_dir("buildid");
    let (stripped, debug_file, id) = build_split(&dir, true, true);
    let id = id.unwrap();
    let root = dir.join("root");
    let slot = root.join(".build-id").join(&id[..2]);
    std::fs::create_dir_all(&slot).unwrap();
    let real = root.join("real.debug");
    std::fs::copy(&debug_file, &real).unwrap();
    std::os::unix::fs::symlink(&real, slot.join(format!("{}.debug", &id[2..]))).unwrap();
    let options = ExtractOptions {
        debug_dirs: vec![root],
        ..Default::default()
    };
    let contract = extract_with_options(&stripped, None, &options).unwrap();
    assert_eq!(coverage(&contract), (2, 2));
    assert_eq!(
        contract.source.debug_info.as_ref().unwrap().origin,
        "build-id"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 4: --debug-dir mirrored-path layout.
#[cfg(target_os = "linux")]
#[test]
fn debug_dir_mirrored_layout_discovered() {
    let dir = temp_dir("mirrored");
    let (stripped, debug_file, _) = build_split(&dir, false, true);
    let root = dir.join("root");
    // Mirror the canonical directory of the binary under the root.
    let canonical = std::fs::canonicalize(&stripped).unwrap();
    let mirror = root.join(
        canonical
            .parent()
            .unwrap()
            .strip_prefix("/")
            .unwrap()
            .join("libtest.so.debug"),
    );
    std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
    std::fs::copy(&debug_file, &mirror).unwrap();
    let options = ExtractOptions {
        debug_dirs: vec![root],
        ..Default::default()
    };
    let contract = extract_with_options(&stripped, None, &options).unwrap();
    assert_eq!(coverage(&contract), (2, 2));
    assert_eq!(
        contract.source.debug_info.as_ref().unwrap().origin,
        "debuglink"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 5: build-id-only discovery; silent when absent.
#[cfg(target_os = "linux")]
#[test]
fn build_id_only_discovered_and_silent_when_absent() {
    let dir = temp_dir("buildidonly");
    let (stripped, debug_file, id) = build_split(&dir, true, false);
    let id = id.unwrap();
    // Absent: silent, no warning, kind/origin none.
    let contract = extract(&stripped, None).unwrap();
    assert_eq!(coverage(&contract), (0, 2));
    let debug = contract.source.debug_info.as_ref().unwrap();
    assert_eq!(
        (debug.kind.as_str(), debug.origin.as_str()),
        ("none", "none")
    );
    assert!(debug.warnings.is_empty(), "{:?}", debug.warnings);
    let report = compare_contracts(&contract, &contract);
    assert_eq!(report.exit_code(), 0);
    assert!(report.unverified.is_empty());
    // Present in a --debug-dir .build-id layout: discovered.
    let root = dir.join("root");
    let slot = root.join(".build-id").join(&id[..2]);
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::copy(&debug_file, slot.join(format!("{}.debug", &id[2..]))).unwrap();
    let options = ExtractOptions {
        debug_dirs: vec![root],
        ..Default::default()
    };
    let contract = extract_with_options(&stripped, None, &options).unwrap();
    assert_eq!(coverage(&contract), (2, 2));
    assert_eq!(
        contract.source.debug_info.as_ref().unwrap().origin,
        "build-id"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 6: identity skip-and-continue; rejection transient only.
#[cfg(target_os = "linux")]
#[test]
fn wrong_crc_sibling_skipped_for_correct_mirrored() {
    let dir = temp_dir("wrongcrc");
    // No build-id, so the .build-id candidate cannot pre-empt.
    let (stripped, debug_file, _) = build_split(&dir, false, true);
    // Wrong-CRC sibling: a valid debug file from a different build.
    let other = temp_dir("wrongcrc-other");
    let (_, other_debug, _) = build_split(&other, false, true);
    std::fs::copy(&other_debug, dir.join("libtest.so.debug")).unwrap();
    // Correct file in a mirrored --debug-dir layout.
    let root = dir.join("root");
    let canonical = std::fs::canonicalize(&stripped).unwrap();
    let mirror = root.join(
        canonical
            .parent()
            .unwrap()
            .strip_prefix("/")
            .unwrap()
            .join("libtest.so.debug"),
    );
    std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
    std::fs::copy(&debug_file, &mirror).unwrap();
    let options = ExtractOptions {
        debug_dirs: vec![root],
        ..Default::default()
    };
    let contract = extract_with_options(&stripped, None, &options).unwrap();
    assert_eq!(coverage(&contract), (2, 2));
    // Rejection is transient: named in notes, absent from contract.
    assert!(
        contract
            .transient_notes
            .iter()
            .any(|n| n.contains("libtest.so.debug") && n.contains("CRC")),
        "transient notes: {:?}",
        contract.transient_notes
    );
    assert!(
        !contract.to_yaml().unwrap().contains("rejected"),
        "rejection must not be recorded in the contract"
    );
    assert!(warnings_of(&contract).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&other);
}

// §9 item 6 (cont.): mismatched build-id candidate skipped; verified
// candidate with malformed DWARF skipped for the next root.
#[cfg(target_os = "linux")]
#[test]
fn mismatched_and_malformed_candidates_skipped() {
    let dir = temp_dir("mismatch");
    let (stripped, debug_file, id) = build_split(&dir, true, false);
    let id = id.unwrap();
    // First root: same build-id layout slot, but a debug file whose
    // DWARF is corrupted after identity (build-id note intact).
    let bad_root = dir.join("bad");
    let bad_slot = bad_root.join(".build-id").join(&id[..2]);
    std::fs::create_dir_all(&bad_slot).unwrap();
    let mut bytes = std::fs::read(&debug_file).unwrap();
    // Corrupt the .debug_info payload: flip bytes well past headers.
    let mid = bytes.len() / 2;
    for b in &mut bytes[mid..mid + 64] {
        *b = 0xff;
    }
    std::fs::write(bad_slot.join(format!("{}.debug", &id[2..])), &bytes).unwrap();
    // Second root: the correct file.
    let good_root = dir.join("good");
    let good_slot = good_root.join(".build-id").join(&id[..2]);
    std::fs::create_dir_all(&good_slot).unwrap();
    std::fs::copy(&debug_file, good_slot.join(format!("{}.debug", &id[2..]))).unwrap();
    let options = ExtractOptions {
        debug_dirs: vec![bad_root, good_root],
        ..Default::default()
    };
    let contract = extract_with_options(&stripped, None, &options).unwrap();
    assert_eq!(coverage(&contract), (2, 2));
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 7: not found anywhere; strict; old-contract compatibility.
#[cfg(target_os = "linux")]
#[test]
fn not_found_unverified_and_old_contract_compatible() {
    let dir = temp_dir("notfound");
    let (stripped, _debug, _) = build_split(&dir, true, true);
    let contract = extract(&stripped, None).unwrap();
    assert_eq!(coverage(&contract), (0, 2));
    let debug = contract.source.debug_info.as_ref().unwrap();
    assert_eq!(
        (debug.kind.as_str(), debug.origin.as_str()),
        ("none", "none")
    );
    let warnings = warnings_of(&contract);
    assert!(
        warnings.iter().any(|w| w.contains(
            ".gnu_debuglink present but the separate debug file 'libtest.so.debug' was not found in standard debug locations"
        )),
        "{warnings:?}"
    );
    assert!(
        !warnings.iter().any(|w| w.contains("not implemented")),
        "{warnings:?}"
    );
    let report = compare_contracts(&contract, &contract);
    assert_eq!(report.exit_code(), 2);
    assert!(
        report.unverified.iter().any(|u| u.contains("0/2")),
        "{:?}",
        report.unverified
    );

    // Strict mode with a signed contract and unresolved new binary:
    // breaking, strict-reclassified, one merged entry.
    let signed_dir = temp_dir("notfound-signed");
    let (signed_stripped, signed_debug, _) = build_split(&signed_dir, true, true);
    std::fs::copy(&signed_debug, signed_dir.join("libtest.so.debug")).unwrap();
    let signed = extract(&signed_stripped, None).unwrap();
    assert_eq!(coverage(&signed), (2, 2));
    let unresolved = extract(&stripped, None).unwrap();
    let strict = kawim::VerifyOptions {
        strict_signatures: true,
        ..Default::default()
    };
    let report = kawim::compare_contracts_with_options(&signed, &unresolved, &strict);
    let entries: Vec<_> = report
        .changes
        .iter()
        .filter(|c| c.change == "debug_info_unresolved")
        .collect();
    assert_eq!(entries.len(), 1, "{:?}", report.changes);
    assert_eq!(entries[0].severity, "breaking");
    assert!(entries[0].strict_reclassified);
    assert_eq!(report.exit_code(), 2);

    // Old contract carrying the pre-discovery warning text still
    // verifies UNVERIFIED.
    let mut old = contract.clone();
    old.source.debug_info.as_mut().unwrap().warnings = vec![
        ".gnu_debuglink present but the separate debug file was not followed (not implemented); pass it explicitly with --debug-info"
            .to_string(),
    ];
    let report = compare_contracts(&old, &old);
    assert_eq!(report.exit_code(), 2);
    assert!(!report.unverified.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&signed_dir);
}

// §9 item 8: hostile debuglink names via byte-patched section.
#[cfg(target_os = "linux")]
#[test]
fn hostile_debuglink_names_rejected() {
    let dir = temp_dir("hostile");
    let (stripped, _debug, _) = build_split(&dir, false, true);
    let cases: Vec<Vec<u8>> = vec![
        b"../evil.debug".to_vec(),
        b"/tmp/evil.debug".to_vec(),
        b"sub/dir.debug".to_vec(),
        vec![b'a'; 300],
        vec![0xff, 0xfe, b'.', b'd', b'e', b'b', b'u', b'g'],
        b"..".to_vec(),
    ];
    for (i, name) in cases.iter().enumerate() {
        let target = dir.join(format!("hostile{i}.so"));
        std::fs::copy(&stripped, &target).unwrap();
        // Craft the section: name, NUL, 4-byte alignment, CRC32.
        let mut section = name.clone();
        section.push(0);
        while section.len() % 4 != 0 {
            section.push(0);
        }
        section.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        let section_file = dir.join(format!("section{i}.bin"));
        std::fs::write(&section_file, &section).unwrap();
        run(Command::new("objcopy")
            .arg(format!(
                "--update-section=.gnu_debuglink={}",
                section_file.display()
            ))
            .arg(&target));
        let contract = extract(&target, None).unwrap();
        assert_eq!(coverage(&contract), (0, 2), "case {i}");
        let warnings = warnings_of(&contract);
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with(".gnu_debuglink present but")),
            "case {i}: {warnings:?}"
        );
        // Rejected name is never echoed into the contract.
        let yaml = contract.to_yaml().unwrap();
        assert!(!yaml.contains("evil"), "case {i} echoed hostile name");
        let report = compare_contracts(&contract, &contract);
        assert_eq!(report.exit_code(), 2, "case {i}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 9: origin labels. Embedded/explicit are regression pins.
#[cfg(target_os = "linux")]
#[test]
fn origin_labels() {
    let dir = temp_dir("origins");
    let (stripped, debug_file, _) = build_split(&dir, true, true);
    // No debug info anywhere: kind/origin none (was dwarf/embedded).
    let contract = extract(&stripped, None).unwrap();
    let debug = contract.source.debug_info.as_ref().unwrap();
    assert_eq!(
        (debug.kind.as_str(), debug.origin.as_str()),
        ("none", "none")
    );
    // Regression: explicit --debug-info origin unchanged.
    let options = ExtractOptions {
        debug_info: Some(debug_file.clone()),
        ..Default::default()
    };
    let contract = extract_with_options(&stripped, None, &options).unwrap();
    let debug = contract.source.debug_info.as_ref().unwrap();
    assert_eq!(
        (debug.kind.as_str(), debug.origin.as_str()),
        ("dwarf", "external-file")
    );
    // Regression: embedded origin unchanged.
    let full = dir.join("full.so");
    let contract = extract(&full, None).unwrap();
    let debug = contract.source.debug_info.as_ref().unwrap();
    assert_eq!(
        (debug.kind.as_str(), debug.origin.as_str()),
        ("dwarf", "embedded")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 10: duplicate suspicious merge, both sides named.
#[cfg(target_os = "linux")]
#[test]
fn duplicate_unresolved_finding_merged() {
    let dir = temp_dir("merge");
    let (stripped, _debug, _) = build_split(&dir, true, true);
    let contract = extract(&stripped, None).unwrap();
    let report = compare_contracts(&contract, &contract);
    let entries: Vec<_> = report
        .changes
        .iter()
        .filter(|c| c.change == "debug_info_unresolved")
        .collect();
    assert_eq!(entries.len(), 1, "{:?}", report.changes);
    assert!(
        entries[0].detail.contains("contract"),
        "{}",
        entries[0].detail
    );
    assert!(
        entries[0].detail.contains("new binary"),
        "{}",
        entries[0].detail
    );
    assert_eq!(report.summary.suspicious, 1);
    assert_eq!(report.exit_code(), 2);
    assert_eq!(report.unverified.len(), 2, "{:?}", report.unverified);
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 11: flag combinations and inspect gate (CLI level).
#[cfg(target_os = "linux")]
#[test]
fn flag_combinations_are_clean_errors() {
    let dir = temp_dir("flags");
    let (stripped, debug_file, _) = build_split(&dir, true, true);
    std::fs::copy(&debug_file, dir.join("libtest.so.debug")).unwrap();
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();

    // --debug-info with --debug-dir: clean error.
    let out = kawim()
        .arg("extract")
        .arg(&stripped)
        .arg("--debug-info")
        .arg(&debug_file)
        .arg("--debug-dir")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--debug-dir"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // --pdb with --debug-dir: clean error.
    let out = kawim()
        .arg("extract")
        .arg(&stripped)
        .arg("--pdb")
        .arg(dir.join("x.pdb"))
        .arg("--debug-dir")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    // Nonexistent --debug-dir: clean error up front.
    let out = kawim()
        .arg("extract")
        .arg(&stripped)
        .arg("--debug-dir")
        .arg(dir.join("does-not-exist"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("debug-dir"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // A 17th root: clean error.
    let mut cmd = kawim();
    cmd.arg("extract").arg(&stripped);
    for _ in 0..17 {
        cmd.arg("--debug-dir").arg(&root);
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    // inspect --debug-dir implies --signatures.
    let out = kawim()
        .arg("inspect")
        .arg(&stripped)
        .arg("--debug-dir")
        .arg(&root)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Signatures: 2/2"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    // --no-debug-discovery reproduces pre-discovery behaviour:
    // sibling present but not followed, self-verify exit 2.
    let contract_path = dir.join("c.yaml");
    let out = kawim()
        .arg("extract")
        .arg(&stripped)
        .arg("--no-debug-discovery")
        .arg("--output")
        .arg(&contract_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("signatures for 0/2"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = kawim()
        .arg("verify")
        .arg(&stripped)
        .arg("--against")
        .arg(&contract_path)
        .arg("--no-debug-discovery")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("UNVERIFIED"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 11 (cont.): --debug-dir on PE is a clean error.
#[test]
fn debug_dir_on_pe_is_clean_error() {
    let dir = temp_dir("pe");
    let root = dir.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let pe = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("pe_c_o2.dll");
    let out = kawim()
        .arg("extract")
        .arg(&pe)
        .arg("--debug-dir")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--debug-dir"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// §9 item 11b: migration cases.
#[cfg(target_os = "linux")]
#[test]
fn migration_old_contract_and_plain_contract() {
    let dir = temp_dir("migration");
    let (stripped, debug_file, _) = build_split(&dir, true, true);
    // Old contract: extracted with discovery off (0 signatures,
    // unresolved warning), as pre-discovery kawim recorded it.
    let old_options = ExtractOptions {
        debug_discovery: false,
        ..Default::default()
    };
    let old = extract_with_options(&stripped, None, &old_options).unwrap();
    assert_eq!(coverage(&old), (0, 2));
    // Now the debug file is discoverable beside the binary.
    std::fs::copy(&debug_file, dir.join("libtest.so.debug")).unwrap();
    let new = extract(&stripped, None).unwrap();
    assert_eq!(coverage(&new), (2, 2));
    let report = compare_contracts(&old, &new);
    assert_eq!(report.exit_code(), 2);
    assert!(
        report
            .unverified
            .iter()
            .any(|u| u.contains("re-extract the contract with debug symbols installed")),
        "{:?}",
        report.unverified
    );
    // No signature_available flood.
    assert!(
        !report
            .changes
            .iter()
            .any(|c| c.change == "signature_available"),
        "{:?}",
        report.changes
    );

    // Plain 0-signature contract (no unresolved warning) against
    // discovered signatures: qualified OK, exit 0, never clean OK.
    let plain_dir = temp_dir("migration-plain");
    let (plain_stripped, plain_debug, _) = build_split(&plain_dir, true, false);
    let plain = extract(&plain_stripped, None).unwrap();
    assert_eq!(coverage(&plain), (0, 2));
    assert!(warnings_of(&plain).is_empty());
    // Give the plain binary a discoverable debug file via build-id.
    let root = plain_dir.join("root");
    let out = Command::new("readelf")
        .args(["-n"])
        .arg(&plain_stripped)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let id = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Build ID:"))
        .unwrap()
        .trim()
        .to_string();
    let slot = root.join(".build-id").join(&id[..2]);
    std::fs::create_dir_all(&slot).unwrap();
    std::fs::copy(&plain_debug, slot.join(format!("{}.debug", &id[2..]))).unwrap();
    let options = ExtractOptions {
        debug_dirs: vec![root],
        ..Default::default()
    };
    let discovered = extract_with_options(&plain_stripped, None, &options).unwrap();
    assert_eq!(coverage(&discovered), (2, 2));
    let report = compare_contracts(&plain, &discovered);
    assert_eq!(report.exit_code(), 0, "{:?}", report.unverified);
    assert!(
        !report
            .changes
            .iter()
            .any(|c| c.change == "signature_available"),
        "{:?}",
        report.changes
    );
    let text = kawim::render_verify_text(&report);
    assert!(
        text.contains("signatures not compared: contract recorded none, new binary has 2/2"),
        "{text}"
    );
    assert!(!text.contains("Result: OK (no breaking changes)"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&plain_dir);
}
