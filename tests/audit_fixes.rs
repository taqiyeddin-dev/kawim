use std::path::PathBuf;

use kawim::{compare_contracts, extract, extract_with_options, ExtractOptions};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn soname_recorded_and_change_is_breaking() {
    let old = extract(&fixture("soname1.so"), None).unwrap();
    assert!(
        old.to_yaml()
            .unwrap()
            .contains("library_name: libprobe.so.1"),
        "SONAME must be recorded in the contract"
    );
    let new = extract(&fixture("soname2.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(
        report
            .changes
            .iter()
            .any(|c| { c.severity == "breaking" && c.change == "library_name_changed" }),
        "{:?}",
        report.changes
    );
    assert!(report.has_breaking());
}

#[test]
fn format_and_arch_mismatch_are_explicit_errors() {
    let old = extract(&fixture("soname1.so"), None).unwrap();
    let err = kawim::verify(&fixture("pe_c_o2.dll"), &old).unwrap_err();
    assert!(format!("{err:#}").contains("format mismatch"), "{err:#}");

    let mut wrong_arch = old.clone();
    for symbol in &mut wrong_arch.symbols {
        symbol.arch = Some("arm64".to_string());
    }
    let err = kawim::verify(&fixture("soname1.so"), &wrong_arch).unwrap_err();
    assert!(
        format!("{err:#}").contains("architecture mismatch"),
        "{err:#}"
    );
}

#[test]
fn typedef_retarget_breaking_in_dwarf_and_pdb() {
    let old = extract(&fixture("handle_int.so"), None).unwrap();
    let new = extract(&fixture("handle_long.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.severity == "breaking" && c.symbol == "use_handle"),
        "DWARF typedef int->long must break: {:?}",
        report.changes
    );

    // PDB counterpart: same verdict class.
    let old = extract(&fixture("pe_c_o2.dll"), None).unwrap();
    let new = extract(&fixture("pe_typedef_retarget.dll"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(report.has_breaking(), "{:?}", report.changes);

    // Typedef rename with identical resolved type stays compatible.
    let old = extract(&fixture("c_gcc_o2.so"), None).unwrap();
    let new = extract(&fixture("c_typedef_rename.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert_eq!(report.summary.breaking, 0, "{:?}", report.changes);
}

#[test]
fn public_type_forces_void_pointer_struct_collection() {
    let options = ExtractOptions {
        public_types: vec!["Api".to_string()],
        ..Default::default()
    };
    let old = extract_with_options(&fixture("void_public.so"), None, &options).unwrap();
    let api = old
        .aggregates
        .iter()
        .find(|a| a.name == "struct Api")
        .expect("--public-type must force-collect struct Api reached only via void*");
    assert!(api.public_signal && api.resolved, "{api:?}");

    let new = extract_with_options(&fixture("void_public_insert.so"), None, &options).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(
        report
            .changes
            .iter()
            .any(|c| { c.severity == "breaking" && c.symbol == "struct Api" }),
        "{:?}",
        report.changes
    );
}

#[test]
fn unmatched_allowlist_entries_warn() {
    let options = ExtractOptions {
        public_types: vec!["NoSuchType".to_string()],
        suppressed_types: vec!["AlsoMissing".to_string()],
        ..Default::default()
    };
    let contract = extract_with_options(&fixture("void_public.so"), None, &options).unwrap();
    let warnings = &contract
        .source
        .debug_info
        .as_ref()
        .expect("debug info summary")
        .warnings;
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("unmatched") && w.contains("NoSuchType")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("unmatched") && w.contains("AlsoMissing")),
        "{warnings:?}"
    );
}
