//! Struct-layout and noexcept tests (schema v3): DWARF and PDB
//! extraction, classification table, cross-compiler equivalence,
//! old-schema behavior, determinism, hostile inputs.

use std::path::PathBuf;

use kawim::{
    compare_contracts, compare_contracts_with_options, extract, parse_contract, VerifyOptions,
};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn aggregate<'a>(contract: &'a kawim::Contract, name: &str) -> &'a kawim::Aggregate {
    contract
        .aggregates
        .iter()
        .find(|a| a.name == name)
        .unwrap_or_else(|| panic!("aggregate {name} missing: {:?}", contract.aggregates))
}

fn layout_changes(report: &kawim::VerifyReport) -> Vec<(&str, &str, &str)> {
    report
        .changes
        .iter()
        .filter(|c| c.change.starts_with("layout") || c.change.starts_with("aggregate"))
        .map(|c| (c.severity.as_str(), c.change.as_str(), c.symbol.as_str()))
        .collect()
}

#[test]
fn dwarf_layout_extraction_coverage_and_shapes() {
    let contract = extract(&fixture("layout_gcc_o2.so"), None).unwrap();
    assert_eq!(contract.schema_version, 3);
    let info = contract.source.debug_info.as_ref().unwrap();
    assert_eq!(info.aggregates, 10);
    assert_eq!(info.layouts_resolved, 9);
    assert_eq!(info.layouts_unresolved_pointer_only, 1);
    assert_eq!(info.layouts_unresolved_by_value, 0);
    assert_eq!(info.noexcept_known, 0);

    let point = aggregate(&contract, "struct Point");
    assert_eq!(point.size, Some(24));
    assert!(point.by_value && point.resolved);
    let flags = point.members.iter().find(|m| m.name == "flags").unwrap();
    assert_eq!(flags.offset, Some(16));
    assert_eq!(flags.bit_offset, Some(0));
    assert_eq!(flags.bit_size, Some(3));
    let tag = point.members.iter().find(|m| m.name == "tag").unwrap();
    assert_eq!(tag.offset, Some(17));

    let outer = aggregate(&contract, "struct Outer");
    assert!(!outer.by_value);
    // Anonymous nested struct flattened with absolute offsets.
    let anon1 = outer.members.iter().find(|m| m.name == "anon1").unwrap();
    assert_eq!(anon1.offset, Some(16));

    let opaque = aggregate(&contract, "struct Opaque");
    assert!(!opaque.resolved && !opaque.by_value && opaque.size.is_none());

    let aligned = aggregate(&contract, "struct Aligned");
    assert_eq!(aligned.alignment, Some(16));
    let packed = aggregate(&contract, "struct Packed");
    assert_eq!(packed.size, Some(5));
}

#[test]
fn gcc_vs_clang_layouts_have_zero_layout_changes() {
    for (old, new) in [
        ("layout_gcc_o2.so", "layout_clang_o2.so"),
        ("layout_gcc_o2.so", "layout_gcc_o0.so"),
        ("layout_gcc_o2.so", "layout_clang_o0.so"),
        ("layout_cpp_gcc_o2.so", "layout_cpp_clang_o2.so"),
    ] {
        let old_c = extract(&fixture(old), None).unwrap();
        let new_c = extract(&fixture(new), None).unwrap();
        let report = compare_contracts(&old_c, &new_c);
        assert_eq!(
            layout_changes(&report),
            Vec::<(&str, &str, &str)>::new(),
            "{old} vs {new}: {:?}",
            report.changes
        );
    }
}

#[test]
fn cpp_inheritance_virtual_access_extracted() {
    let contract = extract(&fixture("layout_cpp_gcc_o2.so"), None).unwrap();
    let derived = aggregate(&contract, "struct Derived");
    assert_eq!(derived.bases.len(), 1);
    assert_eq!(derived.bases[0].name, "struct Base");
    assert_eq!(derived.bases[0].offset, Some(0));
    assert_eq!(
        derived.virtual_functions.as_deref(),
        Some(&["~Derived".to_string(), "f".to_string()][..])
    );
    let mid = aggregate(&contract, "struct Mid");
    assert!(mid.bases[0].virtual_base);
    assert_eq!(mid.bases[0].offset, None);
    assert_eq!(mid.bases[0].vbase_vtable_offset, Some(24));
    let widget = aggregate(&contract, "class Widget");
    let w = widget.members.iter().find(|m| m.name == "w").unwrap();
    let secret = widget.members.iter().find(|m| m.name == "secret").unwrap();
    assert_eq!(w.access.as_deref(), Some("public"));
    assert_eq!(secret.access.as_deref(), Some("private"));
}

#[test]
fn inserted_field_is_breaking() {
    // The exact case from the field report: signature unchanged,
    // layout shifted.
    let old = extract(&fixture("layout_gcc_o2.so"), None).unwrap();
    let new = extract(&fixture("layout_insert.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(layout_changes(&report).contains(&("breaking", "layout_changed", "struct Config")));
}

#[test]
fn appended_in_padding_is_compatible() {
    let old = extract(&fixture("layout_gcc_o2.so"), None).unwrap();
    let new = extract(&fixture("layout_append_padding.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(layout_changes(&report).contains(&("compatible", "layout_note", "struct Config")));
}

#[test]
fn appended_growing_by_value_breaking_pointer_only_suspicious() {
    let old = extract(&fixture("layout_gcc_o2.so"), None).unwrap();
    let new = extract(&fixture("layout_append_growing.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    let changes = layout_changes(&report);
    assert!(
        changes.contains(&("breaking", "layout_changed", "struct Config")),
        "{changes:?}"
    );
    assert!(
        changes.contains(&("suspicious", "layout_suspicious", "struct Handle")),
        "{changes:?}"
    );
    // Strict does not reclassify the pointer-only append.
    let strict = compare_contracts_with_options(
        &old,
        &new,
        &VerifyOptions {
            strict_signatures: true,
            min_signature_coverage: None,
        },
    );
    assert!(layout_changes(&strict).contains(&(
        "suspicious",
        "layout_suspicious",
        "struct Handle"
    )));
}

#[test]
fn member_rename_is_compatible() {
    let old = extract(&fixture("layout_gcc_o2.so"), None).unwrap();
    let new = extract(&fixture("layout_rename.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(layout_changes(&report).contains(&("compatible", "layout_note", "struct Config")));
}

#[test]
fn pdb_layout_extraction_and_dwarf_equivalence_modulo_enumerated() {
    let pe = extract(&fixture("layout_pe.dll"), None).unwrap();
    let info = pe.source.debug_info.as_ref().unwrap();
    assert_eq!(info.layouts_unresolved_by_value, 0);
    let point = aggregate(&pe, "struct Point");
    assert_eq!(point.size, Some(24));
    let flags = point.members.iter().find(|m| m.name == "flags").unwrap();
    assert_eq!(
        (flags.offset, flags.bit_offset, flags.bit_size),
        (Some(16), Some(0), Some(3))
    );
    // Enumerated difference: MSVC bitfield allocation puts the
    // following char at 20, Itanium at 17 (same total size).
    let tag = point.members.iter().find(|m| m.name == "tag").unwrap();
    assert_eq!(tag.offset, Some(20));
    // Enumerated difference: typedef-anonymous is named by typedef.
    assert!(pe.aggregates.iter().any(|a| a.name == "struct AnonTd"));
    let outer = aggregate(&pe, "struct Outer");
    assert_eq!(
        outer
            .members
            .iter()
            .find(|m| m.name == "anon1")
            .unwrap()
            .offset,
        Some(16)
    );
    let opaque = aggregate(&pe, "struct Opaque");
    assert!(!opaque.resolved);

    // C++ PDB: forward-reference-only Derived stays unresolved
    // (honest), Widget layout complete with qualified name.
    let cpp = extract(&fixture("layout_pe_cpp.dll"), None).unwrap();
    let widget = aggregate(&cpp, "class demo::Widget");
    assert!(widget.resolved);
    assert_eq!(widget.size, Some(16));
    let derived = aggregate(&cpp, "struct demo::Derived");
    assert!(!derived.resolved);
}

#[test]
fn old_schema_contract_skips_layout_diffing_and_strict_errors() {
    let new = extract(&fixture("layout_insert.so"), None).unwrap();
    // Hand-written schema v2 contract with the old Config signature
    // but no aggregates: layout diffing must be skipped, reported.
    let yaml = "schema_version: 2\ntool: kawim\ntool_version: 0.4.0\nsource: {file: old.so, format: ELF}\nsymbols:\n- name: use_config\n  kind: function\n  binding: global\n  default_version: true\n  arch: x86_64\n  size: 20\n  constants: []\n  signature: {source: dwarf, matched_by: address, class: null, return_type: int, return_declared_type: int, return_type_resolved: true, parameters: [{name: c, type: 'struct Config', declared_type: 'struct Config', resolved: true}], variadic: false, calling_convention: null}\n";
    let old = parse_contract(yaml).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(report.layout_diff_skipped);
    assert!(layout_changes(&report).is_empty());
    let text = kawim::render_verify_text(&report);
    assert!(text.contains("diffing skipped"), "{text}");
}

#[test]
fn determinism_and_round_trip() {
    let a = extract(&fixture("layout_gcc_o2.so"), None).unwrap();
    let b = extract(&fixture("layout_gcc_o2.so"), None).unwrap();
    assert_eq!(a.to_yaml().unwrap(), b.to_yaml().unwrap());
    let parsed = parse_contract(&a.to_yaml().unwrap()).unwrap();
    assert_eq!(parsed.aggregates, a.aggregates);
    let report = compare_contracts(&a, &parsed);
    assert!(layout_changes(&report).is_empty());
}

#[test]
fn hostile_layout_inputs_do_not_panic() {
    let bytes = std::fs::read(fixture("layout_gcc_o2.so")).unwrap();
    for cut in [0usize, 16, 64, 256, 1024, bytes.len() / 2, bytes.len() - 1] {
        let _ = kawim::extract_bytes(&bytes[..cut], "truncated.so");
    }
    let pdb = std::fs::read(fixture("layout_pe.pdb")).unwrap();
    let dir = std::env::temp_dir().join("kawim-layout-hostile");
    std::fs::create_dir_all(&dir).unwrap();
    for cut in [0usize, 64, 512, pdb.len() / 2] {
        std::fs::write(dir.join("layout_pe.pdb"), &pdb[..cut]).unwrap();
        std::fs::copy(fixture("layout_pe.dll"), dir.join("layout_pe.dll")).unwrap();
        let _ = extract(&dir.join("layout_pe.dll"), None);
    }
}

#[test]
fn msvc_layout_fixtures_when_required() {
    if std::env::var("KAWIM_REQUIRE_MSVC_FIXTURES").as_deref() != Ok("1") {
        return;
    }
    for name in ["msvc/layout_pe.dll", "msvc/layout_pe_cpp.dll"] {
        let contract =
            extract(&fixture(name), None).unwrap_or_else(|e| panic!("MSVC fixture {name}: {e}"));
        assert!(
            contract.aggregates.iter().any(|a| a.resolved),
            "{name}: no resolved aggregates"
        );
    }
    let pe = extract(&fixture("msvc/layout_pe.dll"), None).unwrap();
    let point = aggregate(&pe, "struct Point");
    assert_eq!(point.size, Some(24));
}
