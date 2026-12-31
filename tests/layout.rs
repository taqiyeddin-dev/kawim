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
        .filter(|c| {
            c.change.starts_with("layout")
                || c.change.starts_with("aggregate")
                || c.change == "internal_layout_changed"
        })
        .map(|c| (c.severity.as_str(), c.change.as_str(), c.symbol.as_str()))
        .collect()
}

#[test]
fn dwarf_layout_extraction_coverage_and_shapes() {
    let contract = extract(&fixture("layout_gcc_o2.so"), None).unwrap();
    assert_eq!(contract.schema_version, 4);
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
    let derived = aggregate(&contract, "struct demo::Derived");
    assert_eq!(derived.bases.len(), 1);
    assert_eq!(derived.bases[0].name, "struct demo::Base");
    assert_eq!(derived.bases[0].offset, Some(0));
    assert_eq!(
        derived.virtual_functions.as_deref(),
        Some(&["~Derived".to_string(), "f".to_string()][..])
    );
    let mid = aggregate(&contract, "struct demo::Mid");
    assert!(mid.bases[0].virtual_base);
    assert_eq!(mid.bases[0].offset, None);
    assert_eq!(mid.bases[0].vbase_vtable_offset, Some(24));
    let widget = aggregate(&contract, "class demo::Widget");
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
        changes.contains(&("suspicious", "layout_changed_pointer_only", "struct Handle")),
        "{changes:?}"
    );
    // Strict promotes direct-pointer layout changes to breaking.
    let strict = compare_contracts_with_options(
        &old,
        &new,
        &VerifyOptions {
            strict_signatures: true,
            min_signature_coverage: None,
            ..Default::default()
        },
    );
    assert!(layout_changes(&strict).contains(&(
        "breaking",
        "layout_changed_pointer_only",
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
    // PDB reachability tiers: Config by value, Handle direct
    // pointer (no declaration-file signal in PDB).
    assert_eq!(aggregate(&pe, "struct Config").reachability, "by_value");
    let handle = aggregate(&pe, "struct Handle");
    assert_eq!(handle.reachability, "direct_pointer");
    assert!(!handle.public_signal);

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

#[test]
fn reachability_tiers_and_public_signals_classify() {
    let old = extract(&fixture("tiers_gcc_o2.so"), None).unwrap();
    assert_eq!(old.schema_version, 4);
    assert_eq!(aggregate(&old, "struct ByVal").reachability, "by_value");
    assert_eq!(
        aggregate(&old, "struct Caller").reachability,
        "direct_pointer"
    );
    assert!(!aggregate(&old, "struct Caller").public_signal);
    assert_eq!(aggregate(&old, "struct Inner").reachability, "transitive");
    assert_eq!(
        aggregate(&old, "struct Handle").reachability,
        "direct_pointer"
    );
    // Public-header definition upgrades direct_pointer.
    let pub_agg = aggregate(&old, "struct Pub");
    assert_eq!(pub_agg.reachability, "direct_pointer");
    assert!(pub_agg.public_signal);
    assert_eq!(pub_agg.decl_file.as_deref(), Some("tiers_pub.h"));
    // Exported data object type is observable.
    assert!(aggregate(&old, "struct Exported").public_signal);

    let new = extract(&fixture("tiers_insert.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    let changes = layout_changes(&report);
    assert!(
        changes.contains(&("breaking", "layout_changed", "struct ByVal")),
        "{changes:?}"
    );
    assert!(
        changes.contains(&("breaking", "layout_changed", "struct Pub")),
        "{changes:?}"
    );
    assert!(
        changes.contains(&("suspicious", "layout_changed_pointer_only", "struct Caller")),
        "{changes:?}"
    );
    assert!(
        changes.contains(&("compatible", "internal_layout_changed", "struct Inner")),
        "{changes:?}"
    );
    assert_eq!(report.summary.internal_layout_changes, 1);

    // Strict promotes direct_pointer to breaking, transitive to
    // suspicious.
    let strict = compare_contracts_with_options(
        &old,
        &new,
        &VerifyOptions {
            strict_signatures: true,
            ..Default::default()
        },
    );
    let changes = layout_changes(&strict);
    assert!(
        changes.contains(&("breaking", "layout_changed_pointer_only", "struct Caller")),
        "{changes:?}"
    );
    assert!(
        changes.contains(&("suspicious", "internal_layout_changed", "struct Inner")),
        "{changes:?}"
    );
}

#[test]
fn public_and_suppress_type_allowlists() {
    let options = kawim::ExtractOptions {
        public_types: vec!["Caller".to_string()],
        suppressed_types: vec!["Inner".to_string()],
        ..Default::default()
    };
    let old = kawim::extract_with_options(&fixture("tiers_gcc_o2.so"), None, &options).unwrap();
    assert!(aggregate(&old, "struct Caller").public_signal);
    assert!(old.aggregates.iter().all(|a| a.name != "struct Inner"));
    assert_eq!(old.public_types, vec!["Caller".to_string()]);
    assert_eq!(old.suppressed_types, vec!["Inner".to_string()]);
    // Round-trip through YAML keeps the allowlists.
    let parsed = parse_contract(&old.to_yaml().unwrap()).unwrap();
    assert_eq!(parsed.public_types, old.public_types);
    assert_eq!(parsed.suppressed_types, old.suppressed_types);

    let new = extract(&fixture("tiers_insert.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    let changes = layout_changes(&report);
    assert!(
        changes.contains(&("breaking", "layout_changed", "struct Caller")),
        "{changes:?}"
    );
    assert!(
        changes.iter().all(|(_, _, name)| *name != "struct Inner"),
        "{changes:?}"
    );

    // Verify-time override is applied and reported.
    let plain_old = extract(&fixture("tiers_gcc_o2.so"), None).unwrap();
    let report = compare_contracts_with_options(
        &plain_old,
        &new,
        &VerifyOptions {
            public_types: vec!["struct Caller".to_string()],
            ..Default::default()
        },
    );
    assert!(layout_changes(&report).contains(&("breaking", "layout_changed", "struct Caller")));
    assert!(
        report.warnings.iter().any(|w| w.contains("override")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn dwarf_cu_with_many_root_children_extracts_tail_signatures() {
    // Regression: CU root with >4096 children silently lost tail
    // subprograms (SQLite). Tail functions must be signed.
    let contract = extract(&fixture("many_gcc_o0.so"), None).unwrap();
    for name in ["kawim_many_tail_a", "kawim_many_tail_b"] {
        let symbol = contract
            .symbols
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("{name} missing"));
        assert!(symbol.signature.is_some(), "{name} unsigned");
    }
    let info = contract.source.debug_info.as_ref().unwrap();
    assert!(info.warnings.is_empty(), "{:?}", info.warnings);
}

#[test]
fn truncation_warning_is_first_class_and_strict_breaks() {
    let contract = extract(&fixture("many_params.so"), None).unwrap();
    let info = contract.source.debug_info.as_ref().unwrap();
    assert!(
        info.warnings.iter().any(|w| w.contains("truncated")),
        "{:?}",
        info.warnings
    );
    // Truncated signature is not recorded as if complete.
    let symbol = contract
        .symbols
        .iter()
        .find(|s| s.name == "kawim_many_params")
        .unwrap();
    assert!(symbol.signature.is_none());

    let report = compare_contracts(&contract, &contract);
    assert!(
        report
            .changes
            .iter()
            .any(|c| c.severity == "suspicious" && c.change == "extraction_truncated"),
        "{:?}",
        report.changes
    );
    assert!(!report.warnings.is_empty());
    let strict = compare_contracts_with_options(
        &contract,
        &contract,
        &VerifyOptions {
            strict_signatures: true,
            ..Default::default()
        },
    );
    assert!(
        strict
            .changes
            .iter()
            .any(|c| c.severity == "breaking" && c.change == "extraction_truncated"),
        "{:?}",
        strict.changes
    );
    let json = serde_json::to_value(&report).unwrap();
    assert!(json["warnings"].is_array());
}

#[test]
fn schema_v3_contract_verifies_disclosed_and_strict_rejects() {
    // Downgrade a v4 contract to v3 shape: by_value booleans, no
    // reachability. Verify must disclose reduced tiers; strict
    // must demand re-extraction.
    let current = extract(&fixture("tiers_gcc_o2.so"), None).unwrap();
    let mut yaml = current.to_yaml().unwrap();
    yaml = yaml.replace("schema_version: 4", "schema_version: 3");
    let mut lines: Vec<String> = Vec::new();
    for line in yaml.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("reachability: ") {
            let indent = &line[..line.len() - line.trim_start().len()];
            lines.push(format!("{indent}by_value: {}", rest == "by_value"));
        } else if line.contains("public_signal:") || line.contains("decl_file:") {
            continue;
        } else {
            lines.push(line.to_string());
        }
    }
    // Tier-split coverage counts are v4-only; strip them too.
    let yaml: String = lines
        .into_iter()
        .filter(|l| {
            !l.contains("layouts_by_value")
                && !l.contains("layouts_direct")
                && !l.contains("layouts_transitive")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let old = parse_contract(&yaml).unwrap();
    assert_eq!(old.schema_version, 3);
    assert_eq!(
        aggregate(&old, "struct Caller").reachability,
        "direct_pointer"
    );
    let report = compare_contracts(&old, &current);
    assert!(
        report.warnings.iter().any(|w| w.contains("schema v3")),
        "{:?}",
        report.warnings
    );
    let err = kawim::verify_with_all_options(
        &fixture("tiers_gcc_o2.so"),
        &old,
        &kawim::ExtractOptions::default(),
        &VerifyOptions {
            strict_signatures: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("re-extract"), "{err:#}");
}

// Same-name members: real debug info (glibc's __jmp_buf_tag) can
// describe one member twice, or as union alternatives sharing a
// name and offset. A contract the extractor wrote must be readable
// by the verifier, and identical layouts must diff clean while a
// real change to such a member is still detected.
fn contract_with_members(members: &str) -> kawim::Contract {
    let yaml = format!(
        "schema_version: 4\ntool: kawim\ntool_version: '1'\n\
         source: {{file: x.so, format: ELF}}\nsymbols: []\naggregates:\n  \
         - name: struct __jmp_buf_tag\n    kind: struct\n    size: 200\n    \
         reachability: by_value\n    resolved: true\n    members:\n{members}"
    );
    parse_contract(&yaml).unwrap()
}

#[test]
fn exact_duplicate_member_contract_loads_and_diffs_clean() {
    let dup = contract_with_members(
        "      - {name: __mask_was_saved, type: int, declared_type: int, resolved: true, offset: 64}\n      - {name: __saved_mask, type: __sigset_t, declared_type: __sigset_t, resolved: true, offset: 72}\n      - {name: __saved_mask, type: __sigset_t, declared_type: __sigset_t, resolved: true, offset: 72}\n",
    );
    // Exact duplicates normalize to one member on load, so a
    // contract already written with the duplicate verifies against
    // a freshly extracted (deduplicated) one with no layout change.
    let agg = aggregate(&dup, "struct __jmp_buf_tag");
    assert_eq!(
        agg.members
            .iter()
            .filter(|m| m.name == "__saved_mask")
            .count(),
        1,
        "{:?}",
        agg.members
    );
    let single = contract_with_members(
        "      - {name: __mask_was_saved, type: int, declared_type: int, resolved: true, offset: 64}\n      - {name: __saved_mask, type: __sigset_t, declared_type: __sigset_t, resolved: true, offset: 72}\n",
    );
    for (old, new) in [(&dup, &dup), (&dup, &single), (&single, &dup)] {
        let report = compare_contracts(old, new);
        assert_eq!(
            layout_changes(&report),
            Vec::<(&str, &str, &str)>::new(),
            "{:?}",
            report.changes
        );
    }
}

#[test]
fn same_name_union_alternatives_load_diff_clean_and_detect_change() {
    let members = "      - {name: __saved_mask, type: __sigset_t, declared_type: __sigset_t, resolved: true, offset: 72}\n      - {name: __saved_mask, type: 'unsigned long[16]', declared_type: 'unsigned long[16]', resolved: true, offset: 72}\n";
    let old = contract_with_members(members);
    let same = contract_with_members(members);
    let report = compare_contracts(&old, &same);
    assert_eq!(
        layout_changes(&report),
        Vec::<(&str, &str, &str)>::new(),
        "{:?}",
        report.changes
    );
    // Removing one alternative is a real layout change.
    let removed = contract_with_members(
        "      - {name: __saved_mask, type: __sigset_t, declared_type: __sigset_t, resolved: true, offset: 72}\n",
    );
    let report = compare_contracts(&old, &removed);
    assert!(
        layout_changes(&report)
            .iter()
            .any(|(sev, _, _)| *sev == "breaking"),
        "alternative removal not breaking: {:?}",
        report.changes
    );
    // Retyping one alternative is a real layout change.
    let retyped = contract_with_members(
        "      - {name: __saved_mask, type: __sigset_t, declared_type: __sigset_t, resolved: true, offset: 72}\n      - {name: __saved_mask, type: 'unsigned int[32]', declared_type: 'unsigned int[32]', resolved: true, offset: 72}\n",
    );
    let report = compare_contracts(&old, &retyped);
    assert!(
        layout_changes(&report)
            .iter()
            .any(|(sev, _, _)| *sev == "breaking"),
        "alternative retype not breaking: {:?}",
        report.changes
    );
}

#[test]
fn same_name_members_at_different_offsets_load_and_detect_move() {
    let old = contract_with_members(
        "      - {name: x, type: int, declared_type: int, resolved: true, offset: 0}\n      - {name: x, type: int, declared_type: int, resolved: true, offset: 4}\n",
    );
    let same = contract_with_members(
        "      - {name: x, type: int, declared_type: int, resolved: true, offset: 0}\n      - {name: x, type: int, declared_type: int, resolved: true, offset: 4}\n",
    );
    let report = compare_contracts(&old, &same);
    assert_eq!(
        layout_changes(&report),
        Vec::<(&str, &str, &str)>::new(),
        "{:?}",
        report.changes
    );
    let moved = contract_with_members(
        "      - {name: x, type: int, declared_type: int, resolved: true, offset: 0}\n      - {name: x, type: int, declared_type: int, resolved: true, offset: 8}\n",
    );
    let report = compare_contracts(&old, &moved);
    assert!(
        layout_changes(&report)
            .iter()
            .any(|(sev, _, _)| *sev == "breaking"),
        "same-name member move not breaking: {:?}",
        report.changes
    );
}

#[cfg(target_os = "linux")]
#[test]
fn extracted_anonymous_union_members_are_canonical_and_round_trip() {
    // Extractor side: an anonymous union flattens to same-offset
    // members; the written contract must parse back and diff clean
    // against itself. (Same-name members cannot be expressed in C
    // source, so exact-duplicate dedupe is unit-tested in
    // signature.rs and contract-level above.)
    let dir = std::env::temp_dir().join(format!("kawim-layout-union-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("u.c");
    std::fs::write(
        &src,
        "struct S { long head; union { long as_long; double as_double; }; int tail; };\n\
         long use_s(struct S s) { return s.head + s.as_long + s.tail; }\n",
    )
    .unwrap();
    let so = dir.join("libu.so");
    let status = std::process::Command::new("gcc")
        .args(["-g", "-O0", "-fPIC", "-shared", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap();
    assert!(status.success());
    let contract = extract(&so, None).unwrap();
    let agg = aggregate(&contract, "struct S");
    let as_long = agg.members.iter().find(|m| m.name == "as_long").unwrap();
    let as_double = agg.members.iter().find(|m| m.name == "as_double").unwrap();
    assert_eq!(as_long.offset, as_double.offset);
    // No exact-duplicate members in the extracted contract.
    let mut seen = std::collections::BTreeSet::new();
    for m in &agg.members {
        assert!(
            seen.insert((&m.name, &m.ty, m.offset, m.bit_offset, m.bit_size)),
            "duplicate member in extracted contract: {m:?}"
        );
    }
    let parsed = parse_contract(&contract.to_yaml().unwrap()).unwrap();
    assert_eq!(parsed, contract);
    let report = compare_contracts(&contract, &parsed);
    assert_eq!(
        layout_changes(&report),
        Vec::<(&str, &str, &str)>::new(),
        "{:?}",
        report.changes
    );
    let _ = std::fs::remove_dir_all(&dir);
}
