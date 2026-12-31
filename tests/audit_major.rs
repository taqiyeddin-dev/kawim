//! Regression tests for audit major/minor items (2026-12-28 audit,
//! items 8-27). Each test was written to fail before its fix.

use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

use kawim::{
    compare_contracts, compare_contracts_with_options, extract, parse_contract, VerifyOptions,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[cfg(any(target_os = "linux", unix))]
fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kawim-audit-major-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(target_os = "linux")]
fn compile(dir: &Path, source_name: &str, source: &str, out_name: &str, args: &[&str]) -> PathBuf {
    let src = dir.join(source_name);
    std::fs::write(&src, source).unwrap();
    let out = dir.join(out_name);
    let status = Command::new(args[0])
        .args(&args[1..])
        .arg(&src)
        .arg("-o")
        .arg(&out)
        .status()
        .unwrap();
    assert!(status.success(), "compile failed: {args:?}");
    out
}

fn warnings_of(contract: &kawim::Contract) -> Vec<String> {
    contract
        .source
        .debug_info
        .as_ref()
        .map(|d| d.warnings.clone())
        .unwrap_or_default()
}

// Item 9: constants caps must warn, never silently evict.
#[cfg(target_os = "linux")]
#[test]
fn constants_cap_warns() {
    let dir = temp_dir("constants-cap");
    let mut source = String::from("long many_consts(long x) { long s = x;\n");
    for i in 0..100 {
        source.push_str(&format!("s ^= {};\n", 0x1000 + i * 37));
    }
    source.push_str("return s; }\n");
    let so = compile(
        &dir,
        "many.c",
        &source,
        "many.so",
        &["gcc", "-g", "-O0", "-fPIC", "-shared"],
    );
    let contract = extract(&so, None).unwrap();
    let warnings = warnings_of(&contract);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("constants") && w.contains("truncated")),
        "expected constants truncation warning, got {warnings:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// Item 17: non-x86 constants absence is an explicit marker.
#[test]
fn arm64_constants_marker() {
    let contract = extract(&fixture("c_clang_arm64.so"), None).unwrap();
    let warnings = warnings_of(&contract);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("constants") && w.contains("arm64")),
        "expected arm64 constants marker, got {warnings:?}"
    );
}

fn contract_yaml(aggregates: &str, symbols: &str) -> kawim::Contract {
    parse_contract(&format!(
        "schema_version: 4\ntool: kawim\ntool_version: 0.6.0\nsource:\n  file: libx.so\n  format: ELF\nsymbols:\n{symbols}aggregates:\n{aggregates}"
    ))
    .unwrap()
}

// Item 11: anonymous aggregate removal is never breaking, even strict.
#[test]
fn anonymous_removal_never_breaking_strict() {
    let old = contract_yaml(
        "  - name: 'struct <anonymous, 16 bytes>'\n    kind: struct\n    size: 16\n    reachability: by_value\n    resolved: true\n    members:\n      - name: a\n        type: int\n        declared_type: int\n        resolved: true\n        offset: 0\n",
        "  []\n",
    );
    let new = contract_yaml("  []\n", "  []\n");
    let report = compare_contracts_with_options(
        &old,
        &new,
        &VerifyOptions {
            strict_signatures: true,
            ..Default::default()
        },
    );
    assert_eq!(report.summary.breaking, 0, "{:?}", report.changes);
}

// Item 11: bitfield detail names bit offsets, not Some(100) -> Some(100).
#[test]
fn bitfield_detail_readable() {
    let agg = |bit: u64| {
        format!(
            "  - name: struct Flags\n    kind: struct\n    size: 4\n    reachability: by_value\n    resolved: true\n    members:\n      - name: f\n        type: unsigned int\n        declared_type: unsigned int\n        resolved: true\n        offset: 0\n        bit_offset: {bit}\n        bit_size: 3\n"
        )
    };
    let old = contract_yaml(&agg(0), "  []\n");
    let new = contract_yaml(&agg(3), "  []\n");
    let report = compare_contracts(&old, &new);
    assert_eq!(report.summary.breaking, 1, "{:?}", report.changes);
    let detail = &report.changes[0].detail;
    assert!(detail.contains("bit"), "{detail}");
    assert!(!detail.contains("Some("), "{detail}");
}

// Item 27: struct -> class at identical layout is not breaking
// (same layout rules in C++; access defaults differ, reported).
#[test]
fn struct_to_class_same_layout_not_breaking() {
    let agg = |kind: &str| {
        format!(
            "  - name: '{kind} Point'\n    kind: {kind}\n    size: 8\n    reachability: by_value\n    resolved: true\n    members:\n      - name: x\n        type: int\n        declared_type: int\n        resolved: true\n        offset: 0\n        access: public\n"
        )
    };
    let old = contract_yaml(&agg("struct"), "  []\n");
    let new = contract_yaml(&agg("class"), "  []\n");
    let report = compare_contracts(&old, &new);
    assert_eq!(report.summary.breaking, 0, "{:?}", report.changes);
    assert!(
        report.changes.iter().any(|c| c.detail.contains("kind")),
        "{:?}",
        report.changes
    );
    assert!(
        !report
            .changes
            .iter()
            .any(|c| c.change == "layout_unverifiable"),
        "{:?}",
        report.changes
    );
}

// Item 10: a breaking signature change is not double-reported as
// size/constants suspicious noise for the same symbol; summary
// counts unchanged aggregates separately.
#[test]
fn no_double_reporting_and_aggregate_totals() {
    let sym = |size: u64, ret: &str, constant: &str| {
        format!(
            "  - name: f\n    kind: function\n    binding: global\n    arch: x86_64\n    size: {size}\n    constants: ['{constant}']\n    signature:\n      source: dwarf\n      matched_by: address\n      return_type: {ret}\n      return_declared_type: {ret}\n      return_type_resolved: true\n      parameters: []\n      variadic: false\n"
        )
    };
    let agg = "  - name: struct Same\n    kind: struct\n    size: 4\n    reachability: by_value\n    resolved: true\n    members:\n      - name: x\n        type: int\n        declared_type: int\n        resolved: true\n        offset: 0\n";
    let old = contract_yaml(agg, &sym(16, "int", "0x1000"));
    let new = contract_yaml(agg, &sym(32, "long", "0x2000"));
    let report = compare_contracts(&old, &new);
    assert_eq!(report.summary.breaking, 1, "{:?}", report.changes);
    assert_eq!(report.summary.suspicious, 0, "{:?}", report.changes);
    let json = serde_json::to_value(report.summary).unwrap();
    assert_eq!(json["unchanged_aggregates"], 1, "{json}");
}

// Item 12: same-named aggregates in different namespaces do not collide.
#[cfg(target_os = "linux")]
#[test]
fn namespace_aggregates_qualified() {
    let dir = temp_dir("namespace");
    let so = compile(
        &dir,
        "ns.cpp",
        "namespace alpha { struct Item { int a; }; }\n\
         namespace beta { struct Item { long a; long b; }; }\n\
         extern \"C\" int use_alpha(alpha::Item i) { return i.a; }\n\
         extern \"C\" long use_beta(beta::Item i) { return i.a + i.b; }\n",
        "ns.so",
        &["g++", "-g", "-O0", "-fPIC", "-shared"],
    );
    let contract = extract(&so, None).unwrap();
    let names: Vec<&str> = contract
        .aggregates
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert!(names.contains(&"struct alpha::Item"), "{names:?}");
    assert!(names.contains(&"struct beta::Item"), "{names:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

// Item 13: a local variable must not shadow/block the exported object.
#[cfg(target_os = "linux")]
#[test]
fn local_variable_does_not_block_exported_object() {
    let dir = temp_dir("local-var");
    let so = compile(
        &dir,
        "obj.c",
        "struct Pub { int a; long b; };\n\
         struct Other { char c; };\n\
         struct Pub exported_obj;\n\
         int f(void) { static struct Other exported_obj; return exported_obj.c; }\n",
        "obj.so",
        &["gcc", "-g", "-O0", "-fPIC", "-shared"],
    );
    let contract = extract(&so, None).unwrap();
    let names: Vec<&str> = contract
        .aggregates
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert!(names.contains(&"struct Pub"), "{names:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

// Item 14: public-signal reason is recorded in the contract.
#[test]
fn public_signal_reason_recorded() {
    let contract = extract(&fixture("tiers_gcc_o2.so"), None).unwrap();
    let yaml = contract.to_yaml().unwrap();
    assert!(yaml.contains("public_signal_reason"), "{yaml}");
}

// Items 15/21/27: contract parsing bounds and validation.
#[test]
fn contract_parse_bounds_and_validation() {
    // Size cap before YAML parse.
    let huge = "x".repeat(65 * 1024 * 1024);
    let err = parse_contract(&huge).unwrap_err().to_string();
    assert!(err.contains("too large"), "{err}");
    // Anchor/alias expansion cap.
    let mut bomb = String::from("schema_version: 4\ntool: &a kawim\ntool_version: 0.6.0\nsource: {file: x.so, format: ELF}\nsymbols: []\n");
    for _ in 0..2000 {
        bomb.push_str("# *a\n");
    }
    // (comments do not expand; use real aliases in a list instead)
    let mut aliases = String::from(
        "schema_version: 4\ntool: kawim\ntool_version: 0.6.0\nsource: {file: x.so, format: ELF}\npublic_types: &a [aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]\nsuppressed_types: [",
    );
    for _ in 0..2000 {
        aliases.push_str("*a,");
    }
    aliases.push_str("]\nsymbols: []\n");
    let _ = bomb;
    let err = parse_contract(&aliases).unwrap_err().to_string();
    assert!(err.contains("alias"), "{err}");
    // Unknown kind/binding/format rejected.
    for bad in [
        "schema_version: 4\ntool: kawim\ntool_version: '1'\nsource: {file: x, format: ELF}\nsymbols: [{name: f, kind: wat, binding: global}]\n",
        "schema_version: 4\ntool: kawim\ntool_version: '1'\nsource: {file: x, format: ELF}\nsymbols: [{name: f, kind: function, binding: wat}]\n",
        "schema_version: 4\ntool: kawim\ntool_version: '1'\nsource: {file: x, format: WAT}\nsymbols: []\n",
        // Duplicate symbol identity+version rejected.
        "schema_version: 4\ntool: kawim\ntool_version: '1'\nsource: {file: x, format: ELF}\nsymbols: [{name: f, kind: function, binding: global}, {name: f, kind: function, binding: global}]\n",
    ] {
        assert!(parse_contract(bad).is_err(), "accepted: {bad}");
    }
    // Same-name members are accepted (union alternatives in real
    // debug info, e.g. glibc's __jmp_buf_tag): exact duplicates
    // normalize to one member, different offsets stay distinct.
    let dup_member = "schema_version: 4\ntool: kawim\ntool_version: '1'\nsource: {file: x, format: ELF}\nsymbols: []\naggregates:\n  - name: struct S\n    kind: struct\n    size: 8\n    reachability: by_value\n    resolved: true\n    members:\n      - {name: x, type: int, declared_type: int, resolved: true, offset: 0}\n      - {name: x, type: int, declared_type: int, resolved: true, offset: 4}\n      - {name: x, type: int, declared_type: int, resolved: true, offset: 4}\n";
    let parsed = parse_contract(dup_member).unwrap();
    assert_eq!(parsed.aggregates[0].members.len(), 2);
    // The member-count cap is checked before duplicate
    // normalization: 100001 exact duplicates are still refused.
    let mut hostile = String::from(
        "schema_version: 4\ntool: kawim\ntool_version: '1'\nsource: {file: x, format: ELF}\nsymbols: []\naggregates:\n  - name: struct S\n    kind: struct\n    size: 8\n    reachability: by_value\n    resolved: true\n    members:\n",
    );
    for _ in 0..100_001 {
        hostile.push_str(
            "      - {name: x, type: int, declared_type: int, resolved: true, offset: 0}\n",
        );
    }
    let err = parse_contract(&hostile).unwrap_err().to_string();
    assert!(err.contains("implausibly many members"), "{err}");
    // Older schema header comment is not forced to v4 wording on
    // re-serialization of a v3 contract (item 27): the header names
    // the contract's own schema.
    let v3 = parse_contract(
        "schema_version: 3\ntool: kawim\ntool_version: '1'\nsource: {file: x, format: ELF}\nsymbols: []\n",
    )
    .unwrap();
    assert!(v3.to_yaml().unwrap().contains("schema v3"));
}

// Item 16: split DWARF, debuglink, and zstd degrade with warnings.
#[cfg(target_os = "linux")]
#[test]
fn split_debuglink_zstd_warn_not_silent() {
    let dir = temp_dir("split");
    let split = compile(
        &dir,
        "a.c",
        "struct S { int a; long b; }; int f(struct S s) { return s.a; }\n",
        "split.so",
        &["gcc", "-g", "-gsplit-dwarf", "-O0", "-fPIC", "-shared"],
    );
    let contract = extract(&split, None).unwrap();
    let warnings = warnings_of(&contract);
    assert!(
        warnings.iter().any(|w| w.contains("split DWARF")),
        "split: {warnings:?}"
    );

    // debuglink pointing at a missing file: warn it was not followed.
    let plain = compile(
        &dir,
        "b.c",
        "int g(void) { return 1; }\n",
        "plain.so",
        &["gcc", "-O0", "-fPIC", "-shared"],
    );
    let linked = dir.join("linked.so");
    let debug_file = dir.join("missing.debug");
    std::fs::write(&debug_file, b"not really debug info").unwrap();
    let status = Command::new("objcopy")
        .arg(format!("--add-gnu-debuglink={}", debug_file.display()))
        .arg(&plain)
        .arg(&linked)
        .status()
        .unwrap();
    if status.success() {
        let contract = extract(&linked, None).unwrap();
        let warnings = warnings_of(&contract);
        assert!(
            warnings.iter().any(|w| w.contains("debuglink")),
            "debuglink: {warnings:?}"
        );
    }

    // zstd-compressed debug sections: degrade with warning, no hard fail.
    let with_debug = compile(
        &dir,
        "c.c",
        "struct S { int a; }; int h(struct S s) { return s.a; }\n",
        "dbg.so",
        &["gcc", "-g", "-O0", "-fPIC", "-shared"],
    );
    let zstd = dir.join("zstd.so");
    let status = Command::new("objcopy")
        .arg("--compress-debug-sections=zstd")
        .arg(&with_debug)
        .arg(&zstd)
        .status()
        .unwrap();
    if status.success() {
        let contract = extract(&zstd, None).unwrap();
        let warnings = warnings_of(&contract);
        assert!(
            warnings.iter().any(|w| w.contains("zstd")),
            "zstd: {warnings:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// Item 27: atomic write must not follow a pre-planted symlink at a
// predictable temp path.
#[cfg(unix)]
#[test]
fn atomic_write_does_not_follow_symlink() {
    let dir = temp_dir("atomic");
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, "original").unwrap();
    let target = dir.join("contract.yaml");
    let predictable = dir.join(format!(".contract.yaml.tmp-{}", std::process::id()));
    std::os::unix::fs::symlink(&victim, &predictable).unwrap();
    kawim::write_contract_atomic(&target, "schema_version: 4\n").unwrap();
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original");
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "schema_version: 4\n"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// Item 27: DWARF calling convention recorded when stated.
#[cfg(target_os = "linux")]
#[test]
fn dwarf_calling_convention_recorded() {
    let dir = temp_dir("cc");
    let so = compile(
        &dir,
        "ms.c",
        "__attribute__((ms_abi)) int g(int x) { return x; }\n",
        "ms.so",
        &["clang", "-g", "-O0", "-fPIC", "-shared"],
    );
    let contract = extract(&so, None).unwrap();
    let sig = contract
        .symbols
        .iter()
        .find(|s| s.name == "g")
        .and_then(|s| s.signature.as_ref())
        .expect("signature for g");
    assert!(sig.calling_convention.is_some(), "{sig:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

// Item 10: function size movement is rebuild noise, not ABI;
// object size remains suspicious. Text enumeration is capped.
#[test]
fn function_size_noise_and_text_cap() {
    let sym = |name: &str, kind: &str, size: u64| {
        format!(
            "  - name: {name}\n    kind: {kind}\n    binding: global\n    arch: x86_64\n    size: {size}\n    constants: []\n"
        )
    };
    let old = contract_yaml("  []\n", &sym("f", "function", 16));
    let new = contract_yaml("  []\n", &sym("f", "function", 64));
    let report = compare_contracts(&old, &new);
    assert_eq!(report.summary.suspicious, 0, "{:?}", report.changes);
    let old = contract_yaml("  []\n", &sym("obj", "object", 16));
    let new = contract_yaml("  []\n", &sym("obj", "object", 64));
    let report = compare_contracts(&old, &new);
    assert_eq!(report.summary.suspicious, 1, "{:?}", report.changes);

    // 150 removed symbols: text shows a cap note, JSON stays full.
    let mut symbols = String::new();
    for i in 0..150 {
        symbols.push_str(&sym(&format!("gone{i}"), "function", 16));
    }
    let old = contract_yaml("  []\n", &symbols);
    let new = contract_yaml("  []\n", "  []\n");
    let report = compare_contracts(&old, &new);
    assert_eq!(report.changes.len(), 150);
    let text = kawim::render_verify_text(&report);
    assert!(text.contains("more breaking change(s) not shown"), "{text}");
    assert!(text.len() < 20_000, "text report unbounded: {}", text.len());
}

// Item 12: PDB asymmetries are explicit warnings, and exported
// data objects collect their aggregate like DWARF does.
#[test]
fn pdb_asymmetry_disclosed() {
    let contract = extract(&fixture("layout_pe.dll"), None).unwrap();
    let warnings = warnings_of(&contract);
    assert!(
        warnings.iter().any(|w| w.contains("PDB does not record")),
        "{warnings:?}"
    );
}
