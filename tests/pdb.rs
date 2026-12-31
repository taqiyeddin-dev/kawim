//! PDB signature extraction tests (v0.4).
//!
//! Checked-in PE+PDB fixture pairs (clang-cl/lld-link produced,
//! sources beside them) run on every CI platform because kawim
//! parses PE/PDB itself. MSVC-produced fixtures are regenerated on
//! the Windows CI runner and tested in place; when
//! `KAWIM_REQUIRE_MSVC_FIXTURES=1` is set (Windows CI), their
//! absence is a failure, not a skip (see design doc).

use std::path::{Path, PathBuf};
use std::process::Command;

use kawim::{
    compare_contracts, compare_contracts_with_options, extract, extract_with_options,
    parse_contract, ExtractOptions, VerifyOptions,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn signature_of<'a>(contract: &'a kawim::Contract, name: &str) -> &'a kawim::Signature {
    contract
        .symbols
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("symbol {name} not in contract"))
        .signature
        .as_ref()
        .unwrap_or_else(|| panic!("symbol {name} has no signature"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kawim-pdb-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn c_fixture_full_coverage_both_opt_levels() {
    for name in ["pe_c_o2.dll", "pe_c_od.dll"] {
        let contract = extract(&fixture(name), None).unwrap();
        let coverage = kawim::contract_coverage(&contract);
        assert_eq!(
            (coverage.signatures, coverage.functions),
            (10, 10),
            "{name} coverage"
        );
        let debug = contract.source.debug_info.as_ref().unwrap();
        assert_eq!(debug.kind, "pdb", "{name}");
        assert_eq!(debug.origin, "sibling", "{name}");

        let process = signature_of(&contract, "process");
        assert_eq!(process.source, "pdb", "{name}");
        assert_eq!(process.matched_by, "name", "{name}");
        // PDB erases typedefs: size_t arrives as its underlying
        // LLP64 type, declared == canonical, resolved.
        assert_eq!(
            process.display(),
            "int (const char*, unsigned long long)",
            "{name}"
        );
        assert_eq!(process.parameters[1].ty, "unsigned long long", "{name}");
        assert_eq!(
            process.parameters[1].declared_type, "unsigned long long",
            "{name}"
        );
        assert!(process.parameters[1].resolved, "{name}");
        assert_eq!(process.parameters[0].name, "input", "{name}");
        assert_eq!(
            process.calling_convention.as_deref(),
            Some("cdecl"),
            "{name}"
        );

        let open = signature_of(&contract, "open_handle");
        assert_eq!(open.return_type, "unsigned long", "{name}");
        assert_eq!(open.return_declared_type, "unsigned long", "{name}");
        assert_eq!(open.parameters[0].ty, "const char*", "{name}");

        let cb = signature_of(&contract, "register_cb");
        assert_eq!(cb.parameters[0].ty, "int (*)(void*, const char*)", "{name}");

        let sum = signature_of(&contract, "sum_all");
        assert!(sum.variadic, "{name}");
        assert_eq!(sum.parameters.len(), 1, "{name}");

        let mv = signature_of(&contract, "move_point");
        assert_eq!(
            mv.display(),
            "struct Point (struct Point, int, int)",
            "{name}"
        );

        let mode = signature_of(&contract, "set_mode");
        assert_eq!(
            mode.display(),
            "enum Mode : int (enum Mode : int, volatile int*)",
            "{name} enum underlying type is ABI"
        );

        let fill = signature_of(&contract, "fill");
        assert_eq!(fill.parameters[0].ty, "int*", "{name} array decay");

        let ready = signature_of(&contract, "is_ready");
        assert_eq!(ready.return_type, "bool", "{name}");
    }
}

#[test]
fn cpp_fixture_overloads_methods_templates() {
    for name in ["pe_cpp_o2.dll", "pe_cpp_od.dll"] {
        let contract = extract(&fixture(name), None).unwrap();
        let coverage = kawim::contract_coverage(&contract);
        assert_eq!(
            (coverage.signatures, coverage.functions),
            (9, 9),
            "{name} coverage"
        );
        // Overloads attach independently by RVA (mangled exports,
        // unmangled procedure names).
        let compute_label = signature_of(&contract, "?compute@Widget@demo@@QEBAHPEBD_K@Z");
        assert_eq!(compute_label.matched_by, "address", "{name}");
        assert_eq!(
            compute_label.class.as_deref(),
            Some("demo::Widget"),
            "{name}"
        );
        assert_eq!(
            compute_label.display(),
            "int (const char*, unsigned long long)",
            "{name}"
        );
        assert_eq!(compute_label.parameters.len(), 2, "{name} this excluded");

        let compute_int = signature_of(&contract, "?compute@Widget@demo@@QEBAHH@Z");
        assert_eq!(compute_int.display(), "int (int)", "{name}");
        assert_eq!(compute_int.class.as_deref(), Some("demo::Widget"), "{name}");

        let create = signature_of(&contract, "?create@Widget@demo@@SAHH@Z");
        assert_eq!(create.display(), "int (int)", "{name} static method");
        assert_eq!(create.class.as_deref(), Some("demo::Widget"), "{name}");

        let process_ref = signature_of(&contract, "?process@demo@@YAJAEBJ$$QEAJ@Z");
        assert_eq!(
            process_ref.display(),
            "long (const long&, long&&)",
            "{name}"
        );
        assert_eq!(process_ref.class, None, "{name}");

        let twice = signature_of(&contract, "??$twice@H@demo@@YAHH@Z");
        assert_eq!(twice.display(), "int (int)", "{name} template");

        let use_widget = signature_of(&contract, "use_widget");
        assert_eq!(use_widget.display(), "int (struct demo::Widget*)", "{name}");
    }
}

#[test]
fn extra_constructs_vectorcall_member_pointers_vtables() {
    let contract = extract(&fixture("pe_extra_c.dll"), None).unwrap();
    assert_eq!(
        kawim::contract_coverage(&contract),
        kawim::Coverage {
            signatures: 10,
            functions: 10
        }
    );
    let vec_call = signature_of(&contract, "vec_call@@24");
    assert_eq!(
        vec_call.calling_convention.as_deref(),
        Some("vectorcall"),
        "x64 vectorcall is distinct"
    );
    assert_eq!(
        signature_of(&contract, "make_value").display(),
        "union Value (int)"
    );
    assert_eq!(
        signature_of(&contract, "anon_sum").display(),
        "int (struct anon_point_t)"
    );
    assert_eq!(signature_of(&contract, "noargs").display(), "void ()");
    assert_eq!(
        signature_of(&contract, "wide_first").display(),
        "wchar_t (const wchar_t*)"
    );
    // MSVC long double is double; recorded as the PDB proves.
    assert_eq!(
        signature_of(&contract, "ld_scale").display(),
        "double (double, int)"
    );
    assert_eq!(
        signature_of(&contract, "argv_like").display(),
        "const char* const* (int)"
    );

    let contract = extract(&fixture("pe_extra_cpp.dll"), None).unwrap();
    // Vtables are data exports: kind object, outside the denominator.
    let coverage = kawim::contract_coverage(&contract);
    assert_eq!(coverage.signatures, coverage.functions);
    assert!(contract
        .symbols
        .iter()
        .filter(|s| s.name.starts_with("??_7"))
        .all(|s| s.kind == "object" && s.signature.is_none()));
    // Member pointers have no canonical form: unknown, unresolved.
    let member_ptr = contract
        .symbols
        .iter()
        .find(|s| s.name.contains("member_ptr"))
        .unwrap();
    let sig = member_ptr.signature.as_ref().unwrap();
    assert_eq!(sig.parameters[0].ty, "unknown");
    assert!(!sig.parameters[0].resolved);
    let pick = contract
        .symbols
        .iter()
        .find(|s| s.name.contains("pick"))
        .unwrap();
    assert_eq!(
        pick.signature.as_ref().unwrap().display(),
        "enum demo::Color : unsigned char (enum demo::Color : unsigned char)"
    );
}

#[test]
fn x86_decorated_exports_and_conventions() {
    let contract = extract(&fixture("pe_x86.dll"), None).unwrap();
    assert_eq!(
        kawim::contract_coverage(&contract),
        kawim::Coverage {
            signatures: 4,
            functions: 4
        }
    );
    // Decorated names attach by RVA, never by undecoration.
    let std_add = signature_of(&contract, "_std_add@8");
    assert_eq!(std_add.matched_by, "address");
    assert_eq!(std_add.calling_convention.as_deref(), Some("stdcall"));
    let fast_add = signature_of(&contract, "@fast_add@8");
    assert_eq!(fast_add.matched_by, "address");
    assert_eq!(fast_add.calling_convention.as_deref(), Some("fastcall"));
    let cdecl_add = signature_of(&contract, "cdecl_add");
    assert_eq!(cdecl_add.calling_convention.as_deref(), Some("cdecl"));

    // A recorded convention change is breaking: edit the contract's
    // stdcall to cdecl and verify the same binary against it.
    let yaml = contract.to_yaml().unwrap();
    let edited = yaml.replacen(
        "calling_convention: stdcall",
        "calling_convention: cdecl",
        1,
    );
    assert_ne!(yaml, edited);
    let edited = parse_contract(&edited).unwrap();
    let report = compare_contracts(&edited, &contract);
    assert!(report.has_breaking(), "{report:?}");
    assert!(report
        .changes
        .iter()
        .any(|c| c.change == "signature_calling_convention_changed"
            || c.detail.contains("calling convention")));
}

#[test]
fn icf_guard_refuses_folded_cpp_but_name_matches_c() {
    // Identical C++ methods folded to one RVA: refused, unsigned,
    // no wrong signature attached.
    let contract = extract(&fixture("pe_icf_cpp.dll"), None).unwrap();
    let coverage = kawim::contract_coverage(&contract);
    assert_eq!(coverage.signatures, 0, "{contract:?}");
    assert!(coverage.functions > 0);
    assert!(contract.symbols.iter().all(|s| s.signature.is_none()));

    // Identical C functions folded: exact-name matching still
    // attaches each correct signature.
    let contract = extract(&fixture("pe_icf_c.dll"), None).unwrap();
    assert_eq!(
        kawim::contract_coverage(&contract),
        kawim::Coverage {
            signatures: 3,
            functions: 3
        }
    );
    assert_eq!(
        signature_of(&contract, "fold_a").display(),
        "int (struct A*)"
    );
    assert_eq!(
        signature_of(&contract, "fold_b").display(),
        "int (struct B*)"
    );
}

#[test]
fn forwarded_and_data_exports_and_assembly() {
    let contract = extract(&fixture("pe_fwd.dll"), None).unwrap();
    // real_fn signed; forwarded_fn counted, unsigned; exported_data
    // is an object, outside the denominator.
    assert_eq!(
        kawim::contract_coverage(&contract),
        kawim::Coverage {
            signatures: 1,
            functions: 2
        }
    );
    let forwarded = contract
        .symbols
        .iter()
        .find(|s| s.name == "forwarded_fn")
        .unwrap();
    assert_eq!(forwarded.kind, "export");
    assert!(forwarded.signature.is_none());
    let data = contract
        .symbols
        .iter()
        .find(|s| s.name == "exported_data")
        .unwrap();
    assert_eq!(data.kind, "object");

    // Assembly export: unsigned, counted, never invented.
    let contract = extract(&fixture("pe_asm.dll"), None).unwrap();
    assert_eq!(
        kawim::contract_coverage(&contract),
        kawim::Coverage {
            signatures: 1,
            functions: 2
        }
    );
    assert!(contract
        .symbols
        .iter()
        .find(|s| s.name == "asm_add")
        .unwrap()
        .signature
        .is_none());
}

#[test]
fn identity_verification_hard_errors() {
    let dir = temp_dir("identity");
    // Wrong PDB for this DLL (different build): hard error naming
    // both identities.
    let options = ExtractOptions {
        debug_info: None,
        pdb: Some(fixture("pe_cpp_o2.pdb")),
        ..Default::default()
    };
    let err = extract_with_options(&fixture("pe_c_o2.dll"), None, &options).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("identity mismatch"), "{err}");
    assert!(err.contains("GUID"), "{err}");

    // Sibling mismatch is also a hard error, never silently ignored.
    std::fs::copy(fixture("pe_c_o2.dll"), dir.join("pe_c_o2.dll")).unwrap();
    std::fs::copy(fixture("pe_cpp_o2.pdb"), dir.join("pe_c_o2.pdb")).unwrap();
    let err = extract(&dir.join("pe_c_o2.dll"), None).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("identity mismatch"), "{err}");

    // No PDB at all: coverage 0/M, not an error.
    std::fs::remove_file(dir.join("pe_c_o2.pdb")).unwrap();
    let contract = extract(&dir.join("pe_c_o2.dll"), None).unwrap();
    assert_eq!(
        kawim::contract_coverage(&contract),
        kawim::Coverage {
            signatures: 0,
            functions: 10
        }
    );
    assert_eq!(contract.source.debug_info.unwrap().kind, "none");

    // Explicit --pdb with the correct file from elsewhere works and
    // records origin external-file.
    let options = ExtractOptions {
        debug_info: None,
        pdb: Some(fixture("pe_c_o2.pdb")),
        ..Default::default()
    };
    let contract = extract_with_options(&dir.join("pe_c_o2.dll"), None, &options).unwrap();
    assert_eq!(kawim::contract_coverage(&contract).signatures, 10);
    assert_eq!(contract.source.debug_info.unwrap().origin, "external-file");

    // RSDS basename discovery: DLL renamed, PDB keeps recorded name.
    std::fs::copy(fixture("pe_c_o2.dll"), dir.join("renamed.dll")).unwrap();
    std::fs::copy(fixture("pe_c_o2.pdb"), dir.join("pe_c_o2.pdb")).unwrap();
    let contract = extract(&dir.join("renamed.dll"), None).unwrap();
    assert_eq!(kawim::contract_coverage(&contract).signatures, 10);
    assert_eq!(contract.source.debug_info.unwrap().origin, "sibling");

    // Age violation: patch the RSDS age in a DLL copy beyond the
    // PDB info-stream age.
    let mut dll = std::fs::read(fixture("pe_c_o2.dll")).unwrap();
    let rsds = dll
        .windows(4)
        .position(|w| w == b"RSDS")
        .expect("RSDS record");
    dll[rsds + 20..rsds + 24].copy_from_slice(&99u32.to_le_bytes());
    std::fs::write(dir.join("aged.dll"), &dll).unwrap();
    let options = ExtractOptions {
        debug_info: None,
        pdb: Some(fixture("pe_c_o2.pdb")),
        ..Default::default()
    };
    let err = extract_with_options(&dir.join("aged.dll"), None, &options).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("identity mismatch"), "{err}");

    // GUID flip in the DLL copy.
    let mut dll = std::fs::read(fixture("pe_c_o2.dll")).unwrap();
    dll[rsds + 4] ^= 0xff;
    std::fs::write(dir.join("flipped.dll"), &dll).unwrap();
    let err = extract_with_options(&dir.join("flipped.dll"), None, &options).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("identity mismatch"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wrong_flag_errors_are_clean() {
    // --pdb on ELF.
    let options = ExtractOptions {
        debug_info: None,
        pdb: Some(fixture("pe_c_o2.pdb")),
        ..Default::default()
    };
    let err = extract_with_options(&fixture("c_clang_o2.so"), None, &options).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("--pdb does not apply"), "{err}");

    // --debug-info on PE points at --pdb.
    let options = ExtractOptions {
        debug_info: Some(fixture("c_clang_o2.so")),
        pdb: None,
        ..Default::default()
    };
    let err = extract_with_options(&fixture("pe_c_o2.dll"), None, &options).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("--pdb"), "{err}");

    // Both flags together.
    let options = ExtractOptions {
        debug_info: Some(fixture("c_clang_o2.so")),
        pdb: Some(fixture("pe_c_o2.pdb")),
        ..Default::default()
    };
    let err = extract_with_options(&fixture("pe_c_o2.dll"), None, &options).unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("cannot be used together"), "{err}");
}

#[test]
fn breakage_and_rename_classification_on_pe() {
    let base = extract(&fixture("pe_c_o2.dll"), None).unwrap();
    for broken in [
        "pe_break_param.dll",
        "pe_break_return.dll",
        "pe_typedef_retarget.dll",
    ] {
        let new = extract(&fixture(broken), None).unwrap();
        let report = compare_contracts(&base, &new);
        assert!(report.has_breaking(), "{broken}: {report:?}");
    }
    // Parameter rename and typedef rename (invisible from PDB, ABI
    // unchanged) are compatible, never breaking.
    for renamed in ["pe_param_rename.dll", "pe_typedef_rename.dll"] {
        let mut new = extract(&fixture(renamed), None).unwrap();
        // Fixtures are separate DLL files, so each embeds its own
        // export-directory name; this test judges signature
        // classification of the same library, and a DLL rename
        // is separately breaking (library_name_changed).
        new.source.library_name = base.source.library_name.clone();
        let report = compare_contracts(&base, &new);
        assert!(!report.has_breaking(), "{renamed}: {report:?}");
        assert_eq!(report.summary.breaking, 0, "{renamed}");
    }
    // Self-verify is clean.
    let report = compare_contracts(&base, &base);
    assert_eq!(report.summary.breaking, 0);
    assert_eq!(report.summary.suspicious, 0);
}

#[test]
fn no_pdb_verify_suspicious_default_breaking_strict_and_coverage_gate() {
    let dir = temp_dir("strict");
    std::fs::copy(fixture("pe_c_o2.dll"), dir.join("pe_c_o2.dll")).unwrap();
    let with_pdb = extract(&fixture("pe_c_o2.dll"), None).unwrap();
    let without_pdb = extract(&dir.join("pe_c_o2.dll"), None).unwrap();

    // Default: total signature loss is UNVERIFIED, exit-2 class;
    // the findings themselves stay suspicious, not proven breaking.
    let report = compare_contracts(&with_pdb, &without_pdb);
    assert!(report.has_breaking(), "{report:?}");
    assert!(!report.unverified.is_empty(), "{report:?}");
    assert_eq!(report.summary.breaking, 0, "{report:?}");
    // 10 signatures + 1 layout (struct Point) unverifiable.
    assert_eq!(report.summary.suspicious, 11, "{report:?}");

    // Strict: reclassified to breaking.
    let report = compare_contracts_with_options(
        &with_pdb,
        &without_pdb,
        &VerifyOptions {
            strict_signatures: true,
            min_signature_coverage: None,
            ..Default::default()
        },
    );
    assert!(report.has_breaking(), "{report:?}");
    assert_eq!(report.summary.breaking, 11, "{report:?}");

    // Coverage gate boundaries on PE: 0/10 fails 1..=100, passes 0;
    // 10/10 passes 100.
    for (threshold, passed) in [(0u8, true), (1, false), (100, false)] {
        let report = compare_contracts_with_options(
            &with_pdb,
            &without_pdb,
            &VerifyOptions {
                strict_signatures: false,
                min_signature_coverage: Some(threshold),
                ..Default::default()
            },
        );
        assert_eq!(
            report.coverage_gate.unwrap().passed,
            passed,
            "threshold {threshold}"
        );
    }
    let report = compare_contracts_with_options(
        &with_pdb,
        &with_pdb,
        &VerifyOptions {
            strict_signatures: false,
            min_signature_coverage: Some(100),
            ..Default::default()
        },
    );
    assert!(report.coverage_gate.unwrap().passed);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Cross-format equivalence (the v0.4 gate): same C source as
/// ELF+DWARF (clang) and PE+PDB (clang-cl) yields identical
/// canonical types modulo the enumerated data-model differences
/// from the spike. Declared types may differ (typedef asymmetry).
#[test]
fn cross_format_canonical_equivalence() {
    let elf = extract(&fixture("c_clang_o2.so"), None).unwrap();
    let pe = extract(&fixture("pe_c_o2.dll"), None).unwrap();

    // Enumerated differences (spike results): LP64 vs LLP64 size_t,
    // plain-enum underlying type. Everything else must be identical.
    fn normalize(ty: &str) -> String {
        ty.replace("unsigned long long", "unsigned long")
            .replace("enum Mode : int", "enum Mode : unsigned int")
    }

    let mut compared = 0;
    for symbol in &elf.symbols {
        let Some(elf_sig) = &symbol.signature else {
            continue;
        };
        let pe_sig = signature_of(&pe, &symbol.name);
        assert_eq!(
            normalize(&elf_sig.return_type),
            normalize(&pe_sig.return_type),
            "{} return type",
            symbol.name
        );
        assert_eq!(
            elf_sig.parameters.len(),
            pe_sig.parameters.len(),
            "{} parameter count",
            symbol.name
        );
        assert_eq!(
            elf_sig.variadic, pe_sig.variadic,
            "{} variadic",
            symbol.name
        );
        assert_eq!(elf_sig.class, pe_sig.class, "{} class", symbol.name);
        for (elf_param, pe_param) in elf_sig.parameters.iter().zip(&pe_sig.parameters) {
            assert_eq!(
                normalize(&elf_param.ty),
                normalize(&pe_param.ty),
                "{} parameter type",
                symbol.name
            );
        }
        compared += 1;
    }
    assert_eq!(compared, 10, "every C fixture function compared");
}

#[test]
fn hostile_pdb_inputs_are_clean_errors() {
    let dir = temp_dir("hostile");
    let pdb_bytes = std::fs::read(fixture("pe_c_o2.pdb")).unwrap();
    let dll = fixture("pe_c_o2.dll");

    let try_pdb = |name: &str, bytes: &[u8]| -> Result<kawim::Contract, String> {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        extract_with_options(
            &dll,
            None,
            &ExtractOptions {
                debug_info: None,
                pdb: Some(path),
                ..Default::default()
            },
        )
        .map_err(|e| format!("{e:#}"))
    };

    // Truncations at several cut points.
    // (len - 1 still parses: the final byte is MSF page padding,
    // and identity verification still gates every signature.)
    for cut in [0usize, 16, 100, 1024, pdb_bytes.len() / 2] {
        let result = try_pdb(&format!("trunc{cut}.pdb"), &pdb_bytes[..cut]);
        assert!(result.is_err(), "truncated at {cut} must error");
    }
    // Not a PDB at all.
    assert!(try_pdb("text.pdb", b"hello, not a pdb").is_err());
    let elf = std::fs::read(fixture("c_clang_o2.so")).unwrap();
    assert!(try_pdb("elf.pdb", &elf).is_err());
    // Byte flips across the file: never a panic; either a clean
    // error or a contract (identity/stream checks decide).
    for offset in (0..pdb_bytes.len()).step_by(4099) {
        let mut mutated = pdb_bytes.clone();
        mutated[offset] ^= 0xff;
        let _ = try_pdb("mutated.pdb", &mutated);
    }
    // Missing PDB file.
    let err = extract_with_options(
        &dll,
        None,
        &ExtractOptions {
            debug_info: None,
            pdb: Some(dir.join("does-not-exist.pdb")),
            ..Default::default()
        },
    )
    .unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("cannot read PDB"), "{err}");

    // Forged debug directory: patch the debug-directory size in a
    // DLL copy to an absurd value; explicit --pdb must error
    // cleanly, and plain extract must not panic.
    let mut dll_bytes = std::fs::read(&dll).unwrap();
    // Find the RSDS record and corrupt its signature to NB10:
    // unsupported format is a hard error under explicit --pdb.
    let rsds = dll_bytes.windows(4).position(|w| w == b"RSDS").unwrap();
    dll_bytes[rsds..rsds + 4].copy_from_slice(b"NB10");
    let forged = dir.join("nb10.dll");
    std::fs::write(&forged, &dll_bytes).unwrap();
    let err = extract_with_options(
        &forged,
        None,
        &ExtractOptions {
            debug_info: None,
            pdb: Some(fixture("pe_c_o2.pdb")),
            ..Default::default()
        },
    )
    .unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("NB10"), "{err}");
    // Without --pdb and without a sibling, it is just no signatures.
    let contract = extract(&forged, None).unwrap();
    assert_eq!(kawim::contract_coverage(&contract).signatures, 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn determinism_and_round_trip() {
    let first = extract(&fixture("pe_cpp_o2.dll"), None).unwrap();
    let second = extract(&fixture("pe_cpp_o2.dll"), None).unwrap();
    assert_eq!(first.to_yaml().unwrap(), second.to_yaml().unwrap());
    let parsed = parse_contract(&first.to_yaml().unwrap()).unwrap();
    assert_eq!(parsed, first);
    // No paths or GUIDs leak into the contract.
    let yaml = first.to_yaml().unwrap();
    assert!(!yaml.contains(".pdb"), "{yaml}");
    assert!(!yaml.contains("GUID"), "{yaml}");
}

#[test]
fn inspect_signatures_pe_and_default_schema_unchanged() {
    let kawim = env!("CARGO_BIN_EXE_kawim");
    let out = Command::new(kawim)
        .args(["inspect", "--signatures", "--json"])
        .arg(fixture("pe_c_o2.dll"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(value["debug_info"]["kind"], "pdb");
    assert_eq!(value["debug_info"]["origin"], "sibling");
    assert_eq!(value["debug_info"]["signatures"], 10);
    assert_eq!(value["debug_info"]["functions"], 10);

    // Default inspect: no debug_info, no signature fields.
    let out = Command::new(kawim)
        .args(["inspect", "--json"])
        .arg(fixture("pe_c_o2.dll"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert!(value.get("debug_info").is_none());
    assert!(value["symbols"][0].get("signature").is_none());

    // Strict verify through the CLI on PE: exit 2 without PDB.
    let dir = temp_dir("cli");
    let contract_path = dir.join("contract.yaml");
    let out = Command::new(kawim)
        .arg("extract")
        .arg(fixture("pe_c_o2.dll"))
        .arg("-o")
        .arg(&contract_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    std::fs::copy(fixture("pe_c_o2.dll"), dir.join("pe_c_o2.dll")).unwrap();
    let out = Command::new(kawim)
        .arg("verify")
        .arg(dir.join("pe_c_o2.dll"))
        .arg("--against")
        .arg(&contract_path)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "default total signature loss is UNVERIFIED, exits 2"
    );
    let out = Command::new(kawim)
        .arg("verify")
        .arg(dir.join("pe_c_o2.dll"))
        .arg("--against")
        .arg(&contract_path)
        .arg("--strict-signatures")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "strict exits 2");
    let _ = std::fs::remove_dir_all(&dir);
}

/// MSVC-produced fixtures, regenerated by Windows CI into
/// `tests/fixtures/msvc/`. Required there (env flag), absent
/// elsewhere — clang-cl fixtures cover other platforms, and the
/// limitation is stated in the design doc.
#[test]
fn msvc_fixtures_when_regenerated() {
    let dir = fixture("msvc");
    if std::env::var("KAWIM_REQUIRE_MSVC_FIXTURES").as_deref() == Ok("1") {
        assert!(
            dir.join("pe_c_o2.dll").is_file() && dir.join("pe_c_o2.pdb").is_file(),
            "MSVC fixtures must be regenerated in Windows CI (skip is a failure)"
        );
    }
    if !dir.join("pe_c_o2.dll").is_file() {
        return;
    }
    let contract = extract(&dir.join("pe_c_o2.dll"), None).unwrap();
    assert_eq!(
        kawim::contract_coverage(&contract),
        kawim::Coverage {
            signatures: 10,
            functions: 10
        },
        "MSVC C fixture coverage"
    );
    let process = signature_of(&contract, "process");
    assert_eq!(
        process.display(),
        "int (const char*, unsigned long long)",
        "MSVC canonical form matches clang-cl"
    );
    if dir.join("pe_cpp_o2.dll").is_file() {
        let contract = extract(&dir.join("pe_cpp_o2.dll"), None).unwrap();
        let coverage = kawim::contract_coverage(&contract);
        assert_eq!(coverage.signatures, coverage.functions);
        assert!(coverage.functions >= 9);
    }
}
