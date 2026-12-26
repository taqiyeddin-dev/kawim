//! DWARF signature extraction tests (v0.3).
//!
//! Checked-in ELF/Mach-O fixtures (sources beside them) run on every
//! platform because kawim parses the formats itself. The
//! gcc-vs-clang runtime-compilation test is Linux-only and required
//! there: on macOS `gcc` is clang and Windows runners have no gcc,
//! so requiring the pair there would fake the test (see design doc).

use std::path::{Path, PathBuf};
use std::process::Command;

use kawim::{compare_contracts, extract, extract_with_options, parse_contract, ExtractOptions};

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

#[test]
fn c_fixture_full_coverage_all_compilers_and_opt_levels() {
    for name in [
        "c_gcc_o0.so",
        "c_gcc_o2.so",
        "c_clang_o0.so",
        "c_clang_o2.so",
    ] {
        let contract = extract(&fixture(name), None).unwrap();
        let coverage = kawim::contract_coverage(&contract);
        assert_eq!(
            (coverage.signatures, coverage.functions),
            (10, 10),
            "{name} coverage"
        );
        let debug = contract.source.debug_info.as_ref().unwrap();
        assert_eq!(debug.kind, "dwarf", "{name}");
        assert_eq!(debug.origin, "embedded", "{name}");

        let process = signature_of(&contract, "process");
        assert_eq!(process.display(), "int (const char*, size_t)", "{name}");
        assert_eq!(process.parameters[1].ty, "unsigned long", "{name}");
        assert_eq!(process.parameters[1].declared_type, "size_t", "{name}");
        assert!(process.parameters[1].resolved, "{name}");

        let open = signature_of(&contract, "open_handle");
        assert_eq!(open.return_type, "unsigned long", "{name}");
        assert_eq!(open.return_declared_type, "handle_t", "{name}");
        // restrict lives in declared only, never canonical.
        assert_eq!(open.parameters[0].ty, "const char*", "{name}");
        assert_eq!(
            open.parameters[0].declared_type, "const char* restrict",
            "{name}"
        );

        let cb = signature_of(&contract, "register_cb");
        assert_eq!(cb.parameters[0].declared_type, "callback_t", "{name}");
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
            "enum Mode : unsigned int (enum Mode : unsigned int, volatile int*)",
            "{name} enum underlying type is ABI"
        );

        let fill = signature_of(&contract, "fill");
        assert_eq!(fill.parameters[0].ty, "int*", "{name} array decay");
        assert_eq!(fill.parameters[1].ty, "unsigned int", "{name}");

        let ready = signature_of(&contract, "is_ready");
        assert_eq!(ready.return_type, "bool", "{name}");
    }
}

#[test]
fn cpp_fixture_overloads_methods_templates() {
    for name in ["cpp_gcc_o2.so", "cpp_clang_o2.so"] {
        let contract = extract(&fixture(name), None).unwrap();
        let coverage = kawim::contract_coverage(&contract);
        assert_eq!(
            (coverage.signatures, coverage.functions),
            (6, 6),
            "{name} coverage"
        );
        let compute = signature_of(&contract, "_ZNK4demo6Widget7computeEPKcm");
        assert_eq!(compute.class.as_deref(), Some("demo::Widget"), "{name}");
        assert_eq!(compute.display(), "int (const char*, size_t)", "{name}");
        // `this` is not a parameter.
        assert_eq!(compute.parameters.len(), 2, "{name}");
        let compute_int = signature_of(&contract, "_ZNK4demo6Widget7computeEi");
        assert_eq!(compute_int.display(), "int (int)", "{name}");
        let process_ref = signature_of(&contract, "_ZN4demo7processERKlOl");
        assert_eq!(
            process_ref.display(),
            "long (const long&, long&&)",
            "{name}"
        );
        let twice = signature_of(&contract, "_ZN4demo5twiceIiEET_S1_");
        assert_eq!(twice.display(), "int (int)", "{name}");
    }
}

#[test]
fn gcc_vs_clang_fixtures_have_zero_signature_changes() {
    for (a, b) in [
        ("c_gcc_o0.so", "c_clang_o0.so"),
        ("c_gcc_o2.so", "c_clang_o2.so"),
        ("c_gcc_o0.so", "c_gcc_o2.so"),
        ("cpp_gcc_o2.so", "cpp_clang_o2.so"),
    ] {
        let old = extract(&fixture(a), None).unwrap();
        let new = extract(&fixture(b), None).unwrap();
        let report = compare_contracts(&old, &new);
        let signature_changes: Vec<_> = report
            .changes
            .iter()
            .filter(|c| c.change.starts_with("signature"))
            .collect();
        assert!(
            signature_changes.is_empty(),
            "{a} vs {b}: {signature_changes:?}"
        );
        assert_eq!(report.summary.breaking, 0, "{a} vs {b}");
    }
}

/// Required on Linux: compile the same C source with the real gcc
/// and clang and require byte-identical canonical signatures.
/// Missing compilers on Linux fail the test rather than skipping.
#[cfg(target_os = "linux")]
#[test]
fn gcc_vs_clang_runtime_compilation_zero_signature_changes() {
    fn compiler_version(cmd: &str) -> String {
        let out = Command::new(cmd)
            .arg("--version")
            .output()
            .unwrap_or_else(|e| panic!("{cmd} is required on Linux for this test: {e}"));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
    let gcc_version = compiler_version("gcc");
    let clang_version = compiler_version("clang");
    assert!(
        gcc_version.to_lowercase().contains("gcc") && !gcc_version.to_lowercase().contains("clang"),
        "gcc driver is not real gcc: {gcc_version}"
    );
    assert!(
        clang_version.to_lowercase().contains("clang"),
        "clang driver is not real clang: {clang_version}"
    );

    let dir = std::env::temp_dir().join(format!("kawim-gcc-clang-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut contracts = Vec::new();
    for (compiler, opt) in [
        ("gcc", "-O0"),
        ("gcc", "-O2"),
        ("clang", "-O0"),
        ("clang", "-O2"),
    ] {
        let out = dir.join(format!("lib-{compiler}-{opt}.so"));
        let status = Command::new(compiler)
            .args(["-g", opt, "-fPIC", "-shared"])
            .arg(fixture("fixture.c"))
            .arg("-o")
            .arg(&out)
            .status()
            .unwrap();
        assert!(status.success(), "{compiler} {opt} compile failed");
        contracts.push(extract(&out, None).unwrap());
    }
    for pair in contracts.windows(2) {
        let report = compare_contracts(&pair[0], &pair[1]);
        let signature_changes: Vec<_> = report
            .changes
            .iter()
            .filter(|c| c.change.starts_with("signature"))
            .collect();
        assert!(signature_changes.is_empty(), "{signature_changes:?}");
        assert_eq!(report.summary.breaking, 0);
    }
    // Canonical signatures byte-identical across all four builds.
    let canonical = |c: &kawim::Contract| -> Vec<String> {
        let mut v: Vec<String> = c
            .symbols
            .iter()
            .filter_map(|s| {
                s.signature.as_ref().map(|sig| {
                    format!(
                        "{} {} ({})",
                        s.name,
                        sig.return_type,
                        sig.parameters
                            .iter()
                            .map(|p| p.ty.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })
            })
            .collect();
        v.sort();
        v
    };
    let first = canonical(&contracts[0]);
    assert_eq!(first.len(), 10);
    for other in &contracts[1..] {
        assert_eq!(canonical(other), first);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Compressed DWARF (`-gz=zlib`) and external debug files, Linux.
#[cfg(target_os = "linux")]
#[test]
fn compressed_and_external_dwarf() {
    let dir = std::env::temp_dir().join(format!("kawim-dwarf-ext-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // -gz=zlib compressed .debug_* sections.
    let compressed = dir.join("lib-compressed.so");
    let status = Command::new("gcc")
        .args(["-g", "-gz=zlib", "-O2", "-fPIC", "-shared"])
        .arg(fixture("fixture.c"))
        .arg("-o")
        .arg(&compressed)
        .status()
        .unwrap();
    assert!(status.success());
    let contract = extract(&compressed, None).unwrap();
    assert_eq!(kawim::contract_coverage(&contract).signatures, 10);

    // Split debug file via objcopy --only-keep-debug + stripped binary.
    let full = dir.join("lib-full.so");
    let debug_file = dir.join("lib-full.so.debug");
    let stripped = dir.join("lib-stripped.so");
    assert!(Command::new("gcc")
        .args(["-g", "-O2", "-fPIC", "-shared"])
        .arg(fixture("fixture.c"))
        .arg("-o")
        .arg(&full)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("objcopy")
        .arg("--only-keep-debug")
        .arg(&full)
        .arg(&debug_file)
        .status()
        .unwrap()
        .success());
    std::fs::copy(&full, &stripped).unwrap();
    assert!(Command::new("strip")
        .arg(&stripped)
        .status()
        .unwrap()
        .success());

    // Stripped alone: no signatures, honestly reported.
    let contract = extract(&stripped, None).unwrap();
    let coverage = kawim::contract_coverage(&contract);
    assert_eq!((coverage.signatures, coverage.functions), (0, 10));
    assert_eq!(contract.source.debug_info.as_ref().unwrap().kind, "none");

    // With --debug-info: full coverage, external-file origin.
    let options = ExtractOptions {
        debug_info: Some(debug_file),
        pdb: None,
    };
    let contract = extract_with_options(&stripped, None, &options).unwrap();
    assert_eq!(kawim::contract_coverage(&contract).signatures, 10);
    assert_eq!(
        contract.source.debug_info.as_ref().unwrap().origin,
        "external-file"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn breakage_pairs_are_breaking() {
    let old = extract(&fixture("c_gcc_o2.so"), None).unwrap();
    for name in ["c_break_param.so", "c_break_return.so"] {
        let new = extract(&fixture(name), None).unwrap();
        let report = compare_contracts(&old, &new);
        assert!(report.has_breaking(), "{name}: {:?}", report.changes);
        assert!(
            report
                .changes
                .iter()
                .any(|c| c.change == "signature_changed" && c.symbol == "process"),
            "{name}: {:?}",
            report.changes
        );
    }
}

#[test]
fn rename_pairs_are_compatible_not_breaking() {
    let old = extract(&fixture("c_gcc_o2.so"), None).unwrap();
    for name in ["c_param_rename.so", "c_typedef_rename.so"] {
        let new = extract(&fixture(name), None).unwrap();
        let report = compare_contracts(&old, &new);
        assert_eq!(report.summary.breaking, 0, "{name}: {:?}", report.changes);
        assert!(
            report.changes.iter().any(|c| c.change == "signature_note"),
            "{name} should note the rename: {:?}",
            report.changes
        );
    }
}

#[test]
fn stripped_new_binary_is_suspicious_not_breaking() {
    let old = extract(&fixture("c_gcc_o2.so"), None).unwrap();
    let new = extract(&fixture("c_stripped.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert_eq!(report.summary.breaking, 0, "{:?}", report.changes);
    let unverifiable = report
        .changes
        .iter()
        .filter(|c| c.change == "signature_unverifiable")
        .count();
    assert_eq!(unverifiable, 10);
    assert_eq!(report.signature_coverage.contract.signatures, 10);
    assert_eq!(report.signature_coverage.current.signatures, 0);
    assert_eq!(report.signature_coverage.current.functions, 10);
}

#[test]
fn v1_contract_verifies_without_signature_diffing() {
    let yaml = "\
schema_version: 1
tool: kawim
tool_version: 0.2.0
source: {file: libfixture.so, format: ELF}
symbols:
- name: process
  kind: function
  binding: global
  default_version: true
  arch: x86_64
  size: 17
  constants: []
";
    let old = parse_contract(yaml).unwrap();
    let new = extract(&fixture("c_gcc_o2.so"), None).unwrap();
    let report = compare_contracts(&old, &new);
    assert!(
        report
            .changes
            .iter()
            .all(|c| !c.change.starts_with("signature")),
        "v1 contracts skip signature diffing: {:?}",
        report.changes
    );
}

#[test]
fn v2_contract_round_trip_and_determinism() {
    let contract = extract(&fixture("c_gcc_o2.so"), None).unwrap();
    let yaml = contract.to_yaml().unwrap();
    assert!(yaml.contains("schema_version: 2"));
    let parsed = parse_contract(&yaml).unwrap();
    assert_eq!(parsed, contract);
    assert_eq!(parsed.to_yaml().unwrap(), yaml, "byte-identical round trip");
    let again = extract(&fixture("c_gcc_o2.so"), None).unwrap();
    assert_eq!(again.to_yaml().unwrap(), yaml, "deterministic extract");
}

#[test]
fn macho_dsym_auto_discovery_and_explicit() {
    let dylib = fixture("macho/libf.dylib");
    let contract = extract(&dylib, None).unwrap();
    let coverage = kawim::contract_coverage(&contract);
    assert_eq!((coverage.signatures, coverage.functions), (2, 2));
    assert_eq!(contract.source.debug_info.as_ref().unwrap().origin, "dsym");
    let process = signature_of(&contract, "_process");
    assert_eq!(process.display(), "int (const char*, size_t)");

    // Explicit .dSYM bundle.
    let options = ExtractOptions {
        debug_info: Some(fixture("macho/libf.dylib.dSYM")),
        pdb: None,
    };
    let contract = extract_with_options(&dylib, None, &options).unwrap();
    assert_eq!(kawim::contract_coverage(&contract).signatures, 2);
    assert_eq!(contract.source.debug_info.as_ref().unwrap().origin, "dsym");

    // Explicit DWARF file inside the bundle.
    let options = ExtractOptions {
        debug_info: Some(fixture(
            "macho/libf.dylib.dSYM/Contents/Resources/DWARF/libf.dylib",
        )),
        pdb: None,
    };
    let contract = extract_with_options(&dylib, None, &options).unwrap();
    assert_eq!(kawim::contract_coverage(&contract).signatures, 2);
    assert_eq!(
        contract.source.debug_info.as_ref().unwrap().origin,
        "external-file"
    );
}

#[test]
fn hostile_debug_inputs_are_clean_errors() {
    // Nonexistent --debug-info.
    let options = ExtractOptions {
        debug_info: Some(fixture("does-not-exist.dSYM")),
        pdb: None,
    };
    assert!(extract_with_options(&fixture("c_gcc_o2.so"), None, &options).is_err());

    // Split DWARF is an explicit error, not half-support.
    let options = ExtractOptions {
        debug_info: Some(fixture("libfoo.dwp")),
        pdb: None,
    };
    let err = extract_with_options(&fixture("c_gcc_o2.so"), None, &options).unwrap_err();
    assert!(format!("{err:#}").contains("split DWARF"), "{err:#}");

    // --pdb in v0.3 is an explicit error.
    let options = ExtractOptions {
        debug_info: None,
        pdb: Some(fixture("libfoo.pdb")),
    };
    let err = extract_with_options(&fixture("c_gcc_o2.so"), None, &options).unwrap_err();
    assert!(format!("{err:#}").contains("PDB"), "{err:#}");

    // Truncated binary with DWARF: clean error, no panic.
    let bytes = std::fs::read(fixture("c_gcc_o2.so")).unwrap();
    for cut in [bytes.len() / 2, bytes.len() - 10, 100] {
        let _ = kawim::extract_bytes(&bytes[..cut], "truncated.so");
    }
    // Corrupted .debug_info bytes: clean error or unresolved, no panic.
    let mut corrupted = bytes.clone();
    for byte in corrupted.iter_mut().skip(bytes.len() / 3).take(4096) {
        *byte = byte.wrapping_add(0x5a);
    }
    let _ = kawim::extract_bytes(&corrupted, "corrupted.so");
}

#[test]
fn atomic_contract_write_leaves_no_partial_or_temp() {
    let dir = std::env::temp_dir().join(format!("kawim-atomic-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("out.contract.yaml");
    kawim::write_contract_atomic(&target, "schema_version: 2\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "schema_version: 2\n"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");

    // Writing into a nonexistent directory errors cleanly.
    let bad = dir.join("no-such-dir").join("out.yaml");
    assert!(kawim::write_contract_atomic(&bad, "x").is_err());
    assert!(!bad.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inspect_signatures_json_and_default_schema_unchanged() {
    let exe = env!("CARGO_BIN_EXE_kawim");
    // Default inspect: no signature/debug_info fields.
    let out = Command::new(exe)
        .args(["inspect", "--json"])
        .arg(fixture("c_gcc_o2.so"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(value.get("debug_info").is_none());
    assert!(value["symbols"][0].get("signature").is_none());

    // --signatures: coverage + per-symbol signatures.
    let out = Command::new(exe)
        .args(["inspect", "--json", "--signatures"])
        .arg(fixture("c_gcc_o2.so"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["debug_info"]["signatures"], 10);
    assert_eq!(value["debug_info"]["functions"], 10);
    assert_eq!(value["debug_info"]["kind"], "dwarf");
    let process = value["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "process")
        .unwrap();
    assert_eq!(process["signature"]["return_type"], "int");
    assert_eq!(
        process["signature"]["parameters"][1]["type"],
        "unsigned long"
    );
    assert_eq!(
        process["signature"]["parameters"][1]["declared_type"],
        "size_t"
    );

    // Text format shows coverage and signatures.
    let out = Command::new(exe)
        .args(["inspect", "--signatures"])
        .arg(fixture("c_gcc_o2.so"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Signatures: 10/10"), "{stdout}");
    assert!(stdout.contains("int (const char*, size_t)"), "{stdout}");
}

#[test]
fn verify_breaking_signature_exit_2_via_cli() {
    let dir = std::env::temp_dir().join(format!("kawim-verify-sig-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let contract_path = dir.join("c.contract.yaml");
    let exe = env!("CARGO_BIN_EXE_kawim");
    let out = Command::new(exe)
        .arg("extract")
        .arg(fixture("c_gcc_o2.so"))
        .arg("--output")
        .arg(&contract_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("signatures for 10/10"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new(exe)
        .arg("verify")
        .arg(fixture("c_break_param.so"))
        .arg("--against")
        .arg(&contract_path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("signature changed"), "{stdout}");
    assert!(stdout.contains("Signatures: 10/10"), "{stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn arm64_dwarf_signatures() {
    // DWARF signatures are architecture-independent even though
    // constant extraction is x86-only.
    let contract = extract(&fixture("c_clang_arm64.so"), None).unwrap();
    let coverage = kawim::contract_coverage(&contract);
    assert_eq!((coverage.signatures, coverage.functions), (10, 10));
    assert_eq!(
        signature_of(&contract, "process").display(),
        "int (const char*, size_t)"
    );
    assert!(contract
        .symbols
        .iter()
        .all(|s| s.constants.is_empty() && s.arch.as_deref() == Some("arm64")));
}

#[test]
fn strict_verify_cli_exit_codes_and_formats() {
    let dir = std::env::temp_dir().join(format!("kawim-strict-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let contract_path = dir.join("c.contract.yaml");
    let exe = env!("CARGO_BIN_EXE_kawim");
    let out = Command::new(exe)
        .arg("extract")
        .arg(fixture("c_gcc_o2.so"))
        .arg("--output")
        .arg(&contract_path)
        .output()
        .unwrap();
    assert!(out.status.success());

    let verify = |extra: &[&str]| {
        Command::new(exe)
            .arg("verify")
            .arg(fixture("c_stripped.so"))
            .arg("--against")
            .arg(&contract_path)
            .args(extra)
            .output()
            .unwrap()
    };

    // Default: suspicious, exit 0.
    let out = verify(&[]);
    assert_eq!(out.status.code(), Some(0));
    // Strict: breaking, exit 2, in text/markdown/json.
    let out = verify(&["--strict-signatures"]);
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Strict signatures: on"), "{stdout}");
    assert!(
        stdout.contains("signature unverifiable in strict mode"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Result: FAILED (strict mode: 10 signature(s) unverifiable)"),
        "{stdout}"
    );
    let out = verify(&["--strict-signatures", "--format", "markdown"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Strict signatures: on"));
    let out = verify(&["--strict-signatures", "--format", "json"]);
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["strict_signatures"], true);
    assert_eq!(value["summary"]["breaking"], 10);
    assert_eq!(value["summary"]["strict_reclassified"], 10);
    assert_eq!(value["changes"][0]["strict_reclassified"], true);

    // Strict with debug info supplied passes.
    let out = Command::new(exe)
        .arg("verify")
        .arg(fixture("c_stripped.so"))
        .arg("--against")
        .arg(&contract_path)
        .arg("--strict-signatures")
        .arg("--debug-info")
        .arg(fixture("c_gcc_o2.so"))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Coverage gate: stripped is 0/10, fails at 1, passes at 0.
    let out = verify(&["--min-signature-coverage", "1"]);
    assert_eq!(out.status.code(), Some(2));
    let out = verify(&["--min-signature-coverage", "0"]);
    assert_eq!(out.status.code(), Some(0));
    // Invalid coverage values are exit 1.
    for bad in ["-1", "101", "95.5", "abc"] {
        let out = verify(&["--min-signature-coverage", bad]);
        assert_eq!(out.status.code(), Some(1), "value {bad}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--min-signature-coverage"),
            "value {bad}"
        );
    }

    // Schema v1 + strict: exit 1; v1 + coverage only: runs.
    let v1_path = dir.join("v1.yaml");
    std::fs::write(
        &v1_path,
        "schema_version: 1\ntool: kawim\ntool_version: 0.2.0\nsource: {file: libfixture.so, format: ELF}\nsymbols:\n- name: process\n  kind: function\n  binding: global\n  default_version: true\n  arch: x86_64\n  size: 17\n  constants: []\n",
    )
    .unwrap();
    let out = Command::new(exe)
        .arg("verify")
        .arg(fixture("c_gcc_o2.so"))
        .arg("--against")
        .arg(&v1_path)
        .arg("--strict-signatures")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("re-extract"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new(exe)
        .arg("verify")
        .arg(fixture("c_gcc_o2.so"))
        .arg("--against")
        .arg(&v1_path)
        .arg("--min-signature-coverage")
        .arg("100")
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(1));

    // Schema v2 with zero signatures + strict: exit 1.
    let stripped_contract = dir.join("stripped.contract.yaml");
    let out = Command::new(exe)
        .arg("extract")
        .arg(fixture("c_stripped.so"))
        .arg("--output")
        .arg(&stripped_contract)
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = Command::new(exe)
        .arg("verify")
        .arg(fixture("c_stripped.so"))
        .arg("--against")
        .arg(&stripped_contract)
        .arg("--strict-signatures")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));

    let _ = std::fs::remove_dir_all(&dir);
}
