//! Regression tests for the 2026-12-30 security audit fixes.
//! Each test failed (or hung / timed out) before its fix.

#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
use kawim::write_contract_atomic;
use kawim::{
    compare_contracts, parse_contract, render_verify_markdown, render_verify_text, Aggregate,
    Contract, ContractSource, ContractSymbol,
};

fn contract(symbols: Vec<ContractSymbol>, aggregates: Vec<Aggregate>) -> Contract {
    Contract {
        schema_version: kawim::CONTRACT_SCHEMA_VERSION,
        tool: "kawim".to_string(),
        tool_version: "0.6.1".to_string(),
        source: ContractSource {
            file: "libfoo.so".to_string(),
            format: "ELF".to_string(),
            library_name: None,
            debug_info: None,
        },
        symbols,
        aggregates,
        public_types: Vec::new(),
        suppressed_types: Vec::new(),
        transient_notes: Vec::new(),
    }
}

fn sym(name: &str) -> ContractSymbol {
    ContractSymbol {
        name: name.to_string(),
        kind: "function".to_string(),
        binding: "global".to_string(),
        version: None,
        default_version: true,
        arch: Some("x86_64".to_string()),
        size: 64,
        constants: Vec::new(),
        signature: None,
        noexcept_proven: false,
    }
}

fn agg(kind: &str, name: &str) -> Aggregate {
    Aggregate {
        name: format!("{kind} {name}"),
        kind: kind.to_string(),
        size: Some(8),
        alignment: None,
        by_value: false,
        reachability: "by_value".to_string(),
        public_signal: false,
        public_signal_reason: None,
        decl_file: None,
        resolved: true,
        bases: Vec::new(),
        members: Vec::new(),
        virtual_functions: None,
    }
}

// M1: special files must be rejected promptly, never read unbounded.
#[cfg(unix)]
#[test]
fn inspect_dev_zero_errors_promptly() {
    let start = Instant::now();
    let result = kawim::inspect(Path::new("/dev/zero"), None);
    assert!(result.is_err(), "/dev/zero must be rejected");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "rejection must be prompt, took {:?}",
        start.elapsed()
    );
    let msg = format!("{:#}", result.unwrap_err());
    assert!(
        msg.contains("not a regular file") || msg.contains("too large"),
        "unexpected error: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn extract_dev_zero_errors_promptly() {
    let start = Instant::now();
    assert!(kawim::extract(Path::new("/dev/zero"), None).is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
}

// M1 (contract path via CLI): verify --against /dev/zero must error
// promptly instead of reading forever.
#[cfg(unix)]
#[test]
fn cli_verify_against_dev_zero_errors_promptly() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/c_gcc_o2.so");
    let start = Instant::now();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_kawim"))
        .arg("verify")
        .arg(&fixture)
        .arg("--against")
        .arg("/dev/zero")
        .output()
        .expect("run kawim");
    assert!(!out.status.success(), "verify against /dev/zero must fail");
    assert!(start.elapsed() < Duration::from_secs(10));
}

// M3: terminal escape injection through symbol names / details must
// be neutralized in text and markdown reports.
#[test]
fn reports_sanitize_terminal_escapes() {
    let evil = "evil\u{1b}]8;;https://example.invalid\u{7}link\u{1b}]8;;\u{7}\u{1b}[31mred\nfake-line\r\ttab\u{85}\u{202e}";
    let old = contract(vec![sym(evil)], Vec::new());
    let new = contract(Vec::new(), Vec::new());
    let report = compare_contracts(&old, &new);
    for rendered in [render_verify_text(&report), render_verify_markdown(&report)] {
        assert!(
            !rendered.contains('\u{1b}'),
            "raw ESC leaked into report: {rendered:?}"
        );
        assert!(!rendered.contains('\u{7}'), "raw BEL leaked");
        assert!(!rendered.contains('\u{85}'), "raw C1 control leaked");
        assert!(!rendered.contains('\u{202e}'), "bidi override leaked");
        assert!(
            !rendered.contains("\nfake-line"),
            "embedded newline forged a report line"
        );
        // The name is still visible, escaped rather than dropped.
        assert!(rendered.contains("evil"), "symbol name should remain");
    }
}

// M2: deeply nested YAML must be rejected by a cheap depth pre-check,
// not fed to the quadratic parser path.
#[test]
fn deeply_nested_yaml_rejected_promptly() {
    let depth = 20_000;
    let mut yaml = String::from("schema_version: ");
    yaml.push_str(&"[".repeat(depth));
    yaml.push_str(&"]".repeat(depth));
    yaml.push('\n');
    let start = Instant::now();
    let result = parse_contract(&yaml);
    assert!(result.is_err(), "deeply nested YAML must be rejected");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "rejection must be prompt, took {:?}",
        start.elapsed()
    );
    let msg = format!("{:#}", result.unwrap_err());
    assert!(
        msg.contains("nesting") || msg.contains("depth"),
        "error should name the nesting limit: {msg}"
    );
}

// M2 guard: legitimate contracts (real nesting depth) still parse, and
// brackets inside quoted strings do not count as nesting.
#[test]
fn normal_contract_still_parses() {
    let c = contract(vec![sym("foo[bar]")], vec![agg("struct", "Point")]);
    let yaml = c.to_yaml().unwrap();
    let parsed = parse_contract(&yaml).unwrap();
    assert_eq!(parsed.symbols.len(), 1);
    assert_eq!(parsed.aggregates.len(), 1);
}

// m1: struct<->class pairing must not be quadratic.
#[test]
fn struct_class_pairing_scales() {
    let n = 20_000;
    let old = contract(
        Vec::new(),
        (0..n).map(|i| agg("struct", &format!("T{i}"))).collect(),
    );
    let new = contract(
        Vec::new(),
        (0..n).map(|i| agg("class", &format!("T{i}"))).collect(),
    );
    let start = Instant::now();
    let report = compare_contracts(&old, &new);
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "pairing {n} aggregates took {:?} (quadratic?)",
        start.elapsed()
    );
    // Every struct paired with its class twin: no removed/added storm.
    assert_eq!(report.summary.breaking, 0, "{:?}", report.summary);
}

// m5: atomic contract write preserves an existing file's permissions.
#[cfg(unix)]
#[test]
fn atomic_write_preserves_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("kawim-audit-sec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("contract.yaml");
    std::fs::write(&path, "old\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    write_contract_atomic(&path, "new\n").unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "existing permissions must be preserved");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "new\n");
    let _ = std::fs::remove_dir_all(&dir);
}
