use std::process::Command;

fn kawim() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kawim"))
}

#[test]
fn help_and_version_work() {
    let out = kawim().arg("--help").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("inspect"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("extract"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("verify"));

    let out = kawim().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("kawim"));
}

#[test]
fn missing_file_is_a_graceful_error() {
    let out = kawim()
        .args(["inspect", "definitely-does-not-exist-12345.so"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error:"), "stderr was: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr was: {stderr}");
}

#[test]
fn malformed_file_is_a_graceful_error() {
    let dir = std::env::temp_dir().join(format!("kawim-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("not-a-binary.txt");
    std::fs::write(&path, b"hello, this is plain text, not a binary").unwrap();

    let out = kawim().arg("inspect").arg(&path).output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error:"), "stderr was: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr was: {stderr}");

    // Truncated ELF: magic bytes, then nothing.
    let path = dir.join("truncated.so");
    std::fs::write(&path, b"\x7fELF\x02\x01\x01\x00\x00\x00").unwrap();
    let out = kawim().arg("inspect").arg(&path).output().unwrap();
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inspecting_own_binary_emits_valid_json() {
    // The test binary itself is a real ELF/PE/Mach-O on every CI platform,
    // so this needs no fixture files and no system library paths.
    let exe = std::env::current_exe().unwrap();
    let out = kawim()
        .arg("inspect")
        .arg(&exe)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(value["format"].is_string());
    assert_eq!(
        value["count"].as_u64().unwrap() as usize,
        value["symbols"].as_array().unwrap().len()
    );
}

#[test]
fn filter_that_matches_nothing_yields_zero() {
    let exe = std::env::current_exe().unwrap();
    let out = kawim()
        .arg("inspect")
        .arg(&exe)
        .args(["--filter", "zzz_no_such_symbol_zzz", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["count"], 0);
    assert_eq!(value["symbols"].as_array().unwrap().len(), 0);
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("kawim-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn extract_then_verify_self_is_ok() {
    let dir = temp_dir("extract-verify");
    let contract = dir.join("self.contract.yaml");
    let exe = std::env::current_exe().unwrap();

    let out = kawim()
        .arg("extract")
        .arg(&exe)
        .arg("--output")
        .arg(&contract)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let yaml = std::fs::read_to_string(&contract).unwrap();
    assert!(yaml.contains("schema_version: 4"), "yaml was:\n{yaml}");
    assert!(yaml.contains("tool: kawim"), "yaml was:\n{yaml}");

    let out = kawim()
        .arg("verify")
        .arg(&exe)
        .arg("--against")
        .arg(&contract)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("0 breaking"), "stdout was: {stdout}");

    // JSON format is machine-readable with the same summary.
    let out = kawim()
        .arg("verify")
        .arg(&exe)
        .arg("--against")
        .arg(&contract)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["summary"]["breaking"], 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_missing_symbol_is_breaking_exit_2() {
    let dir = temp_dir("verify-breaking");
    let contract = dir.join("fake.contract.yaml");
    // The contract format must match the test binary's own format:
    // verify rejects format mismatches with exit 1 (audit item 3).
    let format = if cfg!(target_os = "windows") {
        "PE"
    } else if cfg!(target_os = "macos") {
        "Mach-O"
    } else {
        "ELF"
    };
    std::fs::write(
        &contract,
        format!(
            "\
schema_version: 1
tool: kawim
tool_version: 0.2.0
source: {{file: libfoo.so, format: {format}}}
symbols:
- name: kawim_fake_missing_symbol
  kind: function
  binding: global
  default_version: true
  size: 16
  constants: []
",
        ),
    )
    .unwrap();
    let exe = std::env::current_exe().unwrap();
    let out = kawim()
        .arg("verify")
        .arg(&exe)
        .arg("--against")
        .arg(&contract)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("BREAKING"), "stdout was: {stdout}");
    assert!(
        stdout.contains("kawim_fake_missing_symbol"),
        "stdout was: {stdout}"
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains("panicked"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_contract_is_exit_1() {
    let dir = temp_dir("verify-malformed");
    let contract = dir.join("bad.contract.yaml");
    std::fs::write(&contract, "schema_version: 99\nsymbols: [").unwrap();
    let exe = std::env::current_exe().unwrap();
    let out = kawim()
        .arg("verify")
        .arg(&exe)
        .arg("--against")
        .arg(&contract)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error:"), "stderr was: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr was: {stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extract_to_stdout_is_yaml() {
    let exe = std::env::current_exe().unwrap();
    let out = kawim().arg("extract").arg(&exe).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("schema_version: 4"), "stdout was: {stdout}");
    // Basename only, never an absolute path in the contract.
    assert!(!stdout.contains("/home/"), "stdout was: {stdout}");
}
