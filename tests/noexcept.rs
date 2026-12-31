//! noexcept provenance from unwind/LSDA evidence (ELF).
#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

fn build(dir: &std::path::Path, name: &str, src: &str) -> PathBuf {
    let cpp = dir.join(format!("{name}.cpp"));
    let so = dir.join(format!("lib{name}.so"));
    std::fs::write(&cpp, src).unwrap();
    let status = Command::new("g++")
        .args(["-shared", "-fPIC", "-O2", "-g", "-o"])
        .arg(&so)
        .arg(&cpp)
        .status()
        .unwrap();
    assert!(status.success());
    so
}

const CALLEE: &str = "void may_throw();\n";

#[test]
fn noexcept_provenance_recorded_and_disappearance_suspicious() {
    let dir = std::env::temp_dir().join(format!("kawim-noexcept-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Separate TU for callee so it cannot be inlined/proven.
    let callee = dir.join("callee.cpp");
    std::fs::write(&callee, "void may_throw() {}\n").unwrap();
    let old_src = format!(
        "{CALLEE} void caller() noexcept {{ may_throw(); }}\nint leaf() noexcept {{ return 1; }}\n"
    );
    let new_src =
        format!("{CALLEE} void caller() {{ may_throw(); }}\nint leaf() noexcept {{ return 1; }}\n");
    let build2 = |name: &str, src: &str| {
        let cpp = dir.join(format!("{name}.cpp"));
        let so = dir.join(format!("lib{name}.so"));
        std::fs::write(&cpp, src).unwrap();
        let status = Command::new("g++")
            .args(["-shared", "-fPIC", "-O2", "-g", "-o"])
            .arg(&so)
            .arg(&cpp)
            .arg(&callee)
            .status()
            .unwrap();
        assert!(status.success());
        so
    };
    let _ = build;
    let old = build2("old", &old_src);
    let new = build2("new", &new_src);
    let contract = kawim::extract(&old, None).unwrap();
    let caller = contract
        .symbols
        .iter()
        .find(|s| s.name.contains("caller"))
        .expect("caller symbol");
    assert!(
        caller.noexcept_proven,
        "gcc noexcept caller must carry proven provenance: {caller:?}"
    );
    let leaf = contract
        .symbols
        .iter()
        .find(|s| s.name.contains("leaf"))
        .expect("leaf symbol");
    assert!(!leaf.noexcept_proven, "leaf is ambiguous, never proven");
    let report = kawim::verify(&new, &contract).unwrap();
    let text = kawim::render_verify_text(&report);
    assert!(
        text.contains("noexcept provenance lost"),
        "disappearance must be suspicious: {text}"
    );
    assert_eq!(report.summary.breaking, 0, "never breaking: {text}");
    std::fs::remove_dir_all(&dir).ok();
}
