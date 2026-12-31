//! Behavioral witness tests (Linux): compile old/new libraries and
//! drive the opt-in `kawim witness` subcommand.

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
fn build(dir: &Path, name: &str, src: &str) -> PathBuf {
    let c = dir.join(format!("{name}.c"));
    let so = dir.join(format!("lib{name}.so"));
    std::fs::write(&c, src).unwrap();
    let out = Command::new("gcc")
        .args(["-g", "-O0", "-fPIC", "-shared", "-o"])
        .arg(&so)
        .arg(&c)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gcc: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    so
}

#[cfg(target_os = "linux")]
fn witness(old: &Path, new: &Path, extra: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_kawim"))
        .arg("witness")
        .arg("--old")
        .arg(old)
        .arg("--new")
        .arg(new)
        .args(extra)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[cfg(target_os = "linux")]
const OLD: &str = r#"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
int classify(int x) { return x > 1000 ? 1 : 0; }
int same_fn(int x) { return x * 3 + 1; }
int lib_version_number(void) { return 100; }
int crashy(int x) { if (x == 13) { volatile int *p = 0; return *p; } return x; }
int rand_val(int x) { (void)x; return rand(); }
int errno_fn(int x) { errno = 0; return x > 0 ? 1 : -1; }
int fill_buf(char *buf, int n) { if (n > 4) n = 4; memset(buf, 'A', n); return n; }
"#;

#[cfg(target_os = "linux")]
const NEW: &str = r#"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
int classify(int x) { return x > 2000 ? 1 : 0; }
int same_fn(int x) { return x * 3 + 1; }
int lib_version_number(void) { return 200; }
int crashy(int x) { return x; }
int rand_val(int x) { (void)x; return rand(); }
int errno_fn(int x) { if (x > 0) { errno = 2; return 1; } errno = 0; return -1; }
int fill_buf(char *buf, int n) { if (n > 4) n = 4; memset(buf, 'A', n); return n; }
"#;

#[cfg(target_os = "linux")]
fn pair() -> (PathBuf, PathBuf, PathBuf) {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("kawim-witness-test-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let old = build(&dir, "wold", OLD);
    let new = build(&dir, "wnew", NEW);
    (dir, old, new)
}

#[cfg(target_os = "linux")]
#[test]
fn witness_finds_threshold_break_via_constants() {
    let (_d, old, new) = pair();
    let (code, text) = witness(&old, &new, &["--symbol", "classify"]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("breaking, proven"), "{text}");
    assert!(text.contains("1001"), "constant+1 input: {text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_compatible_pair_exit_0_not_called_compatible() {
    let (_d, old, _new) = pair();
    let (code, text) = witness(&old, &old, &["--symbol", "same_fn"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("no witness found"), "{text}");
    assert!(!text.contains("Result: OK"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_version_function_is_expected_change_not_breaking() {
    let (_d, old, new) = pair();
    let (code, text) = witness(&old, &new, &["--symbol", "lib_version_number"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("expected"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_crash_attributed_and_proven() {
    let (_d, old, new) = pair();
    // old crashes on 13, new returns: proven difference. Also reverse
    // direction (new crashes) must be breaking-proven.
    let (code, text) = witness(&new, &old, &["--symbol", "crashy"]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("crash"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_nondeterministic_and_errno_success_no_false_witness() {
    let (_d, old, new) = pair();
    let (code, text) = witness(
        &old,
        &new,
        &[
            "--symbol", "rand_val", "--symbol", "errno_fn", "--symbol", "fill_buf",
        ],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("nondeterministic"), "{text}");
}

#[cfg(not(target_os = "linux"))]
#[test]
fn witness_unsupported_platform_is_explicit_error() {
    let options = kawim::WitnessOptions::default();
    let err = kawim::witness(
        std::path::Path::new("old.so"),
        std::path::Path::new("new.so"),
        &options,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("not supported"), "{err:#}");
}

#[cfg(target_os = "linux")]
fn fresh_dir(tag: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1000);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "kawim-witness-test-{}-{tag}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(target_os = "linux")]
#[test]
fn witness_relative_paths_work() {
    let (dir, _old, _new) = pair();
    let out = Command::new(env!("CARGO_BIN_EXE_kawim"))
        .current_dir(&dir)
        .args([
            "witness",
            "--old",
            "libwold.so",
            "--new",
            "libwnew.so",
            "--symbol",
            "classify",
        ])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(text.contains("breaking, proven"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_unloadable_library_is_run_error_not_crash_witness() {
    let dir = fresh_dir("unloadable");
    let old = build(&dir, "uold", "int f(int x) { return x + 1; }\n");
    let new = build(
        &dir,
        "unew",
        "extern int missing_fn(int);\nint f(int x) { return missing_fn(x); }\n",
    );
    let (code, text) = witness(&old, &new, &["--symbol", "f"]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("cannot load"), "{text}");
    assert!(!text.contains("breaking, proven"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_wrong_arch_and_pe_are_run_errors() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for name in ["c_clang_arm64.so", "pe_c_o2.dll"] {
        let lib = fixtures.join(name);
        let (code, text) = witness(&lib, &lib, &[]);
        assert_eq!(code, 1, "{name}: {text}");
        assert!(text.contains("cannot load"), "{name}: {text}");
        assert!(!text.contains("breaking, proven"), "{name}: {text}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn witness_printing_library_cannot_forge_replies() {
    let dir = fresh_dir("printing");
    let src = r#"
#include <stdio.h>
int noisy(int x) {
    printf("999\t0\t\n");
    printf("0\t0\t\n");
    for (int i = 0; i < 20000; i++) printf("flood line %d padding padding padding\n", i);
    fflush(stdout);
    fprintf(stderr, "12345\t0\t\n");
    return x + 1;
}
"#;
    let lib = build(&dir, "noisy", src);
    let (code, text) = witness(&lib, &lib, &["--symbol", "noisy"]);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("breaking, proven"), "{text}");
    // And a real difference behind the noise is still found with the
    // true return values, not the forged printed ones.
    let changed = build(&dir, "noisy2", &src.replace("x + 1", "x + 2"));
    let (code, text) = witness(&lib, &changed, &["--symbol", "noisy"]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("breaking, proven"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_identical_stateful_library_does_not_prove() {
    let dir = fresh_dir("stateful");
    // Returns 0 for the first two calls, then grows: an asymmetric
    // repeat check (old called twice per input, new once) makes the
    // old side run ahead and fabricates a difference.
    let src = "int counter_fn(int x) { static int c; (void)x; c++; return c <= 10 ? 0 : 1; }\n";
    let lib = build(&dir, "stateful", src);
    let (code, text) = witness(&lib, &lib, &["--symbol", "counter_fn"]);
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("breaking, proven"), "{text}");
    assert!(
        text.contains("nondeterministic") || text.contains("no behavioral difference"),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn witness_conversion_rate_and_inversion_are_not_version_functions() {
    let dir = fresh_dir("conversion");
    let old = build(
        &dir,
        "cold",
        "int conversion_rate(int x) { return x * 2; }\nint inversion(int x) { return x + 1; }\n",
    );
    let new = build(
        &dir,
        "cnew",
        "int conversion_rate(int x) { return x * 3; }\nint inversion(int x) { return x + 2; }\n",
    );
    let (code, text) = witness(
        &old,
        &new,
        &["--symbol", "conversion_rate", "--symbol", "inversion"],
    );
    assert_eq!(code, 2, "{text}");
    assert_eq!(text.matches("breaking, proven").count(), 2, "{text}");
    assert!(!text.contains("expected change (version"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_budget_and_timeout_zero_are_errors() {
    let (_d, old, new) = pair();
    for extra in [&["--budget", "0"][..], &["--timeout", "0"][..]] {
        let (code, text) = witness(&old, &new, extra);
        assert_eq!(code, 1, "{extra:?}: {text}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn witness_typo_symbol_is_error_and_duplicates_deduped() {
    let (_d, old, new) = pair();
    let (code, text) = witness(&old, &new, &["--symbol", "classfy"]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("classfy"), "{text}");
    let (code, text) = witness(
        &old,
        &new,
        &[
            "--symbol", "same_fn", "--symbol", "same_fn", "--format", "json",
        ],
    );
    assert_eq!(code, 0, "{text}");
    let json_start = text.find('{').unwrap();
    let value: serde_json::Value = serde_json::Deserializer::from_str(&text[json_start..])
        .into_iter()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(value["symbols"].as_array().unwrap().len(), 1, "{text}");
    assert!(
        value["selection"]
            .as_str()
            .unwrap_or("")
            .contains("explicit"),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn witness_markdown_format_is_markdown() {
    let (_d, old, new) = pair();
    let (code, text) = witness(
        &old,
        &new,
        &["--symbol", "classify", "--format", "markdown"],
    );
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("# Behavioral witnesses"), "{text}");
    assert!(text.contains("| Symbol |"), "{text}");
    assert!(text.contains("not a sandbox"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_float_and_function_pointer_signatures_skipped_with_reason() {
    let dir = fresh_dir("floatskip");
    let old = build(
        &dir,
        "fold",
        "float scale_f(float x) { return x * 2.0f; }\nlong double scale_ld(long double x) { return x * 2.0L; }\nint apply_cb(int (*cb)(int)) { return cb ? cb(3) : 0; }\n",
    );
    let new = build(
        &dir,
        "fnew",
        "float scale_f(float x) { return x * 3.0f; }\nlong double scale_ld(long double x) { return x * 3.0L; }\nint apply_cb(int (*cb)(int)) { return cb ? cb(4) : 1; }\n",
    );
    let (code, text) = witness(
        &old,
        &new,
        &[
            "--symbol", "scale_f", "--symbol", "scale_ld", "--symbol", "apply_cb",
        ],
    );
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("float"), "{text}");
    assert!(text.contains("long double"), "{text}");
    assert!(text.contains("function pointer"), "{text}");
    assert!(!text.contains("breaking, proven"), "{text}");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_unsafe_probe_guessed_signature_is_flagged() {
    let dir = fresh_dir("probe");
    let old = build(&dir, "pold", "int probe_me(int x) { return x + 1; }\n");
    let new = build(&dir, "pnew", "int probe_me(int x) { return x + 2; }\n");
    for lib in [&old, &new] {
        let out = Command::new("strip").arg(lib).output().unwrap();
        assert!(out.status.success());
    }
    let (code, text) = witness(
        &old,
        &new,
        &["--symbol", "probe_me", "--unsafe-probe", "--format", "json"],
    );
    assert_eq!(code, 2, "{text}");
    let json_start = text.find('{').unwrap();
    let value: serde_json::Value = serde_json::Deserializer::from_str(&text[json_start..])
        .into_iter()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(value["symbols"][0]["guessed_signature"], true, "{text}");
    assert!(
        value["isolation"]
            .as_str()
            .unwrap_or("")
            .contains("not a sandbox"),
        "{text}"
    );
    assert!(
        value["limitations"].to_string().contains("64 bytes"),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn witness_timeout_kills_grandchildren() {
    let dir = fresh_dir("grandchild");
    let marker = dir.join("grandchild-survived");
    let src = format!(
        r#"
#include <stdio.h>
#include <unistd.h>
int hang_fn(int x) {{
    (void)x;
    if (fork() == 0) {{
        sleep(2);
        FILE *f = fopen("{}", "w");
        if (f) {{ fputs("alive", f); fclose(f); }}
        _exit(0);
    }}
    for (;;) pause();
    return 0;
}}
"#,
        marker.display()
    );
    let lib = build(&dir, "hang", &src);
    let (code, text) = witness(
        &lib,
        &lib,
        &["--symbol", "hang_fn", "--budget", "1", "--timeout", "100"],
    );
    assert_eq!(code, 0, "{text}");
    std::thread::sleep(std::time::Duration::from_millis(2800));
    assert!(!marker.exists(), "grandchild survived timeout kill");
}

#[cfg(target_os = "linux")]
#[test]
fn witness_finds_small_compare_constant_42() {
    // Behavior differs only at x == 42. 42 is below the contract
    // constants magnitude floor (<= 255 excluded as noise), so the
    // witness corpus must learn it from the comparison immediate
    // itself, without changing contract constants.
    let dir = fresh_dir("small42");
    let old = build(
        &dir,
        "gold",
        "int gate42(int x) { return x == 42 ? 1 : 0; }\n",
    );
    let new = build(&dir, "gnew", "int gate42(int x) { (void)x; return 0; }\n");
    let (code, text) = witness(&old, &new, &["--symbol", "gate42"]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("breaking, proven"), "{text}");
    assert!(text.contains("42"), "witness input 42: {text}");
    // The contract itself must not gain the small constant.
    let contract = kawim::extract(&old, None).unwrap();
    let sym = contract
        .symbols
        .iter()
        .find(|s| s.name == "gate42")
        .unwrap();
    assert!(
        !sym.constants.iter().any(|c| c.0 == 42),
        "small compare constant leaked into contract: {:?}",
        sym.constants
    );
}
