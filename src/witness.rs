//! Behavioral witnesses: executable proof of a behavioral
//! difference between two binaries (design-behavioral-witnesses.md).
//!
//! Opt-in only (`kawim witness`); `verify` never executes anything.
//! Target code runs exclusively in a child harness process (this
//! binary in hidden `__witness-harness` mode), one harness per
//! binary, synchronous request/reply so crash/timeout attribution
//! stays exact, respawned after a crash or timeout.
//!
//! The harness is process separation, not a sandbox: target code
//! runs as the same user with full filesystem and network access.
//! It only keeps a crashing or hanging target from taking the
//! comparison down with it, and keeps the reply protocol on a
//! dedicated pipe the target's stdout/stderr cannot forge.
//!
//! Linux only in this version: other platforms get an explicit
//! unsupported-platform error rather than an unsafe fallback.

use std::path::Path;

#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

use anyhow::{anyhow, Result};
use serde::Serialize;

#[cfg(target_os = "linux")]
use crate::contract::{
    compare_contracts, extract_for_witness, ContractSymbol, SmallCompareConstants,
};

/// Options for a witness run.
#[derive(Debug, Clone)]
pub struct WitnessOptions {
    /// Explicit symbols; empty means default selection.
    pub symbols: Vec<String>,
    /// Witness all common exported functions, not only static
    /// suspicious/breaking ones.
    pub all: bool,
    /// Max inputs tried per symbol. Must be at least 1.
    pub budget: usize,
    /// PRNG seed for the randomized input tail.
    pub seed: u64,
    /// Per-call timeout in milliseconds. Must be at least 1.
    pub timeout_ms: u64,
    /// Probe signature-less symbols as zero/single-integer-arg.
    pub unsafe_probe: bool,
}

impl Default for WitnessOptions {
    fn default() -> Self {
        Self {
            symbols: Vec::new(),
            all: false,
            budget: 64,
            seed: 0x006b_6177_696d, // fixed: reproducible witnesses
            timeout_ms: 250,
            unsafe_probe: false,
        }
    }
}

fn validate_options(options: &WitnessOptions) -> Result<()> {
    if options.budget == 0 {
        return Err(anyhow!("--budget must be at least 1"));
    }
    if options.timeout_ms == 0 {
        return Err(anyhow!("--timeout must be at least 1 (millisecond)"));
    }
    if options.timeout_ms > 3_600_000 {
        return Err(anyhow!("--timeout must be at most 3600000 (1 hour)"));
    }
    Ok(())
}

/// One observable outcome of one call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WitnessOutcome {
    /// "returned" | "crash" | "timeout"
    pub class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
    /// Hex of the first 64 bytes of writable pointer buffers
    /// after the call.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub out_buffers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A proven behavioral difference (or expected change).
#[derive(Debug, Clone, Serialize)]
pub struct Witness {
    pub symbol: String,
    /// "breaking_proven" | "expected_change"
    pub class: String,
    pub input: String,
    pub old: WitnessOutcome,
    pub new: WitnessOutcome,
    pub differing_field: String,
}

/// Per-symbol coverage record.
#[derive(Debug, Clone, Serialize)]
pub struct SymbolWitness {
    pub symbol: String,
    pub inputs_tried: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    pub nondeterministic: bool,
    /// True when the signature was guessed by `--unsafe-probe`
    /// (assumed `int f(int)`) instead of read from debug info.
    pub guessed_signature: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<Witness>,
}

/// Whole-run report.
#[derive(Debug, Clone, Serialize)]
pub struct WitnessReport {
    pub old_file: String,
    pub new_file: String,
    pub seed: u64,
    pub timeout_ms: u64,
    pub budget_per_symbol: usize,
    /// How the witnessed symbols were selected (explicit
    /// `--symbol`, `--all`, static suspicious/breaking, or the
    /// bounded default sample), with counts.
    pub selection: String,
    pub isolation: String,
    pub symbols: Vec<SymbolWitness>,
    pub limitations: Vec<String>,
}

impl WitnessReport {
    pub fn proven(&self) -> usize {
        self.symbols
            .iter()
            .filter(|s| {
                s.witness
                    .as_ref()
                    .map(|w| w.class == "breaking_proven")
                    .unwrap_or(false)
            })
            .count()
    }
    /// 2 = proven behavioral difference (gate must not pass),
    /// 0 = no witness found within budget (not "compatible").
    pub fn exit_code(&self) -> u8 {
        if self.proven() > 0 {
            2
        } else {
            0
        }
    }
}

/// Narrow version-reporting exemption: `version` must be a whole
/// name token (`lib_version_number`, `get_version`, `version_string`,
/// `getVersion`), never a substring (`conversion_rate`,
/// `inversion` are ordinary functions).
#[cfg(target_os = "linux")]
fn is_version_function(name: &str) -> bool {
    // Tokenize on '_' and camelCase boundaries.
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for ch in name.chars() {
        if ch == '_' || ch == '-' {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_lower = false;
        } else if ch.is_ascii_uppercase() && prev_lower {
            tokens.push(std::mem::take(&mut current));
            current.push(ch.to_ascii_lowercase());
            prev_lower = false;
        } else {
            prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
            current.push(ch.to_ascii_lowercase());
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens.iter().any(|t| {
        t == "version"
            || t == "libversion"
            || (t.starts_with("version")
                && t.len() > "version".len()
                && t["version".len()..].chars().all(|c| c.is_ascii_digit()))
    })
}

/// Classify a canonical type for calling purposes. `Err` carries
/// the stated skip reason: these types are never called with a
/// guessed/wrong ABI.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ty {
    Int,
    /// 64-bit `double` only; 32-bit `float` and `long double`
    /// are skipped (different register/width conventions).
    Double,
    Pointer,
    Void,
}

#[cfg(target_os = "linux")]
fn classify(ty: &str) -> std::result::Result<Ty, &'static str> {
    let t = ty.trim();
    // Function pointers / references: passing a data buffer where
    // a callable is expected would be a wrong-ABI call.
    if t.contains("(*)(") || t.contains("(&)(") {
        return Err("function pointer type; not witnessed (no callable is fabricated)");
    }
    if t.contains("(*)[") {
        return Err("pointer-to-array type; not witnessed");
    }
    if t.ends_with('*') {
        return Ok(Ty::Pointer);
    }
    // Strip qualifiers for base-type matching ("const int").
    let base = t
        .split_whitespace()
        .filter(|w| !matches!(*w, "const" | "volatile" | "restrict" | "_Atomic"))
        .collect::<Vec<_>>()
        .join(" ");
    match base.as_str() {
        "void" => Ok(Ty::Void),
        "double" => Ok(Ty::Double),
        "float" => Err("float (32-bit) type; not witnessed (ABI width differs from double)"),
        "long double" => Err("long double type; not witnessed (x87/quad ABI is not implemented)"),
        "bool" | "_Bool" | "char" | "signed char" | "unsigned char" | "short"
        | "unsigned short" | "int" | "unsigned int" | "unsigned" | "long" | "unsigned long"
        | "long long" | "unsigned long long" | "int8_t" | "uint8_t" | "int16_t" | "uint16_t"
        | "int32_t" | "uint32_t" | "int64_t" | "uint64_t" | "size_t" | "ssize_t" | "ptrdiff_t"
        | "intptr_t" | "uintptr_t" | "wchar_t" | "char16_t" | "char32_t" => Ok(Ty::Int),
        _ if base.starts_with("enum ") => Ok(Ty::Int),
        _ => Err("unsupported type (struct by value or unknown layout)"),
    }
}

/// Harness return descriptor: width/sign so narrow returns are
/// masked/sign-extended instead of comparing garbage upper bits
/// of the return register.
#[cfg(target_os = "linux")]
fn ret_descriptor(ty: &str, classified: Ty) -> &'static str {
    match classified {
        Ty::Double => "f",
        Ty::Pointer => "p",
        Ty::Void => "v",
        Ty::Int => {
            let base = ty
                .split_whitespace()
                .filter(|w| !matches!(*w, "const" | "volatile" | "restrict"))
                .collect::<Vec<_>>()
                .join(" ");
            match base.as_str() {
                "bool" | "_Bool" | "unsigned char" | "uint8_t" => "u8",
                "char" | "signed char" | "int8_t" => "i8",
                "short" | "int16_t" => "i16",
                "unsigned short" | "uint16_t" | "char16_t" => "u16",
                "int" | "int32_t" | "wchar_t" | "char32_t" => "i32",
                "unsigned" | "unsigned int" | "uint32_t" => "u32",
                "unsigned long" | "unsigned long long" | "uint64_t" | "size_t" | "uintptr_t" => {
                    "u64"
                }
                _ if base.starts_with("enum ") => "i32",
                _ => "i64",
            }
        }
    }
}

/// One argument value in an input.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq)]
enum Arg {
    Int(i64),
    Float(f64),
    /// Pointer variant: null / zeroed / 0xA5 pattern / C string.
    Ptr(&'static str),
}

#[cfg(target_os = "linux")]
impl Arg {
    fn encode(&self) -> String {
        match self {
            Arg::Int(v) => format!("i{v}"),
            Arg::Float(v) => format!("f{}", v.to_bits()),
            Arg::Ptr(kind) => format!("p{kind}"),
        }
    }
    fn display(&self) -> String {
        match self {
            Arg::Int(v) => v.to_string(),
            Arg::Float(v) => v.to_string(),
            Arg::Ptr(kind) => format!("<{kind}>"),
        }
    }
}

#[cfg(target_os = "linux")]
fn int_corpus(
    constants: &BTreeSet<u64>,
    small_compare: &BTreeSet<i64>,
    seed: &mut u64,
) -> Vec<i64> {
    let mut values: Vec<i64> = vec![
        0,
        1,
        -1,
        2,
        -2,
        13,
        99,
        100,
        127,
        128,
        255,
        256,
        511,
        512,
        1000,
        1024,
        4096,
        65535,
        65536,
        i32::MAX as i64,
        i32::MIN as i64,
    ];
    // Small comparison immediates (cmp/test, magnitude <= 255)
    // come before the large contract constants: behavior at
    // exactly such a value (x == 42) is invisible to the contract
    // corpus, whose magnitude floor excludes it as noise. Capped
    // by magnitude, deterministic; each value is tried with its
    // neighbours, like contract constants. The overall budget
    // truncation in build_inputs still bounds inputs tried.
    let mut small: Vec<i64> = small_compare.iter().copied().collect();
    small.sort_by_key(|v| (v.unsigned_abs(), *v));
    small.truncate(64);
    for v in small {
        for delta in [-1i64, 0, 1] {
            values.push(v.wrapping_add(delta));
        }
    }
    for c in constants {
        for delta in [-1i64, 0, 1] {
            values.push((*c as i64).wrapping_add(delta));
            values.push(-(*c as i64).wrapping_add(delta));
        }
    }
    // Deterministic randomized tail (xorshift64*).
    for _ in 0..16 {
        *seed ^= *seed >> 12;
        *seed ^= *seed << 25;
        *seed ^= *seed >> 27;
        values.push((seed.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as i32 as i64);
    }
    let mut seen = BTreeSet::new();
    values.retain(|v| seen.insert(*v));
    values
}

#[cfg(target_os = "linux")]
fn next_rand(seed: &mut u64) -> u64 {
    *seed ^= *seed >> 12;
    *seed ^= *seed << 25;
    *seed ^= *seed >> 27;
    seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

#[cfg(target_os = "linux")]
fn float_corpus() -> Vec<f64> {
    vec![
        0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        100.0,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        f64::MIN_POSITIVE / 2.0,
    ]
}

/// Build the input list for one symbol: base input, then vary each
/// parameter over its corpus one at a time (keeps attribution and
/// minimization simple; combinations are budget the spike did not
/// need). `budget` is validated to be at least 1 by the caller.
#[cfg(target_os = "linux")]
fn build_inputs(
    params: &[Ty],
    constants: &BTreeSet<u64>,
    small_compare: &BTreeSet<i64>,
    seed: u64,
    budget: usize,
) -> Vec<Vec<Arg>> {
    let base: Vec<Arg> = params
        .iter()
        .map(|t| match t {
            Ty::Double => Arg::Float(0.0),
            Ty::Pointer => Arg::Ptr("pattern"),
            _ => Arg::Int(0),
        })
        .collect();
    let mut inputs = vec![base.clone()];
    let mut rng = seed.max(1);
    for (i, ty) in params.iter().enumerate() {
        let variants: Vec<Arg> = match ty {
            Ty::Int => int_corpus(constants, small_compare, &mut rng)
                .into_iter()
                .map(Arg::Int)
                .collect(),
            Ty::Double => float_corpus().into_iter().map(Arg::Float).collect(),
            Ty::Pointer => vec![
                Arg::Ptr("null"),
                Arg::Ptr("zero"),
                Arg::Ptr("pattern"),
                Arg::Ptr("string"),
                Arg::Ptr("longstring"),
            ],
            Ty::Void => Vec::new(),
        };
        for v in variants {
            let mut input = base.clone();
            input[i] = v;
            if !inputs.contains(&input) {
                inputs.push(input);
            }
        }
    }
    // Fill remaining budget with seeded random combinations so a
    // larger --budget always tries more inputs, not just a longer
    // fixed corpus.
    let mut guard = 0usize;
    while inputs.len() < budget && guard < budget.saturating_mul(16).max(64) {
        guard += 1;
        let input: Vec<Arg> = params
            .iter()
            .map(|t| match t {
                Ty::Double => {
                    let bits = next_rand(&mut rng);
                    Arg::Float(f64::from_bits(bits))
                }
                Ty::Pointer => Arg::Ptr(match next_rand(&mut rng) % 5 {
                    0 => "null",
                    1 => "zero",
                    2 => "pattern",
                    3 => "string",
                    _ => "longstring",
                }),
                _ => Arg::Int(next_rand(&mut rng) as i64),
            })
            .collect();
        if !inputs.contains(&input) {
            inputs.push(input);
        }
    }
    inputs.truncate(budget);
    inputs
}

#[cfg(target_os = "linux")]
fn outcome_diff(old: &WitnessOutcome, new: &WitnessOutcome, ret_ty: Ty) -> Option<&'static str> {
    if old.class != new.class {
        // Crash/timeout on one side only is a proven difference;
        // both crashing proves nothing (same class, no diff below).
        return Some("outcome class");
    }
    if old.class != "returned" {
        return None;
    }
    if old.return_value != new.return_value {
        return Some("return value");
    }
    if old.out_buffers != new.out_buffers {
        return Some("out-buffer");
    }
    // errno is compared only when the return indicates error
    // (spike amendment: success paths may set errno internally).
    if ret_ty == Ty::Int {
        if let Some(ret) = old
            .return_value
            .as_deref()
            .and_then(|r| r.parse::<i64>().ok())
        {
            if ret < 0 && old.errno != new.errno {
                return Some("errno");
            }
        }
    }
    None
}

/// Run witnesses for `old` vs `new`. Linux only. A library that
/// cannot be loaded by the harness (wrong architecture, PE/Mach-O
/// on Linux, unresolved dependencies, crashing constructor) is a
/// run error, never a crash outcome or a witness.
pub fn witness(old: &Path, new: &Path, options: &WitnessOptions) -> Result<WitnessReport> {
    validate_options(options)?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (old, new, options);
        Err(anyhow!(
            "kawim witness is not supported on this platform yet: the child harness is implemented and tested on Linux only, and no unsafe fallback is offered"
        ))
    }
    #[cfg(target_os = "linux")]
    linux::run(old, new, options)
}

/// Hidden harness entry: `__witness-harness <library>`.
/// Reads request lines on stdin, writes framed replies on fd 3
/// (a dedicated pipe; the target's stdout/stderr are discarded).
pub fn witness_harness_main(library: &Path) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = library;
        Err(anyhow!("witness harness unsupported on this platform"))
    }
    #[cfg(target_os = "linux")]
    linux::harness_main(library)
}

#[cfg(target_os = "linux")]
fn render_input(args: &[Arg]) -> String {
    format!(
        "({})",
        args.iter()
            .map(|a| a.display())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn describe(o: &WitnessOutcome) -> String {
    match o.class.as_str() {
        "returned" => format!("returned {}", o.return_value.as_deref().unwrap_or("?")),
        "crash" => format!("crash ({})", o.detail.as_deref().unwrap_or("signal")),
        other => other.to_string(),
    }
}

/// Human-readable report. Wording rule: no witness found within
/// budget is never "compatible" or a clean OK.
pub fn render_witness_text(report: &WitnessReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Behavioral witnesses: {} -> {}\n",
        crate::sanitize_terminal(&report.old_file),
        crate::sanitize_terminal(&report.new_file)
    ));
    out.push_str(&format!(
        "seed {}, per-call timeout {} ms, budget {} inputs/symbol\nselection: {}\nisolation: {}\n",
        report.seed,
        report.timeout_ms,
        report.budget_per_symbol,
        crate::sanitize_terminal(&report.selection),
        report.isolation
    ));
    let mut expected = 0usize;
    for s in &report.symbols {
        let guessed = if s.guessed_signature {
            " [guessed signature: --unsafe-probe assumed int f(int)]"
        } else {
            ""
        };
        if let Some(reason) = &s.skipped {
            out.push_str(&format!(
                "  {}: skipped ({}){}\n",
                crate::sanitize_terminal(&s.symbol),
                crate::sanitize_terminal(reason),
                guessed
            ));
            continue;
        }
        if s.nondeterministic {
            out.push_str(&format!(
                "  {}: nondeterministic or stateful (symmetric repeat-call check); no witness claimed, {} inputs tried{}\n",
                crate::sanitize_terminal(&s.symbol),
                s.inputs_tried,
                guessed
            ));
            continue;
        }
        match &s.witness {
            Some(w) if w.class == "breaking_proven" => {
                out.push_str(&format!(
                    "  {}: breaking, proven — input {} differs in {} (old: {}, new: {}){}\n",
                    crate::sanitize_terminal(&s.symbol),
                    w.input,
                    w.differing_field,
                    describe(&w.old),
                    describe(&w.new),
                    guessed
                ));
            }
            Some(w) => {
                expected += 1;
                out.push_str(&format!(
                    "  {}: expected change (version-reporting function) — input {} differs in {}; not counted as breaking{}\n",
                    crate::sanitize_terminal(&s.symbol),
                    w.input,
                    w.differing_field,
                    guessed
                ));
            }
            None => {
                out.push_str(&format!(
                    "  {}: no behavioral difference found in {} inputs{}\n",
                    crate::sanitize_terminal(&s.symbol),
                    s.inputs_tried,
                    guessed
                ));
            }
        }
    }
    for limit in &report.limitations {
        out.push_str(&format!("limitation: {limit}\n"));
    }
    let proven = report.proven();
    if proven > 0 {
        out.push_str(&format!(
            "Result: BREAKING, PROVEN ({proven} behavioral witness(es); {expected} expected change(s))\n"
        ));
    } else {
        out.push_str(&format!(
            "Result: no witness found within budget ({} symbol(s) witnessed; this is coverage, not proof of compatibility; {expected} expected change(s))\n",
            report.symbols.iter().filter(|s| s.skipped.is_none()).count()
        ));
    }
    out
}

fn escape_markdown(text: &str) -> String {
    crate::sanitize_terminal(text)
        .replace('|', "\\|")
        .replace('\n', " ")
}

/// Markdown report with the same wording rules as the text report.
pub fn render_witness_markdown(report: &WitnessReport) -> String {
    let mut out = String::new();
    out.push_str("# Behavioral witnesses\n\n");
    out.push_str(&format!(
        "- Old: `{}`\n- New: `{}`\n- Seed: {}, per-call timeout {} ms, budget {} inputs/symbol\n- Selection: {}\n- Isolation: {}\n\n",
        escape_markdown(&report.old_file),
        escape_markdown(&report.new_file),
        report.seed,
        report.timeout_ms,
        report.budget_per_symbol,
        escape_markdown(&report.selection),
        escape_markdown(&report.isolation)
    ));
    out.push_str("| Symbol | Result | Inputs tried | Detail |\n|---|---|---:|---|\n");
    let mut expected = 0usize;
    for s in &report.symbols {
        let guessed = if s.guessed_signature {
            " [guessed signature: --unsafe-probe assumed int f(int)]"
        } else {
            ""
        };
        let (result, detail) = if let Some(reason) = &s.skipped {
            ("skipped".to_string(), reason.clone())
        } else if s.nondeterministic {
            (
                "nondeterministic or stateful".to_string(),
                "symmetric repeat-call check; no witness claimed".to_string(),
            )
        } else {
            match &s.witness {
                Some(w) if w.class == "breaking_proven" => (
                    "breaking, proven".to_string(),
                    format!(
                        "input {} differs in {} (old: {}, new: {})",
                        w.input,
                        w.differing_field,
                        describe(&w.old),
                        describe(&w.new)
                    ),
                ),
                Some(w) => {
                    expected += 1;
                    (
                        "expected change".to_string(),
                        format!(
                            "version-reporting function; input {} differs in {}; not counted as breaking",
                            w.input, w.differing_field
                        ),
                    )
                }
                None => (
                    "no difference found".to_string(),
                    "within budget; coverage, not proof of compatibility".to_string(),
                ),
            }
        };
        out.push_str(&format!(
            "| `{}` | {} | {} | {}{} |\n",
            escape_markdown(&s.symbol),
            result,
            s.inputs_tried,
            escape_markdown(&detail),
            guessed
        ));
    }
    out.push_str("\n## Limitations\n\n");
    for limit in &report.limitations {
        out.push_str(&format!("- {}\n", escape_markdown(limit)));
    }
    let proven = report.proven();
    if proven > 0 {
        out.push_str(&format!(
            "\n**Result: BREAKING, PROVEN** ({proven} behavioral witness(es); {expected} expected change(s))\n"
        ));
    } else {
        out.push_str(&format!(
            "\n**Result: no witness found within budget** ({} symbol(s) witnessed; this is coverage, not proof of compatibility; {expected} expected change(s))\n",
            report.symbols.iter().filter(|s| s.skipped.is_none()).count()
        ));
    }
    out
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    /// Reply lines are small (return token, errno, up to six
    /// 64-byte buffer hex strings); anything longer is a flood.
    const MAX_REPLY_LINE: usize = 8192;
    /// Request lines carry a hex-encoded symbol name (bounded
    /// below) plus at most six short argument tokens.
    const MAX_REQUEST_LINE: usize = 16384;
    const MAX_SYMBOL_BYTES: usize = 4096;
    /// Library load (constructors included) gets longer than a
    /// single call, but is still bounded.
    const LOAD_TIMEOUT: Duration = Duration::from_secs(10);
    const OUT_BUFFER_COMPARE: usize = 64;
    const BUFFER_SIZE: usize = 256;

    /// A call either produced an outcome, found the symbol
    /// unresolvable in the harness (skip that symbol with the
    /// reason), or hit a fatal protocol/load failure (abort the
    /// run: attribution can no longer be trusted).
    enum CallError {
        Unavailable(String),
        Fatal(anyhow::Error),
    }

    impl From<anyhow::Error> for CallError {
        fn from(e: anyhow::Error) -> Self {
            CallError::Fatal(e)
        }
    }

    type CallResult<T> = std::result::Result<T, CallError>;

    pub fn run(old: &Path, new: &Path, options: &WitnessOptions) -> Result<WitnessReport> {
        // Canonicalize before anything changes working directory:
        // the harness runs in a scratch directory, so a relative
        // library path must already be absolute by then.
        let old_abs = std::fs::canonicalize(old).map_err(|e| {
            anyhow!(
                "cannot access old binary {}: {e}",
                crate::sanitize_terminal(&old.display().to_string())
            )
        })?;
        let new_abs = std::fs::canonicalize(new).map_err(|e| {
            anyhow!(
                "cannot access new binary {}: {e}",
                crate::sanitize_terminal(&new.display().to_string())
            )
        })?;
        let (old_contract, old_small) = extract_for_witness(&old_abs)?;
        let (new_contract, new_small) = extract_for_witness(&new_abs)?;
        let static_report = compare_contracts(&old_contract, &new_contract);
        let (names, selection) = select_symbols(
            &old_contract.symbols,
            &new_contract.symbols,
            options,
            &static_report,
        )?;
        // Spawn (and load-handshake) both harnesses before any
        // call: an unloadable library is a run error even when
        // the selection turns out empty.
        let mut old_harness = Harness::spawn("old", &old_abs, options.timeout_ms)?;
        let mut new_harness = Harness::spawn("new", &new_abs, options.timeout_ms)?;
        let mut symbols = Vec::new();
        let mut run_error: Option<anyhow::Error> = None;
        for name in &names {
            match witness_symbol(
                name,
                &old_contract.symbols,
                &new_contract.symbols,
                &old_small,
                &new_small,
                options,
                &mut old_harness,
                &mut new_harness,
            ) {
                Ok(s) => symbols.push(s),
                Err(e) => {
                    run_error = Some(e);
                    break;
                }
            }
        }
        // Explicit shutdown so scratch cleanup failures are
        // disclosed in the report instead of silently left behind.
        let mut cleanup_warnings = Vec::new();
        cleanup_warnings.extend(old_harness.shutdown());
        cleanup_warnings.extend(new_harness.shutdown());
        if let Some(e) = run_error {
            return Err(e);
        }
        let mut limitations = vec![
            "single calls only; stateful/ordering breaks are not witnessed".to_string(),
            "input corpus: fixed boundaries, small cmp/test immediates (magnitude <= 255) with neighbours, contract constants with neighbours, seeded random tail; --budget truncates the corpus, and thresholds formed by other instructions (sub/add) are not learned".to_string(),
            "no witness within budget is coverage, not proof of compatibility".to_string(),
            "symmetric repeat-call nondeterminism check does not catch slow-varying (time-like) functions".to_string(),
            "side effects beyond return value, out-buffers and errno-on-error are not compared".to_string(),
            format!(
                "out-buffers are compared over the first {OUT_BUFFER_COMPARE} bytes only ({BUFFER_SIZE}-byte NUL-terminated buffers are passed; writes beyond {OUT_BUFFER_COMPARE} bytes are not compared)"
            ),
            "float (32-bit), long double, function-pointer, member, variadic, struct-by-value and mixed double/integer signatures are skipped with stated reasons".to_string(),
            "calls use the old signature when available (the old caller's view); a changed signature is reported by the static comparison".to_string(),
            "not a sandbox: target code runs as the same user with full filesystem and network access; process-group kill cannot stop descendants that create their own session".to_string(),
        ];
        if symbols.iter().any(|s| s.guessed_signature) {
            limitations.push(
                "symbols marked guessed_signature were probed with an assumed int f(int) signature (--unsafe-probe); the real signature is unknown"
                    .to_string(),
            );
        }
        limitations.extend(cleanup_warnings);
        Ok(WitnessReport {
            old_file: old_abs
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            new_file: new_abs
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            seed: options.seed,
            timeout_ms: options.timeout_ms,
            budget_per_symbol: options.budget,
            selection,
            isolation: "child harness process per binary (synchronous request/reply over a dedicated pipe, target stdout/stderr discarded, respawn on crash/timeout), scrubbed environment, unique scratch working directory per harness (removed after the run), CPU/memory/file-size/core rlimits (spawn fails if they cannot be applied), process-group kill on timeout/restart; not a sandbox: target code runs as the same user with full filesystem and network access".to_string(),
            symbols,
            limitations,
        })
    }

    fn select_symbols(
        old_syms: &[ContractSymbol],
        new_syms: &[ContractSymbol],
        options: &WitnessOptions,
        static_report: &crate::contract::VerifyReport,
    ) -> Result<(Vec<String>, String)> {
        let common: BTreeSet<&str> = old_syms
            .iter()
            .filter(|s| s.kind == "function")
            .map(|s| s.name.as_str())
            .filter(|n| {
                new_syms
                    .iter()
                    .any(|s| s.kind == "function" && &s.name == n)
            })
            .collect();
        if !options.symbols.is_empty() {
            // Dedupe, preserving the user's order; a typo'd name
            // is an error, never a silently empty run.
            let mut seen = BTreeSet::new();
            let mut names = Vec::new();
            for name in &options.symbols {
                if seen.insert(name.clone()) {
                    names.push(name.clone());
                }
            }
            let mut missing = Vec::new();
            for name in &names {
                if !common.contains(name.as_str()) {
                    let in_old = old_syms
                        .iter()
                        .any(|s| s.kind == "function" && &s.name == name);
                    let in_new = new_syms
                        .iter()
                        .any(|s| s.kind == "function" && &s.name == name);
                    missing.push(format!(
                        "{} ({})",
                        crate::sanitize_terminal(name),
                        match (in_old, in_new) {
                            (true, false) => "exported function in old only",
                            (false, true) => "exported function in new only",
                            _ => "not an exported function in either binary",
                        }
                    ));
                }
            }
            if !missing.is_empty() {
                return Err(anyhow!(
                    "--symbol name(s) cannot be witnessed: {}",
                    missing.join(", ")
                ));
            }
            let selection = format!(
                "explicit --symbol selection ({} symbol(s), deduplicated; {} common exported function(s) total{})",
                names.len(),
                common.len(),
                if options.all {
                    "; --all ignored"
                } else {
                    ""
                }
            );
            return Ok((names, selection));
        }
        if options.all {
            let names: Vec<String> = common.iter().map(|s| s.to_string()).collect();
            let selection = format!("--all: all {} common exported function(s)", names.len());
            return Ok((names, selection));
        }
        let selected: BTreeSet<String> = static_report
            .changes
            .iter()
            .filter(|c| c.severity == "breaking" || c.severity == "suspicious")
            .map(|c| c.symbol.clone())
            .filter(|n| common.contains(n.as_str()))
            .collect();
        if !selected.is_empty() {
            let selection = format!(
                "default: {} statically suspicious/breaking common function(s) of {} common exported function(s)",
                selected.len(),
                common.len()
            );
            return Ok((selected.into_iter().collect(), selection));
        }
        // Nothing statically suspicious: witness a bounded sample
        // of common functions so a clean static verdict is still
        // probed, and say that is what happened.
        let names: Vec<String> = common.iter().take(64).map(|s| s.to_string()).collect();
        let selection = format!(
            "default: no statically suspicious/breaking common functions; bounded sample of {} of {} common exported function(s) (cap 64)",
            names.len(),
            common.len()
        );
        Ok((names, selection))
    }

    fn find<'a>(syms: &'a [ContractSymbol], name: &str) -> Option<&'a ContractSymbol> {
        syms.iter().find(|s| s.name == name && s.kind == "function")
    }

    #[allow(clippy::too_many_arguments)] // old/new symbols + small-compare maps
    fn witness_symbol(
        name: &str,
        old_syms: &[ContractSymbol],
        new_syms: &[ContractSymbol],
        old_small: &SmallCompareConstants,
        new_small: &SmallCompareConstants,
        options: &WitnessOptions,
        old_harness: &mut Harness,
        new_harness: &mut Harness,
    ) -> Result<SymbolWitness> {
        let mut guessed = false;
        match witness_symbol_inner(
            name,
            old_syms,
            new_syms,
            old_small,
            new_small,
            options,
            old_harness,
            new_harness,
            &mut guessed,
        ) {
            Ok(s) => Ok(s),
            Err(CallError::Unavailable(reason)) => Ok(SymbolWitness {
                symbol: name.to_string(),
                inputs_tried: 0,
                skipped: Some(format!(
                    "symbol could not be resolved in the harness (dlsym): {reason}"
                )),
                nondeterministic: false,
                guessed_signature: guessed,
                witness: None,
            }),
            Err(CallError::Fatal(e)) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)] // old/new symbols + small-compare maps
    fn witness_symbol_inner(
        name: &str,
        old_syms: &[ContractSymbol],
        new_syms: &[ContractSymbol],
        old_small: &SmallCompareConstants,
        new_small: &SmallCompareConstants,
        options: &WitnessOptions,
        old_harness: &mut Harness,
        new_harness: &mut Harness,
        guessed: &mut bool,
    ) -> CallResult<SymbolWitness> {
        let skipped = |reason: String, guessed: bool| SymbolWitness {
            symbol: name.to_string(),
            inputs_tried: 0,
            skipped: Some(reason),
            nondeterministic: false,
            guessed_signature: guessed,
            witness: None,
        };
        if name.len() > MAX_SYMBOL_BYTES {
            return Ok(skipped(
                format!("symbol name longer than {MAX_SYMBOL_BYTES} bytes; not witnessed"),
                false,
            ));
        }
        let (Some(old_sym), Some(new_sym)) = (find(old_syms, name), find(new_syms, name)) else {
            return Ok(skipped(
                "not an exported function in both binaries".to_string(),
                false,
            ));
        };
        // Classify both signatures when present: if either side
        // uses a type we cannot call faithfully (float, long
        // double, function pointer, ...), skip rather than call
        // one side with the wrong ABI.
        for sig in [old_sym.signature.as_ref(), new_sym.signature.as_ref()]
            .into_iter()
            .flatten()
        {
            if sig.class.is_some() {
                return Ok(skipped(
                    "member function (needs a this object); not witnessed in v1".to_string(),
                    false,
                ));
            }
            if sig.variadic {
                return Ok(skipped(
                    "variadic function; not witnessed in v1".to_string(),
                    false,
                ));
            }
            for param in &sig.parameters {
                if let Err(reason) = classify(&param.ty) {
                    return Ok(skipped(
                        format!("parameter type {}: {reason}", param.ty),
                        false,
                    ));
                }
            }
            if let Err(reason) = classify(&sig.return_type) {
                return Ok(skipped(
                    format!("return type {}: {reason}", sig.return_type),
                    false,
                ));
            }
        }
        let sig = old_sym.signature.as_ref().or(new_sym.signature.as_ref());
        let (params, ret_ty, ret_desc): (Vec<Ty>, Ty, &'static str) =
            match sig {
                Some(sig) => {
                    let params: Vec<Ty> = sig
                        .parameters
                        .iter()
                        .map(|p| classify(&p.ty).expect("classified above"))
                        .collect();
                    if params.contains(&Ty::Void) {
                        return Ok(skipped(
                            "void parameter type; not witnessed".to_string(),
                            false,
                        ));
                    }
                    if params.len() > 6 {
                        return Ok(skipped(
                            "more than 6 parameters; not witnessed in v1".to_string(),
                            false,
                        ));
                    }
                    let has_double = params.contains(&Ty::Double);
                    let has_non_double = params.iter().any(|t| *t != Ty::Double);
                    if has_double && has_non_double {
                        return Ok(skipped(
                            "mixed double/integer parameters; not witnessed in v1".to_string(),
                            false,
                        ));
                    }
                    let ret = classify(&sig.return_type).expect("classified above");
                    if (ret == Ty::Double) != has_double && !params.is_empty() {
                        return Ok(skipped(
                            "mixed double/integer signature; not witnessed in v1".to_string(),
                            false,
                        ));
                    }
                    (params, ret, ret_descriptor(&sig.return_type, ret))
                }
                None if options.unsafe_probe => {
                    *guessed = true;
                    (vec![Ty::Int], Ty::Int, "i64")
                }
                None => return Ok(skipped(
                    "no signature (stripped or no debug info); use --unsafe-probe to probe arity"
                        .to_string(),
                    false,
                )),
            };
        let constants: BTreeSet<u64> = old_sym
            .constants
            .iter()
            .chain(new_sym.constants.iter())
            .map(|c| c.0)
            .collect();
        let small_compare: BTreeSet<i64> = old_small
            .get(name)
            .into_iter()
            .chain(new_small.get(name))
            .flatten()
            .copied()
            .collect();
        let inputs = build_inputs(
            &params,
            &constants,
            &small_compare,
            options.seed,
            options.budget,
        );
        let mut tried = 0usize;
        for input in &inputs {
            tried += 1;
            let eval = evaluate(name, input, ret_ty, ret_desc, old_harness, new_harness)?;
            if eval.nondeterministic {
                return Ok(SymbolWitness {
                    symbol: name.to_string(),
                    inputs_tried: tried,
                    skipped: None,
                    nondeterministic: true,
                    guessed_signature: *guessed,
                    witness: None,
                });
            }
            if outcome_diff(&eval.old, &eval.new, ret_ty).is_none() {
                continue;
            }
            // A difference: minimize, then re-verify from fresh
            // harnesses (fresh library state and scratch dirs)
            // with the same symmetric repeat check. A witness is
            // emitted only if the final outcomes still differ;
            // state accumulated during search/minimization can
            // otherwise fabricate a difference between identical
            // libraries.
            let minimized = minimize(
                name,
                input.clone(),
                ret_ty,
                ret_desc,
                old_harness,
                new_harness,
            )?;
            old_harness.restart()?;
            new_harness.restart()?;
            let final_eval =
                evaluate(name, &minimized, ret_ty, ret_desc, old_harness, new_harness)?;
            if final_eval.nondeterministic {
                return Ok(SymbolWitness {
                    symbol: name.to_string(),
                    inputs_tried: tried,
                    skipped: None,
                    nondeterministic: true,
                    guessed_signature: *guessed,
                    witness: None,
                });
            }
            let Some(field) = outcome_diff(&final_eval.old, &final_eval.new, ret_ty) else {
                // The difference did not reproduce from fresh
                // state: no witness for this input; keep looking.
                continue;
            };
            return Ok(SymbolWitness {
                symbol: name.to_string(),
                inputs_tried: tried,
                skipped: None,
                nondeterministic: false,
                guessed_signature: *guessed,
                witness: Some(Witness {
                    symbol: name.to_string(),
                    class: if is_version_function(name) {
                        "expected_change".to_string()
                    } else {
                        "breaking_proven".to_string()
                    },
                    input: render_input(&minimized),
                    old: final_eval.old,
                    new: final_eval.new,
                    differing_field: field.to_string(),
                }),
            });
        }
        Ok(SymbolWitness {
            symbol: name.to_string(),
            inputs_tried: tried,
            skipped: None,
            nondeterministic: false,
            guessed_signature: *guessed,
            witness: None,
        })
    }

    struct Eval {
        old: WitnessOutcome,
        new: WitnessOutcome,
        nondeterministic: bool,
    }

    /// Call both sides the same number of times (twice each) so
    /// stateful functions advance symmetrically; a side that does
    /// not repeat itself is nondeterministic/stateful and claims
    /// no witness.
    fn evaluate(
        name: &str,
        input: &[Arg],
        ret_ty: Ty,
        ret_desc: &str,
        old_harness: &mut Harness,
        new_harness: &mut Harness,
    ) -> CallResult<Eval> {
        let old = old_harness.call(name, input, ret_desc)?;
        let old_repeat = old_harness.call(name, input, ret_desc)?;
        let new = new_harness.call(name, input, ret_desc)?;
        let new_repeat = new_harness.call(name, input, ret_desc)?;
        let nondeterministic = outcome_diff(&old, &old_repeat, ret_ty).is_some()
            || outcome_diff(&new, &new_repeat, ret_ty).is_some();
        Ok(Eval {
            old,
            new,
            nondeterministic,
        })
    }

    /// Shrink integer arguments toward 0 while a deterministic
    /// difference persists (bounded attempts). The caller
    /// re-verifies the result from fresh harnesses before any
    /// witness is emitted.
    fn minimize(
        name: &str,
        mut input: Vec<Arg>,
        ret_ty: Ty,
        ret_desc: &str,
        old_harness: &mut Harness,
        new_harness: &mut Harness,
    ) -> CallResult<Vec<Arg>> {
        for i in 0..input.len() {
            if let Arg::Int(v) = input[i] {
                // Binary-search the smallest magnitude in [0, v]
                // (or [v, 0]) that still witnesses, assuming a
                // threshold shape; verify each candidate by
                // execution with the symmetric repeat check.
                let mut lo = 0i64;
                let mut hi = v;
                for _ in 0..24 {
                    if (hi - lo).abs() <= 1 {
                        break;
                    }
                    let mid = lo + (hi - lo) / 2;
                    let mut candidate = input.clone();
                    candidate[i] = Arg::Int(mid);
                    let eval =
                        evaluate(name, &candidate, ret_ty, ret_desc, old_harness, new_harness)?;
                    if !eval.nondeterministic
                        && outcome_diff(&eval.old, &eval.new, ret_ty).is_some()
                    {
                        hi = mid;
                        input = candidate;
                    } else {
                        lo = mid;
                    }
                }
            }
        }
        Ok(input)
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn hex_decode(text: &str) -> Option<Vec<u8>> {
        if text.len() % 2 != 0 {
            return None;
        }
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(text.len() / 2);
        for pair in bytes.chunks(2) {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
        }
        Some(out)
    }

    /// Unpredictable token for protocol framing and scratch
    /// directory names. Falls back to pid/time mixing if
    /// /dev/urandom is unavailable.
    fn random_token() -> String {
        let mut buf = [0u8; 16];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return hex_encode(&buf);
            }
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut x = (std::process::id() as u128) ^ nanos ^ 0x9e37_79b9_7f4a_7c15_u128;
        for b in buf.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        hex_encode(&buf)
    }

    fn make_scratch(label: &str) -> Result<PathBuf> {
        for _ in 0..16 {
            let dir = std::env::temp_dir().join(format!(
                "kawim-witness-{label}-{}-{}",
                std::process::id(),
                random_token()
            ));
            match std::fs::create_dir(&dir) {
                Ok(()) => {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
                    return Ok(dir);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(anyhow!("cannot create a unique witness scratch directory"))
    }

    enum ReplyMsg {
        Line(String),
        Eof,
        TooLong,
        Io,
        Timeout,
    }

    /// Bounded line reader for the protocol pipe: a target that
    /// floods the pipe (or never terminates a line) cannot grow
    /// memory without bound, and the bounded channel keeps a
    /// line flood from queueing without bound either.
    fn spawn_reader(fd: i32) -> mpsc::Receiver<ReplyMsg> {
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
            let mut pending: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                if let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = pending.drain(..=pos).collect();
                    if line.len() > MAX_REPLY_LINE {
                        let _ = tx.send(ReplyMsg::TooLong);
                        return;
                    }
                    let text = String::from_utf8_lossy(&line).into_owned();
                    if tx.send(ReplyMsg::Line(text)).is_err() {
                        return;
                    }
                    continue;
                }
                if pending.len() > MAX_REPLY_LINE {
                    let _ = tx.send(ReplyMsg::TooLong);
                    return;
                }
                match file.read(&mut chunk) {
                    Ok(0) => {
                        let _ = tx.send(ReplyMsg::Eof);
                        return;
                    }
                    Ok(n) => pending.extend_from_slice(&chunk[..n]),
                    Err(_) => {
                        let _ = tx.send(ReplyMsg::Io);
                        return;
                    }
                }
            }
        });
        rx
    }

    struct Harness {
        label: &'static str,
        library: PathBuf,
        timeout_ms: u64,
        child: Option<Child>,
        stdin: Option<ChildStdin>,
        replies: Option<mpsc::Receiver<ReplyMsg>>,
        seq: u64,
        magic: String,
        scratch: PathBuf,
        cleanup_warnings: Vec<String>,
    }

    impl Harness {
        fn spawn(label: &'static str, library: &Path, timeout_ms: u64) -> Result<Self> {
            let mut h = Harness {
                label,
                library: library.to_path_buf(),
                timeout_ms,
                child: None,
                stdin: None,
                replies: None,
                seq: 0,
                magic: String::new(),
                scratch: make_scratch(label)?,
                cleanup_warnings: Vec::new(),
            };
            h.start()?;
            Ok(h)
        }

        fn load_error(&self, detail: String) -> anyhow::Error {
            anyhow!(
                "cannot load {} library {}: {}",
                self.label,
                crate::sanitize_terminal(&self.library.display().to_string()),
                crate::sanitize_terminal(&detail)
            )
        }

        fn start(&mut self) -> Result<()> {
            let exe = std::env::current_exe()?;
            self.magic = random_token();
            self.seq = 0;
            // Dedicated protocol pipe: the harness writes framed
            // replies to fd 3; its stdout/stderr go to /dev/null,
            // so target printing can neither forge nor desync a
            // reply, nor flood a pipe.
            let mut fds = [0i32; 2];
            if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
                return Err(anyhow!(
                    "cannot create witness protocol pipe: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let (read_fd, write_fd) = (fds[0], fds[1]);
            let mut cmd = Command::new(exe);
            cmd.arg("__witness-harness")
                .arg(&self.library)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &self.scratch)
                .env("TMPDIR", &self.scratch)
                .env("KAWIM_WITNESS_MAGIC", &self.magic)
                .current_dir(&self.scratch);
            unsafe {
                cmd.pre_exec(move || {
                    // Own process group, so timeout/restart can
                    // kill grandchildren too.
                    if setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if write_fd != 3 && dup2(write_fd, 3) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if read_fd != 3 {
                        close(read_fd);
                    }
                    if write_fd != 3 {
                        close(write_fd);
                    }
                    // CPU 10s, address space 1 GiB, file size
                    // 16 MiB, no core dumps. A limit that cannot
                    // be applied fails the spawn; it is never
                    // silently claimed.
                    set_rlimit(0, 10)?; // RLIMIT_CPU
                    set_rlimit(9, 1 << 30)?; // RLIMIT_AS
                    set_rlimit(1, 16 << 20)?; // RLIMIT_FSIZE
                    set_rlimit(4, 0)?; // RLIMIT_CORE
                    Ok(())
                });
            }
            let spawned = cmd.spawn();
            // The parent never writes to the protocol pipe.
            unsafe { close(write_fd) };
            let mut child = match spawned {
                Ok(child) => child,
                Err(e) => {
                    unsafe { close(read_fd) };
                    return Err(anyhow!(
                        "cannot start witness harness for {} library {} (process-group/rlimit setup or exec failed): {e}",
                        self.label,
                        crate::sanitize_terminal(&self.library.display().to_string())
                    ));
                }
            };
            self.stdin = child.stdin.take();
            self.replies = Some(spawn_reader(read_fd));
            self.child = Some(child);
            // Load handshake: the harness reports dlopen success
            // or failure (with the loader error) before the first
            // call. A load failure is a run error, never a crash
            // outcome and never "no difference".
            match self.wait_reply(LOAD_TIMEOUT) {
                ReplyMsg::Line(line) => {
                    let mut parts = line.trim_end().split(' ');
                    let magic = parts.next().unwrap_or("");
                    let seq = parts.next().unwrap_or("");
                    let status = parts.next().unwrap_or("");
                    if magic != self.magic || seq != "0" {
                        let err =
                            self.load_error("protocol mismatch during load handshake".to_string());
                        self.kill_and_wait();
                        return Err(err);
                    }
                    match status {
                        "LOADED" => Ok(()),
                        "LOAD_ERROR" => {
                            let detail = parts
                                .next()
                                .and_then(hex_decode)
                                .map(|b| String::from_utf8_lossy(&b).into_owned())
                                .unwrap_or_else(|| "dlopen failed".to_string());
                            let err = self.load_error(detail);
                            self.kill_and_wait();
                            Err(err)
                        }
                        _ => {
                            let err = self
                                .load_error(format!("unexpected load handshake status '{status}'"));
                            self.kill_and_wait();
                            Err(err)
                        }
                    }
                }
                ReplyMsg::Eof | ReplyMsg::Io => {
                    let detail = self
                        .child
                        .as_mut()
                        .and_then(|c| c.wait().ok())
                        .map(|s| format!("harness exited during load ({})", describe_status(&s)))
                        .unwrap_or_else(|| "harness exited during load".to_string());
                    let err = self.load_error(detail);
                    self.kill_and_wait();
                    Err(err)
                }
                ReplyMsg::Timeout => {
                    let err = self.load_error(format!(
                        "timed out after {}s during load (constructor hang?)",
                        LOAD_TIMEOUT.as_secs()
                    ));
                    self.kill_and_wait();
                    Err(err)
                }
                ReplyMsg::TooLong => {
                    let err = self.load_error("protocol flood during load handshake".to_string());
                    self.kill_and_wait();
                    Err(err)
                }
            }
        }

        fn wait_reply(&self, timeout: Duration) -> ReplyMsg {
            match self.replies.as_ref() {
                Some(rx) => match rx.recv_timeout(timeout) {
                    Ok(msg) => msg,
                    Err(mpsc::RecvTimeoutError::Timeout) => ReplyMsg::Timeout,
                    Err(mpsc::RecvTimeoutError::Disconnected) => ReplyMsg::Eof,
                },
                None => ReplyMsg::Io,
            }
        }

        /// Kill the whole process group (grandchildren included),
        /// then reap the harness itself.
        fn kill_and_wait(&mut self) {
            if let Some(mut child) = self.child.take() {
                unsafe {
                    kill(-(child.id() as i32), 9); // SIGKILL to the group
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            self.stdin = None;
            self.replies = None;
        }

        fn restart(&mut self) -> Result<()> {
            self.kill_and_wait();
            // Fresh scratch directory: filesystem state left by
            // the previous harness instance must not carry over.
            if let Err(e) = std::fs::remove_dir_all(&self.scratch) {
                if self.scratch.exists() {
                    self.cleanup_warnings.push(format!(
                        "witness scratch directory {} could not be removed: {e}",
                        self.scratch.display()
                    ));
                }
            }
            self.scratch = make_scratch(self.label)?;
            self.start()
        }

        /// Stop the harness and remove its scratch directory;
        /// returns cleanup warnings for the report.
        fn shutdown(&mut self) -> Vec<String> {
            self.kill_and_wait();
            if let Err(e) = std::fs::remove_dir_all(&self.scratch) {
                if self.scratch.exists() {
                    self.cleanup_warnings.push(format!(
                        "witness scratch directory {} could not be removed: {e}",
                        self.scratch.display()
                    ));
                }
            }
            std::mem::take(&mut self.cleanup_warnings)
        }

        fn call(
            &mut self,
            symbol: &str,
            args: &[Arg],
            ret_desc: &str,
        ) -> CallResult<WitnessOutcome> {
            self.seq += 1;
            let seq = self.seq;
            // Symbol names are hex-encoded: tab/newline or any
            // other byte in a name cannot break the framing.
            let request = format!(
                "{} {} {} {} {}\n",
                self.magic,
                seq,
                hex_encode(symbol.as_bytes()),
                ret_desc,
                args.iter()
                    .map(|a| a.encode())
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            let sent = self
                .stdin
                .as_mut()
                .map(|s| s.write_all(request.as_bytes()).and_then(|()| s.flush()));
            match sent {
                Some(Ok(())) => {}
                _ => {
                    // Harness died between calls (e.g. a target
                    // background thread crashed it).
                    let detail = self
                        .child
                        .as_mut()
                        .and_then(|c| c.try_wait().ok().flatten())
                        .map(|s| describe_status(&s))
                        .unwrap_or_else(|| "harness unavailable".to_string());
                    self.restart()?;
                    return Ok(crash_outcome(&format!(
                        "harness exited between calls ({detail})"
                    )));
                }
            }
            match self.wait_reply(Duration::from_millis(self.timeout_ms)) {
                ReplyMsg::Line(line) => self.parse_reply(&line, seq),
                ReplyMsg::Eof | ReplyMsg::Io => {
                    // EOF on the protocol pipe: harness died
                    // during this call.
                    let detail = self
                        .child
                        .as_mut()
                        .and_then(|c| c.wait().ok())
                        .map(|s| describe_status(&s))
                        .unwrap_or_else(|| "harness exited".to_string());
                    self.restart()?;
                    Ok(crash_outcome(&detail))
                }
                ReplyMsg::Timeout => {
                    self.restart()?;
                    Ok(WitnessOutcome {
                        class: "timeout".to_string(),
                        return_value: None,
                        errno: None,
                        out_buffers: Vec::new(),
                        detail: Some(format!("exceeded {} ms", self.timeout_ms)),
                    })
                }
                ReplyMsg::TooLong => Err(CallError::Fatal(anyhow!(
                    "witness protocol error: oversized/flooded reply from {} harness; aborting because call attribution can no longer be trusted",
                    self.label
                ))),
            }
        }

        fn parse_reply(&mut self, line: &str, seq: u64) -> CallResult<WitnessOutcome> {
            let mut parts = line.trim_end().split(' ');
            let magic = parts.next().unwrap_or("");
            let reply_seq = parts.next().unwrap_or("");
            let status = parts.next().unwrap_or("");
            if magic != self.magic || reply_seq != seq.to_string() {
                return Err(CallError::Fatal(anyhow!(
                    "witness protocol error: reply framing mismatch from {} harness (expected sequence {seq}); aborting because call attribution can no longer be trusted",
                    self.label
                )));
            }
            match status {
                "OK" => {
                    let ret = parts.next().unwrap_or("");
                    let errno_text = parts.next().unwrap_or("");
                    let buffers_text = parts.next().unwrap_or("");
                    let valid_ret = !ret.is_empty()
                        && ret.len() <= 32
                        && ret.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
                    let errno = errno_text.parse::<i32>().ok();
                    let buffers: Vec<String> = if buffers_text.is_empty() {
                        Vec::new()
                    } else {
                        buffers_text.split(',').map(str::to_string).collect()
                    };
                    let valid_buffers = buffers.len() <= 6
                        && buffers.iter().all(|b| {
                            b.len() <= OUT_BUFFER_COMPARE * 2
                                && b.len() % 2 == 0
                                && b.chars().all(|c| c.is_ascii_hexdigit())
                        });
                    if !valid_ret || errno.is_none() || !valid_buffers {
                        return Err(CallError::Fatal(anyhow!(
                            "witness protocol error: malformed reply from {} harness; aborting because call attribution can no longer be trusted",
                            self.label
                        )));
                    }
                    Ok(WitnessOutcome {
                        class: "returned".to_string(),
                        return_value: Some(ret.to_string()),
                        errno,
                        out_buffers: buffers,
                        detail: None,
                    })
                }
                "ERROR" => {
                    // Distinct symbol-resolution failure (dlsym):
                    // never a fabricated return value. The harness
                    // is still in sync; the symbol is skipped.
                    let detail = parts
                        .next()
                        .and_then(hex_decode)
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_else(|| "symbol resolution failed".to_string());
                    Err(CallError::Unavailable(
                        detail.chars().take(256).collect(),
                    ))
                }
                _ => Err(CallError::Fatal(anyhow!(
                    "witness protocol error: unknown reply status from {} harness; aborting because call attribution can no longer be trusted",
                    self.label
                ))),
            }
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.kill_and_wait();
            let _ = std::fs::remove_dir_all(&self.scratch);
        }
    }

    fn describe_status(status: &std::process::ExitStatus) -> String {
        use std::os::unix::process::ExitStatusExt;
        match status.signal() {
            Some(sig) => format!("signal {sig}"),
            None => format!("exit {}", status.code().unwrap_or(-1)),
        }
    }

    fn crash_outcome(detail: &str) -> WitnessOutcome {
        WitnessOutcome {
            class: "crash".to_string(),
            return_value: None,
            errno: None,
            out_buffers: Vec::new(),
            detail: Some(detail.to_string()),
        }
    }

    extern "C" {
        fn pipe(fds: *mut i32) -> i32;
        fn dup2(oldfd: i32, newfd: i32) -> i32;
        fn close(fd: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn setpgid(pid: i32, pgid: i32) -> i32;
        fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
    }

    #[repr(C)]
    struct Rlimit {
        cur: u64,
        max: u64,
    }

    fn set_rlimit(resource: i32, value: u64) -> std::io::Result<()> {
        let limit = Rlimit {
            cur: value,
            max: value,
        };
        if unsafe { setrlimit(resource, &limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    // ---- harness process side ----

    extern "C" {
        fn dlopen(filename: *const std::os::raw::c_char, flag: i32) -> *mut std::ffi::c_void;
        fn dlsym(
            handle: *mut std::ffi::c_void,
            symbol: *const std::os::raw::c_char,
        ) -> *mut std::ffi::c_void;
        fn dlerror() -> *mut std::os::raw::c_char;
        fn __errno_location() -> *mut i32;
    }

    const RTLD_NOW: i32 = 2;

    fn dl_error_text() -> String {
        let ptr = unsafe { dlerror() };
        if ptr.is_null() {
            return "unknown loader error".to_string();
        }
        let text = unsafe { std::ffi::CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        text.chars().take(512).collect()
    }

    /// Write one framed line to fd 3, the dedicated protocol pipe.
    fn write_protocol(line: &str) -> Result<()> {
        let mut fd = unsafe { std::fs::File::from_raw_fd(3) };
        let result = fd
            .write_all(line.as_bytes())
            .and_then(|()| fd.write_all(b"\n"))
            .and_then(|()| fd.flush());
        // Do not close fd 3: it is the protocol channel for the
        // whole harness lifetime.
        std::mem::forget(fd);
        result.map_err(|e| anyhow!("cannot write witness protocol reply: {e}"))
    }

    pub fn harness_main(library: &Path) -> Result<()> {
        let magic = std::env::var("KAWIM_WITNESS_MAGIC").unwrap_or_default();
        // Keep the framing token out of the target's environment.
        std::env::remove_var("KAWIM_WITNESS_MAGIC");
        if magic.is_empty() {
            return Err(anyhow!("witness harness started without protocol token"));
        }
        let path = std::ffi::CString::new(library.as_os_str().as_bytes())
            .map_err(|_| anyhow!("library path contains NUL"))?;
        // Clear any stale loader error, then load.
        let _ = dl_error_text();
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW) };
        if handle.is_null() {
            let detail = dl_error_text();
            write_protocol(&format!(
                "{magic} 0 LOAD_ERROR {}",
                hex_encode(detail.as_bytes())
            ))?;
            return Err(anyhow!("cannot load {}", library.display()));
        }
        write_protocol(&format!("{magic} 0 LOADED"))?;
        let stdin = std::io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        loop {
            let Some(line) = read_bounded_line(&mut reader, MAX_REQUEST_LINE)? else {
                return Ok(());
            };
            let mut parts = line.trim_end().split(' ');
            let req_magic = parts.next().unwrap_or("");
            let seq = parts.next().unwrap_or("");
            let symbol_hex = parts.next().unwrap_or("");
            let ret_desc = parts.next().unwrap_or("i64");
            let args: Vec<&str> = parts.collect();
            if req_magic != magic || seq.is_empty() {
                return Err(anyhow!("witness harness protocol mismatch"));
            }
            let reply = match call_symbol(handle, symbol_hex, ret_desc, &args) {
                Ok(payload) => format!("{magic} {seq} OK {payload}"),
                Err(detail) => format!("{magic} {seq} ERROR {}", hex_encode(detail.as_bytes())),
            };
            write_protocol(&reply)?;
        }
    }

    /// Read one line with a hard length bound; `None` on clean
    /// EOF. An overlong line is a protocol error, not an
    /// unbounded allocation.
    fn read_bounded_line(reader: &mut impl BufRead, max: usize) -> Result<Option<String>> {
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if let Some(pos) = available.iter().position(|b| *b == b'\n') {
                buf.extend_from_slice(&available[..=pos]);
                reader.consume(pos + 1);
                break;
            }
            let n = available.len();
            buf.extend_from_slice(available);
            reader.consume(n);
            if buf.len() > max {
                return Err(anyhow!("witness harness request line too long"));
            }
        }
        if buf.len() > max {
            return Err(anyhow!("witness harness request line too long"));
        }
        Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
    }

    fn call_symbol(
        handle: *mut std::ffi::c_void,
        symbol_hex: &str,
        ret_desc: &str,
        args: &[&str],
    ) -> std::result::Result<String, String> {
        let symbol_bytes =
            hex_decode(symbol_hex).ok_or_else(|| "malformed symbol name in request".to_string())?;
        let name = std::ffi::CString::new(symbol_bytes)
            .map_err(|_| "symbol name contains NUL; cannot resolve".to_string())?;
        let _ = dl_error_text();
        let ptr = unsafe { dlsym(handle, name.as_ptr()) };
        if ptr.is_null() {
            // Distinct resolution failure; never fabricate a
            // return value for a symbol that is not there.
            return Err(format!("{}: {}", name.to_string_lossy(), dl_error_text()));
        }
        // Materialize arguments. Pointer buffers are prefilled
        // with 0xA5 so unwritten bytes compare equal by
        // construction, and always NUL-terminated so a target
        // reading a C string stays inside the buffer.
        let mut buffers: Vec<Vec<u8>> = Vec::new();
        let mut int_args: [i64; 6] = [0; 6];
        let mut float_args: [f64; 6] = [0.0; 6];
        let mut is_float = false;
        for (i, arg) in args.iter().take(6).enumerate() {
            match arg.as_bytes().first() {
                Some(b'i') => int_args[i] = arg[1..].parse().unwrap_or(0),
                Some(b'f') => {
                    is_float = true;
                    float_args[i] = f64::from_bits(arg[1..].parse().unwrap_or(0));
                }
                Some(b'p') => {
                    let kind = &arg[1..];
                    if kind == "null" {
                        int_args[i] = 0;
                    } else {
                        let mut buf = vec![0xA5u8; BUFFER_SIZE];
                        match kind {
                            "zero" => buf.iter_mut().for_each(|b| *b = 0),
                            "string" => {
                                buf[..6].copy_from_slice(b"hello\0");
                            }
                            "longstring" => {
                                for b in buf.iter_mut().take(200) {
                                    *b = b'x';
                                }
                                buf[200] = 0;
                            }
                            _ => {}
                        }
                        buf[BUFFER_SIZE - 1] = 0;
                        int_args[i] = buf.as_mut_ptr() as i64;
                        buffers.push(buf);
                    }
                }
                _ => {}
            }
        }
        unsafe { *__errno_location() = 0 };
        let ret_text = unsafe {
            if is_float || ret_desc == "f" {
                let f: extern "C" fn(f64, f64, f64, f64, f64, f64) -> f64 =
                    std::mem::transmute(ptr);
                let r = f(
                    float_args[0],
                    float_args[1],
                    float_args[2],
                    float_args[3],
                    float_args[4],
                    float_args[5],
                );
                if r.is_nan() {
                    "NaN".to_string()
                } else {
                    r.to_bits().to_string()
                }
            } else {
                let f: extern "C" fn(i64, i64, i64, i64, i64, i64) -> i64 =
                    std::mem::transmute(ptr);
                let r = f(
                    int_args[0],
                    int_args[1],
                    int_args[2],
                    int_args[3],
                    int_args[4],
                    int_args[5],
                );
                match ret_desc {
                    // Pointer return: null/nonnull only (ASLR-proof).
                    "p" => {
                        if r == 0 {
                            "null".to_string()
                        } else {
                            "nonnull".to_string()
                        }
                    }
                    "v" => "void".to_string(),
                    // Narrow returns: mask/sign-extend to the
                    // declared width; upper register bits are
                    // not part of the value.
                    "i8" => (r as i8).to_string(),
                    "u8" => (r as u8).to_string(),
                    "i16" => (r as i16).to_string(),
                    "u16" => (r as u16).to_string(),
                    "i32" => (r as i32).to_string(),
                    "u32" => (r as u32).to_string(),
                    "u64" => (r as u64).to_string(),
                    _ => r.to_string(),
                }
            }
        };
        let errno = unsafe { *__errno_location() };
        let buffers_hex: Vec<String> = buffers
            .iter()
            .map(|b| {
                b.iter()
                    .take(OUT_BUFFER_COMPARE)
                    .map(|x| format!("{x:02x}"))
                    .collect()
            })
            .collect();
        Ok(format!("{ret_text} {errno} {}", buffers_hex.join(",")))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn version_exemption_is_narrow() {
            for name in [
                "lib_version_number",
                "get_version",
                "version_string",
                "version",
                "getVersion",
                "sqlite3_libversion_number",
            ] {
                assert!(is_version_function(name), "{name}");
            }
            for name in [
                "conversion_rate",
                "inversion",
                "convert_versioned",
                "myversion",
            ] {
                assert!(!is_version_function(name), "{name}");
            }
        }

        #[test]
        fn symbol_hex_roundtrip_with_tab_and_newline() {
            let name = "weird\tname\nwith\ttabs";
            let encoded = hex_encode(name.as_bytes());
            assert!(!encoded.contains(['\t', '\n', ' ']));
            assert_eq!(hex_decode(&encoded).unwrap(), name.as_bytes());
        }

        #[test]
        fn classify_skips_float_long_double_and_function_pointers() {
            assert!(classify("float").is_err());
            assert!(classify("long double").is_err());
            assert!(classify("int (*)(int)").is_err());
            assert_eq!(classify("double").unwrap(), Ty::Double);
            assert_eq!(classify("float *").unwrap(), Ty::Pointer);
            assert_eq!(classify("const char *").unwrap(), Ty::Pointer);
        }

        #[test]
        fn budget_fills_beyond_fixed_corpus() {
            let params = [Ty::Int];
            let constants = BTreeSet::new();
            for budget in [1usize, 5, 64, 500] {
                let inputs = build_inputs(&params, &constants, &BTreeSet::new(), 42, budget);
                assert_eq!(inputs.len(), budget, "budget {budget}");
            }
            // Deterministic: same seed, same inputs.
            let a = build_inputs(&params, &constants, &BTreeSet::new(), 42, 500);
            let b = build_inputs(&params, &constants, &BTreeSet::new(), 42, 500);
            assert_eq!(a.len(), b.len());
            for (x, y) in a.iter().zip(b.iter()) {
                assert_eq!(x[0].display(), y[0].display());
            }
        }

        #[test]
        fn small_compare_values_enter_corpus_with_neighbours() {
            let params = [Ty::Int];
            let constants = BTreeSet::new();
            let small: BTreeSet<i64> = [42, -7].into_iter().collect();
            let inputs = build_inputs(&params, &constants, &small, 42, 64);
            let tried: Vec<String> = inputs.iter().map(|i| i[0].display()).collect();
            for expected in ["41", "42", "43", "-8", "-7", "-6"] {
                assert!(
                    tried.iter().any(|v| v == expected),
                    "{expected} in {tried:?}"
                );
            }
            // Budget still bounds the total, deterministically.
            let capped = build_inputs(&params, &constants, &small, 42, 5);
            assert_eq!(capped.len(), 5);
        }

        #[test]
        fn bounded_line_rejects_flood() {
            let data = vec![b'x'; MAX_REQUEST_LINE + 100];
            let mut reader = BufReader::new(&data[..]);
            assert!(read_bounded_line(&mut reader, MAX_REQUEST_LINE).is_err());
        }
    }
}
