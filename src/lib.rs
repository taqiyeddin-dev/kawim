//! kawim — behavioral contract diffing for closed-source binaries.
//!
//! Operations: inspecting the exported symbols of a binary (ELF, PE, or
//! Mach-O), extracting a YAML behavioral contract from it, and verifying
//! a newer binary against a contract. Comparison covers exported
//! symbols, GNU versions, sizes, immediate constants from x86
//! disassembly, and — when DWARF (ELF/Mach-O) or PDB (PE) debug info
//! is present — function signatures, aggregate layouts reachable
//! from them, and noexcept where stated. Preconditions are not
//! covered yet.
//! See `PLAN.md`.

mod contract;
mod dwarf;
mod noexcept;
mod pdb;
mod signature;
mod witness;

pub use contract::{
    compare_contracts, compare_contracts_with_options, contract_coverage, contract_layout_coverage,
    contract_noexcept_coverage, contract_noexcept_proven_coverage, extract, extract_bytes,
    extract_with_options, load_contract, parse_contract, render_verify_markdown,
    render_verify_text, verify, verify_with_all_options, verify_with_options,
    write_contract_atomic, Change, Constant, Contract, ContractSource, ContractSymbol,
    CoverageGate, ExtractOptions, LayoutCoveragePair, SignatureCoverage, Summary, VerifyOptions,
    VerifyReport, CONTRACT_SCHEMA_VERSION, MAX_CONTRACT_BYTES, MIN_CONTRACT_SCHEMA_VERSION,
};
pub use signature::{
    Aggregate, AggregateBase, AggregateMember, Coverage, DebugInfoSummary, LayoutCoverage,
    Parameter, Reachability, Signature,
};
pub use witness::{
    render_witness_markdown, render_witness_text, witness, witness_harness_main, SymbolWitness,
    Witness, WitnessOptions, WitnessOutcome, WitnessReport,
};

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use goblin::elf::sym::{STB_GLOBAL, STB_WEAK, STT_FUNC, STT_GNU_IFUNC, STT_OBJECT};
use goblin::mach::{Mach, SingleArch};
use goblin::Object;
use serde::Serialize;

/// One exported symbol.
///
/// Field names and types are the JSON schema; they are kept stable within
/// the 0.x series. `address` is the symbol value as stored in the file
/// (ELF `st_value`, PE RVA, Mach-O export offset) — it is *not* a runtime
/// address after relocation/ASLR. `size` is 0 when the format does not
/// record a size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    /// "function", "object", "ifunc", "export", or "other".
    pub kind: String,
    /// "global", "weak", or "unknown" when the format has no binding.
    pub binding: String,
    /// GNU symbol version (e.g. `GLIBC_2.2.5`) when present, else null.
    pub version: Option<String>,
    /// For versioned ELF symbols: true for the default version (`@@`),
    /// false for a non-default compatibility version (`@`). True when
    /// there is no version.
    pub default_version: bool,
    /// Architecture slice for fat Mach-O binaries (e.g. "arm64",
    /// "x86_64"), else null.
    pub arch: Option<String>,
    /// Function signature from debug info. Only present when
    /// requested via `inspect --signatures`; omitted otherwise so
    /// the default JSON schema is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

/// Result of inspecting one file. This is the `--json` output schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub file: String,
    /// "ELF", "PE", "Mach-O", or "Mach-O (fat)".
    pub format: String,
    pub count: usize,
    /// Debug-info provenance and signature coverage. Only present
    /// when signatures were requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_info: Option<DebugInfoSummary>,
    pub symbols: Vec<Symbol>,
    /// Stderr-only notes from signature extraction (rejected
    /// discovery candidates on success). Never serialized.
    #[serde(skip)]
    pub transient_notes: Vec<String>,
}

/// Inspect the exported symbols of the binary at `path`.
///
/// `filter`, when given, keeps only symbols whose name contains it
/// (case-sensitive substring match).
pub fn inspect(path: &Path, filter: Option<&str>) -> Result<Report> {
    inspect_with_options(path, filter, false, &ExtractOptions::default())
}

/// Inspect with optional signature extraction.
///
/// When `signatures` is true, each exported function with usable
/// debug info (DWARF or PDB) carries its signature, and the report includes
/// debug-info provenance and coverage counts for the shown symbols.
pub fn inspect_with_options(
    path: &Path,
    filter: Option<&str>,
    signatures: bool,
    options: &ExtractOptions,
) -> Result<Report> {
    let bytes = read_input_capped(path)?;
    let mut report =
        inspect_bytes(&bytes).with_context(|| format!("cannot parse '{}'", path.display()))?;
    report.file = path.display().to_string();
    if signatures
        || options.debug_info.is_some()
        || options.pdb.is_some()
        || !options.debug_dirs.is_empty()
    {
        // Reuse contract extraction for signature matching so inspect
        // and extract can never disagree.
        let contract = extract_with_options(path, None, options)?;
        // Hash-indexed lookup (audit item 15): inspect must not be
        // O(symbols x groups) on large libraries.
        let mut by_group: HashMap<(String, Option<String>), Signature> = HashMap::new();
        let mut by_name: HashMap<String, Signature> = HashMap::new();
        for symbol in &contract.symbols {
            if let Some(sig) = &symbol.signature {
                by_group
                    .entry((symbol.name.clone(), symbol.arch.clone()))
                    .or_insert_with(|| sig.clone());
                by_name
                    .entry(symbol.name.clone())
                    .or_insert_with(|| sig.clone());
            }
        }
        // Contract arch is the detected arch; inspect arch is only
        // set for fat Mach-O. Match on name first, then arch when
        // the report carries one.
        for symbol in &mut report.symbols {
            symbol.signature = match &symbol.arch {
                Some(arch) => by_group
                    .get(&(symbol.name.clone(), Some(arch.clone())))
                    .cloned(),
                None => by_name.get(&symbol.name).cloned(),
            };
        }
        report.debug_info = contract.source.debug_info.clone();
        report.transient_notes = contract.transient_notes.clone();
    }
    if let Some(filter) = filter {
        report.symbols.retain(|s| s.name.contains(filter));
        report.count = report.symbols.len();
    }
    if let Some(debug_info) = &mut report.debug_info {
        // Coverage reflects the shown symbols after filtering.
        let mut functions = std::collections::BTreeSet::new();
        let mut with_sig = std::collections::BTreeSet::new();
        for symbol in &report.symbols {
            if matches!(symbol.kind.as_str(), "function" | "ifunc" | "export") {
                let key = (symbol.name.clone(), symbol.arch.clone());
                functions.insert(key.clone());
                if symbol.signature.is_some() {
                    with_sig.insert(key);
                }
            }
        }
        debug_info.functions = functions.len();
        debug_info.signatures = with_sig.len();
    }
    Ok(report)
}

/// Input size cap, checked from metadata before reading the file
/// into memory (audit item 15).
pub const MAX_INPUT_BYTES: u64 = 2 * 1024 * 1024 * 1024;

pub(crate) fn read_input_capped(path: &Path) -> Result<Vec<u8>> {
    read_file_capped(path, MAX_INPUT_BYTES, "input")
}

/// Read a regular file with a hard size cap, enforced on the opened
/// handle with a bounded read (`take(limit + 1)`), never by trusting
/// a metadata length checked before an unbounded read. Special
/// files (`/dev/zero`, FIFOs, devices) report length 0 in metadata
/// but produce unbounded data, so non-regular files are rejected
/// outright and the read itself is bounded even if the file grows
/// or is swapped between the check and the read.
pub(crate) fn read_file_capped(path: &Path, limit: u64, what: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    // Reject non-regular files before opening: opening a FIFO for
    // reading blocks until a writer appears.
    let metadata =
        std::fs::metadata(path).with_context(|| format!("cannot read '{}'", path.display()))?;
    if !metadata.is_file() {
        return Err(anyhow!(
            "{what} '{}' is not a regular file; refusing to read it",
            path.display()
        ));
    }
    if metadata.len() > limit {
        return Err(anyhow!(
            "{what} '{}' is too large: {} bytes (limit {limit})",
            path.display(),
            metadata.len()
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // O_NONBLOCK so a path swapped for a FIFO after the check above
    // cannot block the open. Harmless for regular files.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0o4000); // O_NONBLOCK
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(0x0004); // O_NONBLOCK
    }
    let file = options
        .open(path)
        .with_context(|| format!("cannot read '{}'", path.display()))?;
    // Re-check on the handle actually being read (swap race).
    let handle_metadata = file
        .metadata()
        .with_context(|| format!("cannot read '{}'", path.display()))?;
    if !handle_metadata.is_file() {
        return Err(anyhow!(
            "{what} '{}' is not a regular file; refusing to read it",
            path.display()
        ));
    }
    if handle_metadata.len() > limit {
        return Err(anyhow!(
            "{what} '{}' is too large: {} bytes (limit {limit})",
            path.display(),
            handle_metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read '{}'", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(anyhow!(
            "{what} '{}' is too large: more than {limit} bytes (limit {limit})",
            path.display()
        ));
    }
    Ok(bytes)
}

/// Escape control characters in untrusted text (symbol names, file
/// names, type names from a binary or contract) for terminal and
/// markdown output. Raw ESC/OSC sequences in a crafted symbol name
/// could otherwise inject terminal hyperlinks, colors, or forged
/// report lines. Printable Unicode is kept; C0/C1 controls, DEL,
/// line/paragraph separators, and bidi overrides become visible
/// `\u{...}` escapes. JSON output does not need this (serde_json
/// already escapes controls).
pub fn sanitize_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        if cp < 0x20
            || (0x7f..=0x9f).contains(&cp)
            || matches!(cp, 0x2028 | 0x2029 | 0x202a..=0x202e | 0x2066..=0x2069)
        {
            out.push_str(&format!("\\u{{{cp:x}}}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Inspect exported symbols from raw bytes. `file` in the report is empty;
/// callers that know a path should use [`inspect`] instead.
pub fn inspect_bytes(bytes: &[u8]) -> Result<Report> {
    let (format, entries, _library_name, _warnings) = analyze_bytes(bytes)?;
    let symbols: Vec<Symbol> = entries.into_iter().map(|e| e.symbol).collect();
    Ok(Report {
        file: String::new(),
        format,
        count: symbols.len(),
        debug_info: None,
        symbols,
        transient_notes: Vec::new(),
    })
}

/// One exported symbol plus contract-extraction data that `inspect`
/// does not report.
pub(crate) struct Entry {
    pub symbol: Symbol,
    /// Architecture detected for the whole file/slice, when known.
    /// `symbol.arch` is only set for fat Mach-O (inspect back-compat);
    /// contracts record the detected architecture whenever known.
    pub detected_arch: Option<String>,
    /// Immediate constants from x86/x86-64 disassembly of the function
    /// body; empty for non-x86, non-function, or unmappable symbols.
    pub constants: Vec<u64>,
    /// Small (magnitude <= 255) immediates from `cmp`/`test`
    /// instructions, for the witness input corpus only. Contract
    /// constants exclude these as noise, but behavior can hinge
    /// on exactly such a value (`cmp eax, 42`); witness learns it
    /// here without the contract schema or verdicts changing.
    /// Empty for non-x86, non-function, or unmappable symbols.
    pub small_compare_constants: Vec<i64>,
    /// Constants scan hit a cap (scan bytes or kept-count): the
    /// recorded set may be incomplete and must warn, never evict
    /// silently (audit item 9).
    pub constants_truncated: bool,
    /// Candidate addresses for DWARF low_pc matching.
    pub match_addresses: Vec<u64>,
    /// PE forwarded export: no code in this image.
    pub forwarded: bool,
}

/// Parse a binary and return its format and exported-symbol entries,
/// deterministically sorted and deduplicated.
/// Returns (format, entries, library identity name): ELF
/// DT_SONAME, PE export-directory DLL name, Mach-O LC_ID_DYLIB
/// install name; None when the binary records none.
#[allow(clippy::type_complexity)] // (format, entries, library name, warnings)
pub(crate) fn analyze_bytes(
    bytes: &[u8],
) -> Result<(String, Vec<Entry>, Option<String>, Vec<String>)> {
    let object =
        Object::parse(bytes).map_err(|e| anyhow!("unsupported or malformed binary: {e}"))?;
    let (format, mut entries, library_name, mut warnings) = match object {
        Object::Elf(elf) => {
            let (entries, warnings) = elf_exports(bytes, &elf);
            (
                "ELF".to_string(),
                entries,
                elf.soname.map(str::to_string),
                warnings,
            )
        }
        Object::PE(pe) => {
            let (entries, warnings) = pe_exports(bytes, &pe);
            ("PE".to_string(), entries, pe.name.map(str::to_string), warnings)
        }
        Object::Mach(mach) => {
            let (format, entries, library_name) = mach_exports(&mach)?;
            (format, entries, library_name, Vec::new())
        }
        Object::Archive(_) => {
            return Err(anyhow!(
                "static archives (.a/.lib) are not supported yet; inspect a shared library or executable"
            ))
        }
        Object::Unknown(magic) => {
            return Err(anyhow!(
                "unrecognized file format (magic {magic:#06x}); expected ELF, PE, or Mach-O"
            ))
        }
        _ => return Err(anyhow!("unsupported binary format")),
    };
    entries.sort_by(|a, b| {
        symbol_order(&a.symbol, &b.symbol)
            .then_with(|| a.constants.cmp(&b.constants))
            .then_with(|| a.small_compare_constants.cmp(&b.small_compare_constants))
    });
    entries.dedup_by(|a, b| a.symbol == b.symbol);
    // Constants caps and architecture coverage are first-class
    // warnings: a capped scan can fabricate constants_removed, and
    // non-x86 binaries have no constants at all (audit items 9/17).
    let truncated = entries.iter().filter(|e| e.constants_truncated).count();
    if truncated > 0 {
        warnings.push(format!(
            "extraction truncated: immediate-constants scan capped for {truncated} symbol(s) (scan limit {MAX_SCAN_BYTES} bytes, at most {MAX_CONSTANTS} constants kept per symbol, {UNKNOWN_SIZE_SCAN_CAP}-byte cap when function size is unrecorded); recorded constants may be incomplete"
        ));
    }
    let mut non_x86: BTreeSet<String> = BTreeSet::new();
    for entry in &entries {
        if matches!(entry.symbol.kind.as_str(), "function" | "ifunc" | "export") && !entry.forwarded
        {
            if let Some(arch) = &entry.detected_arch {
                if arch != "x86_64" && arch != "i386" {
                    non_x86.insert(arch.clone());
                }
            }
        }
    }
    for arch in non_x86 {
        warnings.push(format!(
            "immediate constants not extracted for {arch} (x86/x86-64 only); constants diffing is unavailable for this architecture"
        ));
    }
    warnings.sort();
    warnings.dedup();
    Ok((format, entries, library_name, warnings))
}

fn symbol_order(a: &Symbol, b: &Symbol) -> std::cmp::Ordering {
    a.name
        .cmp(&b.name)
        .then(a.arch.cmp(&b.arch))
        .then(a.version.cmp(&b.version))
        .then(a.address.cmp(&b.address))
        .then(a.size.cmp(&b.size))
        .then(a.kind.cmp(&b.kind))
        .then(a.binding.cmp(&b.binding))
        .then(b.default_version.cmp(&a.default_version))
}

#[cfg(test)]
fn sort_and_dedupe(symbols: &mut Vec<Symbol>) {
    symbols.sort_by(symbol_order);
    symbols.dedup();
}

/// Maximum function-body bytes disassembled per symbol for constants.
/// Bounds work on hostile/huge symbols; real functions are far smaller.
const MAX_SCAN_BYTES: usize = 64 * 1024;
/// Maximum constants kept per symbol (deterministic: smallest values
/// after sorting; see README).
const MAX_CONSTANTS: usize = 64;
/// Scan cap when the format does not record a function size (PE/Mach-O).
const UNKNOWN_SIZE_SCAN_CAP: usize = 512;

/// Collect immediate constants from x86/x86-64 machine code.
///
/// Trivial values are excluded: immediates with magnitude <= 255
/// (small counts, offsets, -1, ...) are noise for contract diffing.
/// Memory displacements are *not* collected — they are mostly layout
/// addresses that change between innocent rebuilds. The exception is
/// `lea` with a register base: there the displacement is address
/// arithmetic, a behavioral constant like an immediate (RIP-relative
/// `lea` stays excluded — that is a layout address). Decoding stops at
/// the first invalid instruction; when `stop_at_ret` is set (unknown
/// function size), it also stops after the first `ret`/`int3`.
/// Maximum small comparison constants kept per symbol for the
/// witness corpus (deterministic: smallest magnitudes first).
const MAX_SMALL_COMPARE_CONSTANTS: usize = 64;

fn extract_constants(code: &[u8], bitness: u32, stop_at_ret: bool) -> (Vec<u64>, bool, Vec<i64>) {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
    let mut decoder = Decoder::new(bitness, code, DecoderOptions::NONE);
    let mut found = BTreeSet::new();
    let mut small_compare = BTreeSet::new();
    while decoder.can_decode() {
        let instr = decoder.decode();
        if instr.is_invalid() {
            break;
        }
        if instr.mnemonic() == Mnemonic::Lea
            && instr.memory_base() != iced_x86::Register::RIP
            && instr.memory_base() != iced_x86::Register::EIP
            && instr.memory_base() != iced_x86::Register::None
        {
            let value = instr.memory_displacement64();
            let signed = value as i64;
            if value > 255 && !(-255..0).contains(&signed) {
                found.insert(value);
            }
        }
        for i in 0..instr.op_count() {
            match instr.op_kind(i) {
                OpKind::Immediate8
                | OpKind::Immediate8_2nd
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64 => {
                    let value = instr.immediate(i);
                    let signed = value as i64;
                    // All-ones masks (0xffff, 0xffffffff) are the -1
                    // idiom at 16/32-bit width, not magic constants.
                    let all_ones = matches!(value, 0xffff | 0xffff_ffff);
                    if !all_ones && value > 255 && !(-255..0).contains(&signed) {
                        found.insert(value);
                    }
                    // Witness-only: a small comparison immediate is
                    // noise for contract diffing but can be the
                    // exact value behavior hinges on. Only cmp/test
                    // count -- a small mov/add immediate is usually
                    // a count or offset, not a branch threshold.
                    if matches!(instr.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
                        && (-255..=255).contains(&signed)
                    {
                        small_compare.insert(signed);
                    }
                }
                _ => {}
            }
        }
        if stop_at_ret && matches!(instr.mnemonic(), Mnemonic::Ret | Mnemonic::Int3) {
            break;
        }
    }
    let truncated = found.len() > MAX_CONSTANTS;
    // Cap by magnitude so the values nearest zero -- the likeliest
    // branch thresholds -- survive; ascending order on return.
    let mut small: Vec<i64> = small_compare.into_iter().collect();
    small.sort_by_key(|v| (v.unsigned_abs(), *v));
    small.truncate(MAX_SMALL_COMPARE_CONSTANTS);
    small.sort_unstable();
    (
        found.into_iter().take(MAX_CONSTANTS).collect(),
        truncated,
        small,
    )
}

/// Slice `bytes[offset..offset+len]` with all arithmetic checked.
fn checked_slice(bytes: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let offset = usize::try_from(offset).ok()?;
    let len = usize::try_from(len).ok()?;
    bytes.get(offset..offset.checked_add(len)?)
}

fn elf_arch(e_machine: u16) -> Option<&'static str> {
    // ELF e_machine values.
    match e_machine {
        62 => Some("x86_64"),
        3 => Some("i386"),
        183 => Some("arm64"),
        40 => Some("arm"),
        243 => Some("riscv64"),
        21 => Some("ppc64"),
        20 => Some("ppc"),
        _ => None,
    }
}

fn elf_exports(bytes: &[u8], elf: &goblin::elf::Elf<'_>) -> (Vec<Entry>, Vec<String>) {
    let detected_arch = elf_arch(elf.header.e_machine).map(str::to_string);
    let bitness = match elf.header.e_machine {
        62 => Some(64),
        3 => Some(32),
        _ => None,
    };
    // Map GNU version index -> version name, from the verdef section.
    let mut versions: HashMap<u16, String> = HashMap::new();
    if let Some(verdef) = &elf.verdef {
        for def in verdef.iter() {
            // First aux entry is the version name itself; later entries are
            // parent versions. Skip the base definition (the file's own
            // SONAME, flagged VER_FLG_BASE = 0x1).
            if def.vd_flags & 0x1 != 0 {
                continue;
            }
            if let Some(aux) = def.iter().next() {
                if let Some(name) = elf.dynstrtab.get_at(aux.vda_name) {
                    versions.insert(def.vd_ndx, name.to_string());
                }
            }
        }
    }
    // Per-symbol version indices, parallel to dynsyms.
    let versym: Vec<(u16, bool)> = match &elf.versym {
        Some(section) => section
            .iter()
            .map(|v| (v.version(), v.is_hidden()))
            .collect(),
        None => Vec::new(),
    };

    let mut out = Vec::new();
    for (i, sym) in elf.dynsyms.iter().enumerate() {
        // Exported = defined here (not an undefined import), with global or
        // weak binding. Local symbols are not part of the public interface.
        if sym.st_shndx == 0 {
            continue; // SHN_UNDEF: imported, not exported
        }
        let binding = match sym.st_bind() {
            STB_GLOBAL => "global",
            STB_WEAK => "weak",
            _ => continue,
        };
        let kind = match sym.st_type() {
            STT_FUNC => "function",
            STT_OBJECT => "object",
            STT_GNU_IFUNC => "ifunc",
            // NOTYPE/COMMON/etc. can still be real exports (e.g. assembly
            // symbols); keep them but label honestly.
            _ => "other",
        };
        let name = match elf.dynstrtab.get_at(sym.st_name) {
            Some(name) if !name.is_empty() => name.to_string(),
            _ => continue,
        };
        // Visibility: hidden/internal symbols are not exported even if
        // present in .dynsym. st_other low 2 bits: 0=default,1=internal,
        // 2=hidden,3=protected (protected is still exported).
        let visibility = sym.st_other & 0x3;
        if visibility == 1 || visibility == 2 {
            continue;
        }
        let (version, default_version) = match versym.get(i) {
            Some((idx, hidden)) => (versions.get(idx).cloned(), !hidden),
            None => (None, true),
        };
        // Version-definition symbols (e.g. an ABS symbol literally named
        // "GLIBC_2.10") are metadata, not callable interface; label them
        // honestly instead of "object". They are kept because their
        // removal is a real compatibility signal, and because tools like
        // `nm -D --defined-only` count them.
        let kind = if sym.st_shndx == 0xfff1 && version.as_deref() == Some(name.as_str()) {
            "version"
        } else {
            kind
        };
        // Constants: only for x86/x86-64 functions with a recorded
        // size, mapped through PT_LOAD segments (st_value is a virtual
        // address, not a file offset).
        let (constants, constants_truncated, small_compare_constants) = match bitness {
            Some(bitness) if (kind == "function" || kind == "ifunc") && sym.st_size > 0 => {
                let code = elf
                    .program_headers
                    .iter()
                    .filter(|ph| ph.p_type == goblin::elf::program_header::PT_LOAD)
                    .find_map(|ph| {
                        let delta = sym.st_value.checked_sub(ph.p_vaddr)?;
                        if delta >= ph.p_filesz {
                            return None;
                        }
                        let offset = ph.p_offset.checked_add(delta)?;
                        let len = sym
                            .st_size
                            .min(ph.p_filesz - delta)
                            .min(MAX_SCAN_BYTES as u64);
                        checked_slice(bytes, offset, len)
                    });
                match code {
                    Some(code) => {
                        let (constants, capped, small) = extract_constants(code, bitness, false);
                        (
                            constants,
                            capped || sym.st_size > MAX_SCAN_BYTES as u64,
                            small,
                        )
                    }
                    None => (Vec::new(), true, Vec::new()),
                }
            }
            _ => (Vec::new(), false, Vec::new()),
        };
        out.push(Entry {
            symbol: Symbol {
                name,
                address: sym.st_value,
                size: sym.st_size,
                kind: kind.to_string(),
                binding: binding.to_string(),
                version,
                default_version,
                arch: None,
                signature: None,
            },
            detected_arch: detected_arch.clone(),
            constants,
            small_compare_constants,
            constants_truncated,
            match_addresses: vec![sym.st_value],
            forwarded: false,
        });
    }
    (out, Vec::new())
}

fn pe_arch(machine: u16) -> Option<&'static str> {
    // COFF machine types.
    match machine {
        0x8664 => Some("x86_64"),
        0x014c => Some("i386"),
        0xaa64 => Some("arm64"),
        0x01c0 | 0x01c4 => Some("arm"),
        _ => None,
    }
}

fn pe_exports(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> (Vec<Entry>, Vec<String>) {
    let machine = pe.header.coff_header.machine;
    let detected_arch = pe_arch(machine).map(str::to_string);
    let bitness = match machine {
        0x8664 => Some(64),
        0x014c => Some(32),
        _ => None,
    };
    // Sorted export RVAs, to cap the scan of a function whose size the
    // format does not record at the next export.
    let mut rvas: Vec<u64> = pe.exports.iter().map(|e| e.rva as u64).collect();
    rvas.sort_unstable();
    rvas.dedup();

    let ordinal_only = pe
        .exports
        .iter()
        .filter(|e| e.name.is_none() || e.name == Some(""))
        .count();
    let warnings = if ordinal_only > 0 {
        vec![format!(
            "extraction truncated: {ordinal_only} ordinal-only PE export(s) skipped (no name to record in a contract); their removal would not be detected"
        )]
    } else {
        Vec::new()
    };
    let entries: Vec<Entry> = pe
        .exports
        .iter()
        .filter_map(|export| {
            // Ordinal-only exports have no name; a contract diff needs
            // names, so skip them rather than inventing one.
            let name = export.name?;
            if name.is_empty() {
                return None;
            }
            let rva = export.rva as u64;
            let forwarded = export.reexport.is_some();
            // Data exports (vtables, exported variables) live in
            // non-executable sections. Classify them as objects so
            // they stay out of the signature-coverage denominator,
            // exactly as ELF object symbols do. Forwarded exports
            // keep kind "export": they name a function elsewhere
            // and count in the denominator, unsigned. An RVA in no
            // section cannot be proven data, so it stays "export".
            let section = pe.sections.iter().find(|sec| {
                let start = sec.virtual_address as u64;
                let span = (sec.virtual_size.max(sec.size_of_raw_data)) as u64;
                rva >= start && rva < start.saturating_add(span)
            });
            let executable = section
                .map(|sec| sec.characteristics & 0x2000_0000 != 0)
                .unwrap_or(false);
            let kind = if !forwarded && section.is_some() && !executable {
                "object"
            } else {
                "export"
            };
            // Constants: x86/x86-64 only, not for forwarded exports
            // (their "code" is a forwarder string), and only when the
            // RVA lands in an executable section (data exports would
            // otherwise decode as garbage constants).
            let (constants, constants_truncated, small_compare_constants) = match bitness {
                Some(bitness) if !forwarded => {
                    if !executable {
                        (Vec::new(), false, Vec::new())
                    } else {
                        let next = rvas.iter().copied().find(|&other| other > rva);
                        let mut cap = UNKNOWN_SIZE_SCAN_CAP as u64;
                        if let Some(next) = next {
                            cap = cap.min(next - rva);
                        }
                        if export.size > 0 {
                            cap = cap.min(export.size as u64);
                        }
                        let code = export.offset.and_then(|offset| {
                            // Do not scan past the section's raw data.
                            if let Some(sec) = section {
                                let raw_end =
                                    sec.pointer_to_raw_data as u64 + sec.size_of_raw_data as u64;
                                let remaining = raw_end.saturating_sub(offset as u64);
                                cap = cap.min(remaining);
                            }
                            checked_slice(bytes, offset as u64, cap).or_else(|| bytes.get(offset..))
                        });
                        // The unknown-size scan cap bound when the
                        // next export (or recorded size) lies beyond
                        // it: constants past the cap are unseen.
                        let scan_capped = cap >= UNKNOWN_SIZE_SCAN_CAP as u64
                            && next
                                .map(|n| n - rva > UNKNOWN_SIZE_SCAN_CAP as u64)
                                .unwrap_or(export.size as u64 > UNKNOWN_SIZE_SCAN_CAP as u64);
                        match code {
                            Some(code) => {
                                let (constants, capped, small) = extract_constants(
                                    &code[..code.len().min(cap as usize)],
                                    bitness,
                                    true,
                                );
                                (constants, capped || scan_capped, small)
                            }
                            None => (Vec::new(), true, Vec::new()),
                        }
                    }
                }
                _ => (Vec::new(), false, Vec::new()),
            };
            Some(Entry {
                symbol: Symbol {
                    name: name.to_string(),
                    // RVA is the stable in-file address; file offset varies
                    // with section layout.
                    address: rva,
                    size: export.size as u64,
                    kind: kind.to_string(),
                    binding: "global".to_string(),
                    version: None,
                    default_version: true,
                    arch: None,
                    signature: None,
                },
                detected_arch: detected_arch.clone(),
                constants,
                small_compare_constants,
                constants_truncated,
                match_addresses: vec![rva],
                forwarded,
            })
        })
        .collect();
    (entries, warnings)
}

fn mach_exports(mach: &Mach<'_>) -> Result<(String, Vec<Entry>, Option<String>)> {
    fn from_macho(macho: &goblin::mach::MachO<'_>, arch: Option<String>) -> Result<Vec<Entry>> {
        let exports = macho
            .exports()
            .map_err(|e| anyhow!("cannot read Mach-O export trie: {e}"))?;
        let cputype = macho.header.cputype;
        let detected_arch = arch
            .clone()
            .or_else(|| Some(arch_name(cputype)).filter(|a| !a.starts_with("cpu-")));
        let bitness = match cputype {
            0x0100_0007 => Some(64), // x86_64
            7 => Some(32),           // i386
            _ => None,
        };
        // Sorted export offsets, to cap scans at the next export.
        let mut offsets: Vec<u64> = exports.iter().map(|e| e.offset).collect();
        offsets.sort_unstable();
        offsets.dedup();
        // Base vmaddr: export-trie offsets are relative to the Mach-O
        // header address, so the absolute address is base + offset for
        // executables whose __TEXT does not start at 0.
        let base = macho
            .segments
            .iter()
            .filter(|seg| seg.filesize > 0)
            .map(|seg| seg.vmaddr)
            .min()
            .unwrap_or(0);

        Ok(exports
            .into_iter()
            .filter(|e| !e.name.is_empty())
            .map(|e| {
                let (constants, constants_truncated, small_compare_constants) = match bitness {
                    // Only regular exports point at code in this file;
                    // re-exports/stubs/thread-locals do not.
                    Some(bitness)
                        if matches!(e.info, goblin::mach::exports::ExportInfo::Regular { .. })
                            && e.offset > 0 =>
                    {
                        let next = offsets.iter().copied().find(|&o| o > e.offset);
                        let mut cap = UNKNOWN_SIZE_SCAN_CAP as u64;
                        if let Some(next) = next {
                            cap = cap.min(next - e.offset);
                        }
                        if e.size > 0 {
                            cap = cap.min(e.size as u64);
                        }
                        // Try the offset as an absolute vmaddr first,
                        // then relative to the base vmaddr. Only scan
                        // executable segments (VM_PROT_EXECUTE = 4).
                        let code = [Some(e.offset), base.checked_add(e.offset)]
                            .into_iter()
                            .flatten()
                            .find_map(|addr| {
                                macho.segments.iter().find_map(|seg| {
                                    if seg.initprot & 4 == 0 {
                                        return None;
                                    }
                                    let delta = addr.checked_sub(seg.vmaddr)?;
                                    if delta >= seg.filesize {
                                        return None;
                                    }
                                    let start = usize::try_from(delta).ok()?;
                                    let end =
                                        start.saturating_add(cap as usize).min(seg.data.len());
                                    seg.data.get(start..end)
                                })
                            });
                        let scan_capped = cap >= UNKNOWN_SIZE_SCAN_CAP as u64
                            && next
                                .map(|n| n - e.offset > UNKNOWN_SIZE_SCAN_CAP as u64)
                                .unwrap_or(e.size as u64 > UNKNOWN_SIZE_SCAN_CAP as u64);
                        match code {
                            Some(code) => {
                                let (constants, capped, small) =
                                    extract_constants(code, bitness, true);
                                (constants, capped || scan_capped, small)
                            }
                            None => (Vec::new(), true, Vec::new()),
                        }
                    }
                    _ => (Vec::new(), false, Vec::new()),
                };
                Entry {
                    symbol: Symbol {
                        name: e.name,
                        address: e.offset,
                        size: e.size as u64,
                        kind: "export".to_string(),
                        binding: "global".to_string(),
                        version: None,
                        default_version: true,
                        arch: arch.clone(),
                        signature: None,
                    },
                    detected_arch: detected_arch.clone(),
                    constants,
                    small_compare_constants,
                    constants_truncated,
                    forwarded: false,
                    match_addresses: {
                        let mut addrs = vec![e.offset];
                        if let Some(abs) = base.checked_add(e.offset) {
                            if abs != e.offset {
                                addrs.push(abs);
                            }
                        }
                        addrs
                    },
                }
            })
            .collect())
    }

    match mach {
        Mach::Binary(macho) => Ok((
            "Mach-O".to_string(),
            from_macho(macho, None)?,
            macho.name.map(str::to_string),
        )),
        Mach::Fat(fat) => {
            // Merge exports from every architecture slice, tagging each
            // symbol with its slice architecture.
            let mut all = Vec::new();
            let mut library_name: Option<String> = None;
            for (i, header) in fat.iter_arches().enumerate() {
                let header = header.map_err(|e| anyhow!("cannot read fat Mach-O slice: {e}"))?;
                let slice = fat
                    .get(i)
                    .map_err(|e| anyhow!("cannot read fat Mach-O slice: {e}"))?;
                if let SingleArch::MachO(macho) = slice {
                    if library_name.is_none() {
                        library_name = macho.name.map(str::to_string);
                    }
                    all.extend(from_macho(&macho, Some(arch_name(header.cputype)))?);
                }
            }
            Ok(("Mach-O (fat)".to_string(), all, library_name))
        }
    }
}

fn arch_name(cputype: u32) -> String {
    // Mach-O CPU types (cputype with CPU_ARCH_ABI64 = 0x0100_0000 set).
    match cputype {
        0x0100_000c => "arm64".to_string(),
        0x0200_000c => "arm64_32".to_string(),
        0x0100_0007 => "x86_64".to_string(),
        7 => "i386".to_string(),
        12 => "arm".to_string(),
        18 => "ppc".to_string(),
        0x0100_0012 => "ppc64".to_string(),
        other => format!("cpu-{other:#x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sym(name: &str, address: u64) -> Symbol {
        Symbol {
            name: name.to_string(),
            address,
            size: 0,
            kind: "function".to_string(),
            binding: "global".to_string(),
            version: None,
            default_version: true,
            arch: None,
            signature: None,
        }
    }

    #[test]
    fn sort_and_dedupe_is_deterministic() {
        let mut v = vec![sym("b", 2), sym("a", 1), sym("b", 2), sym("a", 0)];
        sort_and_dedupe(&mut v);
        assert_eq!(v, vec![sym("a", 0), sym("a", 1), sym("b", 2)]);
    }

    #[test]
    fn malformed_bytes_error_not_panic() {
        assert!(inspect_bytes(b"this is not a binary at all").is_err());
        assert!(inspect_bytes(b"").is_err());
        // Truncated ELF header.
        assert!(inspect_bytes(b"\x7fELF\x02\x01\x01\x00").is_err());
        // ELF magic followed by garbage.
        let mut junk = b"\x7fELF".to_vec();
        junk.extend_from_slice(&[0xff; 128]);
        assert!(inspect_bytes(&junk).is_err());
    }

    #[test]
    fn constants_keep_magic_and_drop_trivial() {
        // mov eax, 0xdeadbeef ; mov ecx, 5 ; xor edx, edx ; ret
        let code = [
            0xb8, 0xef, 0xbe, 0xad, 0xde, // mov eax, 0xdeadbeef
            0xb9, 0x05, 0x00, 0x00, 0x00, // mov ecx, 5 (trivial, dropped)
            0xba, 0xff, 0xff, 0xff, 0xff, // mov edx, -1 (trivial, dropped)
            0xc3, // ret
        ];
        assert_eq!(extract_constants(&code, 64, false).0, vec![0xdead_beef]);
        // Garbage/truncated code must not panic.
        let _ = extract_constants(&[0xff, 0xff, 0xff], 64, true);
        let _ = extract_constants(&[], 32, true);

        // Cap: 200 distinct immediates keep exactly MAX_CONSTANTS.
        let mut code = Vec::new();
        for i in 0..200u32 {
            code.push(0xb8); // mov eax, imm32
            code.extend_from_slice(&(0x1000 + i).to_le_bytes());
        }
        code.push(0xc3);
        assert_eq!(extract_constants(&code, 64, false).0.len(), MAX_CONSTANTS);
        assert!(extract_constants(&code, 64, false).1);
    }

    #[test]
    fn small_compare_constants_are_witness_only() {
        // cmp eax, 42 ; test eax, 32 ; cmp eax, -42 ;
        // mov ecx, 42 ; cmp eax, 1000 ; ret
        let code = [
            0x83, 0xf8, 42, // cmp eax, 42
            0xa9, 32, 0, 0, 0, // test eax, 32
            0x83, 0xf8, 0xd6, // cmp eax, -42
            0xb9, 42, 0, 0, 0, // mov ecx, 42 (not a comparison)
            0x3d, 0xe8, 0x03, 0, 0, // cmp eax, 1000
            0xc3,
        ];
        let (constants, _, small) = extract_constants(&code, 64, false);
        assert_eq!(small, vec![-42, 32, 42]);
        // Contract constants keep the magnitude floor: 42 is not
        // recorded there, 1000 is.
        assert_eq!(constants, vec![1000]);
    }

    #[test]
    fn lea_displacement_is_a_constant_but_memory_displacement_is_not() {
        // lea rax, [rdi + 0x12345678] ; ret  -- address arithmetic,
        // the displacement is a behavioral constant.
        let lea = [0x48, 0x8d, 0x87, 0x78, 0x56, 0x34, 0x12, 0xc3];
        assert_eq!(extract_constants(&lea, 64, false).0, vec![0x1234_5678]);
        // mov rax, [rdi + 0x12345678] ; ret -- layout offset, excluded.
        let mov = [0x48, 0x8b, 0x87, 0x78, 0x56, 0x34, 0x12, 0xc3];
        assert!(extract_constants(&mov, 64, false).0.is_empty());
        // lea rax, [rip + 0x12345678] ; ret -- layout address, excluded.
        let rip = [0x48, 0x8d, 0x05, 0x78, 0x56, 0x34, 0x12, 0xc3];
        assert!(extract_constants(&rip, 64, false).0.is_empty());
    }

    #[test]
    fn json_schema_is_stable() {
        let report = Report {
            file: "libfoo.so".to_string(),
            format: "ELF".to_string(),
            count: 1,
            debug_info: None,
            symbols: vec![Symbol {
                name: "InitDevice".to_string(),
                address: 0x1234,
                size: 64,
                kind: "function".to_string(),
                binding: "global".to_string(),
                version: Some("FOO_1.0".to_string()),
                default_version: true,
                arch: None,
                signature: None,
            }],
            transient_notes: Vec::new(),
        };
        let value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(value["file"], "libfoo.so");
        assert_eq!(value["format"], "ELF");
        assert_eq!(value["count"], 1);
        let s = &value["symbols"][0];
        assert_eq!(s["name"], "InitDevice");
        assert_eq!(s["address"], 0x1234);
        assert_eq!(s["size"], 64);
        assert_eq!(s["kind"], "function");
        assert_eq!(s["binding"], "global");
        assert_eq!(s["version"], "FOO_1.0");
        assert_eq!(s["default_version"], true);
        assert!(s["arch"].is_null());
    }
}
