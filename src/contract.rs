//! Behavioral contracts: extraction to YAML and verification/diffing.
//!
//! A contract is a deterministic, diffable snapshot of a binary's
//! exported interface: symbol names, kinds, bindings, GNU versions,
//! sizes, immediate constants found by x86/x86-64 disassembly, and —
//! when DWARF debug info is present (schema v2) — function
//! signatures. It does *not* contain struct layouts or
//! preconditions; those need deeper analysis (see PLAN.md).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::analyze_bytes;
use crate::dwarf::{collect_signatures, ExportRef};
use crate::signature::{strip_restrict, Coverage, DebugInfoSummary, Signature};

/// Current contract schema version written by `extract`.
pub const CONTRACT_SCHEMA_VERSION: u32 = 2;
/// Oldest contract schema version `verify` still understands.
/// Schema v1 contracts have no signatures; signature diffing is
/// skipped for them.
pub const MIN_CONTRACT_SCHEMA_VERSION: u32 = 1;

/// Options controlling debug-info signature extraction.
#[derive(Debug, Clone, Default)]
pub struct ExtractOptions {
    /// Explicit DWARF source: a `.dSYM` bundle or a separate
    /// ELF/Mach-O file carrying DWARF. Without it, embedded DWARF
    /// and a sibling `<file>.dSYM` are used when present.
    pub debug_info: Option<PathBuf>,
    /// PDB file for PE binaries. PDB extraction is planned for
    /// v0.4; passing this in v0.3 is a clean, explicit error.
    pub pdb: Option<PathBuf>,
}

/// An immediate constant, serialized in YAML/JSON as a hex string
/// (`"0xdeadbeef"`) for readability. Deserialization also accepts a
/// plain integer, so hand-edited contracts stay forgiving.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Constant(pub u64);

impl Constant {
    pub fn to_hex(self) -> String {
        format!("{:#x}", self.0)
    }

    pub fn parse_hex(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let digits = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if digits.is_empty() {
            return Err(anyhow!("invalid constant {text:?}: empty"));
        }
        u64::from_str_radix(digits, 16)
            .map(Constant)
            .map_err(|_| anyhow!("invalid constant {text:?}: expected hex like \"0xdeadbeef\""))
    }
}

impl Serialize for Constant {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Constant {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = Constant;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a hex string like \"0xdeadbeef\" or an integer")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Constant, E> {
                Constant::parse_hex(v).map_err(E::custom)
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Constant, E> {
                Ok(Constant(v))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Constant, E> {
                Ok(Constant(v as u64))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Where a contract came from. `file` is a basename only — no absolute
/// paths, no timestamps — so contracts are reproducible and diffable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractSource {
    pub file: String,
    /// "ELF", "PE", "Mach-O", or "Mach-O (fat)".
    pub format: String,
    /// Debug-info provenance and signature coverage (schema v2).
    /// Absent in schema v1 contracts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_info: Option<DebugInfoSummary>,
}

/// One symbol in a contract. Identity for diffing is `(name, arch)`;
/// multiple entries may share an identity when a symbol exists in
/// several GNU versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractSymbol {
    pub name: String,
    /// "function", "object", "ifunc", "export", "version", or "other".
    pub kind: String,
    /// "global", "weak", or "unknown".
    pub binding: String,
    /// GNU symbol version, omitted when unversioned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// True for the default version (`@@`) or unversioned symbols.
    #[serde(default = "default_true")]
    pub default_version: bool,
    /// Architecture when known (e.g. "x86_64", "arm64"), else omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Recorded size in bytes; 0 when the format does not record one.
    #[serde(default)]
    pub size: u64,
    /// Immediate constants from x86/x86-64 disassembly, sorted.
    /// Empty for non-x86, non-function, or unmappable symbols.
    #[serde(default)]
    pub constants: Vec<Constant>,
    /// Function signature from DWARF debug info (schema v2), when
    /// available. Stored identically on every GNU-version entry of
    /// a `(name, arch)` group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

fn default_true() -> bool {
    true
}

/// A behavioral contract (schema v2), as written by `kawim extract`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contract {
    pub schema_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub source: ContractSource,
    pub symbols: Vec<ContractSymbol>,
}

impl Contract {
    /// Serialize to deterministic YAML with a short header comment.
    pub fn to_yaml(&self) -> Result<String> {
        let body = serde_yaml::to_string(self).context("cannot serialize contract")?;
        Ok(format!(
            "# kawim behavioral contract (schema v{CONTRACT_SCHEMA_VERSION})\n\
             # Deterministic snapshot of a binary's exported interface.\n\
             # Verify a newer binary with: kawim verify <file> --against <this file>\n\
             {body}"
        ))
    }
}

/// Extract a contract from the binary at `path`, using embedded
/// DWARF or a sibling `.dSYM` for signatures when present.
///
/// `filter`, when given, keeps only symbols whose name contains it —
/// useful for inspecting a subset, but extract the full contract for
/// `verify`, or every unfiltered symbol will report as "added".
pub fn extract(path: &Path, filter: Option<&str>) -> Result<Contract> {
    extract_with_options(path, filter, &ExtractOptions::default())
}

/// Extract a contract with explicit debug-info options.
pub fn extract_with_options(
    path: &Path,
    filter: Option<&str>,
    options: &ExtractOptions,
) -> Result<Contract> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read '{}'", path.display()))?;
    let basename = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let mut contract = build_contract(&bytes, &basename, Some(path), options)
        .with_context(|| format!("cannot parse '{}'", path.display()))?;
    if let Some(filter) = filter {
        contract.symbols.retain(|s| s.name.contains(filter));
        refresh_coverage(&mut contract);
    }
    Ok(contract)
}

/// Extract a contract from raw bytes, using embedded DWARF only.
/// `source_file` should be a basename; it is recorded verbatim.
pub fn extract_bytes(bytes: &[u8], source_file: &str) -> Result<Contract> {
    build_contract(bytes, source_file, None, &ExtractOptions::default())
}

fn build_contract(
    bytes: &[u8],
    source_file: &str,
    binary_path: Option<&Path>,
    options: &ExtractOptions,
) -> Result<Contract> {
    if options.pdb.is_some() {
        return Err(anyhow!(
            "PDB signature extraction is not implemented yet (planned for v0.4); --pdb cannot be used in v0.3"
        ));
    }
    let (format, entries) = analyze_bytes(bytes)?;
    let exports: Vec<ExportRef> = entries
        .iter()
        .map(|entry| ExportRef {
            name: entry.symbol.name.clone(),
            addresses: entry.match_addresses.clone(),
            arch: entry
                .symbol
                .arch
                .clone()
                .or_else(|| entry.detected_arch.clone()),
            kind: entry.symbol.kind.clone(),
        })
        .collect();
    let dwarf = collect_signatures(
        bytes,
        &format,
        &exports,
        binary_path,
        options.debug_info.as_deref(),
    )?;
    let (signatures, debug_kind, debug_origin) = match dwarf {
        Some(outcome) => (outcome.signatures, "dwarf", outcome.origin),
        None => (BTreeMap::new(), "none", "none".to_string()),
    };
    let symbols = entries
        .into_iter()
        .map(|entry| {
            let arch = entry.symbol.arch.or(entry.detected_arch);
            let signature = signatures
                .get(&(entry.symbol.name.clone(), arch.clone()))
                .cloned();
            ContractSymbol {
                name: entry.symbol.name,
                kind: entry.symbol.kind,
                binding: entry.symbol.binding,
                version: entry.symbol.version,
                default_version: entry.symbol.default_version,
                arch,
                size: entry.symbol.size,
                constants: entry.constants.into_iter().map(Constant).collect(),
                signature,
            }
        })
        .collect();
    let mut contract = Contract {
        schema_version: CONTRACT_SCHEMA_VERSION,
        tool: "kawim".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source: ContractSource {
            file: source_file.to_string(),
            format,
            debug_info: Some(DebugInfoSummary {
                kind: debug_kind.to_string(),
                origin: debug_origin,
                signatures: 0,
                functions: 0,
            }),
        },
        symbols,
    };
    refresh_coverage(&mut contract);
    Ok(contract)
}

/// Signature coverage of a contract: exported function groups with a
/// usable signature, out of exported function groups total.
pub fn contract_coverage(contract: &Contract) -> Coverage {
    let mut functions: BTreeSet<Identity> = BTreeSet::new();
    let mut signatures: BTreeSet<Identity> = BTreeSet::new();
    for symbol in &contract.symbols {
        if matches!(symbol.kind.as_str(), "function" | "ifunc" | "export") {
            let identity = (symbol.name.clone(), symbol.arch.clone());
            functions.insert(identity.clone());
            if symbol.signature.is_some() {
                signatures.insert(identity);
            }
        }
    }
    Coverage {
        signatures: signatures.len(),
        functions: functions.len(),
    }
}

fn refresh_coverage(contract: &mut Contract) {
    let coverage = contract_coverage(contract);
    if let Some(debug_info) = &mut contract.source.debug_info {
        debug_info.signatures = coverage.signatures;
        debug_info.functions = coverage.functions;
    }
}

/// Write a contract file atomically: write to a temporary file in
/// the target directory, then rename. A failed write leaves no
/// partial or truncated contract behind.
pub fn write_contract_atomic(path: &Path, yaml: &str) -> Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "contract.yaml".to_string());
    let tmp = dir.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let write_result = (|| -> Result<()> {
        let mut file = std::fs::File::create(&tmp)
            .with_context(|| format!("cannot write '{}'", path.display()))?;
        file.write_all(yaml.as_bytes())
            .with_context(|| format!("cannot write '{}'", path.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot write '{}'", path.display()))?;
        drop(file);
        std::fs::rename(&tmp, path)
            .with_context(|| format!("cannot write '{}'", path.display()))?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result
}

/// Parse and validate a contract from YAML text.
///
/// Symbols and constants are normalized into deterministic order, so a
/// hand-edited contract diffs the same as a generated one.
pub fn parse_contract(yaml: &str) -> Result<Contract> {
    let mut contract: Contract =
        serde_yaml::from_str(yaml).map_err(|e| anyhow!("malformed contract: {e}"))?;
    if !(MIN_CONTRACT_SCHEMA_VERSION..=CONTRACT_SCHEMA_VERSION).contains(&contract.schema_version) {
        return Err(anyhow!(
            "unsupported contract schema_version {} (this kawim understands versions {} and {})",
            contract.schema_version,
            MIN_CONTRACT_SCHEMA_VERSION,
            CONTRACT_SCHEMA_VERSION
        ));
    }
    if contract.symbols.len() > 1_000_000 {
        return Err(anyhow!(
            "contract has {} symbols; refusing to process more than 1000000",
            contract.symbols.len()
        ));
    }
    for symbol in &mut contract.symbols {
        if symbol.name.is_empty() {
            return Err(anyhow!("malformed contract: symbol with empty name"));
        }
        symbol.constants.sort();
        symbol.constants.dedup();
        if let Some(sig) = &symbol.signature {
            if !matches!(sig.source.as_str(), "dwarf" | "pdb")
                || !matches!(sig.matched_by.as_str(), "linkage_name" | "address" | "name")
            {
                return Err(anyhow!(
                    "malformed contract: signature for '{}' has unknown source/matched_by",
                    symbol.name
                ));
            }
            if sig.parameters.len() > 1024 {
                return Err(anyhow!(
                    "malformed contract: signature for '{}' has implausibly many parameters",
                    symbol.name
                ));
            }
            if sig.return_type.is_empty() || sig.return_declared_type.is_empty() {
                return Err(anyhow!(
                    "malformed contract: signature for '{}' has an empty return type",
                    symbol.name
                ));
            }
            for param in &sig.parameters {
                if param.ty.is_empty() || param.declared_type.is_empty() {
                    return Err(anyhow!(
                        "malformed contract: signature for '{}' has an empty parameter type",
                        symbol.name
                    ));
                }
            }
        }
    }
    // A signature is a property of the (name, arch) group: entries
    // of one group must not disagree about it.
    {
        let mut group_sigs: BTreeMap<Identity, Option<&Signature>> = BTreeMap::new();
        for symbol in &contract.symbols {
            let identity = (symbol.name.clone(), symbol.arch.clone());
            match group_sigs.get(&identity) {
                Some(existing) => {
                    if *existing != symbol.signature.as_ref() {
                        return Err(anyhow!(
                            "malformed contract: conflicting signatures for symbol '{}'",
                            symbol.name
                        ));
                    }
                }
                None => {
                    group_sigs.insert(identity, symbol.signature.as_ref());
                }
            }
        }
    }
    if let Some(debug_info) = &contract.source.debug_info {
        let coverage = contract_coverage(&contract);
        if debug_info.signatures != coverage.signatures
            || debug_info.functions != coverage.functions
        {
            return Err(anyhow!(
                "malformed contract: debug_info coverage {}/{} does not match symbols {}/{}",
                debug_info.signatures,
                debug_info.functions,
                coverage.signatures,
                coverage.functions
            ));
        }
    }
    contract.symbols.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.arch.cmp(&b.arch))
            .then(a.version.cmp(&b.version))
            .then(b.default_version.cmp(&a.default_version))
            .then(a.kind.cmp(&b.kind))
            .then(a.binding.cmp(&b.binding))
            .then(a.size.cmp(&b.size))
    });
    Ok(contract)
}

/// One classified difference between a contract and a binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// "breaking", "suspicious", or "compatible".
    pub severity: String,
    pub symbol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Machine-readable change kind, e.g. "symbol_removed".
    pub change: String,
    pub detail: String,
}

/// Change counts by severity, plus unchanged symbol groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub breaking: usize,
    pub suspicious: usize,
    pub compatible: usize,
    pub unchanged: usize,
}

/// Signature coverage on both sides of a verify run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SignatureCoverage {
    pub contract: Coverage,
    pub current: Coverage,
}

/// Result of verifying a binary against a contract. This is also the
/// `--format json` schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    /// Basename of the verified binary.
    pub file: String,
    pub format: String,
    /// Basename recorded in the contract.
    pub contract_file: String,
    pub contract_format: String,
    pub signature_coverage: SignatureCoverage,
    pub summary: Summary,
    pub changes: Vec<Change>,
}

impl VerifyReport {
    pub fn has_breaking(&self) -> bool {
        self.summary.breaking > 0
    }
}

/// Verify the binary at `path` against a previously extracted contract.
pub fn verify(path: &Path, contract: &Contract) -> Result<VerifyReport> {
    verify_with_options(path, contract, &ExtractOptions::default())
}

/// Verify with explicit debug-info options for the newer binary.
pub fn verify_with_options(
    path: &Path,
    contract: &Contract,
    options: &ExtractOptions,
) -> Result<VerifyReport> {
    let current = extract_with_options(path, None, options)?;
    Ok(compare_contracts(contract, &current))
}

type Identity = (String, Option<String>);

fn group_symbols(contract: &Contract) -> BTreeMap<Identity, Vec<&ContractSymbol>> {
    let mut groups: BTreeMap<Identity, Vec<&ContractSymbol>> = BTreeMap::new();
    for symbol in &contract.symbols {
        groups
            .entry((symbol.name.clone(), symbol.arch.clone()))
            .or_default()
            .push(symbol);
    }
    groups
}

fn version_label(version: &Option<String>) -> String {
    version
        .clone()
        .unwrap_or_else(|| "(unversioned)".to_string())
}

fn format_versions(versions: &BTreeSet<Option<String>>) -> String {
    let labels: Vec<String> = versions.iter().map(version_label).collect();
    format!("[{}]", labels.join(", "))
}

fn format_constants(constants: &BTreeSet<Constant>) -> String {
    let labels: Vec<String> = constants.iter().map(|c| c.to_hex()).collect();
    format!("[{}]", labels.join(", "))
}

/// Verdict for one compared type (return or parameter).
enum TypeVerdict {
    Same,
    Compatible(String),
    Suspicious(String),
    Breaking(String),
}

fn type_is_unknown(ty: &str) -> bool {
    ty == "unknown"
        || ty.starts_with("unknown ")
        || ty.starts_with("unknown*")
        || ty.starts_with("unknown&")
        || ty.contains("(unknown")
        || ty.contains(", unknown")
}

/// Compare one type pair under the both-differ rule: breaking only
/// when both the declared and canonical types differ and both sides
/// are resolved. Identical text is no change even when unresolved
/// (deliberate trade-off, see design doc); any other difference with
/// an unresolved side is suspicious, never breaking.
fn compare_type(
    label: &str,
    old_ty: &str,
    old_declared: &str,
    old_resolved: bool,
    new_ty: &str,
    new_declared: &str,
    new_resolved: bool,
) -> TypeVerdict {
    if old_ty == new_ty && old_declared == new_declared {
        return TypeVerdict::Same;
    }
    if !old_resolved || !new_resolved || type_is_unknown(old_ty) || type_is_unknown(new_ty) {
        return TypeVerdict::Suspicious(format!(
            "{label} type unverifiable: {old_declared} -> {new_declared}"
        ));
    }
    if old_ty != new_ty && old_declared != new_declared {
        return TypeVerdict::Breaking(format!(
            "{label} type changed: {old_declared} -> {new_declared}"
        ));
    }
    if old_ty != new_ty {
        // Declared name unchanged, canonical target renamed
        // internally (e.g. struct tag rename behind a typedef).
        return TypeVerdict::Compatible(format!(
            "{label} internal type name changed: {old_ty} -> {new_ty} (declared {old_declared} unchanged)"
        ));
    }
    // Canonical identical, declared differs: typedef rename or
    // restrict-only difference. Both are compatible.
    if strip_restrict(old_declared) == strip_restrict(new_declared) {
        TypeVerdict::Compatible(format!(
            "{label} restrict qualifier changed: {old_declared} -> {new_declared}"
        ))
    } else {
        TypeVerdict::Compatible(format!(
            "{label} declared type renamed: {old_declared} -> {new_declared} (same underlying type)"
        ))
    }
}

/// Compare two signatures of one symbol group. Returns
/// (severity, change, detail) entries.
fn compare_signatures(
    old: &Signature,
    new: &Signature,
) -> Vec<(&'static str, &'static str, String)> {
    let mut breaking: Vec<String> = Vec::new();
    let mut suspicious: Vec<String> = Vec::new();
    let mut compatible: Vec<String> = Vec::new();

    match (&old.class, &new.class) {
        (Some(a), Some(b)) if a != b => {
            breaking.push(format!("containing class changed: {a} -> {b}"));
        }
        (Some(_), None) | (None, Some(_)) => {
            suspicious.push("containing class unverifiable".to_string());
        }
        _ => {}
    }
    if let (Some(a), Some(b)) = (&old.calling_convention, &new.calling_convention) {
        if a != b {
            breaking.push(format!("calling convention changed: {a} -> {b}"));
        }
    }
    if old.variadic != new.variadic {
        breaking.push(format!(
            "variadic changed: {} -> {}",
            old.variadic, new.variadic
        ));
    }
    if old.parameters.len() != new.parameters.len() {
        breaking.push(format!(
            "parameter count changed: {} -> {}",
            old.parameters.len(),
            new.parameters.len()
        ));
    }

    fn verdict(
        v: TypeVerdict,
        breaking: &mut Vec<String>,
        suspicious: &mut Vec<String>,
        compatible: &mut Vec<String>,
    ) {
        match v {
            TypeVerdict::Same => {}
            TypeVerdict::Compatible(m) => compatible.push(m),
            TypeVerdict::Suspicious(m) => suspicious.push(m),
            TypeVerdict::Breaking(m) => breaking.push(m),
        }
    }
    verdict(
        compare_type(
            "return",
            &old.return_type,
            &old.return_declared_type,
            old.return_type_resolved,
            &new.return_type,
            &new.return_declared_type,
            new.return_type_resolved,
        ),
        &mut breaking,
        &mut suspicious,
        &mut compatible,
    );
    for (i, (old_p, new_p)) in old.parameters.iter().zip(new.parameters.iter()).enumerate() {
        let label = format!("parameter {}", i + 1);
        let before_breaking = breaking.len();
        verdict(
            compare_type(
                &label,
                &old_p.ty,
                &old_p.declared_type,
                old_p.resolved,
                &new_p.ty,
                &new_p.declared_type,
                new_p.resolved,
            ),
            &mut breaking,
            &mut suspicious,
            &mut compatible,
        );
        if breaking.len() == before_breaking
            && !old_p.name.is_empty()
            && !new_p.name.is_empty()
            && old_p.name != new_p.name
        {
            compatible.push(format!("{label} renamed: {} -> {}", old_p.name, new_p.name));
        }
    }

    let display = format!("{} -> {}", old.display(), new.display());
    let mut out = Vec::new();
    if !breaking.is_empty() {
        out.push((
            "breaking",
            "signature_changed",
            format!("signature changed: {display} ({})", breaking.join("; ")),
        ));
    }
    if !suspicious.is_empty() {
        out.push((
            "suspicious",
            "signature_unverifiable",
            format!(
                "signature unverifiable: {display} ({})",
                suspicious.join("; ")
            ),
        ));
    }
    if breaking.is_empty() && suspicious.is_empty() && !compatible.is_empty() {
        out.push((
            "compatible",
            "signature_note",
            format!("signature note: {display} ({})", compatible.join("; ")),
        ));
    }
    out
}

fn group_signature<'a>(syms: &[&'a ContractSymbol]) -> Option<&'a Signature> {
    syms.iter().find_map(|s| s.signature.as_ref())
}

/// Compare an old contract against a freshly extracted one.
///
/// Classification:
/// - **breaking**: symbol removed, kind changed, default GNU version
///   removed/changed (including versioned → unversioned), signature
///   changed (return/parameter type under the both-differ rule,
///   parameter count, variadic, calling convention, class).
/// - **suspicious**: size changed (both known), constants removed,
///   binding changed, version set changed without losing the default,
///   versioning introduced where there was none, signature present
///   in the contract but unverifiable in the new binary.
/// - **compatible**: symbol added, constants only added, signature
///   newly available, parameter/typedef renames, restrict-only and
///   internal-tag-name changes.
///
/// Address-only changes are ignored: layout changes between innocent
/// rebuilds are not behavior changes.
pub fn compare_contracts(old: &Contract, new: &Contract) -> VerifyReport {
    let old_groups = group_symbols(old);
    let new_groups = group_symbols(new);
    let mut changes: Vec<Change> = Vec::new();
    let mut unchanged = 0usize;

    let push = |severity: &str,
                identity: &Identity,
                change: &str,
                detail: String,
                changes: &mut Vec<Change>| {
        changes.push(Change {
            severity: severity.to_string(),
            symbol: identity.0.clone(),
            arch: identity.1.clone(),
            change: change.to_string(),
            detail,
        });
    };

    let identities: BTreeSet<&Identity> = old_groups.keys().chain(new_groups.keys()).collect();
    for identity in identities {
        match (old_groups.get(identity), new_groups.get(identity)) {
            (Some(old_syms), None) => {
                let kinds: BTreeSet<&str> = old_syms.iter().map(|s| s.kind.as_str()).collect();
                push(
                    "breaking",
                    identity,
                    "symbol_removed",
                    format!(
                        "symbol removed (was {})",
                        kinds.into_iter().collect::<Vec<_>>().join("/")
                    ),
                    &mut changes,
                );
            }
            (None, Some(new_syms)) => {
                let kinds: BTreeSet<&str> = new_syms.iter().map(|s| s.kind.as_str()).collect();
                push(
                    "compatible",
                    identity,
                    "symbol_added",
                    format!(
                        "symbol added ({})",
                        kinds.into_iter().collect::<Vec<_>>().join("/")
                    ),
                    &mut changes,
                );
            }
            (Some(old_syms), Some(new_syms)) => {
                let before = changes.len();

                let old_kinds: BTreeSet<&str> = old_syms.iter().map(|s| s.kind.as_str()).collect();
                let new_kinds: BTreeSet<&str> = new_syms.iter().map(|s| s.kind.as_str()).collect();
                if old_kinds != new_kinds {
                    push(
                        "breaking",
                        identity,
                        "kind_changed",
                        format!(
                            "kind changed: {} -> {}",
                            old_kinds.into_iter().collect::<Vec<_>>().join("/"),
                            new_kinds.into_iter().collect::<Vec<_>>().join("/")
                        ),
                        &mut changes,
                    );
                }

                let old_bindings: BTreeSet<&str> =
                    old_syms.iter().map(|s| s.binding.as_str()).collect();
                let new_bindings: BTreeSet<&str> =
                    new_syms.iter().map(|s| s.binding.as_str()).collect();
                if old_bindings != new_bindings {
                    push(
                        "suspicious",
                        identity,
                        "binding_changed",
                        format!(
                            "binding changed: {} -> {}",
                            old_bindings.into_iter().collect::<Vec<_>>().join("/"),
                            new_bindings.into_iter().collect::<Vec<_>>().join("/")
                        ),
                        &mut changes,
                    );
                }

                // GNU versions: compare the version set and, separately,
                // which version is the default (@@). Losing the default
                // breaks newly linked callers even if the old version
                // remains as a compatibility (@) entry.
                let old_versions: BTreeSet<Option<String>> =
                    old_syms.iter().map(|s| s.version.clone()).collect();
                let new_versions: BTreeSet<Option<String>> =
                    new_syms.iter().map(|s| s.version.clone()).collect();
                let old_defaults: BTreeSet<Option<String>> = old_syms
                    .iter()
                    .filter(|s| s.default_version)
                    .map(|s| s.version.clone())
                    .collect();
                let new_defaults: BTreeSet<Option<String>> = new_syms
                    .iter()
                    .filter(|s| s.default_version)
                    .map(|s| s.version.clone())
                    .collect();
                let old_was_unversioned = old_versions.iter().all(|v| v.is_none());
                if old_defaults != new_defaults {
                    if old_was_unversioned {
                        // Unversioned references bind to the new default
                        // version, so introducing versioning is not
                        // breaking — but it is worth flagging.
                        push(
                            "suspicious",
                            identity,
                            "versioning_introduced",
                            format!(
                                "symbol versioning introduced: default {}",
                                format_versions(&new_defaults)
                            ),
                            &mut changes,
                        );
                    } else {
                        push(
                            "breaking",
                            identity,
                            "default_version_changed",
                            format!(
                                "default version changed: {} -> {}",
                                format_versions(&old_defaults),
                                format_versions(&new_defaults)
                            ),
                            &mut changes,
                        );
                    }
                } else if old_versions != new_versions {
                    push(
                        "suspicious",
                        identity,
                        "version_set_changed",
                        format!(
                            "version set changed: {} -> {}",
                            format_versions(&old_versions),
                            format_versions(&new_versions)
                        ),
                        &mut changes,
                    );
                }

                let old_sizes: BTreeSet<u64> =
                    old_syms.iter().map(|s| s.size).filter(|&s| s > 0).collect();
                let new_sizes: BTreeSet<u64> =
                    new_syms.iter().map(|s| s.size).filter(|&s| s > 0).collect();
                if !old_sizes.is_empty() && !new_sizes.is_empty() && old_sizes != new_sizes {
                    let fmt = |sizes: &BTreeSet<u64>| {
                        sizes
                            .iter()
                            .map(u64::to_string)
                            .collect::<Vec<_>>()
                            .join("/")
                    };
                    push(
                        "suspicious",
                        identity,
                        "size_changed",
                        format!(
                            "size changed: {} -> {} bytes",
                            fmt(&old_sizes),
                            fmt(&new_sizes)
                        ),
                        &mut changes,
                    );
                }

                let old_constants: BTreeSet<Constant> = old_syms
                    .iter()
                    .flat_map(|s| s.constants.iter().copied())
                    .collect();
                let new_constants: BTreeSet<Constant> = new_syms
                    .iter()
                    .flat_map(|s| s.constants.iter().copied())
                    .collect();
                let removed: BTreeSet<Constant> =
                    old_constants.difference(&new_constants).copied().collect();
                let added: BTreeSet<Constant> =
                    new_constants.difference(&old_constants).copied().collect();
                if !removed.is_empty() {
                    push(
                        "suspicious",
                        identity,
                        "constants_removed",
                        format!(
                            "constants removed: {}{}",
                            format_constants(&removed),
                            if added.is_empty() {
                                String::new()
                            } else {
                                format!("; constants added: {}", format_constants(&added))
                            }
                        ),
                        &mut changes,
                    );
                } else if !added.is_empty() {
                    push(
                        "compatible",
                        identity,
                        "constants_added",
                        format!("constants added: {}", format_constants(&added)),
                        &mut changes,
                    );
                }

                // Signature diffing (schema v2 contracts only; v1
                // contracts have no signatures to diff against).
                if old.schema_version >= 2 {
                    match (group_signature(old_syms), group_signature(new_syms)) {
                        (Some(old_sig), Some(new_sig)) => {
                            for (severity, change, detail) in compare_signatures(old_sig, new_sig) {
                                push(severity, identity, change, detail, &mut changes);
                            }
                        }
                        (Some(old_sig), None) => {
                            push(
                                "suspicious",
                                identity,
                                "signature_unverifiable",
                                format!(
                                    "signature unverifiable (no debug info for new binary): was {}",
                                    old_sig.display()
                                ),
                                &mut changes,
                            );
                        }
                        (None, Some(new_sig)) => {
                            push(
                                "compatible",
                                identity,
                                "signature_available",
                                format!("signature now available: {}", new_sig.display()),
                                &mut changes,
                            );
                        }
                        (None, None) => {}
                    }
                }

                if changes.len() == before {
                    unchanged += 1;
                }
            }
            (None, None) => unreachable!("identity came from one of the maps"),
        }
    }

    let severity_rank = |severity: &str| match severity {
        "breaking" => 0,
        "suspicious" => 1,
        _ => 2,
    };
    changes.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then(a.symbol.cmp(&b.symbol))
            .then(a.arch.cmp(&b.arch))
            .then(a.change.cmp(&b.change))
    });

    let summary = Summary {
        breaking: changes.iter().filter(|c| c.severity == "breaking").count(),
        suspicious: changes
            .iter()
            .filter(|c| c.severity == "suspicious")
            .count(),
        compatible: changes
            .iter()
            .filter(|c| c.severity == "compatible")
            .count(),
        unchanged,
    };

    VerifyReport {
        file: new.source.file.clone(),
        format: new.source.format.clone(),
        contract_file: old.source.file.clone(),
        contract_format: old.source.format.clone(),
        signature_coverage: SignatureCoverage {
            contract: contract_coverage(old),
            current: contract_coverage(new),
        },
        summary,
        changes,
    }
}

fn change_label(change: &Change) -> String {
    match &change.arch {
        Some(arch) => format!("{} [{arch}]", change.symbol),
        None => change.symbol.clone(),
    }
}

/// Human-readable verify report (the default `--format text`).
pub fn render_verify_text(report: &VerifyReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} ({}) against contract from {} ({})\n",
        report.file, report.format, report.contract_file, report.contract_format
    ));
    out.push_str(&format!(
        "Signatures: {}/{} exported functions in contract, {}/{} in new binary\n",
        report.signature_coverage.contract.signatures,
        report.signature_coverage.contract.functions,
        report.signature_coverage.current.signatures,
        report.signature_coverage.current.functions
    ));
    for (severity, title) in [
        ("breaking", "BREAKING"),
        ("suspicious", "SUSPICIOUS"),
        ("compatible", "COMPATIBLE"),
    ] {
        let group: Vec<&Change> = report
            .changes
            .iter()
            .filter(|c| c.severity == severity)
            .collect();
        out.push_str(&format!("\n{title} ({})\n", group.len()));
        for change in group {
            out.push_str(&format!(
                "  - {}: {}\n",
                change_label(change),
                change.detail
            ));
        }
    }
    out.push_str(&format!(
        "\nSummary: {} breaking, {} suspicious, {} compatible, {} unchanged\n",
        report.summary.breaking,
        report.summary.suspicious,
        report.summary.compatible,
        report.summary.unchanged
    ));
    if report.has_breaking() {
        out.push_str("Result: BREAKING CHANGES FOUND\n");
    } else {
        out.push_str("Result: OK (no breaking changes)\n");
    }
    out
}

/// Markdown verify report (`--format markdown`), for sharing in issues
/// and pull requests.
pub fn render_verify_markdown(report: &VerifyReport) -> String {
    let escape = |text: &str| text.replace('|', "\\|").replace('`', "'");
    let mut out = String::new();
    out.push_str(&format!(
        "# kawim verify: `{}` against contract from `{}`\n\n",
        escape(&report.file),
        escape(&report.contract_file)
    ));
    out.push_str(&format!(
        "Signatures: {}/{} exported functions in contract, {}/{} in new binary.\n\n",
        report.signature_coverage.contract.signatures,
        report.signature_coverage.contract.functions,
        report.signature_coverage.current.signatures,
        report.signature_coverage.current.functions
    ));
    out.push_str(&format!(
        "**{} breaking, {} suspicious, {} compatible, {} unchanged** — {}\n",
        report.summary.breaking,
        report.summary.suspicious,
        report.summary.compatible,
        report.summary.unchanged,
        if report.has_breaking() {
            "❌ breaking changes found"
        } else {
            "✅ no breaking changes"
        }
    ));
    for (severity, title) in [
        ("breaking", "Breaking"),
        ("suspicious", "Suspicious"),
        ("compatible", "Compatible"),
    ] {
        let group: Vec<&Change> = report
            .changes
            .iter()
            .filter(|c| c.severity == severity)
            .collect();
        out.push_str(&format!("\n## {title} ({})\n\n", group.len()));
        if group.is_empty() {
            out.push_str("_None._\n");
        }
        for change in group {
            out.push_str(&format!(
                "- `{}`: {}\n",
                escape(&change_label(change)),
                escape(&change.detail)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn csym(name: &str) -> ContractSymbol {
        ContractSymbol {
            name: name.to_string(),
            kind: "function".to_string(),
            binding: "global".to_string(),
            version: None,
            default_version: true,
            arch: Some("x86_64".to_string()),
            size: 64,
            constants: vec![Constant(0x1000)],
            signature: None,
        }
    }

    fn contract(symbols: Vec<ContractSymbol>) -> Contract {
        Contract {
            schema_version: CONTRACT_SCHEMA_VERSION,
            tool: "kawim".to_string(),
            tool_version: "0.2.0".to_string(),
            source: ContractSource {
                file: "libfoo.so".to_string(),
                format: "ELF".to_string(),
                debug_info: Some(DebugInfoSummary::none(1)),
            },
            symbols,
        }
    }

    fn severities(report: &VerifyReport) -> Vec<(&str, &str)> {
        report
            .changes
            .iter()
            .map(|c| (c.severity.as_str(), c.change.as_str()))
            .collect()
    }

    #[test]
    fn identical_contracts_have_no_changes() {
        let report = compare_contracts(&contract(vec![csym("foo")]), &contract(vec![csym("foo")]));
        assert!(report.changes.is_empty());
        assert_eq!(report.summary.unchanged, 1);
        assert!(!report.has_breaking());
    }

    #[test]
    fn removed_is_breaking_added_is_compatible() {
        let report = compare_contracts(
            &contract(vec![csym("gone"), csym("kept")]),
            &contract(vec![csym("kept"), csym("new")]),
        );
        assert_eq!(
            severities(&report),
            vec![
                ("breaking", "symbol_removed"),
                ("compatible", "symbol_added")
            ]
        );
    }

    #[test]
    fn kind_change_is_breaking_size_and_binding_suspicious() {
        let mut changed = csym("foo");
        changed.kind = "object".to_string();
        changed.size = 128;
        changed.binding = "weak".to_string();
        let report = compare_contracts(&contract(vec![csym("foo")]), &contract(vec![changed]));
        assert_eq!(
            severities(&report),
            vec![
                ("breaking", "kind_changed"),
                ("suspicious", "binding_changed"),
                ("suspicious", "size_changed")
            ]
        );
    }

    #[test]
    fn constants_removed_suspicious_added_compatible() {
        let mut fewer = csym("foo");
        fewer.constants = vec![];
        let report = compare_contracts(&contract(vec![csym("foo")]), &contract(vec![fewer]));
        assert_eq!(
            severities(&report),
            vec![("suspicious", "constants_removed")]
        );

        let mut more = csym("foo");
        more.constants = vec![Constant(0x1000), Constant(0x2000)];
        let report = compare_contracts(&contract(vec![csym("foo")]), &contract(vec![more]));
        assert_eq!(severities(&report), vec![("compatible", "constants_added")]);
    }

    #[test]
    fn default_version_loss_is_breaking_even_if_version_remains() {
        let mut old = csym("malloc");
        old.version = Some("GLIBC_2.2.5".to_string());
        old.default_version = true;
        let mut new = old.clone();
        new.default_version = false; // @@ became @
        let report = compare_contracts(&contract(vec![old]), &contract(vec![new]));
        assert_eq!(
            severities(&report),
            vec![("breaking", "default_version_changed")]
        );
    }

    #[test]
    fn version_set_change_without_default_loss_is_suspicious() {
        let mut old_default = csym("foo");
        old_default.version = Some("FOO_2.0".to_string());
        let mut old_compat = csym("foo");
        old_compat.version = Some("FOO_1.0".to_string());
        old_compat.default_version = false;
        // New binary drops the FOO_1.0 compatibility entry, keeps default.
        let report = compare_contracts(
            &contract(vec![old_default.clone(), old_compat]),
            &contract(vec![old_default]),
        );
        assert_eq!(
            severities(&report),
            vec![("suspicious", "version_set_changed")]
        );
    }

    #[test]
    fn introducing_versioning_is_suspicious_not_breaking() {
        let mut new = csym("foo");
        new.version = Some("FOO_1.0".to_string());
        let report = compare_contracts(&contract(vec![csym("foo")]), &contract(vec![new]));
        assert_eq!(
            severities(&report),
            vec![("suspicious", "versioning_introduced")]
        );
        assert!(!report.has_breaking());
    }

    #[test]
    fn contract_yaml_round_trip() {
        let mut symbol = csym("InitDevice");
        symbol.version = Some("FOO_1.0".to_string());
        symbol.constants = vec![Constant(0x1000), Constant(0xdead_beef)];
        let original = contract(vec![symbol]);
        let yaml = original.to_yaml().unwrap();
        assert!(yaml.contains("schema_version: 2"), "yaml was:\n{yaml}");
        assert!(yaml.contains("0xdeadbeef"), "yaml was:\n{yaml}");
        // No absolute paths or timestamps: reproducible output.
        assert!(!yaml.contains("/home/"), "yaml was:\n{yaml}");
        let parsed = parse_contract(&yaml).unwrap();
        assert_eq!(parsed, original);

        // Hostile symbol names must round-trip through YAML quoting,
        // not inject structure.
        let weird = contract(vec![csym("evil: name #with\nnewline")]);
        let parsed = parse_contract(&weird.to_yaml().unwrap()).unwrap();
        assert_eq!(parsed.symbols[0].name, "evil: name #with\nnewline");
    }

    #[test]
    fn constant_hex_parsing() {
        assert_eq!(
            Constant::parse_hex("0xdeadbeef").unwrap(),
            Constant(0xdead_beef)
        );
        assert_eq!(Constant::parse_hex("0X1000").unwrap(), Constant(0x1000));
        assert_eq!(Constant::parse_hex("ff").unwrap(), Constant(0xff));
        assert!(Constant::parse_hex("0x").is_err());
        assert!(Constant::parse_hex("not-hex!").is_err());
        assert!(Constant::parse_hex("0x10000000000000000").is_err()); // overflow
                                                                      // Integer form in YAML is accepted too.
        let yaml = "\
schema_version: 1
tool: kawim
tool_version: 0.2.0
source: {file: libfoo.so, format: ELF}
symbols:
- name: foo
  kind: function
  binding: global
  size: 16
  constants: [4096, '0x2000']
";
        let parsed = parse_contract(yaml).unwrap();
        assert_eq!(
            parsed.symbols[0].constants,
            vec![Constant(0x1000), Constant(0x2000)]
        );
        assert!(parsed.symbols[0].default_version);
    }

    fn sig(return_type: &str, params: &[(&str, &str, &str, bool)]) -> Signature {
        Signature {
            source: "dwarf".to_string(),
            matched_by: "address".to_string(),
            class: None,
            return_type: return_type.to_string(),
            return_declared_type: return_type.to_string(),
            return_type_resolved: true,
            parameters: params
                .iter()
                .map(
                    |(name, ty, declared, resolved)| crate::signature::Parameter {
                        name: name.to_string(),
                        ty: ty.to_string(),
                        declared_type: declared.to_string(),
                        resolved: *resolved,
                    },
                )
                .collect(),
            variadic: false,
            calling_convention: None,
        }
    }

    fn csym_sig(name: &str, signature: Signature) -> ContractSymbol {
        let mut symbol = csym(name);
        symbol.signature = Some(signature);
        symbol
    }

    #[test]
    fn signature_type_change_is_breaking_both_differ_rule() {
        let old = contract(vec![csym_sig(
            "process",
            sig("int", &[("input", "const char*", "const char*", true)]),
        )]);
        let new = contract(vec![csym_sig(
            "process",
            sig("int", &[("input", "char*", "char*", true)]),
        )]);
        let report = compare_contracts(&old, &new);
        assert_eq!(severities(&report), vec![("breaking", "signature_changed")]);
    }

    #[test]
    fn signature_internal_tag_rename_is_compatible() {
        // Declared typedef unchanged, canonical internal tag renamed.
        let old = contract(vec![csym_sig(
            "f",
            sig(
                "int",
                &[("ctx", "struct bn_mont_ctx_st*", "BN_MONT_CTX*", true)],
            ),
        )]);
        let new = contract(vec![csym_sig(
            "f",
            sig(
                "int",
                &[("ctx", "struct bn_mont_ctx2_st*", "BN_MONT_CTX*", true)],
            ),
        )]);
        let report = compare_contracts(&old, &new);
        assert_eq!(report.summary.breaking, 0);
        assert_eq!(severities(&report), vec![("compatible", "signature_note")]);
    }

    #[test]
    fn signature_typedef_rename_and_unresolved_rules() {
        // Typedef renamed, same underlying type: compatible.
        let old = contract(vec![csym_sig(
            "f",
            sig("int", &[("n", "unsigned long", "size_t", true)]),
        )]);
        let new = contract(vec![csym_sig(
            "f",
            sig("int", &[("n", "unsigned long", "my_size_t", true)]),
        )]);
        let report = compare_contracts(&old, &new);
        assert_eq!(report.summary.breaking, 0);

        // Unresolved vs resolved with different text: suspicious.
        let old = contract(vec![csym_sig(
            "f",
            sig("int", &[("n", "size_t", "size_t", false)]),
        )]);
        let new = contract(vec![csym_sig(
            "f",
            sig("int", &[("n", "unsigned long", "size_t", true)]),
        )]);
        let report = compare_contracts(&old, &new);
        assert_eq!(
            severities(&report),
            vec![("suspicious", "signature_unverifiable")]
        );

        // Identical text, both unresolved: no change (documented
        // trade-off in the design doc).
        let report = compare_contracts(&old, &old.clone());
        assert!(report.changes.is_empty());
    }

    #[test]
    fn signature_count_variadic_calling_class_breaking() {
        let base = sig("int", &[("a", "int", "int", true)]);
        let mut more_params = base.clone();
        more_params.parameters.push(crate::signature::Parameter {
            name: "b".to_string(),
            ty: "int".to_string(),
            declared_type: "int".to_string(),
            resolved: true,
        });
        let mut variadic = base.clone();
        variadic.variadic = true;
        let mut cdecl = base.clone();
        cdecl.calling_convention = Some("cdecl".to_string());
        let mut stdcall = base.clone();
        stdcall.calling_convention = Some("stdcall".to_string());
        let mut class_a = base.clone();
        class_a.class = Some("demo::Widget".to_string());
        let mut class_b = base.clone();
        class_b.class = Some("demo::Gadget".to_string());

        for (old_sig, new_sig) in [
            (base.clone(), more_params),
            (base.clone(), variadic),
            (cdecl, stdcall),
            (class_a, class_b),
        ] {
            let report = compare_contracts(
                &contract(vec![csym_sig("f", old_sig)]),
                &contract(vec![csym_sig("f", new_sig)]),
            );
            assert_eq!(
                severities(&report),
                vec![("breaking", "signature_changed")],
                "{:?}",
                report.changes
            );
        }
    }

    #[test]
    fn signature_present_absent_transitions() {
        let with = contract(vec![csym_sig("f", sig("int", &[]))]);
        let without = contract(vec![csym("f")]);
        let report = compare_contracts(&with, &without);
        assert_eq!(
            severities(&report),
            vec![("suspicious", "signature_unverifiable")]
        );
        let report = compare_contracts(&without, &with);
        assert_eq!(
            severities(&report),
            vec![("compatible", "signature_available")]
        );
    }

    #[test]
    fn conflicting_group_signatures_are_malformed() {
        let yaml = "schema_version: 2
tool: kawim
tool_version: 0.3.0
source: {file: libfoo.so, format: ELF}
symbols:
- name: foo
  kind: function
  binding: global
  version: FOO_1.0
  default_version: true
  arch: x86_64
  size: 16
  constants: []
  signature: {source: dwarf, matched_by: address, class: null, return_type: int, return_declared_type: int, return_type_resolved: true, parameters: [], variadic: false, calling_convention: null}
- name: foo
  kind: function
  binding: global
  version: FOO_2.0
  default_version: false
  arch: x86_64
  size: 16
  constants: []
  signature: {source: dwarf, matched_by: address, class: null, return_type: long, return_declared_type: long, return_type_resolved: true, parameters: [], variadic: false, calling_convention: null}
";
        let err = parse_contract(yaml).unwrap_err();
        assert!(err.to_string().contains("conflicting signatures"), "{err}");
    }

    #[test]
    fn malformed_contracts_are_clear_errors() {
        assert!(parse_contract("this is: [not a contract").is_err());
        let wrong_version = "\
schema_version: 99
tool: kawim
tool_version: 0.2.0
source: {file: libfoo.so, format: ELF}
symbols: []
";
        let err = parse_contract(wrong_version).unwrap_err();
        assert!(err.to_string().contains("schema_version 99"), "{err}");
    }
}
