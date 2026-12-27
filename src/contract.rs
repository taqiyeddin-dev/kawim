//! Behavioral contracts: extraction to YAML and verification/diffing.
//!
//! A contract is a deterministic, diffable snapshot of a binary's
//! exported interface: symbol names, kinds, bindings, GNU versions,
//! sizes, immediate constants found by x86/x86-64 disassembly, and —
//! when DWARF debug info is present (schema v2) — function
//! signatures, aggregate (struct/class/union) layouts reachable
//! from those signatures, and noexcept where debug info states it
//! (schema v3). It does *not* contain preconditions; those need
//! deeper analysis (see PLAN.md).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::analyze_bytes;
use crate::dwarf::{collect_signatures, ExportRef};
use crate::signature::{
    strip_restrict, Aggregate, Coverage, DebugInfoSummary, LayoutCoverage, Signature,
};

/// Current contract schema version written by `extract`.
/// v3 adds aggregate layouts and noexcept; additive-in-v2 was
/// rejected because an old reader would silently ignore the new
/// fields and report OK on exactly the breaking changes they catch.
pub const CONTRACT_SCHEMA_VERSION: u32 = 3;
/// Oldest contract schema version `verify` still understands.
/// Schema v1 contracts have no signatures; v1/v2 have no layouts
/// or noexcept, and that diffing is skipped for them (reported).
pub const MIN_CONTRACT_SCHEMA_VERSION: u32 = 1;

/// Options controlling debug-info signature extraction.
#[derive(Debug, Clone, Default)]
pub struct ExtractOptions {
    /// Explicit DWARF source: a `.dSYM` bundle or a separate
    /// ELF/Mach-O file carrying DWARF. Without it, embedded DWARF
    /// and a sibling `<file>.dSYM` are used when present.
    pub debug_info: Option<PathBuf>,
    /// Explicit PDB file for PE binaries, verified against the
    /// binary's CodeView GUID/age. Without it, a same-stem sibling
    /// PDB (or the RSDS basename beside the binary) is used when
    /// present and must verify.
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
    /// Function signature from debug info (schema v2), when
    /// available. Stored identically on every GNU-version entry of
    /// a `(name, arch)` group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

fn default_true() -> bool {
    true
}

/// A behavioral contract (schema v3), as written by `kawim extract`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contract {
    pub schema_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub source: ContractSource,
    pub symbols: Vec<ContractSymbol>,
    /// Layouts of aggregates reachable from exported signatures
    /// (schema v3), sorted by (kind, name).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aggregates: Vec<Aggregate>,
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
        // Keep only aggregates still named by a remaining signature
        // (approximate reachability for the filtered view).
        let mut haystack = String::new();
        for symbol in &contract.symbols {
            if let Some(sig) = &symbol.signature {
                haystack.push_str(&sig.return_type);
                haystack.push(' ');
                if let Some(class) = &sig.class {
                    haystack.push_str(class);
                    haystack.push(' ');
                }
                for param in &sig.parameters {
                    haystack.push_str(&param.ty);
                    haystack.push(' ');
                }
            }
        }
        contract.aggregates.retain(|a| haystack.contains(&a.name));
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
    if options.pdb.is_some() && options.debug_info.is_some() {
        return Err(anyhow!(
            "--pdb and --debug-info cannot be used together: --pdb is for PE binaries, --debug-info for ELF/Mach-O"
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
            forwarded: entry.forwarded,
        })
        .collect();
    // PE signatures come from PDB; ELF/Mach-O from DWARF. Each
    // collector rejects the other format's flag with a clean error.
    let (signatures, aggregates, debug_kind, debug_origin) = if format == "PE" {
        if options.debug_info.is_some() {
            return Err(anyhow!(
                "--debug-info does not apply to PE binaries; use --pdb for PDB signature extraction"
            ));
        }
        match crate::pdb::collect_signatures(
            bytes,
            &format,
            &exports,
            binary_path,
            options.pdb.as_deref(),
        )? {
            Some(outcome) => (
                outcome.signatures,
                outcome.aggregates,
                "pdb",
                outcome.origin,
            ),
            None => (BTreeMap::new(), Vec::new(), "none", "none".to_string()),
        }
    } else {
        // Reject --pdb for non-PE even though the DWARF collector
        // would ignore it.
        if options.pdb.is_some() {
            crate::pdb::collect_signatures(
                bytes,
                &format,
                &exports,
                binary_path,
                options.pdb.as_deref(),
            )?;
        }
        match collect_signatures(
            bytes,
            &format,
            &exports,
            binary_path,
            options.debug_info.as_deref(),
        )? {
            Some(outcome) => (
                outcome.signatures,
                outcome.aggregates,
                "dwarf",
                outcome.origin,
            ),
            None => (BTreeMap::new(), Vec::new(), "none", "none".to_string()),
        }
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
                noexcept_known: 0,
                aggregates: 0,
                layouts_resolved: 0,
                layouts_unresolved_pointer_only: 0,
                layouts_unresolved_by_value: 0,
            }),
        },
        symbols,
        aggregates,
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
    let layouts = LayoutCoverage::of(&contract.aggregates);
    let mut noexcept_known_groups: BTreeSet<Identity> = BTreeSet::new();
    for symbol in &contract.symbols {
        if symbol
            .signature
            .as_ref()
            .map(|sig| sig.noexcept.is_some())
            .unwrap_or(false)
        {
            noexcept_known_groups.insert((symbol.name.clone(), symbol.arch.clone()));
        }
    }
    if let Some(debug_info) = &mut contract.source.debug_info {
        debug_info.signatures = coverage.signatures;
        debug_info.functions = coverage.functions;
        debug_info.noexcept_known = noexcept_known_groups.len();
        debug_info.aggregates = layouts.aggregates;
        debug_info.layouts_resolved = layouts.resolved;
        debug_info.layouts_unresolved_pointer_only = layouts.unresolved_pointer_only;
        debug_info.layouts_unresolved_by_value = layouts.unresolved_by_value;
    }
}

/// Layout coverage of a contract (split resolved / unresolved).
pub fn contract_layout_coverage(contract: &Contract) -> LayoutCoverage {
    LayoutCoverage::of(&contract.aggregates)
}

/// Signatures with a recorded noexcept value, out of signed groups.
pub fn contract_noexcept_coverage(contract: &Contract) -> Coverage {
    let mut signatures: BTreeSet<Identity> = BTreeSet::new();
    let mut known: BTreeSet<Identity> = BTreeSet::new();
    for symbol in &contract.symbols {
        if let Some(sig) = &symbol.signature {
            let identity = (symbol.name.clone(), symbol.arch.clone());
            signatures.insert(identity.clone());
            if sig.noexcept.is_some() {
                known.insert(identity);
            }
        }
    }
    Coverage {
        signatures: known.len(),
        functions: signatures.len(),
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
            "unsupported contract schema_version {} (this kawim understands versions {} through {})",
            contract.schema_version,
            MIN_CONTRACT_SCHEMA_VERSION,
            CONTRACT_SCHEMA_VERSION
        ));
    }
    if contract.aggregates.len() > 100_000 {
        return Err(anyhow!(
            "contract has {} aggregates; refusing to process more than 100000",
            contract.aggregates.len()
        ));
    }
    {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for aggregate in &contract.aggregates {
            if aggregate.name.is_empty()
                || !matches!(aggregate.kind.as_str(), "struct" | "class" | "union")
            {
                return Err(anyhow!(
                    "malformed contract: aggregate with empty name or unknown kind"
                ));
            }
            if !seen.insert(aggregate.name.as_str()) {
                return Err(anyhow!(
                    "malformed contract: duplicate aggregate '{}'",
                    aggregate.name
                ));
            }
            if aggregate.members.len() > 100_000 || aggregate.bases.len() > 10_000 {
                return Err(anyhow!(
                    "malformed contract: aggregate '{}' has implausibly many members/bases",
                    aggregate.name
                ));
            }
            for member in &aggregate.members {
                if member.ty.is_empty() || member.declared_type.is_empty() {
                    return Err(anyhow!(
                        "malformed contract: aggregate '{}' has a member with an empty type",
                        aggregate.name
                    ));
                }
            }
        }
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
        if contract.schema_version >= 3 {
            let layouts = LayoutCoverage::of(&contract.aggregates);
            let noexcept = contract_noexcept_coverage(&contract);
            if debug_info.aggregates != layouts.aggregates
                || debug_info.layouts_resolved != layouts.resolved
                || debug_info.layouts_unresolved_pointer_only != layouts.unresolved_pointer_only
                || debug_info.layouts_unresolved_by_value != layouts.unresolved_by_value
                || debug_info.noexcept_known != noexcept.signatures
            {
                return Err(anyhow!(
                    "malformed contract: debug_info layout/noexcept coverage does not match aggregates/signatures"
                ));
            }
        }
    }
    contract
        .aggregates
        .sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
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
    /// True only when strict mode raised this change from suspicious
    /// to breaking. Omitted otherwise so default JSON is unchanged.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strict_reclassified: bool,
    pub detail: String,
}

/// Change counts by severity, plus unchanged symbol groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub breaking: usize,
    pub suspicious: usize,
    pub compatible: usize,
    pub unchanged: usize,
    /// Subset of `breaking` raised by strict mode. Omitted when zero
    /// so default JSON is unchanged.
    #[serde(skip_serializing_if = "is_zero")]
    pub strict_reclassified: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Verify-time policy options (strict verify, v0.3.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    pub strict_signatures: bool,
    pub min_signature_coverage: Option<u8>,
}

/// Result of the `--min-signature-coverage` gate on the new binary.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct CoverageGate {
    pub threshold: u8,
    pub signatures: usize,
    pub functions: usize,
    /// Two-decimal percentage for humans; `null` when functions == 0.
    /// The verdict itself uses exact integer arithmetic.
    pub percent: Option<f64>,
    pub passed: bool,
}

/// Signature coverage on both sides of a verify run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SignatureCoverage {
    pub contract: Coverage,
    pub current: Coverage,
}

/// Split layout coverage on both sides of a verify run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LayoutCoveragePair {
    pub contract: LayoutCoverage,
    pub current: LayoutCoverage,
}

/// Result of verifying a binary against a contract. This is also the
/// `--format json` schema.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifyReport {
    /// Basename of the verified binary.
    pub file: String,
    pub format: String,
    /// Basename recorded in the contract.
    pub contract_file: String,
    pub contract_format: String,
    pub signature_coverage: SignatureCoverage,
    pub layout_coverage: LayoutCoveragePair,
    /// noexcept recorded / signed groups, both sides.
    pub noexcept_coverage: SignatureCoverage,
    /// True when the contract predates schema v3 and layout/noexcept
    /// diffing was skipped. Omitted otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub layout_diff_skipped: bool,
    /// Policy that produced this report. Omitted in default mode so
    /// default JSON stays byte-identical to v0.3.0.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strict_signatures: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_signature_coverage: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_gate: Option<CoverageGate>,
    pub summary: Summary,
    pub changes: Vec<Change>,
}

impl VerifyReport {
    pub fn has_breaking(&self) -> bool {
        self.summary.breaking > 0 || self.coverage_gate.map(|gate| !gate.passed).unwrap_or(false)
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
    verify_with_all_options(path, contract, options, &VerifyOptions::default())
}

/// Verify with debug-info options and strict-verify policy options.
pub fn verify_with_all_options(
    path: &Path,
    contract: &Contract,
    options: &ExtractOptions,
    verify_options: &VerifyOptions,
) -> Result<VerifyReport> {
    if verify_options.strict_signatures && contract.schema_version < 3 {
        anyhow::bail!(
            "--strict-signatures requires a schema v3 contract (layouts and noexcept), but this contract is schema v{}; re-extract it with a current kawim from a binary with debug info",
            contract.schema_version
        );
    }
    if verify_options.strict_signatures && !contract.symbols.iter().any(|s| s.signature.is_some()) {
        anyhow::bail!(
            "--strict-signatures requires a contract with signatures, but this contract has none; re-extract it with a current kawim from a binary with debug info"
        );
    }
    let current = extract_with_options(path, None, options)?;
    Ok(compare_contracts_with_options(
        contract,
        &current,
        verify_options,
    ))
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
    match (old.noexcept, new.noexcept) {
        (Some(true), Some(false)) => {
            breaking.push("noexcept removed: true -> false".to_string());
        }
        (Some(false), Some(true)) => {
            compatible.push("noexcept added: false -> true".to_string());
        }
        (Some(_), None) => {
            suspicious.push("noexcept unverifiable: recorded -> not recorded".to_string());
        }
        (None, Some(value)) => {
            compatible.push(format!("noexcept now recorded: {value}"));
        }
        _ => {}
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
    compare_contracts_with_options(old, new, &VerifyOptions::default())
}

/// Compare with strict-verify policy options. See
/// docs/design-strict-verify.md for the settled semantics.
pub fn compare_contracts_with_options(
    old: &Contract,
    new: &Contract,
    options: &VerifyOptions,
) -> VerifyReport {
    let old_groups = group_symbols(old);
    let new_groups = group_symbols(new);
    let mut changes: Vec<Change> = Vec::new();
    let mut unchanged = 0usize;

    let push = |severity: &str,
                identity: &Identity,
                change: &str,
                detail: String,
                strict_reclassified: bool,
                changes: &mut Vec<Change>| {
        changes.push(Change {
            severity: severity.to_string(),
            symbol: identity.0.clone(),
            arch: identity.1.clone(),
            change: change.to_string(),
            strict_reclassified,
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
                    false,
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
                    false,
                    &mut changes,
                );
            }
            (Some(old_syms), Some(new_syms)) => {
                let before = changes.len();

                let old_kinds: BTreeSet<&str> = old_syms.iter().map(|s| s.kind.as_str()).collect();
                let new_kinds: BTreeSet<&str> = new_syms.iter().map(|s| s.kind.as_str()).collect();
                // "export" was the generic PE/Mach-O kind before
                // v0.4 split PE data exports out as "object"; the
                // relabeling alone is not a kind change. Mapping
                // "object" to "export" for comparison keeps ELF
                // function-vs-object changes breaking.
                let normalize = |kinds: &BTreeSet<&str>| -> BTreeSet<String> {
                    kinds
                        .iter()
                        .map(|kind| {
                            if *kind == "object" {
                                "export".to_string()
                            } else {
                                kind.to_string()
                            }
                        })
                        .collect()
                };
                let kinds_differ = normalize(&old_kinds) != normalize(&new_kinds);
                if kinds_differ {
                    push(
                        "breaking",
                        identity,
                        "kind_changed",
                        format!(
                            "kind changed: {} -> {}",
                            old_kinds.into_iter().collect::<Vec<_>>().join("/"),
                            new_kinds.into_iter().collect::<Vec<_>>().join("/")
                        ),
                        false,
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
                        false,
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
                            false,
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
                            false,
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
                        false,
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
                        false,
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
                        false,
                        &mut changes,
                    );
                } else if !added.is_empty() {
                    push(
                        "compatible",
                        identity,
                        "constants_added",
                        format!("constants added: {}", format_constants(&added)),
                        false,
                        &mut changes,
                    );
                }

                // Signature diffing (schema v2 contracts only; v1
                // contracts have no signatures to diff against).
                if old.schema_version >= 2 {
                    match (group_signature(old_syms), group_signature(new_syms)) {
                        (Some(old_sig), Some(new_sig)) => {
                            for (severity, change, detail) in compare_signatures(old_sig, new_sig) {
                                let reclassify =
                                    options.strict_signatures && change == "signature_unverifiable";
                                let detail = if reclassify {
                                    detail.replacen(
                                        "signature unverifiable:",
                                        "signature unverifiable in strict mode:",
                                        1,
                                    )
                                } else {
                                    detail
                                };
                                push(
                                    if reclassify { "breaking" } else { severity },
                                    identity,
                                    change,
                                    detail,
                                    reclassify,
                                    &mut changes,
                                );
                            }
                        }
                        (Some(old_sig), None) => {
                            let strict = options.strict_signatures;
                            push(
                                if strict { "breaking" } else { "suspicious" },
                                identity,
                                "signature_unverifiable",
                                if strict {
                                    format!(
                                        "signature unverifiable in strict mode (no debug info for new binary): was {}",
                                        old_sig.display()
                                    )
                                } else {
                                    format!(
                                        "signature unverifiable (no debug info for new binary): was {}",
                                        old_sig.display()
                                    )
                                },
                                strict,
                                &mut changes,
                            );
                        }
                        (None, Some(new_sig)) => {
                            push(
                                "compatible",
                                identity,
                                "signature_available",
                                format!("signature now available: {}", new_sig.display()),
                                false,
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

    let layout_diff_skipped = old.schema_version < 3;
    if !layout_diff_skipped {
        compare_aggregates(old, new, options, &mut changes);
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
        strict_reclassified: changes.iter().filter(|c| c.strict_reclassified).count(),
    };

    let current_coverage = contract_coverage(new);
    let coverage_gate = options.min_signature_coverage.map(|threshold| {
        let signatures = current_coverage.signatures;
        let functions = current_coverage.functions;
        // Exact integer verdict; percent is display-only.
        let passed = functions == 0
            || (signatures as u128) * 100 >= (threshold as u128) * (functions as u128);
        let percent = if functions == 0 {
            None
        } else {
            let basis_points =
                ((signatures as u128) * 10_000 + (functions as u128) / 2) / (functions as u128);
            Some(basis_points as f64 / 100.0)
        };
        CoverageGate {
            threshold,
            signatures,
            functions,
            percent,
            passed,
        }
    });

    VerifyReport {
        file: new.source.file.clone(),
        format: new.source.format.clone(),
        contract_file: old.source.file.clone(),
        contract_format: old.source.format.clone(),
        signature_coverage: SignatureCoverage {
            contract: contract_coverage(old),
            current: current_coverage,
        },
        layout_coverage: LayoutCoveragePair {
            contract: LayoutCoverage::of(&old.aggregates),
            current: LayoutCoverage::of(&new.aggregates),
        },
        noexcept_coverage: SignatureCoverage {
            contract: contract_noexcept_coverage(old),
            current: contract_noexcept_coverage(new),
        },
        layout_diff_skipped,
        strict_signatures: options.strict_signatures,
        min_signature_coverage: options.min_signature_coverage,
        coverage_gate,
        summary,
        changes,
    }
}

/// Compare aggregate layouts (schema v3 contracts). Classification
/// table: docs/design-struct-layout-noexcept-arm64.md §1, with the
/// spike amendments (unique-candidate fingerprint pairing; strict
/// reclassifies resolved→unresolved only).
fn compare_aggregates(
    old: &Contract,
    new: &Contract,
    options: &VerifyOptions,
    changes: &mut Vec<Change>,
) {
    let old_by_name: BTreeMap<&str, &Aggregate> = old
        .aggregates
        .iter()
        .map(|a| (a.name.as_str(), a))
        .collect();
    let new_by_name: BTreeMap<&str, &Aggregate> = new
        .aggregates
        .iter()
        .map(|a| (a.name.as_str(), a))
        .collect();

    let mut push =
        |severity: &str, name: &str, change: &str, detail: String, strict_reclassified: bool| {
            changes.push(Change {
                severity: severity.to_string(),
                symbol: name.to_string(),
                arch: None,
                change: change.to_string(),
                strict_reclassified,
                detail,
            });
        };

    // Fingerprint rename pairing for removed/added aggregates:
    // unique candidate on both sides only; ambiguous pairing is
    // reported removed+added, never guessed (spike: 17 collision
    // groups in OpenSSL).
    let removed: Vec<&Aggregate> = old
        .aggregates
        .iter()
        .filter(|a| !new_by_name.contains_key(a.name.as_str()))
        .collect();
    let added: Vec<&Aggregate> = new
        .aggregates
        .iter()
        .filter(|a| !old_by_name.contains_key(a.name.as_str()))
        .collect();
    let mut paired_removed: BTreeSet<&str> = BTreeSet::new();
    let mut paired_added: BTreeSet<&str> = BTreeSet::new();
    for old_agg in &removed {
        if !old_agg.resolved {
            continue;
        }
        let fingerprint = old_agg.fingerprint();
        let candidates: Vec<&Aggregate> = added
            .iter()
            .copied()
            .filter(|a| a.resolved && a.fingerprint() == fingerprint)
            .collect();
        let reverse: Vec<&Aggregate> = removed
            .iter()
            .copied()
            .filter(|a| a.resolved && a.fingerprint() == fingerprint)
            .collect();
        if candidates.len() == 1 && reverse.len() == 1 {
            paired_removed.insert(old_agg.name.as_str());
            paired_added.insert(candidates[0].name.as_str());
            push(
                "compatible",
                &old_agg.name,
                "aggregate_renamed",
                format!(
                    "aggregate renamed: {} -> {} (identical layout)",
                    old_agg.name, candidates[0].name
                ),
                false,
            );
        }
    }
    for old_agg in &removed {
        if paired_removed.contains(old_agg.name.as_str()) {
            continue;
        }
        if old_agg.resolved {
            let strict = options.strict_signatures;
            push(
                if strict { "breaking" } else { "suspicious" },
                &old_agg.name,
                "layout_unverifiable",
                if strict {
                    format!(
                        "layout unverifiable in strict mode: {} was resolved in contract, absent in new binary",
                        old_agg.name
                    )
                } else {
                    format!(
                        "layout unverifiable: {} was resolved in contract, absent in new binary",
                        old_agg.name
                    )
                },
                strict,
            );
        }
    }
    for new_agg in &added {
        if paired_added.contains(new_agg.name.as_str()) {
            continue;
        }
        push(
            "compatible",
            &new_agg.name,
            "aggregate_added",
            format!("aggregate layout now recorded: {}", new_agg.name),
            false,
        );
    }

    for (name, old_agg) in &old_by_name {
        let Some(new_agg) = new_by_name.get(name) else {
            continue;
        };
        compare_one_aggregate(old_agg, new_agg, options, &mut push);
    }
}

fn compare_one_aggregate(
    old: &Aggregate,
    new: &Aggregate,
    options: &VerifyOptions,
    push: &mut dyn FnMut(&str, &str, &str, String, bool),
) {
    let name = old.name.as_str();
    match (old.resolved, new.resolved) {
        (true, false) => {
            let strict = options.strict_signatures;
            push(
                if strict { "breaking" } else { "suspicious" },
                name,
                "layout_unverifiable",
                if strict {
                    format!("layout unverifiable in strict mode: {name} resolved in contract, unresolved in new binary")
                } else {
                    format!("layout unverifiable: {name} resolved in contract, unresolved in new binary")
                },
                strict,
            );
            return;
        }
        (false, true) => {
            push(
                "compatible",
                name,
                "layout_available",
                format!("layout now available: {name}"),
                false,
            );
            return;
        }
        (false, false) => return,
        (true, true) => {}
    }

    let mut breaking: Vec<String> = Vec::new();
    let mut suspicious: Vec<String> = Vec::new();
    let mut compatible: Vec<String> = Vec::new();

    if old.kind != new.kind {
        breaking.push(format!("kind changed: {} -> {}", old.kind, new.kind));
    }
    if let (Some(a), Some(b)) = (old.alignment, new.alignment) {
        if a != b {
            breaking.push(format!("alignment changed: {a} -> {b}"));
        }
    }
    // Bases: name/offset/virtuality changes are breaking; access
    // alone is suspicious.
    let base_key = |b: &crate::signature::AggregateBase| {
        (
            b.name.clone(),
            b.offset,
            b.virtual_base,
            b.vbase_vtable_offset,
        )
    };
    let old_bases: Vec<_> = old.bases.iter().map(base_key).collect();
    let new_bases: Vec<_> = new.bases.iter().map(base_key).collect();
    if old_bases != new_bases {
        breaking.push(format!(
            "base classes changed: [{}] -> [{}]",
            old.bases
                .iter()
                .map(|b| b.name.clone())
                .collect::<Vec<_>>()
                .join(", "),
            new.bases
                .iter()
                .map(|b| b.name.clone())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    } else {
        for (a, b) in old.bases.iter().zip(new.bases.iter()) {
            if a.access != b.access {
                suspicious.push(format!(
                    "base {} access changed: {:?} -> {:?}",
                    a.name, a.access, b.access
                ));
            }
        }
    }
    // Vtable slots.
    match (&old.virtual_functions, &new.virtual_functions) {
        (Some(a), Some(b)) if a != b => {
            breaking.push(format!(
                "vtable slots changed: [{}] -> [{}]",
                a.join(", "),
                b.join(", ")
            ));
        }
        (Some(_), None) | (None, Some(_)) => {
            suspicious.push("vtable slots unverifiable".to_string());
        }
        _ => {}
    }

    // Members matched by name; renames paired by identical
    // offset+type when the name sets differ.
    let old_members: BTreeMap<&str, &crate::signature::AggregateMember> =
        old.members.iter().map(|m| (m.name.as_str(), m)).collect();
    let new_members: BTreeMap<&str, &crate::signature::AggregateMember> =
        new.members.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut removed_members: Vec<&crate::signature::AggregateMember> = old
        .members
        .iter()
        .filter(|m| !new_members.contains_key(m.name.as_str()))
        .collect();
    let mut added_members: Vec<&crate::signature::AggregateMember> = new
        .members
        .iter()
        .filter(|m| !old_members.contains_key(m.name.as_str()))
        .collect();
    // Rename pairing: unique offset+type match.
    let mut renamed_old: BTreeSet<&str> = BTreeSet::new();
    let mut renamed_new: BTreeSet<&str> = BTreeSet::new();
    for old_m in &removed_members {
        let candidates: Vec<_> = added_members
            .iter()
            .copied()
            .filter(|m| {
                m.offset == old_m.offset
                    && m.bit_offset == old_m.bit_offset
                    && m.bit_size == old_m.bit_size
                    && m.ty == old_m.ty
            })
            .collect();
        if candidates.len() == 1 {
            renamed_old.insert(old_m.name.as_str());
            renamed_new.insert(candidates[0].name.as_str());
            compatible.push(format!(
                "member renamed: {} -> {} (same offset/type)",
                old_m.name, candidates[0].name
            ));
        }
    }
    removed_members.retain(|m| !renamed_old.contains(m.name.as_str()));
    added_members.retain(|m| !renamed_new.contains(m.name.as_str()));

    let mut existing_moved = false;
    for old_m in &old.members {
        let Some(new_m) = new_members.get(old_m.name.as_str()) else {
            continue;
        };
        if old_m.offset != new_m.offset
            || old_m.bit_offset != new_m.bit_offset
            || old_m.bit_size != new_m.bit_size
        {
            if old_m.offset.is_none() || new_m.offset.is_none() {
                suspicious.push(format!("member {} offset unverifiable", old_m.name));
            } else {
                existing_moved = true;
                breaking.push(format!(
                    "member {} offset changed: {:?} -> {:?}",
                    old_m.name, old_m.offset, new_m.offset
                ));
            }
        }
        match compare_type(
            &format!("member {}", old_m.name),
            &old_m.ty,
            &old_m.declared_type,
            old_m.resolved,
            &new_m.ty,
            &new_m.declared_type,
            new_m.resolved,
        ) {
            TypeVerdict::Same => {}
            TypeVerdict::Compatible(m) => compatible.push(m),
            TypeVerdict::Suspicious(m) => suspicious.push(m),
            TypeVerdict::Breaking(m) => breaking.push(m),
        }
        if old_m.access != new_m.access {
            suspicious.push(format!(
                "member {} access changed: {:?} -> {:?}",
                old_m.name, old_m.access, new_m.access
            ));
        }
    }
    for old_m in &removed_members {
        breaking.push(format!("member removed: {}", old_m.name));
    }

    let by_value = old.by_value || new.by_value;
    let size_changed = old.size != new.size;
    if !added_members.is_empty() && removed_members.is_empty() && !existing_moved {
        // Pure append / padding reuse.
        if !size_changed {
            compatible.push(format!(
                "member(s) appended inside existing padding: [{}]",
                added_members
                    .iter()
                    .map(|m| m.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        } else if by_value {
            breaking.push(format!(
                "size changed with appended member(s): {:?} -> {:?} bytes (used by value)",
                old.size, new.size
            ));
        } else {
            suspicious.push(format!(
                "size grew with appended member(s): {:?} -> {:?} bytes (pointer-only usage; opacity unproven)",
                old.size, new.size
            ));
        }
    } else {
        for new_m in &added_members {
            // Insertion that shifted existing members already
            // reported as offset changes; an added member alone
            // (union/padding) with no movement is compatible.
            if existing_moved || !removed_members.is_empty() {
                breaking.push(format!("member inserted: {}", new_m.name));
            } else if !size_changed {
                compatible.push(format!(
                    "member added inside existing padding: {}",
                    new_m.name
                ));
            } else if by_value {
                breaking.push(format!(
                    "member added and size changed: {} ({:?} -> {:?} bytes, used by value)",
                    new_m.name, old.size, new.size
                ));
            } else {
                suspicious.push(format!(
                    "member added and size changed: {} ({:?} -> {:?} bytes, pointer-only usage)",
                    new_m.name, old.size, new.size
                ));
            }
        }
        if size_changed && added_members.is_empty() && removed_members.is_empty() {
            if by_value {
                breaking.push(format!(
                    "size changed: {:?} -> {:?} bytes (used by value)",
                    old.size, new.size
                ));
            } else {
                suspicious.push(format!(
                    "size changed: {:?} -> {:?} bytes (pointer-only usage)",
                    old.size, new.size
                ));
            }
        }
    }

    if !breaking.is_empty() {
        push(
            "breaking",
            name,
            "layout_changed",
            format!("layout changed: {name} ({})", breaking.join("; ")),
            false,
        );
    }
    if !suspicious.is_empty() {
        push(
            "suspicious",
            name,
            "layout_suspicious",
            format!("layout suspicious: {name} ({})", suspicious.join("; ")),
            false,
        );
    }
    if breaking.is_empty() && suspicious.is_empty() && !compatible.is_empty() {
        push(
            "compatible",
            name,
            "layout_note",
            format!("layout note: {name} ({})", compatible.join("; ")),
            false,
        );
    }
}

fn layout_coverage_line(report: &VerifyReport) -> String {
    if report.layout_diff_skipped {
        return "Layouts/noexcept: diffing skipped (contract predates schema v3; re-extract to enable)"
            .to_string();
    }
    let fmt = |c: &LayoutCoverage| {
        format!(
            "{}/{} resolved ({} unresolved pointer-only, {} unresolved by-value)",
            c.resolved, c.aggregates, c.unresolved_pointer_only, c.unresolved_by_value
        )
    };
    format!(
        "Layouts: {} in contract, {} in new binary; noexcept recorded for {}/{} signatures in contract, {}/{} in new binary",
        fmt(&report.layout_coverage.contract),
        fmt(&report.layout_coverage.current),
        report.noexcept_coverage.contract.signatures,
        report.noexcept_coverage.contract.functions,
        report.noexcept_coverage.current.signatures,
        report.noexcept_coverage.current.functions
    )
}

fn policy_lines(report: &VerifyReport) -> Vec<String> {
    let mut lines = Vec::new();
    if report.strict_signatures {
        lines.push("Strict signatures: on".to_string());
    }
    if let Some(gate) = &report.coverage_gate {
        let actual = match gate.percent {
            Some(percent) => format!("{}/{} = {percent:.2}%", gate.signatures, gate.functions),
            None => format!("{}/{}", gate.signatures, gate.functions),
        };
        lines.push(format!(
            "Minimum signature coverage: {}% (actual {actual}) — {}",
            gate.threshold,
            if gate.passed { "PASSED" } else { "FAILED" }
        ));
    }
    lines
}

fn result_line(report: &VerifyReport) -> String {
    if !report.has_breaking() {
        return "Result: OK (no breaking changes)".to_string();
    }
    let proven = report.summary.breaking - report.summary.strict_reclassified;
    let strict = report.summary.strict_reclassified;
    let gate_failed = report
        .coverage_gate
        .map(|gate| !gate.passed)
        .unwrap_or(false);
    if proven > 0 && strict == 0 && !gate_failed {
        return "Result: BREAKING CHANGES FOUND".to_string();
    }
    let mut reasons = Vec::new();
    if proven > 0 {
        reasons.push("breaking changes found".to_string());
    }
    if strict > 0 {
        reasons.push(format!("strict mode: {strict} change(s) unverifiable"));
    }
    if gate_failed {
        let gate = report.coverage_gate.unwrap();
        let percent = gate.percent.unwrap_or(0.0);
        reasons.push(format!(
            "signature coverage {percent:.2}% below minimum {}%",
            gate.threshold
        ));
    }
    format!("Result: FAILED ({})", reasons.join("; "))
}

fn summary_suffix(report: &VerifyReport) -> String {
    if report.summary.strict_reclassified > 0 {
        format!(
            " (including {} unverifiable under strict mode)",
            report.summary.strict_reclassified
        )
    } else {
        String::new()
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
    out.push_str(&layout_coverage_line(report));
    out.push('\n');
    for line in policy_lines(report) {
        out.push_str(&line);
        out.push('\n');
    }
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
        "\nSummary: {} breaking, {} suspicious, {} compatible, {} unchanged{}\n",
        report.summary.breaking,
        report.summary.suspicious,
        report.summary.compatible,
        report.summary.unchanged,
        summary_suffix(report)
    ));
    out.push_str(&result_line(report));
    out.push('\n');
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
    out.push_str(&layout_coverage_line(report));
    out.push_str(".\n\n");
    for line in policy_lines(report) {
        out.push_str(&line);
        out.push_str(".\n\n");
    }
    let verdict = if !report.strict_signatures && report.coverage_gate.is_none() {
        if report.has_breaking() {
            "❌ breaking changes found".to_string()
        } else {
            "✅ no breaking changes".to_string()
        }
    } else if report.has_breaking() {
        format!("❌ {}", result_line(report).trim_start_matches("Result: "))
    } else {
        "✅ no breaking changes".to_string()
    };
    out.push_str(&format!(
        "**{} breaking, {} suspicious, {} compatible, {} unchanged{}** — {}\n",
        report.summary.breaking,
        report.summary.suspicious,
        report.summary.compatible,
        report.summary.unchanged,
        summary_suffix(report),
        verdict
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
    use crate::signature::AggregateMember;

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
            aggregates: Vec::new(),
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
        assert!(yaml.contains("schema_version: 3"), "yaml was:\n{yaml}");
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
            noexcept: None,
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

    fn strict() -> VerifyOptions {
        VerifyOptions {
            strict_signatures: true,
            min_signature_coverage: None,
        }
    }

    #[test]
    fn strict_reclassifies_unverifiable_only() {
        // Absent signature in new binary.
        let with = contract(vec![csym_sig("f", sig("int", &[]))]);
        let without = contract(vec![csym("f")]);
        let report = compare_contracts_with_options(&with, &without, &strict());
        assert_eq!(
            severities(&report),
            vec![("breaking", "signature_unverifiable")]
        );
        assert!(report.changes[0].strict_reclassified);
        assert_eq!(report.summary.strict_reclassified, 1);
        assert!(report.has_breaking());
        assert!(report.changes[0]
            .detail
            .contains("signature unverifiable in strict mode"));

        // Unresolved differing type.
        let old = contract(vec![csym_sig(
            "f",
            sig("int", &[("n", "size_t", "size_t", false)]),
        )]);
        let new = contract(vec![csym_sig(
            "f",
            sig("int", &[("n", "unsigned long", "size_t", true)]),
        )]);
        let report = compare_contracts_with_options(&old, &new, &strict());
        assert_eq!(
            severities(&report),
            vec![("breaking", "signature_unverifiable")]
        );
        // Identical unresolved text: no change even in strict.
        let report = compare_contracts_with_options(&old, &old.clone(), &strict());
        assert!(report.changes.is_empty());

        // Class recorded on one side only.
        let mut classed = sig("int", &[]);
        classed.class = Some("demo::Widget".to_string());
        let old = contract(vec![csym_sig("f", classed)]);
        let new = contract(vec![csym_sig("f", sig("int", &[]))]);
        let report = compare_contracts(&old, &new);
        assert_eq!(
            severities(&report),
            vec![("suspicious", "signature_unverifiable")]
        );
        let report = compare_contracts_with_options(&old, &new, &strict());
        assert_eq!(
            severities(&report),
            vec![("breaking", "signature_unverifiable")]
        );

        // Proven breaking keeps kind and carries no marker.
        let old = contract(vec![csym_sig(
            "f",
            sig("int", &[("a", "int", "int", true)]),
        )]);
        let new = contract(vec![csym_sig(
            "f",
            sig("int", &[("a", "long", "long", true)]),
        )]);
        let report = compare_contracts_with_options(&old, &new, &strict());
        assert_eq!(severities(&report), vec![("breaking", "signature_changed")]);
        assert!(!report.changes[0].strict_reclassified);
        assert_eq!(report.summary.strict_reclassified, 0);

        // Non-signature suspicious stays suspicious in strict.
        let mut smaller = csym("f");
        smaller.size = 32;
        let report = compare_contracts_with_options(
            &contract(vec![csym("f")]),
            &contract(vec![smaller]),
            &strict(),
        );
        assert_eq!(severities(&report), vec![("suspicious", "size_changed")]);
        assert!(!report.has_breaking());
    }

    #[test]
    fn coverage_gate_exact_boundaries() {
        let make = |signed: usize, total: usize| {
            contract(
                (0..total)
                    .map(|i| {
                        if i < signed {
                            csym_sig(&format!("f{i}"), sig("int", &[]))
                        } else {
                            csym(&format!("f{i}"))
                        }
                    })
                    .collect(),
            )
        };
        let gate = |signed: usize, total: usize, threshold: u8| {
            let options = VerifyOptions {
                strict_signatures: false,
                min_signature_coverage: Some(threshold),
            };
            compare_contracts_with_options(&make(total, total), &make(signed, total), &options)
        };
        // 19/20 at 95 passes exactly; 18/20 fails.
        assert!(gate(19, 20, 95).coverage_gate.unwrap().passed);
        let failed = gate(18, 20, 95);
        assert!(!failed.coverage_gate.unwrap().passed);
        assert!(failed.has_breaking());
        // Gate failure does not invent change entries beyond the
        // signature_available/unverifiable diffs already present.
        assert_eq!(
            failed.summary.breaking + failed.summary.suspicious + failed.summary.compatible,
            failed.changes.len()
        );
        // Threshold 0 always passes; 100 needs full coverage.
        assert!(gate(0, 20, 0).coverage_gate.unwrap().passed);
        assert!(gate(20, 20, 100).coverage_gate.unwrap().passed);
        assert!(!gate(19, 20, 100).coverage_gate.unwrap().passed);
        // Zero functions passes vacuously with percent null.
        let empty = gate(0, 0, 100);
        let gate_result = empty.coverage_gate.unwrap();
        assert!(gate_result.passed);
        assert_eq!(gate_result.percent, None);
        assert!(!empty.has_breaking());
        // Percent display rounds to two decimals.
        assert_eq!(gate(19, 20, 95).coverage_gate.unwrap().percent, Some(95.0));
    }

    #[test]
    fn default_json_has_no_strict_fields_strict_json_is_additive() {
        let with = contract(vec![csym_sig("f", sig("int", &[]))]);
        let without = contract(vec![csym("f")]);
        let default = compare_contracts(&with, &without);
        let json = serde_json::to_value(&default).unwrap();
        assert!(json.get("strict_signatures").is_none());
        assert!(json.get("min_signature_coverage").is_none());
        assert!(json.get("coverage_gate").is_none());
        assert!(json["summary"].get("strict_reclassified").is_none());
        assert!(json["changes"][0].get("strict_reclassified").is_none());
        // Default text is the v0.3.0 shape: no policy line.
        let text = render_verify_text(&default);
        assert!(!text.contains("Strict signatures"), "{text}");
        assert!(text.contains("Result: OK (no breaking changes)"), "{text}");

        let options = VerifyOptions {
            strict_signatures: true,
            min_signature_coverage: Some(50),
        };
        let report = compare_contracts_with_options(&with, &without, &options);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["strict_signatures"], true);
        assert_eq!(json["min_signature_coverage"], 50);
        assert_eq!(json["coverage_gate"]["passed"], false);
        assert_eq!(json["summary"]["strict_reclassified"], 1);
        assert_eq!(json["changes"][0]["strict_reclassified"], true);
        let text = render_verify_text(&report);
        assert!(text.contains("Strict signatures: on"), "{text}");
        assert!(text.contains("FAILED"), "{text}");
        assert!(
            text.contains("including 1 unverifiable under strict mode"),
            "{text}"
        );
        let markdown = render_verify_markdown(&report);
        assert!(markdown.contains("Strict signatures: on"), "{markdown}");
        assert!(
            markdown.contains("strict mode: 1 change(s) unverifiable"),
            "{markdown}"
        );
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

    #[test]
    fn noexcept_tri_state_classification() {
        let with = |noexcept: Option<bool>| {
            let mut s = sig("int", &[]);
            s.noexcept = noexcept;
            contract(vec![csym_sig("f", s)])
        };
        // true -> false breaking
        let report = compare_contracts(&with(Some(true)), &with(Some(false)));
        assert_eq!(severities(&report), vec![("breaking", "signature_changed")]);
        // false -> true compatible
        let report = compare_contracts(&with(Some(false)), &with(Some(true)));
        assert_eq!(severities(&report), vec![("compatible", "signature_note")]);
        // known -> unknown suspicious, strict breaking
        let report = compare_contracts(&with(Some(true)), &with(None));
        assert_eq!(
            severities(&report),
            vec![("suspicious", "signature_unverifiable")]
        );
        let report = compare_contracts_with_options(&with(Some(true)), &with(None), &strict());
        assert_eq!(
            severities(&report),
            vec![("breaking", "signature_unverifiable")]
        );
        // unknown -> known compatible; unknown -> unknown no change
        let report = compare_contracts(&with(None), &with(Some(true)));
        assert_eq!(severities(&report), vec![("compatible", "signature_note")]);
        let report = compare_contracts(&with(None), &with(None));
        assert!(report.changes.is_empty());
    }

    fn aggregate(name: &str, members: &[(&str, u64)]) -> Aggregate {
        Aggregate {
            name: name.to_string(),
            kind: "struct".to_string(),
            size: Some(8),
            alignment: None,
            by_value: true,
            resolved: true,
            bases: Vec::new(),
            members: members
                .iter()
                .map(|(n, o)| AggregateMember {
                    name: n.to_string(),
                    ty: "int".to_string(),
                    declared_type: "int".to_string(),
                    resolved: true,
                    offset: Some(*o),
                    bit_offset: None,
                    bit_size: None,
                    access: Some("public".to_string()),
                })
                .collect(),
            virtual_functions: Some(Vec::new()),
        }
    }

    #[test]
    fn aggregate_rename_unique_fingerprint_only() {
        let mut old = contract(vec![csym("f")]);
        old.aggregates = vec![aggregate("struct Old", &[("a", 0), ("b", 4)])];
        let mut new = contract(vec![csym("f")]);
        new.aggregates = vec![aggregate("struct New", &[("x", 0), ("y", 4)])];
        let report = compare_contracts(&old, &new);
        assert_eq!(
            severities(&report),
            vec![("compatible", "aggregate_renamed")]
        );

        // Ambiguous: two identical fingerprints on the new side.
        new.aggregates = vec![
            aggregate("struct New", &[("x", 0), ("y", 4)]),
            aggregate("struct New2", &[("x", 0), ("y", 4)]),
        ];
        let report = compare_contracts(&old, &new);
        assert!(
            report
                .changes
                .iter()
                .any(|c| c.change == "layout_unverifiable" && c.severity == "suspicious"),
            "{:?}",
            report.changes
        );
        assert!(!report
            .changes
            .iter()
            .any(|c| c.change == "aggregate_renamed"));
    }

    #[test]
    fn layout_resolved_to_absent_suspicious_strict_breaking() {
        let mut old = contract(vec![csym("f")]);
        old.aggregates = vec![aggregate("struct Config", &[("a", 0)])];
        let new = contract(vec![csym("f")]);
        let report = compare_contracts(&old, &new);
        assert_eq!(
            severities(&report),
            vec![("suspicious", "layout_unverifiable")]
        );
        let report = compare_contracts_with_options(&old, &new, &strict());
        assert_eq!(
            severities(&report),
            vec![("breaking", "layout_unverifiable")]
        );
        assert!(report.changes[0].strict_reclassified);
    }
}
