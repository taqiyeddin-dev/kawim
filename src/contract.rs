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

use crate::dwarf::{collect_signatures, DiscoveryOptions, ExportRef};
use crate::signature::{
    dedupe_exact_members, strip_restrict, Aggregate, Coverage, DebugInfoSummary, LayoutCoverage,
    Reachability, Signature,
};
use crate::{analyze_bytes, read_file_capped, read_input_capped, sanitize_terminal};

/// Current contract schema version written by `extract`.
/// v3 adds aggregate layouts and noexcept; v4 adds reachability
/// tiers, public-visibility signals, extraction warnings, and
/// type allowlists. Additive-in-old-schema was rejected because
/// an old reader would silently ignore the new fields and
/// misclassify exactly the changes they exist to classify.
pub const CONTRACT_SCHEMA_VERSION: u32 = 4;
/// Oldest contract schema version `verify` still understands.
/// Schema v1 contracts have no signatures; v1/v2 have no layouts
/// or noexcept, and that diffing is skipped for them (reported).
pub const MIN_CONTRACT_SCHEMA_VERSION: u32 = 1;

/// Options controlling debug-info signature extraction.
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    /// Explicit DWARF source: a `.dSYM` bundle or a separate
    /// ELF/Mach-O file carrying DWARF. Without it, embedded DWARF,
    /// a discovered separate debug file (`.gnu_debuglink` /
    /// build-id, standard locations), and a sibling `<file>.dSYM`
    /// are used when present.
    pub debug_info: Option<PathBuf>,
    /// Additional roots searched for separate debug files
    /// (`--debug-dir`, repeatable, at most 16), in the order given
    /// before the system debug root.
    pub debug_dirs: Vec<PathBuf>,
    /// Separate-debug-file discovery switch. On by default;
    /// `--no-debug-discovery` clears it for machine-independent
    /// contracts.
    pub debug_discovery: bool,
    /// Explicit PDB file for PE binaries, verified against the
    /// binary's CodeView GUID/age. Without it, a same-stem sibling
    /// PDB (or the RSDS basename beside the binary) is used when
    /// present and must verify.
    pub pdb: Option<PathBuf>,
    /// Aggregate names the maintainer declares public/observable
    /// (`--public-type`, repeatable): layout changes breaking.
    pub public_types: Vec<String>,
    /// Aggregate names declared internal (`--suppress-type`,
    /// repeatable): excluded from layout diffing entirely.
    pub suppressed_types: Vec<String>,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        ExtractOptions {
            debug_info: None,
            debug_dirs: Vec::new(),
            debug_discovery: true,
            pdb: None,
            public_types: Vec::new(),
            suppressed_types: Vec::new(),
        }
    }
}

/// Does an allowlist entry name this aggregate? Accepts the full
/// canonical name (`struct Point`), the bare name (`Point`), or
/// a qualified suffix (`demo::Widget` for `class demo::Widget`).
pub fn type_name_matches(entry: &str, aggregate_name: &str) -> bool {
    let entry = entry.trim();
    if entry == aggregate_name {
        return true;
    }
    let bare = aggregate_name
        .split_once(' ')
        .map(|(_, rest)| rest)
        .unwrap_or(aggregate_name);
    entry == bare || bare.ends_with(&format!("::{entry}"))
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
#[serde(deny_unknown_fields)]
pub struct ContractSource {
    pub file: String,
    /// "ELF", "PE", "Mach-O", or "Mach-O (fat)".
    pub format: String,
    /// Library identity recorded in the binary: ELF DT_SONAME,
    /// PE export-directory DLL name, Mach-O LC_ID_DYLIB install
    /// name (schema v4). Absent when the binary records none, and
    /// in pre-v4 contracts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_name: Option<String>,
    /// Debug-info provenance and signature coverage (schema v2).
    /// Absent in schema v1 contracts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_info: Option<DebugInfoSummary>,
}

/// One symbol in a contract. Identity for diffing is `(name, arch)`;
/// multiple entries may share an identity when a symbol exists in
/// several GNU versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Proven non-throwing provenance from unwind/LSDA evidence
    /// (ELF only): a callsite action terminates on escape.
    /// One-directional — false means unverified, never
    /// noexcept=false. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub noexcept_proven: bool,
}

fn default_true() -> bool {
    true
}

/// A behavioral contract (schema v4), as written by `kawim extract`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Maintainer-declared public types (schema v4 allowlist).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_types: Vec<String>,
    /// Maintainer-declared internal types (schema v4 allowlist).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed_types: Vec<String>,
    /// Stderr-only notes from extraction (rejected discovery
    /// candidates on success, unused `--debug-dir` roots). Never
    /// serialized: contract bytes must not depend on stale files
    /// near the binary.
    #[serde(skip)]
    pub transient_notes: Vec<String>,
}

impl Contract {
    /// Serialize to deterministic YAML with a short header comment.
    pub fn to_yaml(&self) -> Result<String> {
        let body = yaml_serde::to_string(self).context("cannot serialize contract")?;
        Ok(format!(
            "# kawim behavioral contract (schema v{})\n\
             # Deterministic snapshot of a binary's exported interface.\n\
             # Verify a newer binary with: kawim verify <file> --against <this file>\n\
             {body}",
            self.schema_version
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

/// Witness-only small comparison constants by symbol name:
/// magnitude <= 255 `cmp`/`test` immediates that contract
/// constants deliberately exclude. Never serialized; the
/// contract schema and verdicts do not see them.
pub(crate) type SmallCompareConstants = BTreeMap<String, BTreeSet<i64>>;

/// Extract a contract plus the witness-only small comparison
/// constants for its symbols, in one parse. Only the Linux
/// witness harness calls this; other platforms get the explicit
/// unsupported-platform error before extraction.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn extract_for_witness(path: &Path) -> Result<(Contract, SmallCompareConstants)> {
    let bytes = read_input_capped(path)?;
    let basename = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    build_contract_inner(&bytes, &basename, Some(path), &ExtractOptions::default())
        .with_context(|| format!("cannot parse '{}'", path.display()))
}

/// Extract a contract with explicit debug-info options.
pub fn extract_with_options(
    path: &Path,
    filter: Option<&str>,
    options: &ExtractOptions,
) -> Result<Contract> {
    let bytes = read_input_capped(path)?;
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
        // Exact token-boundary match: `struct Point` must not be
        // kept by a signature naming only `struct PointExtra`
        // (audit item 27).
        let contains_token = |haystack: &str, needle: &str| {
            let bytes = haystack.as_bytes();
            let mut start = 0;
            while let Some(pos) = haystack[start..].find(needle) {
                let at = start + pos;
                let before_ok = at == 0
                    || !(bytes[at - 1].is_ascii_alphanumeric()
                        || bytes[at - 1] == b'_'
                        || bytes[at - 1] == b':');
                let after = at + needle.len();
                let after_ok = after >= bytes.len()
                    || !(bytes[after].is_ascii_alphanumeric()
                        || bytes[after] == b'_'
                        || bytes[after] == b':');
                if before_ok && after_ok {
                    return true;
                }
                start = at + 1;
            }
            false
        };
        contract
            .aggregates
            .retain(|a| contains_token(&haystack, &a.name));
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
    Ok(build_contract_inner(bytes, source_file, binary_path, options)?.0)
}

fn build_contract_inner(
    bytes: &[u8],
    source_file: &str,
    binary_path: Option<&Path>,
    options: &ExtractOptions,
) -> Result<(Contract, SmallCompareConstants)> {
    if options.pdb.is_some() && options.debug_info.is_some() {
        return Err(anyhow!(
            "--pdb and --debug-info cannot be used together: --pdb is for PE binaries, --debug-info for ELF/Mach-O"
        ));
    }
    if options.debug_info.is_some() && !options.debug_dirs.is_empty() {
        return Err(anyhow!(
            "--debug-info and --debug-dir cannot be used together: pass an explicit debug file or search roots, not both"
        ));
    }
    if options.pdb.is_some() && !options.debug_dirs.is_empty() {
        return Err(anyhow!(
            "--pdb and --debug-dir cannot be used together: --pdb is for PE binaries, --debug-dir for ELF separate debug files"
        ));
    }
    if !options.debug_discovery && !options.debug_dirs.is_empty() {
        return Err(anyhow!(
            "--debug-dir and --no-debug-discovery cannot be used together: the roots would never be searched"
        ));
    }
    if options.debug_dirs.len() > 16 {
        return Err(anyhow!(
            "too many --debug-dir roots: {} given, at most 16 are searched",
            options.debug_dirs.len()
        ));
    }
    for root in &options.debug_dirs {
        if !root.is_dir() {
            return Err(anyhow!(
                "--debug-dir '{}' is not an existing directory",
                root.display()
            ));
        }
    }
    let (format, entries, library_name, analyze_warnings) = analyze_bytes(bytes)?;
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
    let (signatures, mut aggregates, debug_kind, debug_origin, mut warnings, transient_notes) =
        if format == "PE" {
            if options.debug_info.is_some() {
                return Err(anyhow!(
                "--debug-info does not apply to PE binaries; use --pdb for PDB signature extraction"
            ));
            }
            if !options.debug_dirs.is_empty() {
                return Err(anyhow!(
                "--debug-dir does not apply to PE binaries; use --pdb for PDB signature extraction"
            ));
            }
            match crate::pdb::collect_signatures(
                bytes,
                &format,
                &exports,
                binary_path,
                options.pdb.as_deref(),
                &options.public_types,
            )? {
                Some(outcome) => (
                    outcome.signatures,
                    outcome.aggregates,
                    "pdb".to_string(),
                    outcome.origin,
                    outcome.warnings,
                    Vec::new(),
                ),
                None => (
                    BTreeMap::new(),
                    Vec::new(),
                    "none".to_string(),
                    "none".to_string(),
                    Vec::new(),
                    Vec::new(),
                ),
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
                    &options.public_types,
                )?;
            }
            let discovery = DiscoveryOptions {
                debug_dirs: &options.debug_dirs,
                // Path-less extraction performs no discovery; that
                // case is handled inside the collector so its warning
                // can say why.
                enabled: options.debug_discovery,
            };
            match collect_signatures(
                bytes,
                &format,
                &exports,
                binary_path,
                options.debug_info.as_deref(),
                &options.public_types,
                &discovery,
            )? {
                Some(outcome) => (
                    outcome.signatures,
                    outcome.aggregates,
                    outcome.kind,
                    outcome.origin,
                    outcome.warnings,
                    outcome.transient_notes,
                ),
                None => (
                    BTreeMap::new(),
                    Vec::new(),
                    "none".to_string(),
                    "none".to_string(),
                    Vec::new(),
                    Vec::new(),
                ),
            }
        };
    // Canonicalize member lists: debug info can describe one
    // member twice exactly (union alternative in DWARF, e.g.
    // glibc's __jmp_buf_tag); the written contract records it
    // once. Same-name members that differ in any field are kept.
    for aggregate in &mut aggregates {
        dedupe_exact_members(&mut aggregate.members);
    }
    // Allowlist: suppressed types leave the contract entirely;
    // public types gain the observable signal.
    let suppressed_matched: Vec<bool> = options
        .suppressed_types
        .iter()
        .map(|entry| aggregates.iter().any(|a| type_name_matches(entry, &a.name)))
        .collect();
    aggregates.retain(|aggregate| {
        !options
            .suppressed_types
            .iter()
            .any(|entry| type_name_matches(entry, &aggregate.name))
    });
    for aggregate in &mut aggregates {
        if options
            .public_types
            .iter()
            .any(|entry| type_name_matches(entry, &aggregate.name))
        {
            aggregate.public_signal = true;
            aggregate.public_signal_reason = Some("declared with --public-type".to_string());
        }
    }
    // Allowlist entries that matched nothing are never silent:
    // a typo'd --public-type would otherwise leave the intended
    // type uncollected (e.g. reachable only via void*) while
    // looking applied.
    for entry in &options.public_types {
        if !aggregates.iter().any(|a| type_name_matches(entry, &a.name)) {
            warnings.push(format!(
                "unmatched --public-type '{entry}': no aggregate with that name in debug info; nothing was force-collected for it"
            ));
        }
    }
    for (entry, matched) in options
        .suppressed_types
        .iter()
        .zip(suppressed_matched.iter())
    {
        if !matched {
            warnings.push(format!(
                "unmatched --suppress-type '{entry}': no aggregate with that name was collected; nothing was suppressed for it"
            ));
        }
    }
    warnings.extend(analyze_warnings);
    let proven_noexcept = crate::noexcept::proven_noexcept_addresses(bytes);
    warnings.sort();
    warnings.dedup();
    let mut small_compare: SmallCompareConstants = BTreeMap::new();
    for entry in &entries {
        if entry.symbol.kind == "function" && !entry.small_compare_constants.is_empty() {
            small_compare
                .entry(entry.symbol.name.clone())
                .or_default()
                .extend(entry.small_compare_constants.iter().copied());
        }
    }
    let symbols = entries
        .into_iter()
        .map(|entry| {
            let arch = entry.symbol.arch.or(entry.detected_arch);
            let signature = signatures
                .get(&(entry.symbol.name.clone(), arch.clone()))
                .cloned();
            let noexcept_proven = entry
                .match_addresses
                .iter()
                .any(|addr| proven_noexcept.contains(addr));
            ContractSymbol {
                noexcept_proven,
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
            library_name,
            debug_info: Some(DebugInfoSummary {
                kind: debug_kind,
                origin: debug_origin,
                signatures: 0,
                functions: 0,
                noexcept_known: 0,
                noexcept_proven: 0,
                aggregates: 0,
                layouts_resolved: 0,
                layouts_unresolved_pointer_only: 0,
                layouts_unresolved_by_value: 0,
                layouts_by_value_resolved: 0,
                layouts_by_value_unresolved: 0,
                layouts_direct_pointer_resolved: 0,
                layouts_direct_pointer_unresolved: 0,
                layouts_transitive_resolved: 0,
                layouts_transitive_unresolved: 0,
                warnings,
            }),
        },
        symbols,
        aggregates,
        public_types: options.public_types.clone(),
        suppressed_types: options.suppressed_types.clone(),
        transient_notes,
    };
    refresh_coverage(&mut contract);
    Ok((contract, small_compare))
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
        debug_info.noexcept_proven = contract
            .symbols
            .iter()
            .filter(|s| s.noexcept_proven)
            .map(|s| (s.name.clone(), s.arch.clone()))
            .collect::<BTreeSet<_>>()
            .len();
        debug_info.aggregates = layouts.aggregates;
        debug_info.layouts_resolved = layouts.resolved;
        debug_info.layouts_unresolved_pointer_only = layouts.unresolved_pointer_only;
        debug_info.layouts_unresolved_by_value = layouts.unresolved_by_value;
        debug_info.layouts_by_value_resolved = layouts.by_value_resolved;
        debug_info.layouts_by_value_unresolved = layouts.by_value_unresolved;
        debug_info.layouts_direct_pointer_resolved = layouts.direct_pointer_resolved;
        debug_info.layouts_direct_pointer_unresolved = layouts.direct_pointer_unresolved;
        debug_info.layouts_transitive_resolved = layouts.transitive_resolved;
        debug_info.layouts_transitive_unresolved = layouts.transitive_unresolved;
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

/// Function groups with proven non-throwing provenance, out of
/// exported function groups. Absence is unverified.
pub fn contract_noexcept_proven_coverage(contract: &Contract) -> Coverage {
    let mut functions: BTreeSet<Identity> = BTreeSet::new();
    let mut proven: BTreeSet<Identity> = BTreeSet::new();
    for symbol in &contract.symbols {
        if matches!(symbol.kind.as_str(), "function" | "ifunc" | "export") {
            let identity = (symbol.name.clone(), symbol.arch.clone());
            functions.insert(identity.clone());
            if symbol.noexcept_proven {
                proven.insert(identity);
            }
        }
    }
    Coverage {
        signatures: proven.len(),
        functions: functions.len(),
    }
}

/// True for a C++-mangled exported name: Itanium (`_Z…`, Mach-O
/// `__Z…`) or MSVC decorated (`?name@@…`). C symbols have no
/// noexcept surface, so the strict noexcept verdict applies only
/// to these.
fn is_cpp_symbol(name: &str) -> bool {
    name.starts_with("_Z")
        || name.starts_with("__Z")
        || (name.starts_with('?') && name.contains("@@"))
}

/// C++ function groups whose noexcept is neither recorded in
/// debug info nor proven by unwind/LSDA evidence. Any such group
/// is an unexamined noexcept surface.
fn noexcept_unverified_cpp_count(contract: &Contract) -> usize {
    let mut groups: BTreeSet<Identity> = BTreeSet::new();
    let mut verified: BTreeSet<Identity> = BTreeSet::new();
    for symbol in &contract.symbols {
        if !matches!(symbol.kind.as_str(), "function" | "ifunc" | "export")
            || !is_cpp_symbol(&symbol.name)
        {
            continue;
        }
        let identity = (symbol.name.clone(), symbol.arch.clone());
        groups.insert(identity.clone());
        let recorded = symbol
            .signature
            .as_ref()
            .is_some_and(|sig| sig.noexcept.is_some());
        if recorded || symbol.noexcept_proven {
            verified.insert(identity);
        }
    }
    groups.difference(&verified).count()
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
    // Unpredictable temp name + O_EXCL creation: a pre-planted
    // symlink at a guessed path is never followed (audit item 27).
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tmp = PathBuf::new();
    let mut file = None;
    for _ in 0..64 {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, std::sync::atomic::Ordering::Relaxed);
        tmp = dir.join(format!(
            ".{file_name}.tmp-{}-{nonce:016x}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("cannot write '{}'", path.display()));
            }
        }
    }
    let Some(mut file) = file else {
        return Err(anyhow!(
            "cannot write '{}': could not create a temporary file",
            path.display()
        ));
    };
    // Preserve an existing target's permissions across the rename:
    // the temp file is created with default mode, so without this
    // an atomic rewrite silently widens/narrows access (m5).
    if let Ok(existing) = std::fs::metadata(path) {
        let _ = file.set_permissions(existing.permissions());
    }
    let write_result = (|| -> Result<()> {
        file.write_all(yaml.as_bytes())
            .with_context(|| format!("cannot write '{}'", path.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot write '{}'", path.display()))?;
        drop(file);
        std::fs::rename(&tmp, path)
            .with_context(|| format!("cannot write '{}'", path.display()))?;
        // Fsync the directory so the rename itself is durable.
        #[cfg(unix)]
        {
            if let Ok(dir_file) = std::fs::File::open(dir) {
                let _ = dir_file.sync_all();
            }
        }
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
/// Hard cap on contract size, checked before the YAML parser
/// allocates anything (audit items 15/21). Real contracts for the
/// largest libraries measured are single-digit megabytes.
pub const MAX_CONTRACT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum YAML nesting depth accepted in a contract. Generated
/// contracts nest about six levels (contract → symbols → signature
/// → parameters). The YAML parser's cost grows quadratically (and
/// its stack use linearly) with nesting depth, so depth is bounded
/// by a cheap linear pre-scan before parsing (M2).
pub const MAX_CONTRACT_NESTING_DEPTH: usize = 128;

/// Cheap linear nesting-depth estimate for YAML text: flow
/// collections (`[`/`{`) and block indentation. Brackets inside
/// single/double-quoted scalars and after `#` comments do not
/// count. This is a bound for rejecting hostile input, not a
/// parser: it may overestimate for exotic-but-valid YAML, which is
/// why the limit sits far above generated-contract depth.
fn yaml_nesting_depth(yaml: &str) -> usize {
    let mut max_depth = 0usize;
    let mut flow_depth = 0usize;
    for line in yaml.lines() {
        // Block nesting: indentation in units of two spaces, plus
        // sequence dashes. Only meaningful outside flow collections.
        if flow_depth == 0 {
            let indent = line.len() - line.trim_start_matches(' ').len();
            let block_depth = indent / 2 + 1;
            max_depth = max_depth.max(block_depth);
        }
        let mut in_single = false;
        let mut in_double = false;
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\'' if !in_double => {
                    // '' is an escaped quote inside single quotes.
                    if in_single && chars.peek() == Some(&'\'') {
                        chars.next();
                    } else {
                        in_single = !in_single;
                    }
                }
                '"' if !in_single => in_double = !in_double,
                '\\' if in_double => {
                    chars.next();
                }
                '#' if !in_single && !in_double => break,
                '[' | '{' if !in_single && !in_double => {
                    flow_depth += 1;
                    max_depth = max_depth.max(flow_depth + 1);
                }
                ']' | '}' if !in_single && !in_double => {
                    flow_depth = flow_depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    max_depth
}

/// Load and parse a contract file with a bounded read: special
/// files and oversized contracts are rejected before allocation
/// (M1), never read unbounded on a metadata-length promise.
pub fn load_contract(path: &Path) -> Result<Contract> {
    let bytes = read_file_capped(path, MAX_CONTRACT_BYTES as u64, "contract")
        .with_context(|| format!("cannot read contract '{}'", path.display()))?;
    let yaml = String::from_utf8(bytes)
        .map_err(|_| anyhow!("contract '{}' is not valid UTF-8", path.display()))?;
    parse_contract(&yaml).with_context(|| format!("invalid contract '{}'", path.display()))
}

pub fn parse_contract(yaml: &str) -> Result<Contract> {
    if yaml.len() > MAX_CONTRACT_BYTES {
        return Err(anyhow!(
            "contract is too large: {} bytes (limit {MAX_CONTRACT_BYTES}); refusing to parse",
            yaml.len()
        ));
    }
    // Nesting depth is bounded before parsing: deeply nested YAML
    // makes the parser quadratic and risks stack exhaustion (M2).
    let depth = yaml_nesting_depth(yaml);
    if depth > MAX_CONTRACT_NESTING_DEPTH {
        return Err(anyhow!(
            "malformed contract: YAML nesting depth {depth} exceeds the limit of {MAX_CONTRACT_NESTING_DEPTH}; refusing to parse"
        ));
    }
    // YAML anchor/alias expansion is bounded before parsing: a
    // small file must not expand into unbounded memory through
    // aliases (audit items 15/21). Generated contracts use none.
    {
        let bytes = yaml.as_bytes();
        let (mut anchors, mut aliases) = (0usize, 0usize);
        for i in 0..bytes.len() {
            let prev_ok =
                i == 0 || matches!(bytes[i - 1], b' ' | b'[' | b',' | b':' | b'\n' | b'-');
            let next_ok = bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            if prev_ok && next_ok {
                match bytes[i] {
                    b'&' => anchors += 1,
                    b'*' => aliases += 1,
                    _ => {}
                }
            }
        }
        if anchors > 1024 || aliases > 1024 {
            return Err(anyhow!(
                "malformed contract: too many YAML anchors/aliases ({anchors} anchors, {aliases} aliases; limit 1024 each)"
            ));
        }
    }
    let mut contract: Contract =
        yaml_serde::from_str(yaml).map_err(|e| anyhow!("malformed contract: {e}"))?;
    if !(MIN_CONTRACT_SCHEMA_VERSION..=CONTRACT_SCHEMA_VERSION).contains(&contract.schema_version) {
        return Err(anyhow!(
            "unsupported contract schema_version {} (this kawim understands versions {} through {})",
            contract.schema_version,
            MIN_CONTRACT_SCHEMA_VERSION,
            CONTRACT_SCHEMA_VERSION
        ));
    }
    if !matches!(
        contract.source.format.as_str(),
        "ELF" | "PE" | "Mach-O" | "Mach-O (fat)"
    ) {
        return Err(anyhow!(
            "malformed contract: unknown source format '{}'",
            contract.source.format
        ));
    }
    if contract.public_types.len() > 10_000 || contract.suppressed_types.len() > 10_000 {
        return Err(anyhow!(
            "malformed contract: implausibly many allowlist entries"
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
        for aggregate in &mut contract.aggregates {
            // Normalize tier: v4 records it; v3 derives from
            // by_value (pointer-only -> direct_pointer, disclosed
            // at verify time).
            if aggregate.reachability.is_empty() {
                let tier = aggregate.tier();
                aggregate.set_tier(tier);
            } else if Reachability::parse(&aggregate.reachability).is_none() {
                return Err(anyhow!(
                    "malformed contract: aggregate '{}' has unknown reachability '{}'",
                    aggregate.name,
                    aggregate.reachability
                ));
            } else {
                let tier = aggregate.tier();
                aggregate.by_value = tier == Reachability::ByValue;
            }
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
            // Same-name members are not malformed: debug info
            // describes union alternatives under one name at one
            // offset (glibc's __jmp_buf_tag / __saved_mask), and
            // contracts already written that way must stay
            // readable. Exact duplicates normalize to one member;
            // the member-count cap above is checked before this
            // normalization, so hostile input cannot use
            // duplicates to bypass it.
            dedupe_exact_members(&mut aggregate.members);
            for member in &aggregate.members {
                if member.name.len() > 65_536 || member.ty.len() > 65_536 {
                    return Err(anyhow!(
                        "malformed contract: implausibly long member name/type"
                    ));
                }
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
    {
        let mut identities: BTreeSet<(String, Option<String>, Option<String>, bool)> =
            BTreeSet::new();
        for symbol in &contract.symbols {
            let identity = (
                symbol.name.clone(),
                symbol.arch.clone(),
                symbol.version.clone(),
                symbol.default_version,
            );
            if !identities.insert(identity) {
                return Err(anyhow!(
                    "malformed contract: duplicate symbol '{}'",
                    symbol.name
                ));
            }
        }
    }
    for symbol in &mut contract.symbols {
        if symbol.name.is_empty() || symbol.name.len() > 65_536 {
            return Err(anyhow!(
                "malformed contract: symbol with empty or implausibly long name"
            ));
        }
        if !matches!(
            symbol.kind.as_str(),
            "function" | "object" | "ifunc" | "export" | "version" | "other"
        ) {
            return Err(anyhow!(
                "malformed contract: symbol '{}' has unknown kind '{}'",
                symbol.name,
                symbol.kind
            ));
        }
        if !matches!(symbol.binding.as_str(), "global" | "weak" | "unknown") {
            return Err(anyhow!(
                "malformed contract: symbol '{}' has unknown binding '{}'",
                symbol.name,
                symbol.binding
            ));
        }
        if symbol.constants.len() > 4096 {
            return Err(anyhow!(
                "malformed contract: symbol '{}' has implausibly many constants",
                symbol.name
            ));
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
            let tier_mismatch = contract.schema_version >= 4
                && (debug_info.layouts_by_value_resolved != layouts.by_value_resolved
                    || debug_info.layouts_by_value_unresolved != layouts.by_value_unresolved
                    || debug_info.layouts_direct_pointer_resolved
                        != layouts.direct_pointer_resolved
                    || debug_info.layouts_direct_pointer_unresolved
                        != layouts.direct_pointer_unresolved
                    || debug_info.layouts_transitive_resolved != layouts.transitive_resolved
                    || debug_info.layouts_transitive_unresolved != layouts.transitive_unresolved);
            if debug_info.aggregates != layouts.aggregates
                || debug_info.layouts_resolved != layouts.resolved
                || debug_info.layouts_unresolved_pointer_only != layouts.unresolved_pointer_only
                || debug_info.layouts_unresolved_by_value != layouts.unresolved_by_value
                || debug_info.noexcept_known != noexcept.signatures
                || tier_mismatch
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
    /// Aggregates present on both sides with no layout change.
    /// Counted separately from `unchanged` (symbol groups) so the
    /// totals never mix units (audit item 10). Omitted when zero.
    #[serde(skip_serializing_if = "is_zero")]
    pub unchanged_aggregates: usize,
    /// Subset of `breaking` raised by strict mode. Omitted when zero
    /// so default JSON is unchanged.
    #[serde(skip_serializing_if = "is_zero")]
    pub strict_reclassified: usize,
    /// Transitive (internal) layout changes, counted in
    /// compatible. Omitted when zero.
    #[serde(skip_serializing_if = "is_zero")]
    pub internal_layout_changes: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Verify-time policy options (strict verify, v0.3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    pub strict_signatures: bool,
    pub min_signature_coverage: Option<u8>,
    /// Strict noexcept mode: any C++ function whose noexcept is
    /// neither recorded nor proven, on either side, makes the
    /// verdict UNVERIFIED (exit 2). Off by default: measurement
    /// on real C++ libraries showed 67–100% of exported C++
    /// functions unproven, so a strict default would fail every
    /// such library against itself. The default verdict instead
    /// states the unproven counts explicitly.
    pub strict_noexcept: bool,
    /// Verify-time allowlist overrides (reported as such).
    pub public_types: Vec<String>,
    pub suppressed_types: Vec<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_library_name: Option<String>,
    pub signature_coverage: SignatureCoverage,
    pub layout_coverage: LayoutCoveragePair,
    /// noexcept recorded / signed groups, both sides.
    pub noexcept_coverage: SignatureCoverage,
    /// noexcept proven by unwind/LSDA evidence / function groups,
    /// both sides. Absence is unverified, never noexcept=false.
    pub noexcept_proven_coverage: SignatureCoverage,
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
    /// True when `--strict-noexcept` was given. Omitted
    /// otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strict_noexcept: bool,
    /// C++ function groups whose noexcept is neither recorded nor
    /// proven, per side. Omitted when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub noexcept_unverified_contract: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub noexcept_unverified_current: usize,
    pub summary: Summary,
    /// Reasons the verdict is UNVERIFIED rather than OK: a surface
    /// the contract recorded (or the binary declares via a debug
    /// link) could not be checked at all in the new binary, so a
    /// clean verdict would certify what was never examined.
    /// Non-empty means exit code 2, like breaking, but the summary
    /// counts are unchanged: unverified is not proven breaking.
    /// Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified: Vec<String>,
    /// Extraction warnings from contract and new binary, plus
    /// disclosures (pre-v4 contract, allowlist overrides).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub changes: Vec<Change>,
    /// Stderr-only notes from extracting the new binary (rejected
    /// discovery candidates on success). Never serialized.
    #[serde(skip)]
    pub transient_notes: Vec<String>,
}

impl VerifyReport {
    /// Exit-code-2 class: proven breaking, a failed coverage gate,
    /// or an UNVERIFIED verdict (nothing of a recorded surface
    /// could be checked). The name is historical; `unverified`
    /// distinguishes the last case in the report itself.
    pub fn has_breaking(&self) -> bool {
        self.summary.breaking > 0
            || !self.unverified.is_empty()
            || self.coverage_gate.map(|gate| !gate.passed).unwrap_or(false)
    }

    pub fn exit_code(&self) -> u8 {
        if self.has_breaking() {
            2
        } else {
            0
        }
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
    if verify_options.strict_signatures && contract.schema_version < 4 {
        anyhow::bail!(
            "--strict-signatures requires a schema v4 contract (reachability tiers and extraction warnings), but this contract is schema v{}; re-extract it with a current kawim from a binary with debug info",
            contract.schema_version
        );
    }
    if verify_options.strict_signatures && !contract.symbols.iter().any(|s| s.signature.is_some()) {
        anyhow::bail!(
            "--strict-signatures requires a contract with signatures, but this contract has none; re-extract it with a current kawim from a binary with debug info"
        );
    }
    let current = extract_with_options(path, None, options)?;
    if format_family(&contract.source.format) != format_family(&current.source.format) {
        anyhow::bail!(
            "format mismatch: contract was extracted from a {} binary ('{}'), but '{}' is {}; verify a binary of the same format, or re-extract the contract",
            contract.source.format,
            contract.source.file,
            path.display(),
            current.source.format
        );
    }
    let contract_arch_set = contract_arches(contract);
    let current_arches = contract_arches(&current);
    if !contract_arch_set.is_empty()
        && !current_arches.is_empty()
        && contract_arch_set.is_disjoint(&current_arches)
    {
        anyhow::bail!(
            "architecture mismatch: contract symbols are for {:?}, but '{}' symbols are for {:?}; verify a binary of the same architecture, or re-extract the contract",
            contract_arch_set,
            path.display(),
            current_arches
        );
    }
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

/// Position of a compared type, for const-direction semantics.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TypePosition {
    Return,
    Parameter,
    Member,
}

/// Strip a qualifier token (`const`/`volatile`) word-aware:
/// `struct constable` must not strip.
fn strip_qualifier_token(ty: &str, token: &str) -> String {
    let mut out = String::with_capacity(ty.len());
    let mut current = String::new();
    let flush = |current: &mut String, out: &mut String| {
        if current != token {
            out.push_str(current);
        }
        current.clear();
    };
    for ch in ty.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            current.push(ch);
        } else {
            flush(&mut current, &mut out);
            out.push(ch);
        }
    }
    flush(&mut current, &mut out);
    crate::signature::collapse_whitespace(&out.replace(" *", "*").replace("* ", "*"))
}

/// Const slots of a rendered type: base (pointee) const, const
/// after each pointer star, reference pointee const. Returns
/// None for shapes the table does not cover (function pointers,
/// templates with commas) — caller falls back to suspicious.
struct ConstSlots {
    base: bool,
    pointer_consts: Vec<bool>,
    is_reference: bool,
    is_array: bool,
}

fn const_slots(ty: &str) -> Option<ConstSlots> {
    if ty.contains('(') || ty.contains('<') {
        return None;
    }
    let is_reference = ty.ends_with('&');
    let is_array = ty.contains('[');
    // Split into segments by '*'; segment 0 is the base type,
    // segment i>0 follows the i-th star.
    let segments: Vec<&str> = ty.split('*').collect();
    let has_const = |segment: &str| {
        segment
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| word == "const")
    };
    let base = has_const(segments[0]);
    let pointer_consts: Vec<bool> = segments[1..]
        .iter()
        .map(|segment| {
            // Const belonging to this pointer appears before any
            // array suffix / reference marker in its segment.
            let head = segment.split(['[', '&']).next().unwrap_or("");
            has_const(head)
        })
        .collect();
    Some(ConstSlots {
        base,
        pointer_consts,
        is_reference,
        is_array,
    })
}

/// Classify a const-only (or volatile-only) type difference by
/// direction and position (design-validation-fixes section 3).
/// Returns None when the difference is not qualifier-only.
fn qualifier_only_verdict(
    label: &str,
    position: TypePosition,
    old_ty: &str,
    old_declared: &str,
    new_ty: &str,
    new_declared: &str,
) -> Option<TypeVerdict> {
    let strip_both =
        |ty: &str| strip_qualifier_token(&strip_qualifier_token(ty, "const"), "volatile");
    if strip_both(old_ty) != strip_both(new_ty)
        || strip_both(old_declared) != strip_both(new_declared)
    {
        return None;
    }
    // Volatile difference anywhere: suspicious, never breaking.
    if strip_qualifier_token(old_ty, "const") != strip_qualifier_token(new_ty, "const") {
        return Some(TypeVerdict::Suspicious(format!(
            "{label} volatile qualifier changed: {old_declared} -> {new_declared} (ABI-compatible, observable semantics)"
        )));
    }
    let (Some(old_slots), Some(new_slots)) = (const_slots(old_ty), const_slots(new_ty)) else {
        return Some(TypeVerdict::Suspicious(format!(
            "{label} const qualifier changed: {old_declared} -> {new_declared} (ABI-compatible; direction not classified for this type shape)"
        )));
    };
    if old_slots.pointer_consts.len() != new_slots.pointer_consts.len() {
        return Some(TypeVerdict::Suspicious(format!(
            "{label} const qualifier changed: {old_declared} -> {new_declared} (ABI-compatible)"
        )));
    }
    let mut suspicious: Vec<String> = Vec::new();
    let mut compatible: Vec<String> = Vec::new();
    let stars = old_slots.pointer_consts.len();
    // Base/pointee const.
    if old_slots.base != new_slots.base {
        let added = new_slots.base;
        if stars >= 2 {
            suspicious.push("nested-pointer const changed (unsafe conversion)".to_string());
        } else if stars == 1 || old_slots.is_reference || old_slots.is_array {
            // Pointee const: direction matters.
            let widening = match position {
                TypePosition::Parameter => added,
                TypePosition::Return => !added,
                TypePosition::Member => !added,
            };
            if widening {
                compatible.push(format!(
                    "pointee const {} (widening)",
                    if added { "added" } else { "removed" }
                ));
            } else {
                suspicious.push(format!(
                    "pointee const {} (narrowing: callers {})",
                    if added { "added" } else { "removed" },
                    match position {
                        TypePosition::Parameter => "passing const no longer compile",
                        TypePosition::Return => "can no longer write through the result",
                        TypePosition::Member => "can no longer assign through the member",
                    }
                ));
            }
        } else {
            // Top-level const on a by-value scalar/aggregate.
            if position == TypePosition::Member && added {
                suspicious.push("member const added (assignment narrowed)".to_string());
            } else {
                compatible.push("top-level const changed (ignored in function type)".to_string());
            }
        }
    }
    // Pointer-level consts.
    for (i, (old_c, new_c)) in old_slots
        .pointer_consts
        .iter()
        .zip(new_slots.pointer_consts.iter())
        .enumerate()
    {
        if old_c == new_c {
            continue;
        }
        if i + 1 == stars {
            // Outermost pointer const: top-level, ignored.
            if position == TypePosition::Member && *new_c {
                suspicious.push("member pointer const added".to_string());
            } else {
                compatible.push("top-level pointer const changed".to_string());
            }
        } else {
            suspicious.push("nested-pointer const changed (unsafe conversion)".to_string());
        }
    }
    let detail = |notes: &[String]| {
        format!(
            "{label} const changed: {old_declared} -> {new_declared} (ABI-compatible; {})",
            notes.join("; ")
        )
    };
    if !suspicious.is_empty() {
        Some(TypeVerdict::Suspicious(detail(&suspicious)))
    } else if !compatible.is_empty() {
        Some(TypeVerdict::Compatible(detail(&compatible)))
    } else {
        // Declared-only const difference (typedef spelling).
        Some(TypeVerdict::Compatible(format!(
            "{label} const qualifier changed: {old_declared} -> {new_declared} (ABI-compatible)"
        )))
    }
}

/// Replace aggregate tag names with a placeholder, keeping
/// keyword, qualifiers, pointer/reference shape, and enum
/// underlying type: `struct Foo*` and `struct Bar*` normalize
/// equal (tag rename), `int` and `long` do not (retarget).
fn normalize_aggregate_tags(ty: &str) -> String {
    let mut out = String::with_capacity(ty.len());
    let mut chars = ty.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_alphanumeric() || ch == '_' {
            let mut word = String::new();
            word.push(ch);
            while let Some(&next) = chars.peek() {
                if next.is_alphanumeric() || next == '_' {
                    word.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            out.push_str(&word);
            if matches!(word.as_str(), "struct" | "class" | "union" | "enum") {
                out.push_str(" <tag>");
                // Skip the qualified tag name: whitespace,
                // identifiers, and :: separators.
                {
                    let mut lookahead = chars.clone();
                    let mut skipped = String::new();
                    while let Some(&next) = lookahead.peek() {
                        if next.is_whitespace() {
                            skipped.push(next);
                            lookahead.next();
                        } else {
                            break;
                        }
                    }
                    // Qualified name segments.
                    let mut consumed_name = false;
                    loop {
                        let mut segment = String::new();
                        while let Some(&next) = lookahead.peek() {
                            if next.is_alphanumeric() || next == '_' {
                                segment.push(next);
                                lookahead.next();
                            } else {
                                break;
                            }
                        }
                        if segment.is_empty() {
                            break;
                        }
                        consumed_name = true;
                        skipped.push_str(&segment);
                        let mut colon = lookahead.clone();
                        if colon.next() == Some(':') && colon.next() == Some(':') {
                            skipped.push_str("::");
                            lookahead = colon;
                        } else {
                            break;
                        }
                    }
                    if consumed_name {
                        chars = lookahead;
                    }
                }
            }
        } else {
            out.push(ch);
        }
    }
    crate::signature::collapse_whitespace(&out)
}

/// Compare one type pair under the both-differ rule: breaking only
/// when both the declared and canonical types differ and both sides
/// are resolved. Identical text is no change even when unresolved
/// (deliberate trade-off, see design doc); any other difference with
/// an unresolved side is suspicious, never breaking.
#[allow(clippy::too_many_arguments)] // old/new type+declared+resolved, label, position
fn compare_type(
    label: &str,
    position: TypePosition,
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
        if let Some(verdict) =
            qualifier_only_verdict(label, position, old_ty, old_declared, new_ty, new_declared)
        {
            return verdict;
        }
        return TypeVerdict::Breaking(format!(
            "{label} type changed: {old_declared} -> {new_declared}"
        ));
    }
    if old_ty == new_ty && old_declared != new_declared {
        if let Some(verdict) =
            qualifier_only_verdict(label, position, old_ty, old_declared, new_ty, new_declared)
        {
            return verdict;
        }
    }
    if old_ty != new_ty {
        // Declared name unchanged, canonical target changed.
        // Only an aggregate tag rename behind the typedef is
        // compatible (layout diffing judges the aggregate
        // itself); a scalar retarget (typedef int handle_t ->
        // typedef long handle_t) is a real ABI change and
        // breaking, matching the PDB verdict where declared ==
        // canonical.
        if let Some(verdict) =
            qualifier_only_verdict(label, position, old_ty, old_declared, new_ty, new_declared)
        {
            return verdict;
        }
        if normalize_aggregate_tags(old_ty) == normalize_aggregate_tags(new_ty) {
            return TypeVerdict::Compatible(format!(
                "{label} internal type name changed: {old_ty} -> {new_ty} (declared {old_declared} unchanged)"
            ));
        }
        return TypeVerdict::Breaking(format!(
            "{label} type changed: {old_declared} ({old_ty}) -> {new_declared} ({new_ty})"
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
            TypePosition::Return,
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
                TypePosition::Parameter,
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
        let const_only = suspicious
            .iter()
            .all(|m| m.contains("const changed") || m.contains("volatile qualifier"));
        out.push((
            "suspicious",
            if const_only {
                "signature_const_changed"
            } else {
                "signature_unverifiable"
            },
            format!(
                "signature {}: {display} ({})",
                if const_only {
                    "const changed"
                } else {
                    "unverifiable"
                },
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
fn format_family(format: &str) -> &str {
    if format.starts_with("Mach-O") {
        "Mach-O"
    } else {
        format
    }
}

fn contract_arches(contract: &Contract) -> BTreeSet<String> {
    contract
        .symbols
        .iter()
        .filter_map(|s| s.arch.clone())
        .collect()
}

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
    // When the contract recorded no signatures at all, per-symbol
    // signature_available findings are one fact repeated per
    // exported function; the verdict qualification states it once.
    let contract_recorded_signatures = contract_coverage(old).signatures;
    let mut changes: Vec<Change> = Vec::new();
    // Library identity: consumers link/load by SONAME / install
    // name / DLL name, so a change (or removal) is breaking even
    // when every symbol is identical. Addition is compatible;
    // pre-v4 contracts never recorded it, so their absence is
    // not a change.
    match (&old.source.library_name, &new.source.library_name) {
        (Some(a), Some(b)) if a != b => changes.push(Change {
            severity: "breaking".to_string(),
            symbol: "(library)".to_string(),
            arch: None,
            change: "library_name_changed".to_string(),
            strict_reclassified: false,
            detail: format!("library identity changed: {a} -> {b} (SONAME/install name/DLL name; consumers load by this name)"),
        }),
        (Some(a), None) => changes.push(Change {
            severity: "breaking".to_string(),
            symbol: "(library)".to_string(),
            arch: None,
            change: "library_name_changed".to_string(),
            strict_reclassified: false,
            detail: format!("library identity removed: {a} -> (none recorded)"),
        }),
        (None, Some(b)) if old.schema_version >= 4 => changes.push(Change {
            severity: "compatible".to_string(),
            symbol: "(library)".to_string(),
            arch: None,
            change: "library_name_added".to_string(),
            strict_reclassified: false,
            detail: format!("library identity now recorded: {b}"),
        }),
        _ => {}
    }
    if format_family(&old.source.format) != format_family(&new.source.format) {
        changes.push(Change {
            severity: "breaking".to_string(),
            symbol: "(library)".to_string(),
            arch: None,
            change: "library_format_changed".to_string(),
            strict_reclassified: false,
            detail: format!(
                "format mismatch: contract is {}, new binary is {}",
                old.source.format, new.source.format
            ),
        });
    }
    {
        let old_arches = contract_arches(old);
        let new_arches = contract_arches(new);
        if !old_arches.is_empty() && !new_arches.is_empty() && old_arches.is_disjoint(&new_arches) {
            changes.push(Change {
                severity: "breaking".to_string(),
                symbol: "(library)".to_string(),
                arch: None,
                change: "architecture_changed".to_string(),
                strict_reclassified: false,
                detail: format!(
                    "architecture mismatch: contract symbols are for {old_arches:?}, new binary symbols are for {new_arches:?}"
                ),
            });
        }
    }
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
                    // Function/ifunc/export size movement is
                    // rebuild noise, not ABI (audit item 10);
                    // object size is consumer-visible and stays
                    // suspicious.
                    let object_like = old_syms
                        .iter()
                        .any(|s| matches!(s.kind.as_str(), "object" | "version" | "other"));
                    push(
                        if object_like {
                            "suspicious"
                        } else {
                            "compatible"
                        },
                        identity,
                        "size_changed",
                        format!(
                            "size changed: {} -> {} bytes{}",
                            fmt(&old_sizes),
                            fmt(&new_sizes),
                            if object_like {
                                ""
                            } else {
                                " (function size is not ABI)"
                            }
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

                // noexcept provenance (unwind/LSDA, ELF): proven in
                // contract, absent in new = suspicious (refactoring
                // alone removes it; never breaking). Appearance is
                // compatible. Absence on both sides says nothing.
                let old_proven = old_syms.iter().any(|s| s.noexcept_proven);
                let new_proven = new_syms.iter().any(|s| s.noexcept_proven);
                if old_proven && !new_proven {
                    push(
                        "suspicious",
                        identity,
                        "noexcept_provenance_lost",
                        "noexcept provenance lost: proven non-throwing in contract (unwind/LSDA), no such evidence in new binary — noexcept may have been removed, or the function refactored".to_string(),
                        false,
                        &mut changes,
                    );
                } else if !old_proven && new_proven {
                    push(
                        "compatible",
                        identity,
                        "noexcept_provenance_gained",
                        "noexcept provenance gained: proven non-throwing in new binary (unwind/LSDA)".to_string(),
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
                                let reclassify = options.strict_signatures
                                    && matches!(
                                        change,
                                        "signature_unverifiable" | "signature_const_changed"
                                    );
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
                            if contract_recorded_signatures > 0 {
                                push(
                                    "compatible",
                                    identity,
                                    "signature_available",
                                    format!("signature now available: {}", new_sig.display()),
                                    false,
                                    &mut changes,
                                );
                            }
                        }
                        (None, None) => {}
                    }
                }

                // No double-reporting (audit item 10): when the
                // signature itself is breaking, the same edit's
                // size/constants movement is noise, not a second
                // finding. Without a signature break they stand.
                if changes[before..]
                    .iter()
                    .any(|c| c.severity == "breaking" && c.change.starts_with("signature_"))
                {
                    let mut kept: Vec<Change> = changes.drain(before..).collect();
                    kept.retain(|c| {
                        !(c.severity == "suspicious"
                            && matches!(c.change.as_str(), "size_changed" | "constants_removed"))
                    });
                    changes.extend(kept);
                }
                if changes.len() == before {
                    unchanged += 1;
                }
            }
            (None, None) => unreachable!("identity came from one of the maps"),
        }
    }

    let layout_diff_skipped = old.schema_version < 3;
    let unchanged_aggregates = if layout_diff_skipped {
        0
    } else {
        compare_aggregates(old, new, options, &mut changes)
    };

    // Warnings: extraction truncations from both sides, plus
    // disclosures. A truncation is a suspicious record by
    // default and breaking under strict (the data for a strict
    // verdict provably does not exist).
    let mut warnings: Vec<String> = Vec::new();
    let mut truncation_warnings: Vec<String> = Vec::new();
    for (side, contract) in [("contract", old), ("new binary", new)] {
        if let Some(debug_info) = &contract.source.debug_info {
            for warning in &debug_info.warnings {
                warnings.push(format!("{side}: {warning}"));
                if warning.contains("truncated") {
                    truncation_warnings.push(format!("{side}: {warning}"));
                }
            }
        }
    }
    if old.schema_version == 3 {
        warnings.push(
            "contract predates reachability tiers (schema v3); pointer-only aggregates use direct_pointer handling, transitive distinction unavailable; re-extract for full classification"
                .to_string(),
        );
    }
    if !options.public_types.is_empty() || !options.suppressed_types.is_empty() {
        warnings.push(format!(
            "allowlist overrides applied at verify time: public_types={:?} suppressed_types={:?}",
            options.public_types, options.suppressed_types
        ));
        for entry in &options.public_types {
            if !old
                .aggregates
                .iter()
                .chain(new.aggregates.iter())
                .any(|a| type_name_matches(entry, &a.name))
            {
                warnings.push(format!(
                    "unmatched --public-type '{entry}' at verify time: no aggregate with that name in contract or new binary"
                ));
            }
        }
        for entry in &options.suppressed_types {
            if !old
                .aggregates
                .iter()
                .chain(new.aggregates.iter())
                .any(|a| type_name_matches(entry, &a.name))
            {
                warnings.push(format!(
                    "unmatched --suppress-type '{entry}' at verify time: no aggregate with that name in contract or new binary"
                ));
            }
        }
    }
    if !truncation_warnings.is_empty() {
        let strict = options.strict_signatures;
        changes.push(Change {
            severity: if strict { "breaking" } else { "suspicious" }.to_string(),
            symbol: "(debug info)".to_string(),
            arch: None,
            change: "extraction_truncated".to_string(),
            strict_reclassified: strict,
            detail: format!(
                "extraction truncated{}: {}",
                if strict { " in strict mode" } else { "" },
                truncation_warnings.join("; ")
            ),
        });
    }

    // UNVERIFIED verdict: a recorded/declared surface that could
    // not be checked at all must not read as a clean OK. Partial
    // loss stays suspicious (exit 0); total loss is exit 2, because
    // the alternative is certifying safety without examining.
    let old_coverage = contract_coverage(old);
    let new_coverage = contract_coverage(new);
    let old_noexcept = contract_noexcept_coverage(old);
    let new_noexcept = contract_noexcept_coverage(new);
    let mut unverified: Vec<String> = Vec::new();
    if old_coverage.signatures > 0 && new_coverage.signatures == 0 && new_coverage.functions > 0 {
        unverified.push(format!(
            "signatures unverified: contract recorded {}/{} exported functions, new binary 0/{} — no signature could be checked",
            old_coverage.signatures, old_coverage.functions, new_coverage.functions
        ));
    }
    // Strict noexcept mode (opt-in): any C++ function whose
    // noexcept is neither recorded nor proven, on either side, is
    // an unexamined surface — UNVERIFIED at exit 2. The default
    // verdict states the counts instead (see
    // verdict_qualifications): measurement on real C++ libraries
    // found 67–100% of exported C++ functions unproven, so a
    // strict default would fail every such library against
    // itself. C symbols have no noexcept surface.
    let noexcept_unverified_contract = noexcept_unverified_cpp_count(old);
    let noexcept_unverified_current = noexcept_unverified_cpp_count(new);
    let strict_noexcept_unverified = options.strict_noexcept
        && (noexcept_unverified_contract > 0 || noexcept_unverified_current > 0);
    if strict_noexcept_unverified {
        unverified.push(format!(
            "noexcept unverified: {noexcept_unverified_contract} C++ function(s) in contract and {noexcept_unverified_current} in new binary have noexcept neither recorded nor proven — strict noexcept mode (--strict-noexcept) does not accept this surface unchecked"
        ));
    }
    if !strict_noexcept_unverified
        && old_noexcept.signatures > 0
        && new_noexcept.signatures == 0
        && new_coverage.signatures > 0
    {
        unverified.push(format!(
            "noexcept unverified: recorded for {} signature(s) in contract, 0 in new binary",
            old_noexcept.signatures
        ));
    }
    // Declared-but-unread debug info (unresolved .gnu_debuglink,
    // split DWARF, unsupported compression) with zero signatures
    // recovered: the binary says debug info exists and kawim did
    // not read it, even when the contract also has none. Both
    // sides unresolved merge into one finding naming both sides;
    // UNVERIFIED reasons stay per side with 0/N counts.
    let mut unresolved_sides: Vec<(&str, Vec<String>, usize)> = Vec::new();
    for (side, contract, coverage) in [
        ("contract", old, old_coverage),
        ("new binary", new, new_coverage),
    ] {
        if coverage.signatures > 0 || coverage.functions == 0 {
            continue;
        }
        let unresolved: Vec<String> = contract
            .source
            .debug_info
            .as_ref()
            .map(|info| {
                info.warnings
                    .iter()
                    .filter(|w| {
                        w.contains(".gnu_debuglink present but")
                            || w.contains("signatures from it are unavailable")
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if !unresolved.is_empty() {
            unresolved_sides.push((side, unresolved, coverage.functions));
        }
    }
    if !unresolved_sides.is_empty() {
        let strict = options.strict_signatures;
        let detail = unresolved_sides
            .iter()
            .map(|(side, causes, functions)| {
                format!(
                    "debug info unresolved in {side}: {}; signatures 0/{functions}",
                    causes.join("; ")
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        changes.push(Change {
            severity: if strict { "breaking" } else { "suspicious" }.to_string(),
            symbol: "(debug info)".to_string(),
            arch: None,
            change: "debug_info_unresolved".to_string(),
            strict_reclassified: strict,
            detail,
        });
        for (side, causes, functions) in &unresolved_sides {
            let remedy = if *side == "contract" {
                "; re-extract the contract with debug symbols installed"
            } else {
                ""
            };
            unverified.push(format!(
                "debug info unresolved in {side} (signatures 0/{functions}): {}{remedy}",
                causes.join("; ")
            ));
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
        unchanged_aggregates,
        strict_reclassified: changes.iter().filter(|c| c.strict_reclassified).count(),
        internal_layout_changes: changes
            .iter()
            .filter(|c| c.change == "internal_layout_changed")
            .count(),
    };

    let current_coverage = new_coverage;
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
        library_name: new.source.library_name.clone(),
        contract_library_name: old.source.library_name.clone(),
        signature_coverage: SignatureCoverage {
            contract: old_coverage,
            current: current_coverage,
        },
        layout_coverage: LayoutCoveragePair {
            contract: LayoutCoverage::of(&old.aggregates),
            current: LayoutCoverage::of(&new.aggregates),
        },
        noexcept_coverage: SignatureCoverage {
            contract: old_noexcept,
            current: new_noexcept,
        },
        noexcept_proven_coverage: SignatureCoverage {
            contract: contract_noexcept_proven_coverage(old),
            current: contract_noexcept_proven_coverage(new),
        },
        layout_diff_skipped,
        strict_signatures: options.strict_signatures,
        min_signature_coverage: options.min_signature_coverage,
        coverage_gate,
        strict_noexcept: options.strict_noexcept,
        noexcept_unverified_contract,
        noexcept_unverified_current,
        summary,
        unverified,
        warnings,
        changes,
        transient_notes: new.transient_notes.clone(),
    }
}

/// Compare aggregate layouts (schema v3 contracts). Classification
/// table: docs/design-struct-layout-noexcept-arm64.md §1, with the
/// spike amendments (unique-candidate fingerprint pairing; strict
/// reclassifies resolved→unresolved only).
/// Effective observability of an aggregate pair: tier is the
/// max of both sides; observable means by_value tier, a
/// public-visibility signal on either side, or an allowlist
/// entry. Suppressed aggregates are excluded entirely.
struct LayoutPolicy {
    public_types: Vec<String>,
    suppressed_types: Vec<String>,
}

impl LayoutPolicy {
    fn suppressed(&self, name: &str) -> bool {
        self.suppressed_types
            .iter()
            .any(|entry| type_name_matches(entry, name))
    }
    fn observable(&self, old: &Aggregate, new: Option<&Aggregate>) -> bool {
        // Anonymous aggregates have no identity: they pair by
        // kind+size only, so a "change" may be two different
        // anonymous types. Never breaking on their own; the
        // enclosing named aggregate's member list still diffs.
        if old.name.contains("<anonymous") {
            return self
                .public_types
                .iter()
                .any(|entry| type_name_matches(entry, &old.name));
        }
        let tier = new.map(|n| old.tier().max(n.tier())).unwrap_or(old.tier());
        tier == Reachability::ByValue
            // The header/object signal upgrades direct_pointer
            // only; transitive aggregates are internal by
            // construction. An explicit allowlist entry (below)
            // still upgrades any tier.
            || (tier == Reachability::DirectPointer
                && (old.public_signal
                    || new.map(|n| n.public_signal).unwrap_or(false)))
            || self
                .public_types
                .iter()
                .any(|entry| type_name_matches(entry, &old.name))
    }
    fn tier(&self, old: &Aggregate, new: Option<&Aggregate>) -> Reachability {
        new.map(|n| old.tier().max(n.tier())).unwrap_or(old.tier())
    }
}

fn compare_aggregates(
    old: &Contract,
    new: &Contract,
    options: &VerifyOptions,
    changes: &mut Vec<Change>,
) -> usize {
    let policy = LayoutPolicy {
        public_types: old
            .public_types
            .iter()
            .chain(new.public_types.iter())
            .chain(options.public_types.iter())
            .cloned()
            .collect(),
        suppressed_types: old
            .suppressed_types
            .iter()
            .chain(new.suppressed_types.iter())
            .chain(options.suppressed_types.iter())
            .cloned()
            .collect(),
    };
    let old_by_name: BTreeMap<&str, &Aggregate> = old
        .aggregates
        .iter()
        .filter(|a| !policy.suppressed(&a.name))
        .map(|a| (a.name.as_str(), a))
        .collect();
    let new_by_name: BTreeMap<&str, &Aggregate> = new
        .aggregates
        .iter()
        .filter(|a| !policy.suppressed(&a.name))
        .map(|a| (a.name.as_str(), a))
        .collect();

    let pushed = std::cell::Cell::new(0usize);
    let mut push =
        |severity: &str, name: &str, change: &str, detail: String, strict_reclassified: bool| {
            pushed.set(pushed.get() + 1);
            changes.push(Change {
                severity: severity.to_string(),
                symbol: name.to_string(),
                arch: None,
                change: change.to_string(),
                strict_reclassified,
                detail,
            });
        };

    let removed: Vec<&Aggregate> = old_by_name
        .values()
        .copied()
        .filter(|a| !new_by_name.contains_key(a.name.as_str()))
        .collect();
    let added: Vec<&Aggregate> = new_by_name
        .values()
        .copied()
        .filter(|a| !old_by_name.contains_key(a.name.as_str()))
        .collect();

    // struct <-> class at the same bare name is the same aggregate
    // with a different keyword (identical layout rules; access
    // defaults are diffed per member): pair them instead of
    // reporting removed+added (audit item 27).
    let bare = |name: &str| {
        name.split_once(' ')
            .map(|(_, rest)| rest.to_string())
            .unwrap_or_else(|| name.to_string())
    };
    let mut paired_removed: BTreeSet<&str> = BTreeSet::new();
    let mut paired_added: BTreeSet<&str> = BTreeSet::new();
    let mut kind_pairs: Vec<(&Aggregate, &Aggregate)> = Vec::new();
    // Indexed by bare name so pairing is linear, not
    // removed x added (m1).
    let mut added_by_bare: BTreeMap<String, Vec<&Aggregate>> = BTreeMap::new();
    for agg in &added {
        if matches!(agg.kind.as_str(), "struct" | "class") {
            added_by_bare.entry(bare(&agg.name)).or_default().push(agg);
        }
    }
    for old_agg in &removed {
        if !matches!(old_agg.kind.as_str(), "struct" | "class") {
            continue;
        }
        let candidates: Vec<&Aggregate> = added_by_bare
            .get(&bare(&old_agg.name))
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|a| a.kind != old_agg.kind)
                    .collect()
            })
            .unwrap_or_default();
        if candidates.len() == 1 && !paired_added.contains(candidates[0].name.as_str()) {
            paired_removed.insert(old_agg.name.as_str());
            paired_added.insert(candidates[0].name.as_str());
            kind_pairs.push((old_agg, candidates[0]));
        }
    }
    // Fingerprint rename pairing for removed/added aggregates:
    // unique candidate on both sides only; ambiguous pairing is
    // reported removed+added, never guessed (spike: 17 collision
    // groups in OpenSSL). Grouped by fingerprint first so pairing
    // is linear, not quadratic (audit item 15).
    let mut added_by_fingerprint: BTreeMap<String, Vec<&Aggregate>> = BTreeMap::new();
    for agg in &added {
        if agg.resolved && !paired_added.contains(agg.name.as_str()) {
            added_by_fingerprint
                .entry(agg.fingerprint())
                .or_default()
                .push(agg);
        }
    }
    let mut removed_fingerprint_counts: BTreeMap<String, usize> = BTreeMap::new();
    for agg in &removed {
        if agg.resolved && !paired_removed.contains(agg.name.as_str()) {
            *removed_fingerprint_counts
                .entry(agg.fingerprint())
                .or_insert(0) += 1;
        }
    }
    for old_agg in &removed {
        if !old_agg.resolved || paired_removed.contains(old_agg.name.as_str()) {
            continue;
        }
        let fingerprint = old_agg.fingerprint();
        let candidates: Vec<&Aggregate> = added_by_fingerprint
            .get(&fingerprint)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|a| a.tier() == old_agg.tier())
                    .collect()
            })
            .unwrap_or_default();
        if candidates.len() == 1
            && removed_fingerprint_counts.get(&fingerprint) == Some(&1)
            && !paired_added.contains(candidates[0].name.as_str())
        {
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
            let tier = policy.tier(old_agg, None);
            let observable = policy.observable(old_agg, None);
            let strict = options.strict_signatures;
            // Anonymous aggregates have no identity and are never
            // breaking alone, strict included (audit item 11).
            let anonymous = old_agg.name.contains("<anonymous") && !observable;
            let (severity, change, strict_reclassified) = if anonymous {
                ("suspicious", "layout_unverifiable", false)
            } else if tier == Reachability::Transitive && !observable {
                if strict {
                    ("suspicious", "internal_layout_changed", false)
                } else {
                    ("compatible", "internal_layout_changed", false)
                }
            } else if strict {
                ("breaking", "layout_unverifiable", true)
            } else {
                ("suspicious", "layout_unverifiable", false)
            };
            push(
                severity,
                &old_agg.name,
                change,
                format!(
                    "layout unverifiable{}: {} was resolved in contract, absent in new binary (reachability: {})",
                    if strict && strict_reclassified {
                        " in strict mode"
                    } else {
                        ""
                    },
                    old_agg.name,
                    tier.as_str()
                ),
                strict_reclassified,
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

    let mut unchanged_aggregates = 0usize;
    for (old_agg, new_agg) in &kind_pairs {
        let before = pushed.get();
        compare_one_aggregate(old_agg, new_agg, options, &policy, &mut push);
        if pushed.get() == before {
            unchanged_aggregates += 1;
        }
    }
    for (name, old_agg) in &old_by_name {
        let Some(new_agg) = new_by_name.get(name) else {
            continue;
        };
        let before = pushed.get();
        compare_one_aggregate(old_agg, new_agg, options, &policy, &mut push);
        if pushed.get() == before {
            unchanged_aggregates += 1;
        }
    }
    unchanged_aggregates
}

fn compare_one_aggregate(
    old: &Aggregate,
    new: &Aggregate,
    options: &VerifyOptions,
    policy: &LayoutPolicy,
    push: &mut dyn FnMut(&str, &str, &str, String, bool),
) {
    let name = old.name.as_str();
    let tier = policy.tier(old, Some(new));
    let observable = policy.observable(old, Some(new));
    match (old.resolved, new.resolved) {
        (true, false) => {
            let strict = options.strict_signatures;
            let anonymous = name.contains("<anonymous") && !observable;
            let (severity, change, strict_reclassified) = if anonymous {
                ("suspicious", "layout_unverifiable", false)
            } else if tier == Reachability::Transitive && !observable {
                if strict {
                    ("suspicious", "internal_layout_changed", false)
                } else {
                    ("compatible", "internal_layout_changed", false)
                }
            } else if strict {
                ("breaking", "layout_unverifiable", true)
            } else {
                ("suspicious", "layout_unverifiable", false)
            };
            push(
                severity,
                name,
                change,
                format!(
                    "layout unverifiable{}: {name} resolved in contract, unresolved in new binary (reachability: {})",
                    if strict_reclassified { " in strict mode" } else { "" },
                    tier.as_str()
                ),
                strict_reclassified,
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
        if matches!(old.kind.as_str(), "struct" | "class")
            && matches!(new.kind.as_str(), "struct" | "class")
        {
            compatible.push(format!(
                "kind changed: {} -> {} (same layout rules; member access diffed separately)",
                old.kind, new.kind
            ));
        } else {
            breaking.push(format!("kind changed: {} -> {}", old.kind, new.kind));
        }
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

    // Members matched as a multiset, never by name alone: debug
    // info can carry same-name members (union alternatives at one
    // offset, e.g. glibc's __jmp_buf_tag / __saved_mask), and a
    // name-keyed map would silently drop all but one of them.
    // Exact duplicates normalize away first, then pairing runs
    // from the strongest identity to the weakest, pairing only
    // keys unique on both sides so ambiguous matches stay
    // unpaired (reported as removed/added, never guessed):
    //   1. exact member identity,
    //   2. name + offset + bitfield shape (type/access change),
    //   3. name + type (offset move),
    //   4. name alone, when unique on both sides (both changed).
    // Unpaired members are removed/added; renames among them are
    // paired by identical offset+type as before.
    let mut old_members = old.members.clone();
    dedupe_exact_members(&mut old_members);
    let mut new_members = new.members.clone();
    dedupe_exact_members(&mut new_members);
    fn pair_by_key<K: Ord>(
        old_pool: &mut Vec<usize>,
        new_pool: &mut Vec<usize>,
        pairs: &mut Vec<(usize, usize)>,
        old_members: &[crate::signature::AggregateMember],
        new_members: &[crate::signature::AggregateMember],
        key: impl Fn(&crate::signature::AggregateMember) -> K,
    ) {
        let mut old_counts: BTreeMap<K, usize> = BTreeMap::new();
        for &i in old_pool.iter() {
            *old_counts.entry(key(&old_members[i])).or_insert(0) += 1;
        }
        let mut new_by_key: BTreeMap<K, Vec<usize>> = BTreeMap::new();
        for &i in new_pool.iter() {
            new_by_key.entry(key(&new_members[i])).or_default().push(i);
        }
        let mut paired_old: BTreeSet<usize> = BTreeSet::new();
        let mut paired_new: BTreeSet<usize> = BTreeSet::new();
        for &i in old_pool.iter() {
            let k = key(&old_members[i]);
            if old_counts.get(&k) == Some(&1) {
                if let Some(candidates) = new_by_key.get(&k) {
                    if candidates.len() == 1 {
                        pairs.push((i, candidates[0]));
                        paired_old.insert(i);
                        paired_new.insert(candidates[0]);
                    }
                }
            }
        }
        old_pool.retain(|i| !paired_old.contains(i));
        new_pool.retain(|i| !paired_new.contains(i));
    }
    let mut old_pool: Vec<usize> = (0..old_members.len()).collect();
    let mut new_pool: Vec<usize> = (0..new_members.len()).collect();
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    pair_by_key(
        &mut old_pool,
        &mut new_pool,
        &mut pairs,
        &old_members,
        &new_members,
        |m| {
            (
                m.name.clone(),
                m.ty.clone(),
                m.declared_type.clone(),
                m.resolved,
                m.offset,
                m.bit_offset,
                m.bit_size,
                m.access.clone(),
            )
        },
    );
    pair_by_key(
        &mut old_pool,
        &mut new_pool,
        &mut pairs,
        &old_members,
        &new_members,
        |m| (m.name.clone(), m.offset, m.bit_offset, m.bit_size),
    );
    pair_by_key(
        &mut old_pool,
        &mut new_pool,
        &mut pairs,
        &old_members,
        &new_members,
        |m| (m.name.clone(), m.ty.clone()),
    );
    pair_by_key(
        &mut old_pool,
        &mut new_pool,
        &mut pairs,
        &old_members,
        &new_members,
        |m| m.name.clone(),
    );
    pairs.sort_unstable();
    let mut removed_members: Vec<&crate::signature::AggregateMember> =
        old_pool.iter().map(|&i| &old_members[i]).collect();
    let mut added_members: Vec<&crate::signature::AggregateMember> =
        new_pool.iter().map(|&i| &new_members[i]).collect();
    // Rename pairing: unique offset+type match on both sides,
    // grouped by key so pairing is linear (audit item 15).
    // Positions, not names, identify the paired entries:
    // same-name members must not remove each other here.
    let member_key =
        |m: &crate::signature::AggregateMember| (m.offset, m.bit_offset, m.bit_size, m.ty.clone());
    let mut added_by_key: BTreeMap<_, Vec<usize>> = BTreeMap::new();
    for (pos, m) in added_members.iter().enumerate() {
        added_by_key.entry(member_key(m)).or_default().push(pos);
    }
    let mut removed_key_counts: BTreeMap<_, usize> = BTreeMap::new();
    for m in &removed_members {
        *removed_key_counts.entry(member_key(m)).or_insert(0) += 1;
    }
    let mut renamed_old: BTreeSet<usize> = BTreeSet::new();
    let mut renamed_new: BTreeSet<usize> = BTreeSet::new();
    for (pos, old_m) in removed_members.iter().enumerate() {
        let key = member_key(old_m);
        let candidates = added_by_key.get(&key).cloned().unwrap_or_default();
        if candidates.len() == 1 && removed_key_counts.get(&key) == Some(&1) {
            renamed_old.insert(pos);
            renamed_new.insert(candidates[0]);
            compatible.push(format!(
                "member renamed: {} -> {} (same offset/type)",
                old_m.name, added_members[candidates[0]].name
            ));
        }
    }
    removed_members = removed_members
        .into_iter()
        .enumerate()
        .filter(|(pos, _)| !renamed_old.contains(pos))
        .map(|(_, m)| m)
        .collect();
    added_members = added_members
        .into_iter()
        .enumerate()
        .filter(|(pos, _)| !renamed_new.contains(pos))
        .map(|(_, m)| m)
        .collect();

    let mut existing_moved = false;
    for (old_idx, new_idx) in &pairs {
        let old_m = &old_members[*old_idx];
        let new_m = &new_members[*new_idx];
        if old_m.offset != new_m.offset
            || old_m.bit_offset != new_m.bit_offset
            || old_m.bit_size != new_m.bit_size
        {
            if old_m.offset.is_none() || new_m.offset.is_none() {
                suspicious.push(format!("member {} offset unverifiable", old_m.name));
            } else {
                existing_moved = true;
                let fmt_off = |m: &crate::signature::AggregateMember| match (
                    m.offset,
                    m.bit_offset,
                    m.bit_size,
                ) {
                    (Some(off), Some(bit), Some(width)) => {
                        format!("byte {off} bit {bit} (width {width})")
                    }
                    (Some(off), _, _) => format!("byte {off}"),
                    _ => "unknown offset".to_string(),
                };
                breaking.push(format!(
                    "member {} offset changed: {} -> {}",
                    old_m.name,
                    fmt_off(old_m),
                    fmt_off(new_m)
                ));
            }
        }
        match compare_type(
            &format!("member {}", old_m.name),
            TypePosition::Member,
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

    let by_value = observable;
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
                "size changed with appended member(s): {:?} -> {:?} bytes (observable layout)",
                old.size, new.size
            ));
        } else {
            suspicious.push(format!(
                "size grew with appended member(s): {:?} -> {:?} bytes (direct_pointer reachability; opacity unproven)",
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
                    "size changed: {:?} -> {:?} bytes (observable layout)",
                    old.size, new.size
                ));
            } else {
                suspicious.push(format!(
                    "size changed: {:?} -> {:?} bytes (direct_pointer reachability)",
                    old.size, new.size
                ));
            }
        }
    }

    // Severity by reachability tier (design-validation-fixes
    // 1.5): observable breaking; direct_pointer suspicious
    // (strict: breaking); transitive compatible/info grouped
    // as internal layout changes (strict: suspicious).
    let strict = options.strict_signatures;
    if name.contains("<anonymous") && !observable {
        // Never breaking alone (audit item 11): identity is
        // kind+size only, so even a proven-looking layout delta
        // may be two different anonymous types.
        let mut notes = breaking.clone();
        notes.extend(suspicious.iter().cloned());
        if !notes.is_empty() {
            push(
                "suspicious",
                name,
                "layout_suspicious",
                format!("layout suspicious: {name} ({})", notes.join("; ")),
                false,
            );
        }
    } else if observable {
        if !breaking.is_empty() {
            push(
                "breaking",
                name,
                "layout_changed",
                format!(
                    "layout changed: {name} (reachability: {}; {})",
                    tier.as_str(),
                    breaking.join("; ")
                ),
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
    } else if tier == Reachability::DirectPointer {
        let mut notes = breaking.clone();
        notes.extend(suspicious.iter().cloned());
        if !notes.is_empty() {
            push(
                if strict { "breaking" } else { "suspicious" },
                name,
                "layout_changed_pointer_only",
                format!(
                    "layout changed (direct_pointer reachability{}): {name} ({})",
                    if strict { ", strict mode" } else { "" },
                    notes.join("; ")
                ),
                strict && !breaking.is_empty(),
            );
        }
    } else {
        let mut notes = breaking.clone();
        notes.extend(suspicious.iter().cloned());
        if !notes.is_empty() {
            push(
                if strict { "suspicious" } else { "compatible" },
                name,
                "internal_layout_changed",
                format!(
                    "internal layout changed (transitive reachability): {name} ({})",
                    notes.join("; ")
                ),
                false,
            );
        }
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
            "{}/{} resolved (by-value {}/{}, direct-pointer {}/{}, transitive {}/{} resolved)",
            c.resolved,
            c.aggregates,
            c.by_value_resolved,
            c.by_value_resolved + c.by_value_unresolved,
            c.direct_pointer_resolved,
            c.direct_pointer_resolved + c.direct_pointer_unresolved,
            c.transitive_resolved,
            c.transitive_resolved + c.transitive_unresolved
        )
    };
    format!(
        "Layouts: {} in contract, {} in new binary; noexcept recorded for {}/{} signatures in contract, {}/{} in new binary; noexcept proven (unwind/LSDA) for {}/{} functions in contract, {}/{} in new binary",
        fmt(&report.layout_coverage.contract),
        fmt(&report.layout_coverage.current),
        report.noexcept_coverage.contract.signatures,
        report.noexcept_coverage.contract.functions,
        report.noexcept_coverage.current.signatures,
        report.noexcept_coverage.current.functions,
        report.noexcept_proven_coverage.contract.signatures,
        report.noexcept_proven_coverage.contract.functions,
        report.noexcept_proven_coverage.current.signatures,
        report.noexcept_proven_coverage.current.functions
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

/// Surfaces that were not checked but do not by themselves fail
/// the run: the verdict must name them instead of implying a
/// complete examination. Unproven C++ noexcept is quantified
/// in the default verdict; only `--strict-noexcept` promotes it
/// to UNVERIFIED. For the recorded-coverage surface generally,
/// the verdict labels what was not examined.
fn verdict_qualifications(report: &VerifyReport) -> Vec<String> {
    let mut qualifications = Vec::new();
    let sig = &report.signature_coverage;
    if sig.contract.signatures == 0 && sig.current.signatures == 0 && sig.current.functions > 0 {
        qualifications.push(format!(
            "signatures unverified (0/{} on both sides; symbol/constant surface only)",
            sig.current.functions
        ));
    }
    if sig.contract.signatures == 0 && sig.current.signatures > 0 {
        qualifications.push(format!(
            "signatures not compared: contract recorded none, new binary has {}/{}",
            sig.current.signatures, sig.current.functions
        ));
    }
    let noexcept = &report.noexcept_coverage;
    let proven = &report.noexcept_proven_coverage;
    if !report.strict_noexcept
        && (report.noexcept_unverified_contract > 0 || report.noexcept_unverified_current > 0)
    {
        qualifications.push(format!(
            "noexcept unverified for {} C++ function(s) in contract and {} in new binary (neither recorded nor proven; --strict-noexcept makes this UNVERIFIED)",
            report.noexcept_unverified_contract, report.noexcept_unverified_current
        ));
    } else if noexcept.contract.signatures == 0
        && noexcept.current.signatures == 0
        && (noexcept.contract.functions > 0 || noexcept.current.functions > 0)
    {
        if proven.contract.signatures == 0 && proven.current.signatures == 0 {
            qualifications.push(format!(
                "noexcept unverified (recorded for 0/{} signatures in contract, 0/{} in new binary; proven for 0 functions)",
                noexcept.contract.functions, noexcept.current.functions
            ));
        } else {
            qualifications.push(format!(
                "noexcept partially verified (proven non-throwing for {}/{} functions in contract, {}/{} in new binary; the rest unverified — absence of evidence is not noexcept=false)",
                proven.contract.signatures,
                proven.contract.functions,
                proven.current.signatures,
                proven.current.functions
            ));
        }
    }
    qualifications
}

fn result_line(report: &VerifyReport) -> String {
    let proven = report.summary.breaking - report.summary.strict_reclassified;
    let strict = report.summary.strict_reclassified;
    let gate_failed = report
        .coverage_gate
        .map(|gate| !gate.passed)
        .unwrap_or(false);
    if proven == 0 && strict == 0 && !gate_failed && report.unverified.is_empty() {
        let qualifications = verdict_qualifications(report);
        if report.summary.suspicious > 0 {
            let mut line = format!(
                "Result: NO BREAKING CHANGES FOUND, BUT {} SUSPICIOUS CHANGE(S) — not a clean OK",
                report.summary.suspicious
            );
            if !qualifications.is_empty() {
                line.push_str(&format!("; {}", qualifications.join("; ")));
            }
            return line;
        }
        if qualifications.is_empty() {
            return "Result: OK (no breaking changes)".to_string();
        }
        return format!(
            "Result: OK for the checked surface only (no breaking changes; {})",
            qualifications.join("; ")
        );
    }
    if proven > 0 && strict == 0 && !gate_failed && report.unverified.is_empty() {
        return "Result: BREAKING CHANGES FOUND".to_string();
    }
    if proven == 0 && strict == 0 && !gate_failed {
        return format!("Result: UNVERIFIED ({})", report.unverified.join("; "));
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
    // In strict mode the same surfaces already appear as
    // strict-reclassified breaking records; repeating the
    // UNVERIFIED reasons would double-report one fact.
    if strict == 0 {
        for reason in &report.unverified {
            reasons.push(format!("unverified: {reason}"));
        }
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
        sanitize_terminal(&report.file),
        sanitize_terminal(&report.format),
        sanitize_terminal(&report.contract_file),
        sanitize_terminal(&report.contract_format)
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
    for warning in &report.warnings {
        out.push_str(&format!("Warning: {}\n", sanitize_terminal(warning)));
    }
    if report.summary.internal_layout_changes > 0 {
        out.push_str(&format!(
            "Internal layout changes: {}\n",
            report.summary.internal_layout_changes
        ));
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
        // Cap text enumeration (audit item 10): thousands of
        // records bury the verdict; JSON/markdown stay complete.
        const TEXT_CHANGE_CAP: usize = 100;
        for change in group.iter().take(TEXT_CHANGE_CAP) {
            out.push_str(&format!(
                "  - {}: {}\n",
                sanitize_terminal(&change_label(change)),
                sanitize_terminal(&change.detail)
            ));
        }
        if group.len() > TEXT_CHANGE_CAP {
            out.push_str(&format!(
                "  - ... and {} more {} change(s) not shown (use --format json for the full list)\n",
                group.len() - TEXT_CHANGE_CAP,
                severity
            ));
        }
    }
    out.push_str(&format!(
        "\nSummary: {} breaking, {} suspicious, {} compatible, {} unchanged symbol group(s), {} unchanged aggregate(s){}\n",
        report.summary.breaking,
        report.summary.suspicious,
        report.summary.compatible,
        report.summary.unchanged,
        report.summary.unchanged_aggregates,
        summary_suffix(report)
    ));
    out.push_str(&result_line(report));
    out.push('\n');
    out
}

/// Markdown verify report (`--format markdown`), for sharing in issues
/// and pull requests.
pub fn render_verify_markdown(report: &VerifyReport) -> String {
    let escape = |text: &str| {
        sanitize_terminal(text)
            .replace('|', "\\|")
            .replace('`', "'")
    };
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
    for warning in &report.warnings {
        out.push_str(&format!("Warning: {}.\n\n", escape(warning)));
    }
    if report.summary.internal_layout_changes > 0 {
        out.push_str(&format!(
            "Internal layout changes: {}.\n\n",
            report.summary.internal_layout_changes
        ));
    }
    let verdict = if report.has_breaking() {
        format!("❌ {}", result_line(report).trim_start_matches("Result: "))
    } else if report.summary.suspicious > 0 || !verdict_qualifications(report).is_empty() {
        format!("⚠️ {}", result_line(report).trim_start_matches("Result: "))
    } else {
        "✅ no breaking changes".to_string()
    };
    out.push_str(&format!(
        "**{} breaking, {} suspicious, {} compatible, {} unchanged symbol group(s), {} unchanged aggregate(s){}** — {}\n",
        report.summary.breaking,
        report.summary.suspicious,
        report.summary.compatible,
        report.summary.unchanged,
        report.summary.unchanged_aggregates,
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
            noexcept_proven: false,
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
                library_name: None,
                debug_info: Some(DebugInfoSummary::none(1)),
            },
            symbols,
            aggregates: Vec::new(),
            public_types: Vec::new(),
            suppressed_types: Vec::new(),
            transient_notes: Vec::new(),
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
                // Function size movement is not ABI (audit item 10).
                ("compatible", "size_changed")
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
        assert!(yaml.contains("schema_version: 4"), "yaml was:\n{yaml}");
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
            sig("int", &[("input", "int*", "int*", true)]),
        )]);
        let report = compare_contracts(&old, &new);
        assert_eq!(severities(&report), vec![("breaking", "signature_changed")]);
    }

    #[test]
    fn const_only_changes_classified_by_direction() {
        let case = |old_ret: &str, old_param: &str, new_ret: &str, new_param: &str| {
            let old = contract(vec![csym_sig(
                "f",
                sig(old_ret, &[("p", old_param, old_param, true)]),
            )]);
            let new = contract(vec![csym_sig(
                "f",
                sig(new_ret, &[("p", new_param, new_param, true)]),
            )]);
            severities(&compare_contracts(&old, &new))
                .into_iter()
                .map(|(s, c)| {
                    let s: &'static str = match s {
                        "breaking" => "breaking",
                        "suspicious" => "suspicious",
                        _ => "compatible",
                    };
                    let c: &'static str = match c {
                        "signature_const_changed" => "signature_const_changed",
                        "signature_changed" => "signature_changed",
                        _ => "signature_note",
                    };
                    (s, c)
                })
                .collect::<Vec<_>>()
        };
        // Parameter pointee const added: widening, compatible.
        assert_eq!(
            case("int", "char*", "int", "const char*"),
            vec![("compatible", "signature_note")]
        );
        // Parameter pointee const removed: narrowing, suspicious.
        assert_eq!(
            case("int", "const char*", "int", "char*"),
            vec![("suspicious", "signature_const_changed")]
        );
        // Return pointee const added: narrowing, suspicious.
        assert_eq!(
            case("char*", "int", "const char*", "int"),
            vec![("suspicious", "signature_const_changed")]
        );
        // Return pointee const removed: widening, compatible.
        assert_eq!(
            case("const char*", "int", "char*", "int"),
            vec![("compatible", "signature_note")]
        );
        // Top-level const either way: compatible.
        assert_eq!(
            case("int", "const int", "int", "int"),
            vec![("compatible", "signature_note")]
        );
        assert_eq!(
            case("const int", "int", "int", "int"),
            vec![("compatible", "signature_note")]
        );
        // Outermost pointer const: compatible.
        assert_eq!(
            case("int", "char* const", "int", "char*"),
            vec![("compatible", "signature_note")]
        );
        // Nested pointer const: suspicious both directions.
        assert_eq!(
            case("int", "char**", "int", "const char**"),
            vec![("suspicious", "signature_const_changed")]
        );
        assert_eq!(
            case("int", "const char**", "int", "char**"),
            vec![("suspicious", "signature_const_changed")]
        );
        // Reference pointee follows pointee rules.
        assert_eq!(
            case("int", "char&", "int", "const char&"),
            vec![("compatible", "signature_note")]
        );
        assert_eq!(
            case("int", "const char&", "int", "char&"),
            vec![("suspicious", "signature_const_changed")]
        );
        // Volatile: suspicious.
        assert_eq!(
            case("int", "volatile int*", "int", "int*"),
            vec![("suspicious", "signature_const_changed")]
        );
        // Const plus a real type change stays breaking.
        assert_eq!(
            case("int", "const char*", "int", "int*"),
            vec![("breaking", "signature_changed")]
        );
        // Token safety: a type named constable is not const.
        assert_eq!(
            case("int", "struct constable*", "int", "struct other*"),
            vec![("breaking", "signature_changed")]
        );
        // Strict promotes suspicious const rows to breaking;
        // compatible rows stay compatible.
        let old = contract(vec![csym_sig(
            "f",
            sig("int", &[("p", "const char*", "const char*", true)]),
        )]);
        let new = contract(vec![csym_sig(
            "f",
            sig("int", &[("p", "char*", "char*", true)]),
        )]);
        let report = compare_contracts_with_options(&old, &new, &strict());
        assert_eq!(
            severities(&report),
            vec![("breaking", "signature_const_changed")]
        );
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
        // Contract recorded no signatures at all: per-symbol
        // signature_available findings are suppressed (one fact,
        // stated by the verdict qualification instead of a flood).
        let report = compare_contracts(&without, &with);
        assert_eq!(severities(&report), Vec::<(&str, &str)>::new());
        assert!(verdict_qualifications(&report)
            .iter()
            .any(|q| q.contains("signatures not compared: contract recorded none")));
        // Contract recorded some signatures: a newly available one
        // is still reported per symbol.
        let old = contract(vec![csym_sig("f", sig("int", &[])), csym("g")]);
        let new = contract(vec![
            csym_sig("f", sig("int", &[])),
            csym_sig("g", sig("int", &[])),
        ]);
        let report = compare_contracts(&old, &new);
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
            ..Default::default()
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
        let mut weaker = csym("f");
        weaker.binding = "weak".to_string();
        let report = compare_contracts_with_options(
            &contract(vec![csym("f")]),
            &contract(vec![weaker]),
            &strict(),
        );
        assert_eq!(severities(&report), vec![("suspicious", "binding_changed")]);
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
                ..Default::default()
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
        // Total signature loss is UNVERIFIED (exit-2 class), never
        // a clean OK: nothing recorded could be checked.
        assert!(text.contains("Result: UNVERIFIED"), "{text}");
        assert!(!default.unverified.is_empty(), "{default:?}");

        let options = VerifyOptions {
            strict_signatures: true,
            min_signature_coverage: Some(50),
            ..Default::default()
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
    fn total_signature_loss_is_unverified_not_ok() {
        // Contract recorded signatures; the new binary has none, so
        // no signature was actually checked. A clean OK (exit 0)
        // would certify what was never examined.
        let with = contract(vec![csym_sig("f", sig("int", &[]))]);
        let without = contract(vec![csym("f")]);
        let report = compare_contracts(&with, &without);
        assert!(report.has_breaking(), "{report:?}");
        let text = render_verify_text(&report);
        assert!(text.contains("Result: UNVERIFIED"), "{text}");
        assert!(!text.contains("Result: OK"), "{text}");
        let markdown = render_verify_markdown(&report);
        assert!(markdown.contains("unverified"), "{markdown}");
        assert!(!markdown.contains("✅"), "{markdown}");
    }

    #[test]
    fn debuglink_unresolved_zero_signatures_is_unverified_not_ok() {
        // Neither side has signatures, but the new binary declares a
        // separate debug file that was not followed: debug info was
        // expected and is missing, so 0/3 must not read as clean OK.
        let old = contract(vec![csym("f"), csym("g"), csym("h")]);
        let mut new = contract(vec![csym("f"), csym("g"), csym("h")]);
        new.source.debug_info.as_mut().unwrap().warnings = vec![
            ".gnu_debuglink present but the separate debug file was not followed (not implemented); pass it explicitly with --debug-info"
                .to_string(),
        ];
        let report = compare_contracts(&old, &new);
        assert!(report.has_breaking(), "{report:?}");
        assert!(
            severities(&report).contains(&("suspicious", "debug_info_unresolved")),
            "{:?}",
            severities(&report)
        );
        let text = render_verify_text(&report);
        assert!(text.contains("Result: UNVERIFIED"), "{text}");
        assert!(!text.contains("Result: OK"), "{text}");
    }

    #[test]
    fn noexcept_unrecorded_on_both_sides_qualifies_the_verdict() {
        // noexcept 0/N on both sides: signatures were checked, so
        // the exit class stays 0, but the verdict must state that
        // noexcept was not verified instead of a plain OK.
        let with = contract(vec![csym_sig("f", sig("int", &[]))]);
        let report = compare_contracts(&with, &with.clone());
        assert!(!report.has_breaking(), "{report:?}");
        let text = render_verify_text(&report);
        assert!(text.contains("noexcept unverified"), "{text}");
        assert!(
            !text.contains("Result: OK (no breaking changes)\n"),
            "{text}"
        );
    }

    #[test]
    fn cpp_noexcept_unproven_strict_mode_is_unverified_exit_2() {
        // Strict noexcept mode (opt-in): a C++ function whose
        // noexcept is neither recorded nor proven on either side
        // must not read as OK, even partially proven elsewhere.
        let cpp = contract(vec![csym_sig("_Z3fooi", sig("int", &[])), {
            let mut proven = csym_sig("_Z3bari", sig("int", &[]));
            proven.noexcept_proven = true;
            proven
        }]);
        let options = VerifyOptions {
            strict_noexcept: true,
            ..Default::default()
        };
        let report = compare_contracts_with_options(&cpp, &cpp.clone(), &options);
        assert!(report.has_breaking(), "{report:?}");
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.noexcept_unverified_contract, 1);
        assert_eq!(report.noexcept_unverified_current, 1);
        let text = render_verify_text(&report);
        assert!(text.contains("Result: UNVERIFIED"), "{text}");
        assert!(text.contains("--strict-noexcept"), "{text}");
        assert!(!text.contains("Result: OK"), "{text}");
    }

    #[test]
    fn cpp_noexcept_unproven_default_qualifies_with_counts() {
        // Default verdict: quantified qualification, exit 0 —
        // measurement showed a strict default would fail every
        // real C++ library against itself.
        let cpp = contract(vec![csym_sig("_Z3fooi", sig("int", &[]))]);
        let report = compare_contracts(&cpp, &cpp.clone());
        assert!(!report.has_breaking(), "{report:?}");
        assert_eq!(report.exit_code(), 0);
        assert_eq!(report.noexcept_unverified_contract, 1);
        assert_eq!(report.noexcept_unverified_current, 1);
        let text = render_verify_text(&report);
        assert!(text.contains("noexcept unverified for 1 C++"), "{text}");
        assert!(text.contains("--strict-noexcept"), "{text}");
    }

    #[test]
    fn cpp_noexcept_proven_or_recorded_is_verified() {
        // Proven by LSDA evidence on both sides.
        let mut proven = csym_sig("_Z3fooi", sig("int", &[]));
        proven.noexcept_proven = true;
        let report = compare_contracts(&contract(vec![proven.clone()]), &contract(vec![proven]));
        assert!(!report.has_breaking(), "{report:?}");
        assert_eq!(report.noexcept_unverified_contract, 0);
        // Recorded (even false = known throwing) on both sides.
        let mut recorded = sig("int", &[]);
        recorded.noexcept = Some(false);
        let report = compare_contracts(
            &contract(vec![csym_sig("_Z3fooi", recorded.clone())]),
            &contract(vec![csym_sig("_Z3fooi", recorded)]),
        );
        assert!(!report.has_breaking(), "{report:?}");
    }

    #[test]
    fn msvc_decorated_cpp_noexcept_unproven_is_unverified() {
        let cpp = contract(vec![csym_sig("?foo@@YAHH@Z", sig("int", &[]))]);
        let options = VerifyOptions {
            strict_noexcept: true,
            ..Default::default()
        };
        let report = compare_contracts_with_options(&cpp, &cpp.clone(), &options);
        assert!(report.has_breaking(), "{report:?}");
        assert_eq!(report.noexcept_unverified_current, 1);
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
            reachability: "by_value".to_string(),
            public_signal: false,
            public_signal_reason: None,
            decl_file: None,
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
