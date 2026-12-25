//! Behavioral contracts: extraction to YAML and verification/diffing.
//!
//! A contract is a deterministic, diffable snapshot of a binary's
//! exported interface: symbol names, kinds, bindings, GNU versions,
//! sizes, and immediate constants found by x86/x86-64 disassembly.
//! It deliberately does *not* contain parameter types, struct layouts,
//! or preconditions — those are not in the export table and need debug
//! info (DWARF/PDB) or deeper analysis (see PLAN.md).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::analyze_bytes;

/// Current contract schema version. `verify` rejects other versions
/// with a clear error instead of guessing.
pub const CONTRACT_SCHEMA_VERSION: u32 = 1;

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
}

fn default_true() -> bool {
    true
}

/// A behavioral contract (schema v1), as written by `kawim extract`.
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

/// Extract a contract from the binary at `path`.
///
/// `filter`, when given, keeps only symbols whose name contains it —
/// useful for inspecting a subset, but extract the full contract for
/// `verify`, or every unfiltered symbol will report as "added".
pub fn extract(path: &Path, filter: Option<&str>) -> Result<Contract> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read '{}'", path.display()))?;
    let basename = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let mut contract = extract_bytes(&bytes, &basename)
        .with_context(|| format!("cannot parse '{}'", path.display()))?;
    if let Some(filter) = filter {
        contract.symbols.retain(|s| s.name.contains(filter));
    }
    Ok(contract)
}

/// Extract a contract from raw bytes. `source_file` should be a
/// basename; it is recorded verbatim in the contract.
pub fn extract_bytes(bytes: &[u8], source_file: &str) -> Result<Contract> {
    let (format, entries) = analyze_bytes(bytes)?;
    let symbols = entries
        .into_iter()
        .map(|entry| ContractSymbol {
            name: entry.symbol.name,
            kind: entry.symbol.kind,
            binding: entry.symbol.binding,
            version: entry.symbol.version,
            default_version: entry.symbol.default_version,
            arch: entry.symbol.arch.or(entry.detected_arch),
            size: entry.symbol.size,
            constants: entry.constants.into_iter().map(Constant).collect(),
        })
        .collect();
    Ok(Contract {
        schema_version: CONTRACT_SCHEMA_VERSION,
        tool: "kawim".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source: ContractSource {
            file: source_file.to_string(),
            format,
        },
        symbols,
    })
}

/// Parse and validate a contract from YAML text.
///
/// Symbols and constants are normalized into deterministic order, so a
/// hand-edited contract diffs the same as a generated one.
pub fn parse_contract(yaml: &str) -> Result<Contract> {
    let mut contract: Contract =
        serde_yaml::from_str(yaml).map_err(|e| anyhow!("malformed contract: {e}"))?;
    if contract.schema_version != CONTRACT_SCHEMA_VERSION {
        return Err(anyhow!(
            "unsupported contract schema_version {} (this kawim understands version {})",
            contract.schema_version,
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
    let current = extract(path, None)?;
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

/// Compare an old contract against a freshly extracted one.
///
/// Classification:
/// - **breaking**: symbol removed, kind changed, default GNU version
///   removed/changed (including versioned → unversioned).
/// - **suspicious**: size changed (both known), constants removed,
///   binding changed, version set changed without losing the default,
///   versioning introduced where there was none.
/// - **compatible**: symbol added, constants only added.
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
        assert!(yaml.contains("schema_version: 1"), "yaml was:\n{yaml}");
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
