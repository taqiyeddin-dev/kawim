//! DWARF signature extraction (v0.3).
//!
//! Reads `DW_TAG_subprogram` DIEs via gimli, renders canonical
//! signatures, and matches them to exported symbols. Matching
//! realities (measured in the spike, see design doc): C functions
//! have no `DW_AT_linkage_name`, so address matching is the primary
//! C path; clang emits `DW_FORM_addrx`, resolved through
//! `.debug_addr`; assembly subprograms are not signatures; an
//! address shared by distinct subprograms (ICF) is never matched.
//!
//! Malformed debug info produces clean errors or unresolved types,
//! never panics. Work is bounded by explicit caps.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use gimli::{
    AttributeValue, DebugInfoOffset, Dwarf, EndianSlice, RunTimeEndian, SectionId, Unit, UnitOffset,
};

use crate::read_file_capped;
use crate::signature::{
    collapse_whitespace, normalize_base_type, Aggregate, AggregateBase, AggregateMember, Parameter,
    Quals, Reachability, Signature, SignatureMap, TypeExpr,
};

type R<'a> = EndianSlice<'a, RunTimeEndian>;
/// Reachable aggregate: (canonical name, DIE, used-by-value).
type AggregateRef = (String, (usize, UnitOffset), Reachability);
/// (tag, name) ancestor chain from CU root to a DIE's parent.
type Ancestors = Vec<(gimli::DwTag, Option<String>)>;

const MAX_UNITS: usize = 100_000;
const MAX_SUBPROGRAMS: usize = 2_000_000;
const MAX_PARAMETERS: usize = 1024;
const MAX_TYPE_DEPTH: usize = 64;
const MAX_DIE_DEPTH: usize = 256;
const MAX_DEBUG_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_AGGREGATES: usize = 100_000;
const MAX_MEMBERS: usize = 100_000;
/// Global DIE budget for the CU walk: exceeding it is a hard
/// error, never partial extraction (design-validation-fixes §2).
const MAX_TOTAL_DIES: usize = 20_000_000;
/// Type-render budget per slice: DAG-shaped type graphs can make
/// the same DIE render exponentially often even with cycle/depth
/// guards; exceeding the budget yields unresolved types + warning.
const MAX_TYPE_RENDERS: usize = 20_000_000;
/// Reachable-aggregate work-queue budget (see extract_aggregates).
const MAX_AGGREGATE_QUEUE: usize = 1_000_000;

/// An exported symbol to match signatures against.
#[derive(Debug, Clone)]
pub struct ExportRef {
    pub name: String,
    /// Candidate match addresses (ELF st_value; Mach-O offset and
    /// base+offset).
    pub addresses: Vec<u64>,
    pub arch: Option<String>,
    pub kind: String,
    /// PE forwarded export (`NTDLL.RtlFoo`): no code in this image,
    /// so no signature ever attaches.
    pub forwarded: bool,
}

impl ExportRef {
    pub fn is_function_like(&self) -> bool {
        matches!(self.kind.as_str(), "function" | "ifunc" | "export")
    }
}

/// Signatures keyed by `(name, arch)` symbol-group identity.
pub struct DwarfOutcome {
    pub signatures: SignatureMap,
    /// Layouts of aggregates reachable from matched signatures.
    pub aggregates: Vec<Aggregate>,
    /// "dwarf" when DWARF was read, "none" when it was not.
    pub kind: String,
    /// "embedded", "external-file", "dsym", "debuglink",
    /// "build-id", or "none".
    pub origin: String,
    /// Extraction warnings: caps/truncations that bound on this
    /// input. First-class output, never silent. Recorded in the
    /// contract.
    pub warnings: Vec<String>,
    /// Notes for stderr only, never recorded in the contract
    /// (rejected discovery candidates on success, unused
    /// `--debug-dir` roots): recording them would make contract
    /// bytes depend on stale files near the binary.
    pub transient_notes: Vec<String>,
}

/// Separate-debug-file discovery settings (see
/// docs/design-debuglink-discovery.md).
pub struct DiscoveryOptions<'a> {
    /// Additional search roots (`--debug-dir`, repeatable).
    pub debug_dirs: &'a [PathBuf],
    /// Master switch (`--no-debug-discovery` clears it).
    pub enabled: bool,
}

struct SliceSource {
    sections: Vec<(String, Vec<u8>)>,
    little_endian: bool,
    /// ELF class (true = 64-bit); None for Mach-O slices.
    is_64: Option<bool>,
    arch: Option<String>,
    /// Build identity of this slice: ("build-id", hex) for ELF,
    /// ("UUID", hex) for Mach-O, when the file carries one.
    identity: Option<(&'static str, String)>,
    /// Non-fatal extraction warnings from loading this slice
    /// (split DWARF, unsupported compression, debuglink).
    warnings: Vec<String>,
}

impl SliceSource {
    fn has_debug_info(&self) -> bool {
        self.sections
            .iter()
            .any(|(name, data)| name == ".debug_info" && !data.is_empty())
    }
}

/// Collect DWARF signatures for `exports`.
///
/// Source priority: explicit `--debug-info`, embedded DWARF,
/// discovered separate debug file (ELF `.gnu_debuglink` / build-id,
/// standard locations), then a sibling `<file>.dSYM` bundle.
/// Returns `None` when no debug info exists and none was declared
/// (plain stripped binary) — signatures are enrichment, never a
/// requirement. Declared-but-unread debug info returns an outcome
/// with kind/origin `none` and the unresolved warning, so the
/// verdict can stay honest. PE binaries have no DWARF path (PDB,
/// see `pdb.rs`); passing `--debug-info` for one is a clean error.
pub fn collect_signatures(
    binary_bytes: &[u8],
    format: &str,
    exports: &[ExportRef],
    binary_path: Option<&Path>,
    debug_info: Option<&Path>,
    forced_types: &[String],
    discovery: &DiscoveryOptions<'_>,
) -> Result<Option<DwarfOutcome>> {
    if format == "PE" {
        if debug_info.is_some() {
            return Err(anyhow!(
                "--debug-info does not apply to PE binaries; use --pdb for PDB signature extraction"
            ));
        }
        if !discovery.debug_dirs.is_empty() {
            return Err(anyhow!(
                "--debug-dir does not apply to PE binaries; use --pdb for PDB signature extraction"
            ));
        }
        return Ok(None);
    }

    if let Some(path) = debug_info {
        let (slices, origin, files) = load_external(path)?;
        let identity_warnings = verify_debug_identity(binary_bytes, format, &slices, &files)?;
        let mut outcome = parse_slices(slices, exports, origin, forced_types)?;
        outcome.warnings.extend(identity_warnings);
        outcome.warnings.sort();
        outcome.warnings.dedup();
        return Ok(Some(outcome));
    }

    let embedded = embedded_slices(binary_bytes, format)?;
    if embedded.iter().any(|s| s.has_debug_info()) {
        let mut outcome = parse_slices(embedded, exports, "embedded", forced_types)?;
        if !discovery.debug_dirs.is_empty() {
            outcome
                .transient_notes
                .push("--debug-dir roots were not searched: embedded DWARF is present".to_string());
        }
        return Ok(Some(outcome));
    }
    // No embedded DWARF. Embedded slices may still carry unresolved
    // warnings (debuglink marker, split DWARF, unsupported
    // compression); they are carried into the search below.
    let embedded_warnings: Vec<String> = embedded
        .iter()
        .flat_map(|s| s.warnings.iter().cloned())
        .collect();

    if format == "ELF" {
        if let Some(outcome) = discover_debug_file(
            binary_bytes,
            &embedded,
            &embedded_warnings,
            exports,
            binary_path,
            forced_types,
            discovery,
        ) {
            return Ok(Some(outcome));
        }
        // Discovery declined (no reference at all): fall through to
        // the warnings-only outcome below.
    }

    if let Some(path) = binary_path {
        let dsym = PathBuf::from(format!("{}.dSYM", path.display()));
        if dsym.is_dir() {
            let (slices, origin, files) = load_external(&dsym)?;
            let identity_warnings = verify_debug_identity(binary_bytes, format, &slices, &files)?;
            let mut outcome = parse_slices(slices, exports, origin, forced_types)?;
            outcome.warnings.extend(identity_warnings);
            outcome.warnings.sort();
            outcome.warnings.dedup();
            return Ok(Some(outcome));
        }
    }

    let warnings: Vec<String> = embedded_warnings
        .into_iter()
        .filter(|w| w != DEBUGLINK_MARKER)
        .collect();
    if warnings.is_empty() {
        return Ok(None);
    }
    Ok(Some(DwarfOutcome {
        signatures: BTreeMap::new(),
        aggregates: Vec::new(),
        kind: "none".to_string(),
        origin: "none".to_string(),
        warnings,
        transient_notes: Vec::new(),
    }))
}

/// Internal marker in slice warnings for a `.gnu_debuglink` section
/// whose separate file has not been read. Converted to a real
/// warning (or dropped) by `collect_signatures` once discovery has
/// run; never recorded in a contract as-is.
const DEBUGLINK_MARKER: &str = "__debuglink__";

fn parse_slices(
    slices: Vec<SliceSource>,
    exports: &[ExportRef],
    origin: &str,
    forced_types: &[String],
) -> Result<DwarfOutcome> {
    let mut signatures = BTreeMap::new();
    let mut aggregates: BTreeMap<String, Aggregate> = BTreeMap::new();
    let mut warnings: BTreeSet<String> = BTreeSet::new();
    for slice in &slices {
        warnings.extend(slice.warnings.iter().cloned());
        if !slice.has_debug_info() {
            continue;
        }
        // Exports for this slice: same arch when both sides know it.
        let slice_exports: Vec<&ExportRef> = exports
            .iter()
            .filter(|e| match (&slice.arch, &e.arch) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            })
            .collect();
        let (matched, slice_aggregates, slice_warnings) =
            parse_slice(slice, &slice_exports, forced_types)
                .with_context(|| format!("cannot parse DWARF debug info ({origin})"))?;
        warnings.extend(slice_warnings);
        for (key, sig) in matched {
            signatures.entry(key).or_insert(sig);
        }
        for aggregate in slice_aggregates {
            merge_aggregate(&mut aggregates, aggregate);
        }
    }
    let has_debug = slices.iter().any(|s| s.has_debug_info());
    Ok(DwarfOutcome {
        signatures,
        aggregates: aggregates.into_values().collect(),
        kind: if has_debug { "dwarf" } else { "none" }.to_string(),
        origin: if has_debug { origin } else { "none" }.to_string(),
        warnings: warnings.into_iter().collect(),
        transient_notes: Vec::new(),
    })
}

/// Load an explicit `--debug-info` path: a `.dSYM` bundle directory
/// or a separate ELF/Mach-O file carrying DWARF.
/// External debug file identity evidence: (basename, CRC32 of the
/// whole file) for `.gnu_debuglink` verification.
type ExternalFile = (String, u32);

fn load_external(path: &Path) -> Result<(Vec<SliceSource>, &'static str, Vec<ExternalFile>)> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if name.ends_with(".dwp") || name.ends_with(".dwo") {
        return Err(anyhow!(
            "split DWARF (.dwp/.dwo) is not supported yet; planned for a future release"
        ));
    }
    if path.is_dir() {
        // .dSYM bundle: Contents/Resources/DWARF/<binary>
        let dwarf_dir = path.join("Contents").join("Resources").join("DWARF");
        if !dwarf_dir.is_dir() {
            return Err(anyhow!(
                "'{}' is a directory but not a .dSYM bundle (no Contents/Resources/DWARF)",
                path.display()
            ));
        }
        let mut slices = Vec::new();
        let mut files = Vec::new();
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&dwarf_dir)
            .with_context(|| format!("cannot read '{}'", dwarf_dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file())
            .collect();
        entries.sort();
        // Bounded reads with a total budget across the bundle:
        // special files are rejected and the sum of entry sizes
        // cannot exceed the debug-info cap (M1).
        let mut remaining = MAX_DEBUG_BYTES;
        for entry in entries {
            let bytes = read_file_capped(&entry, remaining, "debug info file")
                .with_context(|| format!("cannot read '{}'", entry.display()))?;
            remaining = remaining.saturating_sub(bytes.len() as u64);
            files.push((
                entry
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                crc32(&bytes),
            ));
            slices.extend(
                slices_from_bytes(&bytes).with_context(|| {
                    format!("cannot parse debug info file '{}'", entry.display())
                })?,
            );
        }
        if !slices.iter().any(|s| s.has_debug_info()) {
            return Err(anyhow!("no DWARF debug info found in '{}'", path.display()));
        }
        return Ok((slices, "dsym", files));
    }
    let bytes = read_file_capped(path, MAX_DEBUG_BYTES, "debug info")
        .with_context(|| format!("cannot read debug info '{}'", path.display()))?;
    let slices = slices_from_bytes(&bytes)
        .with_context(|| format!("cannot parse debug info '{}'", path.display()))?;
    if !slices.iter().any(|s| s.has_debug_info()) {
        return Err(anyhow!(
            "no DWARF debug info (.debug_info) in '{}'",
            path.display()
        ));
    }
    let files = vec![(name, crc32(&bytes))];
    Ok((slices, "external-file", files))
}

fn embedded_slices(bytes: &[u8], format: &str) -> Result<Vec<SliceSource>> {
    match format {
        "ELF" => Ok(vec![elf_slice(bytes)?]),
        "Mach-O" | "Mach-O (fat)" => mach_slices(bytes),
        _ => Ok(Vec::new()),
    }
}

fn slices_from_bytes(bytes: &[u8]) -> Result<Vec<SliceSource>> {
    let object = goblin::Object::parse(bytes)
        .map_err(|e| anyhow!("unsupported or malformed debug info file: {e}"))?;
    match object {
        goblin::Object::Elf(_) => Ok(vec![elf_slice(bytes)?]),
        goblin::Object::Mach(_) => mach_slices(bytes),
        _ => Err(anyhow!(
            "debug info file is not ELF or Mach-O; expected a binary carrying DWARF or a .dSYM bundle"
        )),
    }
}

fn elf_arch_name(e_machine: u16) -> Option<String> {
    match e_machine {
        62 => Some("x86_64".to_string()),
        3 => Some("i386".to_string()),
        183 => Some("arm64".to_string()),
        40 => Some("arm".to_string()),
        243 => Some("riscv64".to_string()),
        21 => Some("ppc64".to_string()),
        20 => Some("ppc".to_string()),
        _ => None,
    }
}

fn elf_slice(bytes: &[u8]) -> Result<SliceSource> {
    let elf =
        goblin::elf::Elf::parse(bytes).map_err(|e| anyhow!("cannot parse ELF debug info: {e}"))?;
    let mut sections = Vec::new();
    let mut warnings = Vec::new();
    let mut total: u64 = 0;
    // Total decompressed bytes across all sections share one
    // budget; per-section caps alone let many compressed sections
    // expand far past the debug-info limit (M4).
    let mut decompressed_total: u64 = 0;
    for sh in &elf.section_headers {
        let Some(name) = elf.shdr_strtab.get_at(sh.sh_name) else {
            continue;
        };
        if name == ".gnu_debuglink" && sh.sh_size > 0 {
            // Marker only: collect_signatures decides the real
            // warning once discovery has run (and drops it when
            // embedded DWARF exists or discovery succeeds).
            warnings.push(DEBUGLINK_MARKER.to_string());
            continue;
        }
        let is_debug = name.starts_with(".debug_") || name.starts_with(".zdebug_");
        if !is_debug || sh.sh_size == 0 {
            continue;
        }
        if name.ends_with(".dwo") {
            warnings.push(
                "split DWARF section present (.debug_*.dwo); split DWARF is not supported yet, signatures from it are unavailable"
                    .to_string(),
            );
            continue;
        }
        total = total.saturating_add(sh.sh_size);
        if total > MAX_DEBUG_BYTES {
            return Err(anyhow!("DWARF debug sections are implausibly large"));
        }
        let start =
            usize::try_from(sh.sh_offset).map_err(|_| anyhow!("malformed ELF section offset"))?;
        let size =
            usize::try_from(sh.sh_size).map_err(|_| anyhow!("malformed ELF section size"))?;
        let raw = bytes
            .get(
                start
                    ..start
                        .checked_add(size)
                        .ok_or_else(|| anyhow!("malformed ELF section range"))?,
            )
            .ok_or_else(|| anyhow!("ELF section '{name}' extends past end of file"))?;
        // SHF_COMPRESSED = 0x800; .zdebug_* is the legacy GNU form.
        let compressed = sh.sh_flags & 0x800 != 0 || name.starts_with(".zdebug_");
        let data = if compressed {
            match decompress_section(
                name,
                raw,
                elf.is_64,
                elf.little_endian,
                MAX_DEBUG_BYTES.saturating_sub(decompressed_total),
            ) {
                Ok(data) => {
                    decompressed_total = decompressed_total.saturating_add(data.len() as u64);
                    data
                }
                Err(e) => {
                    // Unsupported compression (e.g. zstd, ELFCOMPRESS
                    // type 2) degrades with a warning instead of
                    // failing the whole extraction (audit item 16).
                    let msg = format!("{e:#}");
                    if msg.contains("compression type 2") {
                        warnings.push(format!(
                            "zstd-compressed DWARF section '{name}' is not supported yet; signatures from it are unavailable"
                        ));
                    } else {
                        warnings.push(format!(
                            "compressed DWARF section '{name}' could not be decompressed ({msg}); signatures from it are unavailable"
                        ));
                    }
                    continue;
                }
            }
        } else {
            raw.to_vec()
        };
        let canonical = if let Some(rest) = name.strip_prefix(".zdebug_") {
            format!(".debug_{rest}")
        } else {
            name.to_string()
        };
        sections.push((canonical, data));
    }
    let has_debug = sections
        .iter()
        .any(|(name, data)| name == ".debug_info" && !data.is_empty());
    // The debuglink marker only matters when this slice itself has
    // no DWARF to read.
    let warnings = warnings
        .into_iter()
        .filter(|w| !(w == DEBUGLINK_MARKER && has_debug))
        .collect();
    Ok(SliceSource {
        sections,
        little_endian: elf.little_endian,
        is_64: Some(elf.is_64),
        arch: elf_arch_name(elf.header.e_machine),
        identity: elf_build_id(&elf, bytes).map(|id| ("build-id", id)),
        warnings,
    })
}

/// GNU build-id (NT_GNU_BUILD_ID) from note sections, falling back
/// to PT_NOTE program headers (section headers may be stripped).
/// Manual bounded parsing: hostile notes yield None, never panic.
fn elf_build_id(elf: &goblin::elf::Elf<'_>, bytes: &[u8]) -> Option<String> {
    fn parse_notes(data: &[u8], little_endian: bool) -> Option<Vec<u8>> {
        let read_u32 = |b: &[u8]| -> Option<u32> {
            let arr: [u8; 4] = b.get(..4)?.try_into().ok()?;
            Some(if little_endian {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            })
        };
        let mut offset = 0usize;
        while offset + 12 <= data.len() {
            let namesz = read_u32(&data[offset..])? as usize;
            let descsz = read_u32(&data[offset + 4..])? as usize;
            let n_type = read_u32(&data[offset + 8..])?;
            let name_start = offset + 12;
            let desc_start = name_start.checked_add(namesz.div_ceil(4) * 4)?;
            let desc_end = desc_start.checked_add(descsz)?;
            if desc_end > data.len() {
                return None;
            }
            let name = data.get(name_start..name_start + namesz)?;
            if n_type == 3 && name.starts_with(b"GNU") && descsz > 0 && descsz <= 64 {
                return Some(data[desc_start..desc_end].to_vec());
            }
            offset = desc_start.checked_add(descsz.div_ceil(4) * 4)?;
        }
        None
    }
    for sh in &elf.section_headers {
        if elf.shdr_strtab.get_at(sh.sh_name) == Some(".note.gnu.build-id") {
            let start = usize::try_from(sh.sh_offset).ok()?;
            let size = usize::try_from(sh.sh_size).ok()?;
            if let Some(desc) = bytes
                .get(start..start.checked_add(size)?)
                .and_then(|d| parse_notes(d, elf.little_endian))
            {
                return Some(hex(&desc));
            }
        }
    }
    for ph in &elf.program_headers {
        if ph.p_type == 4 {
            // PT_NOTE
            let start = usize::try_from(ph.p_offset).ok()?;
            let size = usize::try_from(ph.p_filesz).ok()?;
            if let Some(desc) = bytes
                .get(start..start.checked_add(size)?)
                .and_then(|d| parse_notes(d, elf.little_endian))
            {
                return Some(hex(&desc));
            }
        }
    }
    None
}

/// Raw `.gnu_debuglink` contents: filename bytes as stored (not
/// yet sanitised or decoded) and the expected CRC32 of the
/// separate debug file. First section wins when duplicated.
struct Debuglink {
    name_bytes: Vec<u8>,
    crc: u32,
}

fn elf_debuglink_raw(bytes: &[u8]) -> Option<Debuglink> {
    let elf = goblin::elf::Elf::parse(bytes).ok()?;
    for sh in &elf.section_headers {
        if elf.shdr_strtab.get_at(sh.sh_name) != Some(".gnu_debuglink") {
            continue;
        }
        let start = usize::try_from(sh.sh_offset).ok()?;
        let size = usize::try_from(sh.sh_size).ok()?;
        let data = bytes.get(start..start.checked_add(size)?)?;
        let nul = data.iter().position(|b| *b == 0)?;
        let crc_offset = (nul + 1).div_ceil(4) * 4;
        let arr: [u8; 4] = data.get(crc_offset..crc_offset + 4)?.try_into().ok()?;
        let crc = if elf.little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        };
        return Some(Debuglink {
            name_bytes: data[..nul].to_vec(),
            crc,
        });
    }
    None
}

/// `.gnu_debuglink` (filename, CRC32) from an ELF binary, for
/// naming the expected file in explicit-path error messages.
fn elf_debuglink(bytes: &[u8]) -> Option<(String, u32)> {
    elf_debuglink_raw(bytes).map(|d| (String::from_utf8_lossy(&d.name_bytes).into_owned(), d.crc))
}

/// A debuglink filename is usable for discovery only as a single
/// plain path component. Checks run on the raw section bytes
/// before decoding: empty, overlong, separators, NUL/control
/// bytes, `.`/`..`, and non-UTF-8 names are all rejected — kawim
/// never reads a path chosen by the binary under inspection.
fn sanitize_debuglink_name(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 255 {
        return None;
    }
    if raw
        .iter()
        .any(|&b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let name = std::str::from_utf8(raw).ok()?;
    if name == "." || name == ".." {
        return None;
    }
    Some(name.to_string())
}

/// Whether a sanitised debuglink name may be echoed into a warning
/// that is stored in the contract and JSON verbatim.
fn echoable_debuglink_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// CRC-32 (IEEE, as used by .gnu_debuglink).
fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut crc = i as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[i] = crc;
            i += 1;
        }
        table
    };
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc = TABLE[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Identity verdict for external debug info, shared by the
/// explicit `--debug-info` path (rejection is a hard error) and
/// discovery (rejection skips the candidate).
enum IdentityVerdict {
    Verified,
    Unverifiable,
    Rejected(String),
}

/// Verify external debug info belongs to this binary, mirroring
/// the PDB GUID+age strictness: identity mismatch (build-id,
/// Mach-O UUID, debuglink CRC, architecture) is a hard error
/// naming both identities; no identity evidence at all is an
/// explicit warning, never silent.
fn verify_debug_identity(
    binary_bytes: &[u8],
    format: &str,
    debug_slices: &[SliceSource],
    debug_files: &[ExternalFile],
) -> Result<Vec<String>> {
    match identity_verdict(binary_bytes, format, debug_slices, debug_files)? {
        IdentityVerdict::Verified => Ok(Vec::new()),
        IdentityVerdict::Unverifiable => Ok(vec![
            "debug info identity could not be verified (no matching build-id, UUID, or .gnu_debuglink CRC); signatures may belong to a different build"
                .to_string(),
        ]),
        IdentityVerdict::Rejected(reason) => Err(anyhow!(reason)),
    }
}

fn identity_verdict(
    binary_bytes: &[u8],
    format: &str,
    debug_slices: &[SliceSource],
    debug_files: &[ExternalFile],
) -> Result<IdentityVerdict> {
    let binary_slices = embedded_slices(binary_bytes, format)?;
    let binary_archs: Vec<&str> = binary_slices
        .iter()
        .filter_map(|s| s.arch.as_deref())
        .collect();
    let debug_archs: Vec<&str> = debug_slices
        .iter()
        .filter(|s| s.has_debug_info())
        .filter_map(|s| s.arch.as_deref())
        .collect();
    if !binary_archs.is_empty()
        && !debug_archs.is_empty()
        && !debug_archs.iter().any(|a| binary_archs.contains(a))
    {
        return Ok(IdentityVerdict::Rejected(format!(
            "debug info architecture mismatch: binary is {} but debug info is {}",
            binary_archs.join(", "),
            debug_archs.join(", ")
        )));
    }
    let mut verified = false;
    let mut unverified = false;
    for debug in debug_slices.iter().filter(|s| s.has_debug_info()) {
        let Some(binary) = binary_slices.iter().find(|b| match (&b.arch, &debug.arch) {
            (Some(a), Some(d)) => a == d,
            _ => true,
        }) else {
            continue;
        };
        match (&binary.identity, &debug.identity) {
            (Some((kind, expected)), Some((debug_kind, actual))) if kind == debug_kind => {
                if expected != actual {
                    return Ok(IdentityVerdict::Rejected(format!(
                        "debug info identity mismatch: binary {kind} {expected} does not match debug info {kind} {actual}; refusing to attach signatures from a different build"
                    )));
                }
                verified = true;
            }
            // Identity kinds are never compared across kinds (a
            // build-id hex string is not a Mach-O UUID).
            _ => unverified = true,
        }
    }
    if format == "ELF" {
        if let Some((name, expected_crc)) = elf_debuglink(binary_bytes) {
            if debug_files.iter().any(|(_, crc)| *crc == expected_crc) {
                verified = true;
                unverified = false;
            } else {
                let actual: Vec<String> = debug_files
                    .iter()
                    .map(|(file, crc)| format!("{file} CRC {crc:08x}"))
                    .collect();
                return Ok(IdentityVerdict::Rejected(format!(
                    "debug info identity mismatch: .gnu_debuglink expects '{name}' with CRC {expected_crc:08x} but supplied debug file is {}; refusing to attach signatures from a different build",
                    actual.join(", ")
                )));
            }
        }
    }
    if verified && !unverified {
        Ok(IdentityVerdict::Verified)
    } else {
        Ok(IdentityVerdict::Unverifiable)
    }
}

// ---------------------------------------------------------------------------
// Separate debug file discovery (.gnu_debuglink / build-id)
// ---------------------------------------------------------------------------

/// One candidate location for a separate debug file.
struct Candidate {
    path: PathBuf,
    /// Origin label recorded when this candidate is accepted:
    /// "build-id" for the `.build-id` layout, "debuglink" else.
    origin: &'static str,
    /// Location shape for rejection notes; never an absolute path.
    shape: &'static str,
}

/// Mirrored debug path: `root` + the binary's canonical directory
/// components + debuglink name. Built component by component after
/// stripping root/prefix — `root.join(dc)` would discard the root
/// when `dc` is absolute, and Windows canonical paths carry a
/// verbatim prefix that must not leak into the result.
fn mirrored_path(root: &Path, canonical_dir: &Path, name: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for component in canonical_dir.components() {
        if let std::path::Component::Normal(part) = component {
            path.push(part);
        }
    }
    path.push(name);
    path
}

/// Candidate locations in gdb's order for a single global debug
/// directory, extended with user roots ahead of the system root:
/// `.build-id` layout (user roots, then system), beside the binary,
/// `.debug` subdirectory, mirrored layout (user roots, then
/// system). Deduplicated by path, first verified match wins.
fn candidate_paths(
    binary_path: &Path,
    debuglink_name: Option<&str>,
    build_id: Option<&str>,
    roots: &[PathBuf],
    system_root: Option<&Path>,
) -> Vec<Candidate> {
    let dir = binary_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let canonical_dir = std::fs::canonicalize(binary_path)
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| {
            if dir.is_absolute() || dir.has_root() {
                dir.clone()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(&dir))
                    .unwrap_or_else(|_| dir.clone())
            }
        });
    let build_id_parts = build_id
        .filter(|id| id.len() >= 4)
        .map(|id| (&id[..2], &id[2..]));
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut push = |path: PathBuf, origin: &'static str, shape: &'static str| {
        if !candidates.iter().any(|c| c.path == path) {
            candidates.push(Candidate {
                path,
                origin,
                shape,
            });
        }
    };
    if let Some((xx, rest)) = build_id_parts {
        for root in roots {
            push(
                root.join(".build-id")
                    .join(xx)
                    .join(format!("{rest}.debug")),
                "build-id",
                "in --debug-dir .build-id layout",
            );
        }
        if let Some(root) = system_root {
            push(
                root.join(".build-id")
                    .join(xx)
                    .join(format!("{rest}.debug")),
                "build-id",
                "in system .build-id layout",
            );
        }
    }
    if let Some(name) = debuglink_name {
        push(dir.join(name), "debuglink", "beside the binary");
        push(
            dir.join(".debug").join(name),
            "debuglink",
            "in .debug subdirectory beside the binary",
        );
        push(canonical_dir.join(name), "debuglink", "beside the binary");
        push(
            canonical_dir.join(".debug").join(name),
            "debuglink",
            "in .debug subdirectory beside the binary",
        );
        for root in roots {
            push(
                mirrored_path(root, &canonical_dir, name),
                "debuglink",
                "in --debug-dir mirrored layout",
            );
        }
        if let Some(root) = system_root {
            push(
                mirrored_path(root, &canonical_dir, name),
                "debuglink",
                "in system mirrored layout",
            );
        }
    }
    candidates
}

/// Acceptance rules for a discovered candidate, stricter than the
/// explicit path: ELF class and endianness equal, architecture
/// known on both sides and equal, identity kinds matching, at
/// least one identity check (build-id, debuglink CRC) passing and
/// no performed check failing. Identity proves consistency, not
/// authenticity.
fn discovered_identity_ok(
    binary: &SliceSource,
    candidate: &SliceSource,
    candidate_crc: u32,
    debuglink_crc: Option<u32>,
) -> Result<(), String> {
    if binary.is_64 != candidate.is_64 {
        return Err("ELF class mismatch".to_string());
    }
    if binary.little_endian != candidate.little_endian {
        return Err("endianness mismatch".to_string());
    }
    match (&binary.arch, &candidate.arch) {
        (Some(a), Some(b)) if a == b => {}
        (Some(a), Some(b)) => {
            return Err(format!(
                "architecture mismatch: binary is {a}, debug file is {b}"
            ));
        }
        _ => return Err("architecture could not be verified".to_string()),
    }
    let mut passed = false;
    if let (Some((kind, expected)), Some((candidate_kind, actual))) =
        (&binary.identity, &candidate.identity)
    {
        if kind != candidate_kind {
            return Err("identity kind mismatch".to_string());
        }
        if expected != actual {
            return Err(format!("{kind} mismatch"));
        }
        passed = true;
    }
    if let Some(expected_crc) = debuglink_crc {
        if candidate_crc != expected_crc {
            return Err("CRC mismatch".to_string());
        }
        passed = true;
    }
    if !passed {
        return Err("identity could not be verified".to_string());
    }
    Ok(())
}

fn none_outcome(warnings: Vec<String>, transient_notes: Vec<String>) -> DwarfOutcome {
    DwarfOutcome {
        signatures: BTreeMap::new(),
        aggregates: Vec::new(),
        kind: "none".to_string(),
        origin: "none".to_string(),
        warnings,
        transient_notes,
    }
}

/// Search standard locations for the binary's separate debug file.
/// Returns `None` when there is nothing to search for (no debuglink
/// and no build-id), letting the caller fall through. Every
/// candidate failure skips and continues; discovery never
/// hard-errors on a candidate.
#[allow(clippy::too_many_arguments)]
fn discover_debug_file(
    binary_bytes: &[u8],
    embedded: &[SliceSource],
    embedded_warnings: &[String],
    exports: &[ExportRef],
    binary_path: Option<&Path>,
    forced_types: &[String],
    discovery: &DiscoveryOptions<'_>,
) -> Option<DwarfOutcome> {
    let debuglink = elf_debuglink_raw(binary_bytes);
    let binary_slice = embedded.first()?;
    let build_id = match &binary_slice.identity {
        Some((kind, id)) if *kind == "build-id" => Some(id.clone()),
        _ => None,
    };
    if debuglink.is_none() && build_id.is_none() {
        return None;
    }
    let other_warnings: Vec<String> = embedded_warnings
        .iter()
        .filter(|w| *w != DEBUGLINK_MARKER)
        .cloned()
        .collect();
    let declared = debuglink.is_some();
    if !discovery.enabled {
        if !declared {
            return None;
        }
        let mut warnings = other_warnings;
        warnings.push(
            ".gnu_debuglink present but the separate debug file was not followed because debug discovery is disabled (--no-debug-discovery); pass it explicitly with --debug-info"
                .to_string(),
        );
        return Some(none_outcome(warnings, Vec::new()));
    }
    let Some(binary_path) = binary_path else {
        // Path-less extraction performs no discovery.
        if !declared {
            return None;
        }
        let mut warnings = other_warnings;
        warnings.push(
            ".gnu_debuglink present but the separate debug file was not followed (no binary path for discovery); pass it explicitly with --debug-info"
                .to_string(),
        );
        return Some(none_outcome(warnings, Vec::new()));
    };
    let name = debuglink
        .as_ref()
        .and_then(|d| sanitize_debuglink_name(&d.name_bytes));
    #[cfg(unix)]
    let system_root = Some(Path::new("/usr/lib/debug"));
    #[cfg(not(unix))]
    let system_root: Option<&Path> = None;
    let candidates = candidate_paths(
        binary_path,
        name.as_deref(),
        build_id.as_deref(),
        discovery.debug_dirs,
        system_root,
    );
    let mut rejections: Vec<String> = Vec::new();
    let mut seen_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut budget = MAX_DEBUG_BYTES;
    for candidate in candidates {
        let basename = candidate
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let reject = |rejections: &mut Vec<String>, reason: &str| {
            rejections.push(format!(
                "rejected '{basename}' {}: {reason}",
                candidate.shape
            ));
        };
        let metadata = match std::fs::metadata(&candidate.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                reject(&mut rejections, "unreadable");
                continue;
            }
        };
        if let Ok(canonical) = std::fs::canonicalize(&candidate.path) {
            if !seen_files.insert(canonical) {
                continue;
            }
        }
        if !metadata.is_file() {
            reject(&mut rejections, "not a regular file");
            continue;
        }
        if basename.ends_with(".dwo") || basename.ends_with(".dwp") {
            reject(&mut rejections, "split DWARF is not supported");
            continue;
        }
        if metadata.len() > budget {
            reject(&mut rejections, "too large");
            continue;
        }
        let bytes = match read_file_capped(&candidate.path, budget, "debug info") {
            Ok(bytes) => bytes,
            Err(_) => {
                reject(&mut rejections, "unreadable");
                continue;
            }
        };
        budget = budget.saturating_sub(bytes.len() as u64);
        // The candidate must be ELF; a Mach-O file with DWARF and a
        // matching CRC is never attached to an ELF binary.
        let is_elf = matches!(goblin::Object::parse(&bytes), Ok(goblin::Object::Elf(_)));
        if !is_elf {
            reject(&mut rejections, "not an ELF debug file");
            continue;
        }
        let slice = match elf_slice(&bytes) {
            Ok(slice) => slice,
            Err(_) => {
                reject(&mut rejections, "malformed ELF");
                continue;
            }
        };
        if !slice.has_debug_info() {
            reject(&mut rejections, "no DWARF debug info (.debug_info)");
            continue;
        }
        if let Err(reason) = discovered_identity_ok(
            binary_slice,
            &slice,
            crc32(&bytes),
            debuglink.as_ref().map(|d| d.crc),
        ) {
            reject(&mut rejections, &reason);
            continue;
        }
        match parse_slices(vec![slice], exports, candidate.origin, forced_types) {
            Ok(mut outcome) => {
                // The declared surface was read after all: embedded
                // unresolved warnings are dropped. Rejections are
                // transient only, never recorded.
                outcome.transient_notes = rejections;
                return Some(outcome);
            }
            Err(_) => {
                reject(&mut rejections, "DWARF could not be parsed");
                continue;
            }
        }
    }
    if !declared {
        // Build-id alone declares nothing: absence is silent.
        // Rejections, if any, are transient diagnosis only.
        if other_warnings.is_empty() && rejections.is_empty() {
            return None;
        }
        return Some(none_outcome(other_warnings, rejections));
    }
    let mut warning = match (&debuglink, &name) {
        (Some(_), Some(name)) if echoable_debuglink_name(name) => format!(
            ".gnu_debuglink present but the separate debug file '{name}' was not found in standard debug locations; install the debug symbols package (dbgsym/debuginfo) or pass --debug-info/--debug-dir"
        ),
        (Some(_), Some(_)) => ".gnu_debuglink present but the separate debug file was not found in standard debug locations; install the debug symbols package (dbgsym/debuginfo) or pass --debug-info/--debug-dir".to_string(),
        _ => ".gnu_debuglink present but its filename is not a plain file name, so the separate debug file was not followed; pass it explicitly with --debug-info".to_string(),
    };
    if !rejections.is_empty() {
        let shown = rejections.len().min(3);
        warning.push_str(&format!(
            "; rejected candidates: {}",
            rejections[..shown].join("; ")
        ));
        if rejections.len() > shown {
            warning.push_str(&format!(", and {} more", rejections.len() - shown));
        }
    }
    let mut warnings = other_warnings;
    warnings.push(warning);
    Some(none_outcome(warnings, Vec::new()))
}

/// Decompress an ELF compressed debug section (zlib). Handles both
/// the modern `SHF_COMPRESSED` header and legacy `.zdebug_*`.
fn decompress_section(
    name: &str,
    raw: &[u8],
    is_64: bool,
    little_endian: bool,
    budget: u64,
) -> Result<Vec<u8>> {
    let (expected, payload): (u64, &[u8]) = if let Some(rest) = raw.strip_prefix(b"ZLIB") {
        // Legacy GNU: "ZLIB" + 8-byte big-endian uncompressed size.
        if rest.len() < 8 {
            return Err(anyhow!("malformed compressed section '{name}'"));
        }
        let size = u64::from_be_bytes(rest[..8].try_into().unwrap());
        (size, &rest[8..])
    } else {
        // Elf32_Chdr: type u32, size u32, align u32.
        // Elf64_Chdr: type u32, reserved u32, size u64, align u64.
        let read_u32 = |b: &[u8]| -> u32 {
            let arr: [u8; 4] = b.try_into().unwrap_or([0; 4]);
            if little_endian {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }
        };
        let read_u64 = |b: &[u8]| -> u64 {
            let arr: [u8; 8] = b.try_into().unwrap_or([0; 8]);
            if little_endian {
                u64::from_le_bytes(arr)
            } else {
                u64::from_be_bytes(arr)
            }
        };
        if is_64 {
            if raw.len() < 24 {
                return Err(anyhow!("malformed compressed section '{name}'"));
            }
            let ch_type = read_u32(&raw[0..4]);
            if ch_type != 1 {
                return Err(anyhow!(
                    "unsupported ELF compression type {ch_type} in section '{name}' (only zlib is supported)"
                ));
            }
            (read_u64(&raw[8..16]), &raw[24..])
        } else {
            if raw.len() < 12 {
                return Err(anyhow!("malformed compressed section '{name}'"));
            }
            let ch_type = read_u32(&raw[0..4]);
            if ch_type != 1 {
                return Err(anyhow!(
                    "unsupported ELF compression type {ch_type} in section '{name}' (only zlib is supported)"
                ));
            }
            (read_u32(&raw[4..8]) as u64, &raw[12..])
        }
    };
    if expected > budget {
        return Err(anyhow!(
            "compressed section '{name}' claims {expected} decompressed bytes, exceeding the remaining debug-info budget of {budget} bytes"
        ));
    }
    let mut decoder = flate2::read::ZlibDecoder::new(payload);
    // Never pre-allocate the claimed size: a hostile header must
    // not force a multi-gigabyte allocation for a tiny payload.
    // The bounded take below caps actual output at expected + 1.
    let mut out = Vec::new();
    decoder
        .by_ref()
        .take(expected.saturating_add(1))
        .read_to_end(&mut out)
        .with_context(|| format!("cannot decompress DWARF section '{name}'"))?;
    if out.len() as u64 != expected {
        return Err(anyhow!(
            "compressed section '{name}' decompressed to {} bytes, expected {expected}",
            out.len()
        ));
    }
    Ok(out)
}

fn mach_arch_name(cputype: u32) -> Option<String> {
    match cputype {
        0x0100_000c => Some("arm64".to_string()),
        0x0200_000c => Some("arm64_32".to_string()),
        0x0100_0007 => Some("x86_64".to_string()),
        7 => Some("i386".to_string()),
        12 => Some("arm".to_string()),
        18 => Some("ppc".to_string()),
        0x0100_0012 => Some("ppc64".to_string()),
        _ => None,
    }
}

fn mach_slices(bytes: &[u8]) -> Result<Vec<SliceSource>> {
    let object =
        goblin::Object::parse(bytes).map_err(|e| anyhow!("cannot parse Mach-O debug info: {e}"))?;
    let goblin::Object::Mach(mach) = object else {
        return Err(anyhow!("expected a Mach-O binary"));
    };
    fn one(macho: &goblin::mach::MachO<'_>) -> Result<SliceSource> {
        let mut sections = Vec::new();
        let mut total: u64 = 0;
        for segment in &macho.segments {
            let segname = segment.name().unwrap_or("");
            if segname != "__DWARF" {
                continue;
            }
            let secs = segment
                .sections()
                .map_err(|e| anyhow!("cannot read Mach-O __DWARF sections: {e}"))?;
            for (section, data) in secs {
                let sectname = section.name().unwrap_or("");
                // __debug_info -> .debug_info, etc.
                let Some(rest) = sectname.strip_prefix("__debug_") else {
                    continue;
                };
                if data.is_empty() {
                    continue;
                }
                total = total.saturating_add(data.len() as u64);
                if total > MAX_DEBUG_BYTES {
                    return Err(anyhow!("DWARF debug sections are implausibly large"));
                }
                sections.push((format!(".debug_{rest}"), data.to_vec()));
            }
        }
        let identity = macho.load_commands.iter().find_map(|lc| {
            if let goblin::mach::load_command::CommandVariant::Uuid(uuid) = &lc.command {
                Some(("UUID", hex(&uuid.uuid)))
            } else {
                None
            }
        });
        Ok(SliceSource {
            sections,
            little_endian: macho.little_endian,
            is_64: None,
            arch: mach_arch_name(macho.header.cputype),
            identity,
            warnings: Vec::new(),
        })
    }
    match mach {
        goblin::mach::Mach::Binary(macho) => Ok(vec![one(&macho)?]),
        goblin::mach::Mach::Fat(fat) => {
            let mut out = Vec::new();
            for i in 0..fat.narches {
                let slice = fat
                    .get(i)
                    .map_err(|e| anyhow!("cannot read fat Mach-O slice: {e}"))?;
                if let goblin::mach::SingleArch::MachO(macho) = slice {
                    out.push(one(&macho)?);
                }
            }
            Ok(out)
        }
    }
}

// ---------------------------------------------------------------------------
// DWARF parsing and matching
// ---------------------------------------------------------------------------

struct RawSig {
    name: String,
    linkage: Option<String>,
    class: Option<String>,
    language_is_c: bool,
    low_pcs: Vec<u64>,
    declaration: bool,
    /// False for assembly subprograms (unspecified return, no params).
    usable: bool,
    signature: Signature,
    /// Aggregates reachable from this signature: (canonical name,
    /// DIE, by_value usage).
    aggregates: Vec<AggregateRef>,
}

struct Ctx<'a> {
    dwarf: Dwarf<R<'a>>,
    units: Vec<Unit<R<'a>>>,
    /// CU language per unit: Some(true)=C, Some(false)=C++, None=other.
    unit_language_is_c: Vec<Option<bool>>,
    /// Parent DIE of each DIE, for reconstructing ancestors of
    /// specification/abstract_origin targets (class determination).
    parents: HashMap<(usize, UnitOffset), (usize, UnitOffset)>,
    /// Aggregate reachability collector, drained per signature /
    /// per layout extraction. Interior mutability because type
    /// rendering is otherwise read-only.
    collect: RefCell<Vec<AggregateRef>>,
    /// Suppress recording anonymous aggregates (anonymous-member
    /// flattening normalization, spike amendment).
    suppress_anon: Cell<bool>,
    /// Default member access for the aggregate being extracted
    /// ("public" struct/union, "private" class) when DWARF omits
    /// DW_AT_accessibility for the default.
    default_access: RefCell<Option<String>>,
    little_endian: bool,
    /// All aggregate DIEs by canonical name: definition and
    /// declaration DIEs split members/methods between them
    /// (vtable slots live on the declaration), so layout
    /// extraction merges same-name DIEs.
    aggregate_dies: HashMap<String, Vec<(usize, UnitOffset)>>,
    /// Extraction warnings, deduplicated.
    warnings: RefCell<BTreeSet<String>>,
    /// Tier of the aggregate whose layout is being extracted;
    /// member/base types inherit it.
    current_tier: Cell<Reachability>,
    /// DIEs visited by walk(), against MAX_TOTAL_DIES.
    die_count: Cell<usize>,
    /// Type renders, against MAX_TYPE_RENDERS.
    render_count: Cell<usize>,
    /// Aggregate names with an exported-data-object signal.
    public_objects: RefCell<BTreeSet<String>>,
    /// Aggregates force-collected via --public-type (reason
    /// recorded separately from exported data objects).
    forced_objects: RefCell<BTreeSet<String>>,
}

fn av<'a>(
    entry: &gimli::DebuggingInformationEntry<R<'a>>,
    name: gimli::DwAt,
) -> Option<AttributeValue<R<'a>>> {
    entry.attr_value(name).ok().flatten()
}

fn flag_value(v: &Option<AttributeValue<R<'_>>>) -> bool {
    matches!(v, Some(AttributeValue::Flag(true)))
}

struct Rendered {
    canonical: TypeExpr,
    declared: TypeExpr,
    resolved: bool,
}

impl Rendered {
    fn unknown(declared: &str) -> Self {
        Rendered {
            canonical: TypeExpr::Named("unknown".to_string()),
            declared: TypeExpr::Named(declared.to_string()),
            resolved: false,
        }
    }
    fn named(canonical: &str, declared: &str) -> Self {
        Rendered {
            canonical: TypeExpr::Named(canonical.to_string()),
            declared: TypeExpr::Named(declared.to_string()),
            resolved: true,
        }
    }
}

impl<'a> Ctx<'a> {
    fn unit_for(&self, off: DebugInfoOffset) -> Option<(usize, UnitOffset)> {
        self.units
            .iter()
            .enumerate()
            .find_map(|(i, u)| off.to_unit_offset(&u.header).map(|uo| (i, uo)))
    }

    fn attr_string(&self, unit_idx: usize, v: &AttributeValue<R<'a>>) -> Option<String> {
        self.dwarf
            .attr_string(&self.units[unit_idx], *v)
            .ok()
            .map(|s| s.to_string_lossy().into_owned())
    }

    fn resolve_ref(
        &self,
        unit_idx: usize,
        v: &AttributeValue<R<'a>>,
    ) -> Option<(usize, UnitOffset)> {
        match v {
            AttributeValue::UnitRef(o) => Some((unit_idx, *o)),
            AttributeValue::DebugInfoRef(o) => self.unit_for(*o),
            _ => None,
        }
    }

    fn warn(&self, message: String) {
        self.warnings.borrow_mut().insert(message);
    }

    /// Children of a DIE, capped. The truncation flag must not be
    /// ignored: callers mark the result unresolved and warn.
    /// (The CU walk does not use this; it is uncapped under a
    /// global DIE budget — the v0.5.0 silent SQLite cutoff was
    /// this cap applied to the CU root.)
    fn children_capped(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        cap: usize,
    ) -> (Vec<(gimli::DwTag, UnitOffset)>, bool) {
        let mut out = Vec::new();
        let mut truncated = false;
        if let Ok(mut tree) = self.units[unit_idx].entries_tree(Some(offset)) {
            if let Ok(root) = tree.root() {
                let mut children = root.children();
                while let Ok(Some(child)) = children.next() {
                    if out.len() >= cap {
                        truncated = true;
                        break;
                    }
                    out.push((child.entry().tag(), child.entry().offset()));
                }
            }
        }
        (out, truncated)
    }

    /// Children for traversal, capped at the remaining global DIE
    /// budget (+1 to detect overflow): collecting an unbounded
    /// child list first would allocate before walk()'s budget
    /// check ever runs. Truncation here means the DIE budget is
    /// exceeded, which walk() turns into a hard error.
    fn children_all(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
    ) -> (Vec<(gimli::DwTag, UnitOffset)>, bool) {
        let cap = MAX_TOTAL_DIES
            .saturating_sub(self.die_count.get())
            .saturating_add(1);
        let mut out = Vec::new();
        let mut truncated = false;
        if let Ok(mut tree) = self.units[unit_idx].entries_tree(Some(offset)) {
            if let Ok(root) = tree.root() {
                let mut children = root.children();
                while let Ok(Some(child)) = children.next() {
                    if out.len() >= cap {
                        truncated = true;
                        break;
                    }
                    out.push((child.entry().tag(), child.entry().offset()));
                }
            }
        }
        (out, truncated)
    }

    fn render_type(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        depth: usize,
        visiting: &mut Vec<(usize, UnitOffset)>,
        tier: Reachability,
    ) -> Rendered {
        if depth > MAX_TYPE_DEPTH || visiting.contains(&(unit_idx, offset)) {
            if visiting.contains(&(unit_idx, offset)) {
                self.warn(
                    "extraction truncated: cyclic DWARF type reference; type marked unresolved"
                        .to_string(),
                );
            } else {
                self.warn(format!(
                    "extraction truncated: DWARF type nesting deeper than {MAX_TYPE_DEPTH}; type marked unresolved"
                ));
            }
            return Rendered::unknown("unknown");
        }
        let renders = self.render_count.get() + 1;
        self.render_count.set(renders);
        if renders > MAX_TYPE_RENDERS {
            self.warn(format!(
                "extraction truncated: more than {MAX_TYPE_RENDERS} DWARF type renders; remaining types marked unresolved"
            ));
            return Rendered::unknown("unknown");
        }
        visiting.push((unit_idx, offset));
        let result = self.render_type_inner(unit_idx, offset, depth, visiting, tier);
        visiting.pop();
        result
    }

    fn render_ref(
        &self,
        unit_idx: usize,
        v: &Option<AttributeValue<R<'a>>>,
        depth: usize,
        visiting: &mut Vec<(usize, UnitOffset)>,
        tier: Reachability,
    ) -> Option<Rendered> {
        let v = v.as_ref()?;
        let (ui, uo) = self.resolve_ref(unit_idx, v)?;
        Some(self.render_type(ui, uo, depth, visiting, tier))
    }

    fn render_type_inner(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        depth: usize,
        visiting: &mut Vec<(usize, UnitOffset)>,
        tier: Reachability,
    ) -> Rendered {
        let (tag, name_v, type_v, byte_size_v, containing_v, import_v) = {
            let Ok(entry) = self.units[unit_idx].entry(offset) else {
                return Rendered::unknown("unknown");
            };
            (
                entry.tag(),
                av(&entry, gimli::DW_AT_name),
                av(&entry, gimli::DW_AT_type),
                av(&entry, gimli::DW_AT_byte_size),
                av(&entry, gimli::DW_AT_containing_type),
                av(&entry, gimli::DW_AT_import),
            )
        };
        let name = name_v.and_then(|v| self.attr_string(unit_idx, &v));
        let inner = |ctx: &Self, visiting: &mut Vec<(usize, UnitOffset)>| {
            ctx.render_ref(unit_idx, &type_v, depth + 1, visiting, tier)
        };

        match tag {
            gimli::DW_TAG_base_type => {
                let raw = name.unwrap_or_else(|| "unknown".to_string());
                let normalized = normalize_base_type(&raw);
                // Declared spelling is synonym-normalized too: `long
                // int` vs `long` is compiler spelling, not a
                // declaration difference.
                Rendered::named(&normalized, &normalized)
            }
            gimli::DW_TAG_typedef => {
                let declared = name
                    .map(|n| collapse_whitespace(&n))
                    .unwrap_or_else(|| "unknown".to_string());
                match inner(self, visiting) {
                    Some(r) => Rendered {
                        canonical: r.canonical,
                        declared: TypeExpr::Named(declared),
                        resolved: r.resolved,
                    },
                    // Opaque typedef with no underlying type (real:
                    // CRYPTO_RWLOCK in OpenSSL). Declared name only,
                    // explicitly unresolved.
                    None => Rendered {
                        canonical: TypeExpr::Named(declared.clone()),
                        declared: TypeExpr::Named(declared),
                        resolved: false,
                    },
                }
            }
            gimli::DW_TAG_pointer_type => {
                match self.render_ref(unit_idx, &type_v, depth + 1, visiting, tier.demote()) {
                    Some(r) => Rendered {
                        canonical: TypeExpr::Pointer(Box::new(r.canonical), Quals::default()),
                        declared: TypeExpr::Pointer(Box::new(r.declared), Quals::default()),
                        resolved: r.resolved,
                    },
                    None => Rendered::named("void*", "void*"),
                }
            }
            gimli::DW_TAG_reference_type => {
                match self.render_ref(unit_idx, &type_v, depth + 1, visiting, tier) {
                    Some(r) => Rendered {
                        canonical: TypeExpr::Reference(Box::new(r.canonical)),
                        declared: TypeExpr::Reference(Box::new(r.declared)),
                        resolved: r.resolved,
                    },
                    None => Rendered::unknown("unknown"),
                }
            }
            gimli::DW_TAG_rvalue_reference_type => {
                match self.render_ref(unit_idx, &type_v, depth + 1, visiting, tier) {
                    Some(r) => Rendered {
                        canonical: TypeExpr::RValueReference(Box::new(r.canonical)),
                        declared: TypeExpr::RValueReference(Box::new(r.declared)),
                        resolved: r.resolved,
                    },
                    None => Rendered::unknown("unknown"),
                }
            }
            gimli::DW_TAG_const_type
            | gimli::DW_TAG_volatile_type
            | gimli::DW_TAG_restrict_type => {
                let qual = match tag {
                    gimli::DW_TAG_const_type => Quals {
                        is_const: true,
                        ..Default::default()
                    },
                    gimli::DW_TAG_volatile_type => Quals {
                        is_volatile: true,
                        ..Default::default()
                    },
                    _ => Quals {
                        is_restrict: true,
                        ..Default::default()
                    },
                };
                match inner(self, visiting) {
                    Some(r) => apply_qualifier(r, qual),
                    None => {
                        // e.g. `const void`
                        let base = Rendered::named("void", "void");
                        apply_qualifier(base, qual)
                    }
                }
            }
            gimli::DW_TAG_atomic_type => match inner(self, visiting) {
                Some(r) => Rendered {
                    canonical: TypeExpr::Atomic(Box::new(r.canonical)),
                    declared: TypeExpr::Atomic(Box::new(r.declared)),
                    resolved: r.resolved,
                },
                None => Rendered::unknown("unknown"),
            },
            gimli::DW_TAG_structure_type
            | gimli::DW_TAG_class_type
            | gimli::DW_TAG_union_type
            | gimli::DW_TAG_enumeration_type
            | gimli::DW_TAG_interface_type => {
                let kw = match tag {
                    gimli::DW_TAG_structure_type => "struct",
                    gimli::DW_TAG_class_type => "class",
                    gimli::DW_TAG_union_type => "union",
                    gimli::DW_TAG_enumeration_type => "enum",
                    _ => "interface",
                };
                if tag != gimli::DW_TAG_enumeration_type && tag != gimli::DW_TAG_interface_type {
                    let canonical = match &name {
                        Some(n) => format!("{kw} {}", self.qualified_name(unit_idx, offset, n)),
                        None => match byte_size_v.and_then(|v| v.udata_value()) {
                            Some(size) => format!("{kw} <anonymous, {size} bytes>"),
                            None => format!("{kw} <anonymous>"),
                        },
                    };
                    if name.is_some() || !self.suppress_anon.get() {
                        self.collect
                            .borrow_mut()
                            .push((canonical, (unit_idx, offset), tier));
                    }
                }
                match name {
                    Some(n) => {
                        let mut text =
                            format!("{kw} {}", self.qualified_name(unit_idx, offset, &n));
                        let mut resolved = true;
                        if tag == gimli::DW_TAG_enumeration_type {
                            // The underlying type is part of the ABI:
                            // record it in both canonical and declared
                            // forms so changing it is breaking, not
                            // hidden behind the enum name.
                            if let Some(underlying) = inner(self, visiting) {
                                text = format!("{text} : {}", underlying.canonical.render());
                                resolved = underlying.resolved;
                            }
                        }
                        Rendered {
                            canonical: TypeExpr::Named(text.clone()),
                            declared: TypeExpr::Named(text),
                            resolved,
                        }
                    }
                    None => match byte_size_v.and_then(|v| v.udata_value()) {
                        Some(size) => {
                            let text = format!("{kw} <anonymous, {size} bytes>");
                            Rendered::named(&text, &text)
                        }
                        None => Rendered {
                            canonical: TypeExpr::Named(format!("{kw} <anonymous>")),
                            declared: TypeExpr::Named(format!("{kw} <anonymous>")),
                            resolved: false,
                        },
                    },
                }
            }
            gimli::DW_TAG_array_type => {
                let mut dims: Vec<Option<u64>> = Vec::new();
                let (children, truncated) =
                    self.children_capped(unit_idx, offset, MAX_PARAMETERS * 4);
                if truncated {
                    self.warn(
                        "extraction truncated: array dimension list exceeded cap; type marked unresolved"
                            .to_string(),
                    );
                }
                for (ctag, coff) in children {
                    if ctag == gimli::DW_TAG_subrange_type {
                        let count = self.units[unit_idx].entry(coff).ok().and_then(|ce| {
                            av(&ce, gimli::DW_AT_count)
                                .and_then(|v| v.udata_value())
                                .or_else(|| {
                                    av(&ce, gimli::DW_AT_upper_bound)
                                        .and_then(|v| v.udata_value())
                                        .map(|u| u.saturating_add(1))
                                })
                        });
                        dims.push(count);
                    }
                }
                if dims.is_empty() {
                    dims.push(None);
                }
                match inner(self, visiting) {
                    Some(r) => {
                        let mut canonical = r.canonical;
                        let mut declared = r.declared;
                        for dim in dims.iter().rev() {
                            canonical = TypeExpr::Array(Box::new(canonical), *dim);
                            declared = TypeExpr::Array(Box::new(declared), *dim);
                        }
                        Rendered {
                            canonical,
                            declared,
                            resolved: r.resolved && !truncated,
                        }
                    }
                    None => Rendered::unknown("unknown"),
                }
            }
            gimli::DW_TAG_subroutine_type => {
                // Function-pointer parameters propagate like
                // signature parameters: reset to by_value tier.
                let (ret_c, ret_d, mut resolved) = match self.render_ref(
                    unit_idx,
                    &type_v,
                    depth + 1,
                    visiting,
                    Reachability::ByValue,
                ) {
                    Some(r) => (r.canonical, r.declared, r.resolved),
                    None => (
                        TypeExpr::Named("void".to_string()),
                        TypeExpr::Named("void".to_string()),
                        true,
                    ),
                };
                let mut params_c = Vec::new();
                let mut params_d = Vec::new();
                let mut variadic = false;
                let (children, truncated) =
                    self.children_capped(unit_idx, offset, MAX_PARAMETERS * 4);
                if truncated {
                    resolved = false;
                    self.warn(
                        "extraction truncated: function type parameter list exceeded cap; type marked unresolved"
                            .to_string(),
                    );
                }
                for (ctag, coff) in children {
                    match ctag {
                        gimli::DW_TAG_formal_parameter => {
                            let (artificial, ptype_v) = self.units[unit_idx]
                                .entry(coff)
                                .map(|ce| {
                                    (
                                        flag_value(&av(&ce, gimli::DW_AT_artificial)),
                                        av(&ce, gimli::DW_AT_type),
                                    )
                                })
                                .unwrap_or((false, None));
                            if artificial {
                                continue;
                            }
                            match self.render_ref(
                                unit_idx,
                                &ptype_v,
                                depth + 1,
                                visiting,
                                Reachability::ByValue,
                            ) {
                                Some(r) => {
                                    resolved &= r.resolved;
                                    params_c.push(r.canonical);
                                    params_d.push(r.declared);
                                }
                                None => {
                                    resolved = false;
                                    params_c.push(TypeExpr::Named("unknown".to_string()));
                                    params_d.push(TypeExpr::Named("unknown".to_string()));
                                }
                            }
                        }
                        gimli::DW_TAG_unspecified_parameters => variadic = true,
                        _ => {}
                    }
                }
                Rendered {
                    canonical: TypeExpr::Function {
                        ret: Box::new(ret_c),
                        params: params_c,
                        variadic,
                    },
                    declared: TypeExpr::Function {
                        ret: Box::new(ret_d),
                        params: params_d,
                        variadic,
                    },
                    resolved,
                }
            }
            gimli::DW_TAG_ptr_to_member_type => {
                let member = inner(self, visiting);
                let class =
                    self.render_ref(unit_idx, &containing_v, depth + 1, visiting, tier.demote());
                match (member, class) {
                    (Some(m), Some(c)) => Rendered {
                        canonical: TypeExpr::Named(format!(
                            "{} {}::*",
                            m.canonical.render(),
                            c.canonical.render()
                        )),
                        declared: TypeExpr::Named(format!(
                            "{} {}::*",
                            m.declared.render(),
                            c.declared.render()
                        )),
                        resolved: m.resolved && c.resolved,
                    },
                    _ => Rendered::unknown("unknown"),
                }
            }
            gimli::DW_TAG_imported_declaration => {
                match self.render_ref(unit_idx, &import_v, depth + 1, visiting, tier) {
                    Some(r) => r,
                    None => Rendered::unknown(name.as_deref().unwrap_or("unknown")),
                }
            }
            gimli::DW_TAG_packed_type | gimli::DW_TAG_shared_type => match inner(self, visiting) {
                Some(r) => r,
                None => Rendered::unknown(name.as_deref().unwrap_or("unknown")),
            },
            gimli::DW_TAG_unspecified_type => {
                let raw = name.unwrap_or_else(|| "unknown".to_string());
                if raw == "decltype(nullptr)" || raw == "std::nullptr_t" {
                    Rendered::named("std::nullptr_t", &collapse_whitespace(&raw))
                } else {
                    Rendered::unknown(&collapse_whitespace(&raw))
                }
            }
            _ => Rendered::unknown(
                name.map(|n| collapse_whitespace(&n))
                    .as_deref()
                    .unwrap_or("unknown"),
            ),
        }
    }

    /// Name/type/artificial of a formal parameter, following
    /// DW_AT_abstract_origin / DW_AT_specification on the parameter
    /// DIE itself (optimized code puts locations on the concrete
    /// parameter and name/type on the abstract one).
    fn param_attrs(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        depth: usize,
    ) -> (
        bool,
        Option<AttributeValue<R<'a>>>,
        Option<AttributeValue<R<'a>>>,
    ) {
        let (artificial, name_v, type_v, ref_v) = self.units[unit_idx]
            .entry(offset)
            .map(|ce| {
                (
                    flag_value(&av(&ce, gimli::DW_AT_artificial)),
                    av(&ce, gimli::DW_AT_name),
                    av(&ce, gimli::DW_AT_type),
                    av(&ce, gimli::DW_AT_abstract_origin)
                        .or_else(|| av(&ce, gimli::DW_AT_specification)),
                )
            })
            .unwrap_or((false, None, None, None));
        if depth < 4 && (name_v.is_none() || type_v.is_none()) {
            if let Some(v) = ref_v {
                if let Some((ui, uo)) = self.resolve_ref(unit_idx, &v) {
                    let (base_artificial, base_name, base_type) =
                        self.param_attrs(ui, uo, depth + 1);
                    return (
                        artificial || base_artificial,
                        name_v.or(base_name),
                        type_v.or(base_type),
                    );
                }
            }
        }
        (artificial, name_v, type_v)
    }

    /// Ancestors (tag, name) of a DIE, root first, via the parent map.
    fn ancestors_of(&self, unit_idx: usize, offset: UnitOffset) -> Ancestors {
        let mut chain = Vec::new();
        let mut current = (unit_idx, offset);
        let mut guard = 0;
        while let Some(parent) = self.parents.get(&current) {
            guard += 1;
            if guard > MAX_DIE_DEPTH {
                break;
            }
            let (tag, name) = self.units[parent.0]
                .entry(parent.1)
                .map(|e| {
                    (
                        e.tag(),
                        av(&e, gimli::DW_AT_name).and_then(|v| self.attr_string(parent.0, &v)),
                    )
                })
                .unwrap_or((gimli::DW_TAG_null, None));
            chain.push((tag, name));
            current = *parent;
        }
        chain.reverse();
        chain
    }

    /// Namespace/class-qualified name for a named type DIE, e.g.
    /// `alpha::Item` (audit item 12: unqualified names collide
    /// across namespaces and disagree with PDB spelling).
    fn qualified_name(&self, unit_idx: usize, offset: UnitOffset, name: &str) -> String {
        let mut parts: Vec<String> = self
            .ancestors_of(unit_idx, offset)
            .into_iter()
            .filter(|(tag, _)| {
                matches!(
                    *tag,
                    gimli::DW_TAG_namespace
                        | gimli::DW_TAG_class_type
                        | gimli::DW_TAG_structure_type
                        | gimli::DW_TAG_union_type
                )
            })
            .filter_map(|(_, n)| n)
            .map(|n| collapse_whitespace(&n))
            .filter(|n| !n.is_empty() && !n.contains("<anonymous"))
            .collect();
        parts.push(collapse_whitespace(name));
        parts.join("::")
    }

    /// Extract a raw signature from a subprogram DIE, merging
    /// specification/abstract_origin pieces. `ancestors` carries
    /// (tag, name) from the CU root for class determination.
    fn extract_sig(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        ancestors: &Ancestors,
        depth: usize,
    ) -> RawSig {
        if depth == 0 {
            self.collect.borrow_mut().clear();
        }
        let (
            name_v,
            linkage_v,
            declaration_v,
            low_pc_v,
            entry_pc_v,
            ranges_v,
            type_v,
            spec_v,
            abstract_v,
            calling_convention_v,
        ) = match self.units[unit_idx].entry(offset) {
            Ok(entry) => (
                av(&entry, gimli::DW_AT_name),
                av(&entry, gimli::DW_AT_linkage_name)
                    .or_else(|| av(&entry, gimli::DW_AT_MIPS_linkage_name)),
                av(&entry, gimli::DW_AT_declaration),
                av(&entry, gimli::DW_AT_low_pc),
                av(&entry, gimli::DW_AT_entry_pc),
                av(&entry, gimli::DW_AT_ranges),
                av(&entry, gimli::DW_AT_type),
                av(&entry, gimli::DW_AT_specification),
                av(&entry, gimli::DW_AT_abstract_origin),
                av(&entry, gimli::DW_AT_calling_convention),
            ),
            Err(_) => (None, None, None, None, None, None, None, None, None, None),
        };
        let name = name_v
            .and_then(|v| self.attr_string(unit_idx, &v))
            .unwrap_or_default();
        let linkage = linkage_v.and_then(|v| self.attr_string(unit_idx, &v));
        let declaration = flag_value(&declaration_v);
        let resolve_addr = |v: AttributeValue<R<'a>>| match v {
            AttributeValue::Addr(a) => Some(a),
            AttributeValue::DebugAddrIndex(idx) => {
                self.dwarf.address(&self.units[unit_idx], idx).ok()
            }
            _ => None,
        };
        let mut low_pcs: Vec<u64> = Vec::new();
        if let Some(pc) = low_pc_v.and_then(resolve_addr) {
            low_pcs.push(pc);
        }
        if let Some(pc) = entry_pc_v.and_then(resolve_addr) {
            if !low_pcs.contains(&pc) {
                low_pcs.push(pc);
            }
        }
        // Split/hot-cold functions carry DW_AT_ranges instead of a
        // single low_pc; every range begin is a match candidate.
        if let Some(AttributeValue::RangeListsRef(raw_offset)) = ranges_v {
            let offset = self
                .dwarf
                .ranges_offset_from_raw(&self.units[unit_idx], raw_offset);
            if let Ok(mut ranges) = self.dwarf.ranges(&self.units[unit_idx], offset) {
                while let Ok(Some(range)) = ranges.next() {
                    if range.begin != 0 && !low_pcs.contains(&range.begin) {
                        low_pcs.push(range.begin);
                    }
                    if low_pcs.len() > 64 {
                        self.warn(
                            "extraction truncated: subprogram range list exceeded 64 entries"
                                .to_string(),
                        );
                        break;
                    }
                }
            }
        }

        // Class: nearest class/struct ancestor, qualified by any
        // namespace ancestors above it.
        let mut class = None;
        for (i, (tag, aname)) in ancestors.iter().enumerate().rev() {
            if matches!(
                *tag,
                gimli::DW_TAG_class_type | gimli::DW_TAG_structure_type
            ) {
                if let Some(cname) = aname {
                    let mut parts: Vec<String> = ancestors[..i]
                        .iter()
                        .filter(|(t, _)| {
                            matches!(
                                *t,
                                gimli::DW_TAG_namespace
                                    | gimli::DW_TAG_class_type
                                    | gimli::DW_TAG_structure_type
                                    | gimli::DW_TAG_union_type
                            )
                        })
                        .filter_map(|(_, n)| n.clone())
                        .collect();
                    parts.push(collapse_whitespace(cname));
                    class = Some(parts.join("::"));
                }
                break;
            }
        }

        let mut visiting = Vec::new();
        let (return_type, return_declared_type, return_type_resolved, have_ret) =
            match self.render_ref(unit_idx, &type_v, 0, &mut visiting, Reachability::ByValue) {
                Some(r) => (r.canonical.render(), r.declared.render(), r.resolved, true),
                None => ("void".to_string(), "void".to_string(), true, false),
            };

        let mut parameters: Vec<Parameter> = Vec::new();
        let mut variadic = false;
        let mut params_truncated = false;
        let (children, truncated) = self.children_capped(unit_idx, offset, MAX_PARAMETERS * 4);
        if truncated {
            self.warn(format!(
                "extraction truncated: subprogram '{}' child list exceeded cap; signature may be incomplete",
                name
            ));
        }
        for &(ctag, coff) in &children {
            match ctag {
                gimli::DW_TAG_formal_parameter => {
                    if parameters.len() >= MAX_PARAMETERS {
                        self.warn(format!(
                            "extraction truncated: subprogram '{}' has more than {MAX_PARAMETERS} parameters; signature not recorded",
                            name
                        ));
                        params_truncated = true;
                        break;
                    }
                    let (artificial, pname_v, ptype_v) = self.param_attrs(unit_idx, coff, 0);
                    if artificial {
                        continue; // C++ `this`
                    }
                    let pname = pname_v
                        .and_then(|v| self.attr_string(unit_idx, &v))
                        .unwrap_or_default();
                    let mut visiting = Vec::new();
                    let rendered = self
                        .render_ref(unit_idx, &ptype_v, 0, &mut visiting, Reachability::ByValue)
                        .unwrap_or_else(|| Rendered::unknown("unknown"));
                    parameters.push(Parameter {
                        name: pname,
                        ty: rendered.canonical.render(),
                        declared_type: rendered.declared.render(),
                        resolved: rendered.resolved,
                    });
                }
                gimli::DW_TAG_unspecified_parameters => variadic = true,
                _ => {}
            }
        }

        // noexcept: DW_TAG_thrown_type children state the function
        // may throw the listed types (false). There is no standard
        // DW_AT_thrown_types attribute and no empty-spec encoding,
        // so absence is null, never guessed true (design amendment).
        let noexcept = if children
            .iter()
            .any(|(tag, _)| *tag == gimli::DW_TAG_thrown_type)
        {
            Some(false)
        } else {
            None
        };
        let mut raw = RawSig {
            name,
            linkage,
            class,
            language_is_c: self.unit_language_is_c[unit_idx].unwrap_or(false),
            low_pcs,
            declaration,
            usable: !params_truncated,
            signature: Signature {
                source: "dwarf".to_string(),
                matched_by: String::new(),
                class: None,
                return_type,
                return_declared_type,
                return_type_resolved,
                parameters,
                variadic,
                calling_convention: calling_convention_name(attr_u64(&calling_convention_v)),
                noexcept,
            },
            aggregates: Vec::new(),
        };
        raw.signature.class = raw.class.clone();

        // Merge specification / abstract_origin for missing pieces.
        if depth < 4 {
            for ref_v in [spec_v, abstract_v] {
                let Some(v) = ref_v else { continue };
                let Some((ui, uo)) = self.resolve_ref(unit_idx, &v) else {
                    continue;
                };
                let base_ancestors = self.ancestors_of(ui, uo);
                let base = self.extract_sig(ui, uo, &base_ancestors, depth + 1);
                if raw.name.is_empty() {
                    raw.name = base.name;
                }
                if raw.linkage.is_none() {
                    raw.linkage = base.linkage;
                }
                if raw.class.is_none() {
                    raw.class = base.class;
                    raw.signature.class = raw.class.clone();
                }
                if (!have_ret || raw.signature.return_type == "unknown")
                    && base.signature.return_type != "void"
                {
                    raw.signature.return_type = base.signature.return_type;
                    raw.signature.return_declared_type = base.signature.return_declared_type;
                    raw.signature.return_type_resolved = base.signature.return_type_resolved;
                }
                if raw.signature.parameters.is_empty() {
                    if !base.signature.parameters.is_empty() {
                        raw.signature.parameters = base.signature.parameters;
                        raw.signature.variadic = base.signature.variadic;
                    }
                } else if raw.signature.parameters.len() == base.signature.parameters.len() {
                    // Per-parameter merge: concrete parameters may
                    // carry only locations (unknown type, no name)
                    // while the abstract/specification DIE has the
                    // real types.
                    for (param, base_param) in raw
                        .signature
                        .parameters
                        .iter_mut()
                        .zip(base.signature.parameters.iter())
                    {
                        if param.name.is_empty() {
                            param.name = base_param.name.clone();
                        }
                        if (!param.resolved || param.ty == "unknown") && base_param.resolved {
                            param.ty = base_param.ty.clone();
                            param.declared_type = base_param.declared_type.clone();
                            param.resolved = true;
                        }
                    }
                    raw.signature.variadic |= base.signature.variadic;
                }
                if raw.low_pcs.is_empty() {
                    raw.low_pcs = base.low_pcs;
                }
                if raw.signature.noexcept.is_none() {
                    raw.signature.noexcept = base.signature.noexcept;
                }
                if raw.signature.calling_convention.is_none() {
                    raw.signature.calling_convention = base.signature.calling_convention;
                }
                raw.aggregates.extend(base.aggregates);
            }
        }

        if depth == 0 {
            raw.aggregates.extend(self.collect.borrow_mut().drain(..));
        }
        // Assembly subprograms: unspecified return type, no
        // parameters. Not a signature.
        if raw.signature.return_type == "unknown"
            && !raw.signature.return_type_resolved
            && raw.signature.parameters.is_empty()
            && !raw.signature.variadic
        {
            raw.usable = false;
        }
        raw
    }

    #[allow(clippy::too_many_arguments)] // traversal accumulators
    fn walk(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        ancestors: &mut Ancestors,
        subprograms: &mut Vec<(usize, UnitOffset, Ancestors)>,
        parents: &mut HashMap<(usize, UnitOffset), (usize, UnitOffset)>,
        aggregate_dies: &mut HashMap<String, Vec<(usize, UnitOffset)>>,
        variables: &mut Vec<(String, Option<String>, usize, UnitOffset)>,
    ) -> Result<()> {
        let count = self.die_count.get() + 1;
        self.die_count.set(count);
        if count > MAX_TOTAL_DIES {
            return Err(anyhow!(
                "DWARF too large: more than {MAX_TOTAL_DIES} DIEs, refusing partial extraction"
            ));
        }
        if ancestors.len() > MAX_DIE_DEPTH {
            self.warn(format!(
                "extraction truncated: DWARF nesting deeper than {MAX_DIE_DEPTH} DIEs not traversed"
            ));
            return Ok(());
        }
        let (tag, name_v) = match self.units[unit_idx].entry(offset) {
            Ok(entry) => (entry.tag(), av(&entry, gimli::DW_AT_name)),
            Err(_) => return Ok(()),
        };
        if tag == gimli::DW_TAG_subprogram {
            if subprograms.len() >= MAX_SUBPROGRAMS {
                return Err(anyhow!("implausibly many DWARF subprograms"));
            }
            subprograms.push((unit_idx, offset, ancestors.clone()));
        }
        let name = name_v.and_then(|v| self.attr_string(unit_idx, &v));
        if tag == gimli::DW_TAG_variable {
            if let Ok(entry) = self.units[unit_idx].entry(offset) {
                let declaration = flag_value(&av(&entry, gimli::DW_AT_declaration));
                // Only external (or linkage-named, non-local)
                // variables can be the exported object; a local
                // variable with the same name must not shadow or
                // block it (audit item 13).
                let external = flag_value(&av(&entry, gimli::DW_AT_external));
                let has_linkage = av(&entry, gimli::DW_AT_linkage_name).is_some()
                    || av(&entry, gimli::DW_AT_MIPS_linkage_name).is_some();
                let inside_subprogram = ancestors
                    .iter()
                    .any(|(t, _)| *t == gimli::DW_TAG_subprogram);
                if !declaration && (external || (has_linkage && !inside_subprogram)) {
                    if let (Some(n), Some(type_v)) = (&name, av(&entry, gimli::DW_AT_type)) {
                        if let Some((tui, tuo)) = self.resolve_ref(unit_idx, &type_v) {
                            let linkage = av(&entry, gimli::DW_AT_linkage_name)
                                .and_then(|v| self.attr_string(unit_idx, &v));
                            variables.push((n.clone(), linkage, tui, tuo));
                        }
                    }
                }
            }
        }
        if matches!(
            tag,
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type
        ) {
            if let Some(n) = &name {
                let kw = match tag {
                    gimli::DW_TAG_structure_type => "struct",
                    gimli::DW_TAG_class_type => "class",
                    _ => "union",
                };
                let mut parts: Vec<String> = ancestors
                    .iter()
                    .filter(|(t, _)| {
                        matches!(
                            *t,
                            gimli::DW_TAG_namespace
                                | gimli::DW_TAG_class_type
                                | gimli::DW_TAG_structure_type
                                | gimli::DW_TAG_union_type
                        )
                    })
                    .filter_map(|(_, an)| an.clone())
                    .map(|an| collapse_whitespace(&an))
                    .filter(|an| !an.is_empty() && !an.contains("<anonymous"))
                    .collect();
                parts.push(collapse_whitespace(n));
                aggregate_dies
                    .entry(format!("{kw} {}", parts.join("::")))
                    .or_default()
                    .push((unit_idx, offset));
            }
        }
        ancestors.push((tag, name));
        let (children, truncated) = self.children_all(unit_idx, offset);
        if truncated {
            return Err(anyhow!(
                "DWARF too large: more than {MAX_TOTAL_DIES} DIEs, refusing partial extraction"
            ));
        }
        for (_, coff) in children {
            parents.insert((unit_idx, coff), (unit_idx, offset));
            self.walk(
                unit_idx,
                coff,
                ancestors,
                subprograms,
                parents,
                aggregate_dies,
                variables,
            )?;
        }
        ancestors.pop();
        Ok(())
    }
}

/// Apply a qualifier to a rendered type. `restrict` goes into the
/// declared type only; const/volatile go into both.
fn apply_qualifier(r: Rendered, qual: Quals) -> Rendered {
    fn apply(expr: TypeExpr, qual: Quals) -> TypeExpr {
        match expr {
            TypeExpr::Pointer(inner, mut quals) => {
                quals.is_const |= qual.is_const;
                quals.is_volatile |= qual.is_volatile;
                quals.is_restrict |= qual.is_restrict;
                TypeExpr::Pointer(inner, quals)
            }
            TypeExpr::Array(inner, count) => TypeExpr::Array(Box::new(apply(*inner, qual)), count),
            TypeExpr::Qualified(mut existing, inner) => {
                existing.is_const |= qual.is_const;
                existing.is_volatile |= qual.is_volatile;
                existing.is_restrict |= qual.is_restrict;
                TypeExpr::Qualified(existing, inner)
            }
            other => TypeExpr::Qualified(qual, Box::new(other)),
        }
    }
    if qual.is_restrict && !qual.is_const && !qual.is_volatile {
        Rendered {
            canonical: r.canonical,
            declared: apply(r.declared, qual),
            resolved: r.resolved,
        }
    } else {
        Rendered {
            canonical: apply(r.canonical, qual),
            declared: apply(r.declared, qual),
            resolved: r.resolved,
        }
    }
}

fn parse_slice(
    slice: &SliceSource,
    exports: &[&ExportRef],
    forced_types: &[String],
) -> Result<(SignatureMap, Vec<Aggregate>, Vec<String>)> {
    let endian = if slice.little_endian {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let sections: HashMap<&str, &[u8]> = slice
        .sections
        .iter()
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .collect();
    let load = |id: SectionId| -> std::result::Result<R<'_>, gimli::Error> {
        let data = sections.get(id.name()).copied().unwrap_or(&[]);
        Ok(EndianSlice::new(data, endian))
    };
    let dwarf = Dwarf::load(load).map_err(|e| anyhow!("malformed DWARF: {e}"))?;

    let mut units = Vec::new();
    let mut headers = dwarf.units();
    loop {
        match headers.next() {
            Ok(Some(header)) => {
                if units.len() >= MAX_UNITS {
                    return Err(anyhow!("implausibly many DWARF compilation units"));
                }
                let unit = dwarf
                    .unit(header)
                    .map_err(|e| anyhow!("malformed DWARF compilation unit: {e}"))?;
                units.push(unit);
            }
            Ok(None) => break,
            Err(e) => return Err(anyhow!("malformed DWARF: {e}")),
        }
    }
    if units.is_empty() {
        return Err(anyhow!(
            ".debug_info is present but contains no compilation units"
        ));
    }
    let mut slice_warnings: Vec<String> = Vec::new();
    for unit in &units {
        if let Ok(mut tree) = unit.entries_tree(None) {
            if let Ok(root) = tree.root() {
                let entry = root.entry();
                if entry.tag() == gimli::DW_TAG_skeleton_unit
                    || av(entry, gimli::DW_AT_dwo_name).is_some()
                    || av(entry, gimli::DW_AT_GNU_dwo_name).is_some()
                {
                    slice_warnings.push(
                        "split DWARF skeleton unit present; split DWARF (.dwo/.dwp) is not supported yet, signatures from the split unit are unavailable"
                            .to_string(),
                    );
                    break;
                }
            }
        }
    }

    // CU languages for the name-fallback rule.
    let mut unit_language_is_c = Vec::with_capacity(units.len());
    for unit in &units {
        let mut is_c = None;
        if let Ok(mut tree) = unit.entries_tree(None) {
            if let Ok(root) = tree.root() {
                if let Some(AttributeValue::Language(lang)) =
                    av(root.entry(), gimli::DW_AT_language)
                {
                    is_c = if matches!(
                        lang,
                        gimli::DW_LANG_C
                            | gimli::DW_LANG_C89
                            | gimli::DW_LANG_C99
                            | gimli::DW_LANG_C11
                    ) {
                        Some(true)
                    } else if matches!(
                        lang,
                        gimli::DW_LANG_C_plus_plus
                            | gimli::DW_LANG_C_plus_plus_03
                            | gimli::DW_LANG_C_plus_plus_11
                    ) {
                        Some(false)
                    } else {
                        None
                    };
                }
            }
        }
        unit_language_is_c.push(is_c);
    }

    let mut ctx = Ctx {
        dwarf,
        units,
        unit_language_is_c,
        parents: HashMap::new(),
        collect: RefCell::new(Vec::new()),
        suppress_anon: Cell::new(false),
        default_access: RefCell::new(None),
        little_endian: slice.little_endian,
        aggregate_dies: HashMap::new(),
        warnings: RefCell::new(BTreeSet::new()),
        current_tier: Cell::new(Reachability::ByValue),
        die_count: Cell::new(0),
        render_count: Cell::new(0),
        public_objects: RefCell::new(BTreeSet::new()),
        forced_objects: RefCell::new(BTreeSet::new()),
    };
    let mut subprograms = Vec::new();
    let mut parents = HashMap::new();
    let mut aggregate_dies = HashMap::new();
    let mut variables = Vec::new();
    for ui in 0..ctx.units.len() {
        let root_offset = {
            let mut off = None;
            if let Ok(mut tree) = ctx.units[ui].entries_tree(None) {
                if let Ok(root) = tree.root() {
                    off = Some(root.entry().offset());
                }
            }
            off
        };
        if let Some(off) = root_offset {
            let mut ancestors = Vec::new();
            ctx.walk(
                ui,
                off,
                &mut ancestors,
                &mut subprograms,
                &mut parents,
                &mut aggregate_dies,
                &mut variables,
            )?;
        }
    }
    ctx.parents = parents;
    ctx.aggregate_dies = aggregate_dies;
    let raw_sigs: Vec<RawSig> = subprograms
        .iter()
        .map(|(ui, off, ancestors)| ctx.extract_sig(*ui, *off, ancestors, 0))
        .collect();

    // Definitions only, usable only, deduplicated by identity so
    // repeated DIEs for one function do not trigger the ICF guard.
    let mut definitions: Vec<RawSig> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for raw in raw_sigs {
        if raw.declaration || !raw.usable {
            continue;
        }
        let key = format!(
            "{}\u{1}{:?}\u{1}{:?}\u{1}{}\u{1}{:?}\u{1}{}",
            raw.name,
            raw.linkage,
            raw.low_pcs,
            raw.signature.return_type,
            raw.signature.parameters,
            raw.signature.variadic
        );
        if seen.insert(key) {
            definitions.push(raw);
        }
    }

    let mut by_linkage: HashMap<&str, Vec<&RawSig>> = HashMap::new();
    let mut by_name: HashMap<&str, Vec<&RawSig>> = HashMap::new();
    let mut by_addr: HashMap<u64, Vec<&RawSig>> = HashMap::new();
    for raw in &definitions {
        if let Some(linkage) = &raw.linkage {
            by_linkage.entry(linkage.as_str()).or_default().push(raw);
        }
        if !raw.name.is_empty() {
            by_name.entry(raw.name.as_str()).or_default().push(raw);
        }
        for pc in &raw.low_pcs {
            if *pc != 0 {
                by_addr.entry(*pc).or_default().push(raw);
            }
        }
    }

    let mut out: SignatureMap = BTreeMap::new();
    let mut reachable: Vec<AggregateRef> = Vec::new();
    for export in exports {
        if !export.is_function_like() {
            continue;
        }
        let key = (export.name.clone(), export.arch.clone());
        if out.contains_key(&key) {
            continue;
        }
        let bare = export.name.strip_prefix('_').unwrap_or(&export.name);
        let mut matched: Option<(&RawSig, &'static str)> = None;

        // 1. Linkage name (C++ path), unique only.
        for candidate in [export.name.as_str(), bare] {
            if let Some(v) = by_linkage.get(candidate) {
                if v.len() == 1 {
                    matched = Some((v[0], "linkage_name"));
                    break;
                }
            }
        }
        // 2. Address (primary C path), ICF guard: an address shared
        // by distinct subprograms is never matched.
        if matched.is_none() {
            for addr in &export.addresses {
                if let Some(v) = by_addr.get(addr) {
                    if v.len() == 1 {
                        matched = Some((v[0], "address"));
                        break;
                    }
                }
            }
        }
        // 3. Unique bare name, C units only.
        if matched.is_none() {
            if let Some(v) = by_name.get(bare) {
                if v.len() == 1 && v[0].language_is_c {
                    matched = Some((v[0], "name"));
                }
            }
        }

        if let Some((raw, how)) = matched {
            let mut sig = raw.signature.clone();
            sig.matched_by = how.to_string();
            reachable.extend(raw.aggregates.iter().cloned());
            out.insert(key, sig);
        }
    }
    // Exported data objects: consumers link against the object's
    // size/layout directly, so its aggregate type is by_value
    // reachable with a public-visibility signal.
    for export in exports {
        if export.is_function_like() {
            continue;
        }
        let bare = export.name.strip_prefix('_').unwrap_or(&export.name);
        let matches: Vec<_> = variables
            .iter()
            .filter(|(name, linkage, _, _)| {
                name == bare
                    || linkage.as_deref() == Some(export.name.as_str())
                    || linkage.as_deref() == Some(bare)
            })
            .collect();
        if matches.len() == 1 {
            let (_, _, tui, tuo) = matches[0];
            ctx.collect.borrow_mut().clear();
            let mut visiting = Vec::new();
            let _ = ctx.render_type(*tui, *tuo, 0, &mut visiting, Reachability::ByValue);
            for (name, die, tier) in ctx.collect.borrow_mut().drain(..) {
                ctx.public_objects.borrow_mut().insert(name.clone());
                reachable.push((name, die, tier));
            }
        }
    }
    // Containing class of matched member functions is reachable
    // by value: vtable and `this` layout are observable to
    // derived classes and callers (design-validation-fixes 1.3).
    for (ui, off, _ancestors) in &subprograms {
        let mut current = (*ui, *off);
        let mut guard = 0;
        while let Some(parent) = ctx.parents.get(&current) {
            guard += 1;
            if guard > MAX_DIE_DEPTH {
                break;
            }
            let (tag, name) = ctx.units[parent.0]
                .entry(parent.1)
                .map(|e| {
                    (
                        e.tag(),
                        av(&e, gimli::DW_AT_name).and_then(|v| ctx.attr_string(parent.0, &v)),
                    )
                })
                .unwrap_or((gimli::DW_TAG_null, None));
            if matches!(tag, gimli::DW_TAG_class_type | gimli::DW_TAG_structure_type) {
                if let Some(name) = name {
                    let kw = if tag == gimli::DW_TAG_class_type {
                        "class"
                    } else {
                        "struct"
                    };
                    // Only when some matched signature names this
                    // class (avoid collecting every class in the CU).
                    let qualified = out.values().any(|sig| {
                        sig.class
                            .as_deref()
                            .map(|c| c == name || c.ends_with(&format!("::{name}")))
                            .unwrap_or(false)
                    });
                    if qualified {
                        reachable.push((
                            format!("{kw} {}", ctx.qualified_name(parent.0, parent.1, &name)),
                            *parent,
                            Reachability::ByValue,
                        ));
                    }
                }
                break;
            }
            current = *parent;
        }
    }
    // Force-collect maintainer-declared public types even when
    // no exported signature names them (the void*/varargs ABI
    // surface, e.g. sqlite3_api_routines): search every
    // aggregate DIE by name. Unmatched entries are warned by
    // the caller, never silent.
    for entry in forced_types {
        for (name, dies) in &ctx.aggregate_dies {
            if crate::contract::type_name_matches(entry, name) {
                ctx.forced_objects.borrow_mut().insert(name.clone());
                for die in dies {
                    reachable.push((name.clone(), *die, Reachability::ByValue));
                }
            }
        }
    }
    let aggregates = ctx.extract_aggregates(reachable);
    let mut warnings: Vec<String> = ctx.warnings.borrow().iter().cloned().collect();
    warnings.extend(slice_warnings);
    warnings.sort();
    warnings.dedup();
    Ok((out, aggregates, warnings))
}

// ---------------------------------------------------------------------------
// Aggregate layout extraction (v0.5, schema v3)
// ---------------------------------------------------------------------------

/// Merge one aggregate into a name-keyed map: identical layouts
/// merge, conflicting resolved layouts mark the aggregate
/// unresolved (picking one would be guessing), tier is maxed.
pub(crate) fn merge_aggregate(map: &mut BTreeMap<String, Aggregate>, aggregate: Aggregate) {
    match map.get_mut(&aggregate.name) {
        None => {
            map.insert(aggregate.name.clone(), aggregate);
        }
        Some(existing) => {
            let tier = existing.tier().max(aggregate.tier());
            existing.set_tier(tier);
            existing.public_signal |= aggregate.public_signal;
            if existing.public_signal_reason.is_none() {
                existing.public_signal_reason = aggregate.public_signal_reason.clone();
            }
            if existing.decl_file.is_none() {
                existing.decl_file = aggregate.decl_file.clone();
            }
            if existing.resolved && aggregate.resolved {
                let same = existing.kind == aggregate.kind
                    && existing.size == aggregate.size
                    && existing.bases == aggregate.bases
                    && existing.members == aggregate.members
                    && existing.virtual_functions == aggregate.virtual_functions;
                if !same {
                    existing.resolved = false;
                    existing.size = None;
                    existing.alignment = None;
                    existing.bases.clear();
                    existing.members.clear();
                    existing.virtual_functions = None;
                } else if existing.alignment.is_none() {
                    existing.alignment = aggregate.alignment;
                }
            } else if aggregate.resolved && !existing.resolved {
                let tier = existing.tier();
                let public_signal = existing.public_signal;
                let public_signal_reason = existing.public_signal_reason.clone();
                let decl_file = existing.decl_file.clone();
                *existing = aggregate;
                existing.set_tier(tier);
                existing.public_signal |= public_signal;
                if existing.public_signal_reason.is_none() {
                    existing.public_signal_reason = public_signal_reason;
                }
                if existing.decl_file.is_none() {
                    existing.decl_file = decl_file;
                }
            }
        }
    }
}

/// Integer attribute across DW_FORM_data1/2/4/8/udata/sdata:
/// gimli's udata_value() only covers DW_FORM_udata, but
/// virtuality/accessibility are typically data1.
fn attr_u64(v: &Option<gimli::AttributeValue<R>>) -> Option<u64> {
    match v {
        Some(gimli::AttributeValue::Udata(x)) => Some(*x),
        Some(gimli::AttributeValue::Data1(x)) => Some(*x as u64),
        Some(gimli::AttributeValue::Data2(x)) => Some(*x as u64),
        Some(gimli::AttributeValue::Data4(x)) => Some(*x as u64),
        Some(gimli::AttributeValue::Data8(x)) => Some(*x),
        Some(gimli::AttributeValue::Sdata(x)) => u64::try_from(*x).ok(),
        Some(gimli::AttributeValue::Virtuality(x)) => Some(x.0 as u64),
        Some(gimli::AttributeValue::Accessibility(x)) => Some(x.0 as u64),
        Some(gimli::AttributeValue::CallingConvention(x)) => Some(x.0 as u64),
        _ => None,
    }
}

fn access_name(value: Option<u64>) -> Option<String> {
    match value {
        Some(1) => Some("public".to_string()),
        Some(2) => Some("protected".to_string()),
        Some(3) => Some("private".to_string()),
        _ => None,
    }
}

/// Constant from a DWARF location attribute: plain constant, or an
/// expression of the forms compilers emit for member offsets
/// (`DW_OP_plus_uconst n`, `DW_OP_lit<n>`, `DW_OP_constu n`).
/// Anything else (deref chains etc.) is not a constant offset.
fn location_constant(v: &Option<AttributeValue<R<'_>>>) -> Option<u64> {
    match v {
        Some(AttributeValue::Udata(n)) => Some(*n),
        Some(AttributeValue::Sdata(n)) => u64::try_from(*n).ok(),
        Some(AttributeValue::Exprloc(expr)) => expr_constant(&expr.0),
        _ => None,
    }
}

fn expr_constant(bytes: &[u8]) -> Option<u64> {
    match bytes.first()? {
        // DW_OP_plus_uconst
        0x23 => read_uleb(&bytes[1..]),
        // DW_OP_lit0..lit31
        op @ 0x30..=0x4f => Some(u64::from(op - 0x30)),
        // DW_OP_constu
        0x10 => read_uleb(&bytes[1..]),
        // DW_OP_const1u / const2u / const4u / const8u
        0x08 => bytes.get(1).map(|b| u64::from(*b)),
        _ => None,
    }
}

fn read_uleb(bytes: &[u8]) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0;
    for &byte in bytes.iter().take(10) {
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

/// Vtable-offset constant inside a virtual-base location expression
/// (spike: gcc `DW_OP_lit24` vs clang `DW_OP_constu: 24` inside a
/// deref chain). Records the constant, never the raw expression.
fn expr_vbase_offset(bytes: &[u8]) -> Option<u64> {
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0x23 | 0x10 => {
                // plus_uconst / constu: first such constant wins.
                if let Some(n) = read_uleb(&bytes[i + 1..]) {
                    return Some(n);
                }
                i += 1;
            }
            op @ 0x30..=0x4f => return Some(u64::from(op - 0x30)),
            _ => i += 1,
        }
    }
    None
}

impl<'a> Ctx<'a> {
    /// Extract layouts for reachable aggregates, transitively
    /// following member/base types. Bounded by MAX_AGGREGATES;
    /// hitting the cap marks remaining aggregates unresolved and
    /// warns, never silently truncates. When an aggregate is
    /// reached again at a stronger tier, its layout is
    /// re-extracted so nested types inherit the stronger tier
    /// (at most two upgrades per name, tiers are three).
    fn extract_aggregates(&self, reachable: Vec<AggregateRef>) -> Vec<Aggregate> {
        let mut by_name: BTreeMap<String, Aggregate> = BTreeMap::new();
        let mut queue: Vec<AggregateRef> = reachable;
        // Best tier at which each DIE was extracted.
        let mut seen_dies: HashMap<(usize, UnitOffset), Reachability> = HashMap::new();
        // The same aggregate is defined in many CUs; extracting
        // every copy is quadratic on real libraries. Extract at
        // most a few copies per name (enough to detect conflicting
        // definitions), then only merge tiers. Tier upgrades
        // bypass the cap so nested propagation stays correct.
        let mut extracted_per_name: HashMap<String, usize> = HashMap::new();
        while let Some((name, die, tier)) = queue.pop() {
            if by_name.len() >= MAX_AGGREGATES && !by_name.contains_key(&name) {
                self.warn(format!(
                    "extraction truncated: more than {MAX_AGGREGATES} reachable aggregates; remainder marked unresolved"
                ));
                let mut aggregate = Aggregate {
                    name: name.clone(),
                    kind: name.split(' ').next().unwrap_or("struct").to_string(),
                    size: None,
                    alignment: None,
                    by_value: false,
                    reachability: String::new(),
                    public_signal: false,
                    public_signal_reason: None,
                    decl_file: None,
                    resolved: false,
                    bases: Vec::new(),
                    members: Vec::new(),
                    virtual_functions: None,
                };
                aggregate.set_tier(tier);
                merge_aggregate(&mut by_name, aggregate);
                continue;
            }
            let upgrade = match seen_dies.get(&die) {
                Some(&seen_tier) if tier <= seen_tier => {
                    if let Some(existing) = by_name.get_mut(&name) {
                        let merged = existing.tier().max(tier);
                        existing.set_tier(merged);
                    }
                    continue;
                }
                Some(_) => true,
                None => false,
            };
            seen_dies.insert(die, tier);
            let count = extracted_per_name.entry(name.clone()).or_insert(0);
            // Cap only once resolved: declaration-only copies must
            // not block finding the definition in another CU.
            if !upgrade && *count >= 4 && by_name.get(&name).is_some_and(|a| a.resolved) {
                if let Some(existing) = by_name.get_mut(&name) {
                    let merged = existing.tier().max(tier);
                    existing.set_tier(merged);
                }
                continue;
            }
            *count += 1;
            self.collect.borrow_mut().clear();
            self.current_tier.set(tier);
            let mut aggregate = self.extract_layout(&name, die);
            aggregate.set_tier(tier);
            if self.forced_objects.borrow().contains(&name) {
                aggregate.public_signal = true;
                aggregate.public_signal_reason = Some("declared with --public-type".to_string());
            } else if self.public_objects.borrow().contains(&name) {
                aggregate.public_signal = true;
                if aggregate.public_signal_reason.is_none() {
                    aggregate.public_signal_reason =
                        Some("type of an exported data object".to_string());
                }
            }
            merge_aggregate(&mut by_name, aggregate);
            for nested in self.collect.borrow_mut().drain(..) {
                if queue.len() >= MAX_AGGREGATE_QUEUE {
                    self.warn(format!(
                        "extraction truncated: reachable aggregate queue exceeded {MAX_AGGREGATE_QUEUE}; remainder not extracted"
                    ));
                    break;
                }
                queue.push(nested);
            }
        }
        let mut out: Vec<Aggregate> = by_name.into_values().collect();
        out.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
        out
    }

    /// Full declaration path from DW_AT_decl_file via the line
    /// program header (internal only; contract records basename).
    fn decl_path(&self, unit_idx: usize, offset: UnitOffset) -> Option<String> {
        let entry = self.units[unit_idx].entry(offset).ok()?;
        let index = match av(&entry, gimli::DW_AT_decl_file)? {
            AttributeValue::FileIndex(i) => i,
            v => v.udata_value()?,
        };
        let header = self.units[unit_idx].line_program.as_ref()?.header();
        let file = header.file(index)?;
        let path = self.attr_string(unit_idx, &file.path_name())?;
        if path.starts_with('/') || path.contains(":/") || path.contains(":\\") {
            return Some(path);
        }
        let dir = file
            .directory(header)
            .and_then(|v| self.attr_string(unit_idx, &v))
            .or_else(|| {
                self.units[unit_idx]
                    .comp_dir
                    .as_ref()
                    .map(|d| d.to_string_lossy().into_owned())
            });
        match dir {
            Some(dir) if !dir.is_empty() => Some(format!("{dir}/{path}")),
            _ => Some(path),
        }
    }

    fn extract_layout(&self, name: &str, die: (usize, UnitOffset)) -> Aggregate {
        let (unit_idx, offset) = die;
        // Follow specification to the definition DIE when present.
        let (unit_idx, offset) = self.follow_specification(unit_idx, offset);
        let decl_path = self.decl_path(unit_idx, offset);
        let decl_file = decl_path
            .as_deref()
            .map(|path| path.rsplit(['/', '\\']).next().unwrap_or(path).to_string());
        let public_signal = decl_path
            .as_deref()
            .map(|path| {
                public_header_signal(
                    path,
                    self.units[unit_idx]
                        .comp_dir
                        .as_ref()
                        .map(|d| d.to_string_lossy().into_owned())
                        .as_deref(),
                )
            })
            .unwrap_or(false);
        let public_signal_reason = if public_signal {
            Some(format!(
                "declared in public header {}",
                decl_file.as_deref().unwrap_or("(unknown file)")
            ))
        } else {
            None
        };
        let unresolved = |kind: &str| Aggregate {
            name: name.to_string(),
            kind: kind.to_string(),
            size: None,
            alignment: None,
            by_value: false,
            reachability: String::new(),
            public_signal,
            public_signal_reason: public_signal_reason.clone(),
            decl_file: decl_file.clone(),
            resolved: false,
            bases: Vec::new(),
            members: Vec::new(),
            virtual_functions: None,
        };
        let Ok(entry) = self.units[unit_idx].entry(offset) else {
            return unresolved("struct");
        };
        let kind = match entry.tag() {
            gimli::DW_TAG_structure_type => "struct",
            gimli::DW_TAG_class_type => "class",
            gimli::DW_TAG_union_type => "union",
            _ => return unresolved("struct"),
        };
        let declaration = flag_value(&av(&entry, gimli::DW_AT_declaration));
        let size = attr_u64(&av(&entry, gimli::DW_AT_byte_size));
        let alignment = attr_u64(&av(&entry, gimli::DW_AT_alignment));
        if declaration || size.is_none() {
            return unresolved(kind);
        }

        *self.default_access.borrow_mut() =
            Some(if kind == "class" { "private" } else { "public" }.to_string());
        let mut bases = Vec::new();
        let mut members = Vec::new();
        let mut vtable_slots: Vec<(u64, String)> = Vec::new();
        let mut vtable_incomplete = false;
        let mut has_virtual = false;
        // Merge children from every same-name DIE (declaration DIEs
        // carry virtual methods/vtable slots; definition DIEs carry
        // members). Dedup below by name+offset.
        let mut candidate_dies: Vec<(usize, UnitOffset)> = vec![(unit_idx, offset)];
        if let Some(dies) = self.aggregate_dies.get(name) {
            // Prefer definition DIEs (with byte size) over
            // declaration-only copies.
            let mut sorted: Vec<(usize, UnitOffset)> = dies.clone();
            sorted.sort_by_key(|(ui, off)| {
                let has_size = self.units[*ui]
                    .entry(*off)
                    .ok()
                    .and_then(|e| attr_u64(&av(&e, gimli::DW_AT_byte_size)))
                    .is_some();
                !has_size
            });
            // Sampling cap: at most 4 same-name DIEs merged. A
            // resolved layout from a definition DIE is complete,
            // but conflicting definitions beyond the sample would
            // be partial data: warn when definition sizes differ.
            {
                let mut sizes = std::collections::BTreeSet::new();
                for (ui, off) in &sorted {
                    if let Ok(e) = self.units[*ui].entry(*off) {
                        if let Some(s) = attr_u64(&av(&e, gimli::DW_AT_byte_size)) {
                            sizes.insert(s);
                        }
                    }
                }
                if sizes.len() > 1 {
                    self.warn(format!(
                        "extraction truncated: aggregate '{name}' has conflicting definition sizes {sizes:?}; sampled layout may be partial"
                    ));
                }
                // Sampling beyond 4 identical definitions is not
                // truncation: the merged layout is complete and
                // conflicting definitions warn above / merge to
                // unresolved. Warning per aggregate would make
                // every real library suspicious (and strict-fail).
            }
            for die in sorted.iter().take(4) {
                if !candidate_dies.contains(die) {
                    candidate_dies.push(*die);
                }
            }
        }
        for (unit_idx, offset) in candidate_dies {
            let (children, truncated) = self.children_capped(unit_idx, offset, MAX_MEMBERS);
            if truncated {
                self.warn(format!(
                    "extraction truncated: aggregate '{name}' member list exceeded {MAX_MEMBERS}; layout marked unresolved"
                ));
                return unresolved(kind);
            }
            for (ctag, coff) in children {
                match ctag {
                    gimli::DW_TAG_member => {
                        self.extract_member(unit_idx, coff, 0, 0, &mut Vec::new(), &mut members);
                    }
                    gimli::DW_TAG_inheritance => {
                        if let Some(base) = self.extract_base(unit_idx, coff) {
                            bases.push(base);
                        }
                    }
                    gimli::DW_TAG_subprogram => {
                        let Ok(centry) = self.units[unit_idx].entry(coff) else {
                            continue;
                        };
                        let virtuality = attr_u64(&av(&centry, gimli::DW_AT_virtuality));
                        if virtuality.unwrap_or(0) != 0 {
                            has_virtual = true;
                            let slot =
                                location_constant(&av(&centry, gimli::DW_AT_vtable_elem_location));
                            let mname = av(&centry, gimli::DW_AT_name)
                                .and_then(|v| self.attr_string(unit_idx, &v))
                                .unwrap_or_default();
                            match slot {
                                Some(slot) => vtable_slots.push((slot, mname)),
                                // gcc omits DW_AT_vtable_elem_location
                                // for virtual destructors (clang records
                                // it); inferred below from known slots.
                                None if mname.starts_with('~') => {
                                    vtable_slots.push((u64::MAX, mname))
                                }
                                None => vtable_incomplete = true,
                            }
                        }
                    }
                    _ => {}
                }
                if members.len() > MAX_MEMBERS {
                    self.warn(format!(
                        "extraction truncated: aggregate '{name}' has more than {MAX_MEMBERS} members; layout marked unresolved"
                    ));
                    return unresolved(kind);
                }
            }
        }
        // The same member arrives once per same-name DIE merged
        // above; descriptions can differ in declared type/access
        // spelling, so dedup is by layout identity (name, offset,
        // bitfield shape, canonical type). Same-name members that
        // differ in type or bitfield shape are union alternatives
        // and are all kept. The sort keys past the identity make
        // the surviving description deterministic.
        members.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then(a.offset.cmp(&b.offset))
                .then(a.bit_offset.cmp(&b.bit_offset))
                .then(a.bit_size.cmp(&b.bit_size))
                .then(a.ty.cmp(&b.ty))
                .then(a.declared_type.cmp(&b.declared_type))
                .then(a.access.cmp(&b.access))
                .then(a.resolved.cmp(&b.resolved))
        });
        members.dedup_by(|a, b| {
            a.name == b.name
                && a.offset == b.offset
                && a.bit_offset == b.bit_offset
                && a.bit_size == b.bit_size
                && a.ty == b.ty
        });
        bases.sort_by(|a, b| a.name.cmp(&b.name).then(a.offset.cmp(&b.offset)));
        bases.dedup();
        if kind == "union" {
            for member in &mut members {
                if member.offset.is_none() {
                    member.offset = Some(0);
                }
            }
        }
        members.sort_by(|a, b| {
            a.offset
                .cmp(&b.offset)
                .then(a.bit_offset.cmp(&b.bit_offset))
                .then(a.name.cmp(&b.name))
        });
        // Infer omitted destructor slot: Itanium destructors take
        // two vtable entries; with known slots starting at >= 2 the
        // destructor occupies the entries before them, with no
        // known slots it is first. Otherwise slots stay unknown.
        if vtable_slots.iter().any(|(s, _)| *s == u64::MAX) {
            let known_min = vtable_slots
                .iter()
                .map(|(s, _)| *s)
                .filter(|s| *s != u64::MAX)
                .min();
            match known_min {
                None => {
                    for slot in &mut vtable_slots {
                        if slot.0 == u64::MAX {
                            slot.0 = 0;
                        }
                    }
                }
                Some(min) if min >= 2 => {
                    for slot in &mut vtable_slots {
                        if slot.0 == u64::MAX {
                            slot.0 = min - 2;
                        }
                    }
                }
                Some(_) => vtable_incomplete = true,
            }
        }
        let virtual_functions = if vtable_incomplete {
            None
        } else if has_virtual {
            vtable_slots.sort();
            vtable_slots.dedup();
            Some(vtable_slots.into_iter().map(|(_, n)| n).collect())
        } else {
            Some(Vec::new())
        };
        Aggregate {
            name: name.to_string(),
            kind: kind.to_string(),
            size,
            alignment,
            by_value: false,
            reachability: String::new(),
            public_signal,
            public_signal_reason,
            decl_file,
            resolved: true,
            bases,
            members,
            virtual_functions,
        }
    }

    fn follow_specification(&self, unit_idx: usize, offset: UnitOffset) -> (usize, UnitOffset) {
        let mut current = (unit_idx, offset);
        for _ in 0..4 {
            let Ok(entry) = self.units[current.0].entry(current.1) else {
                break;
            };
            let spec = av(&entry, gimli::DW_AT_specification)
                .or_else(|| av(&entry, gimli::DW_AT_abstract_origin));
            match spec.and_then(|v| self.resolve_ref(current.0, &v)) {
                Some(next) if next != current => current = next,
                _ => break,
            }
        }
        current
    }

    fn extract_base(&self, unit_idx: usize, offset: UnitOffset) -> Option<AggregateBase> {
        let entry = self.units[unit_idx].entry(offset).ok()?;
        let type_v = av(&entry, gimli::DW_AT_type);
        let mut visiting = Vec::new();
        let rendered =
            self.render_ref(unit_idx, &type_v, 0, &mut visiting, self.current_tier.get())?;
        let virtuality = attr_u64(&av(&entry, gimli::DW_AT_virtuality));
        let location = av(&entry, gimli::DW_AT_data_member_location);
        let constant = location_constant(&location);
        let is_virtual = virtuality.unwrap_or(0) != 0 || constant.is_none();
        let vbase_vtable_offset = if is_virtual {
            match &location {
                Some(AttributeValue::Exprloc(expr)) => expr_vbase_offset(&expr.0),
                _ => None,
            }
        } else {
            None
        };
        Some(AggregateBase {
            name: rendered.canonical.render(),
            offset: if is_virtual { None } else { constant },
            virtual_base: is_virtual,
            vbase_vtable_offset,
            access: access_name(attr_u64(&av(&entry, gimli::DW_AT_accessibility)))
                .or_else(|| self.default_access.borrow().clone()),
        })
    }

    #[allow(clippy::too_many_arguments)] // flattening guards
    fn extract_member(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        base_offset: u64,
        depth: usize,
        visiting: &mut Vec<(usize, UnitOffset)>,
        members: &mut Vec<AggregateMember>,
    ) {
        let Ok(entry) = self.units[unit_idx].entry(offset) else {
            return;
        };
        // Static members are not layout; artificial members
        // (_vptr spellings differ per compiler) excluded by flag.
        if flag_value(&av(&entry, gimli::DW_AT_declaration))
            || flag_value(&av(&entry, gimli::DW_AT_external))
            || flag_value(&av(&entry, gimli::DW_AT_artificial))
        {
            return;
        }
        let name = av(&entry, gimli::DW_AT_name)
            .and_then(|v| self.attr_string(unit_idx, &v))
            .unwrap_or_default();
        let type_v = av(&entry, gimli::DW_AT_type);
        let location = av(&entry, gimli::DW_AT_data_member_location);
        let member_offset = location_constant(&location).map(|n| n.saturating_add(base_offset));
        let bit_size = attr_u64(&av(&entry, gimli::DW_AT_bit_size));
        let data_bit_offset = attr_u64(&av(&entry, gimli::DW_AT_data_bit_offset));
        let legacy_bit_offset = attr_u64(&av(&entry, gimli::DW_AT_bit_offset));

        // Anonymous nested aggregate: flatten members with absolute
        // offsets (PDB normalization, spike amendment), and do not
        // record the anonymous aggregate itself.
        if name.is_empty() {
            if let Some((tui, tuo)) = type_v.as_ref().and_then(|v| self.resolve_ref(unit_idx, v)) {
                let (tui, tuo) = self.follow_specification(tui, tuo);
                if let Ok(tentry) = self.units[tui].entry(tuo) {
                    if matches!(
                        tentry.tag(),
                        gimli::DW_TAG_structure_type
                            | gimli::DW_TAG_class_type
                            | gimli::DW_TAG_union_type
                    ) && av(&tentry, gimli::DW_AT_name).is_none()
                    {
                        let anon_offset = member_offset.unwrap_or(base_offset);
                        // Hostile DWARF can make anonymous aggregates
                        // reference themselves (directly or in a
                        // cycle) or nest without bound: flattening
                        // must terminate with a warning and an
                        // unresolved member, never stack-overflow.
                        if depth > MAX_TYPE_DEPTH || visiting.contains(&(tui, tuo)) {
                            self.warn(
                                "extraction truncated: cyclic or excessively nested anonymous aggregate; member marked unresolved"
                                    .to_string(),
                            );
                            members.push(AggregateMember {
                                name: String::new(),
                                ty: "unknown".to_string(),
                                declared_type: "unknown".to_string(),
                                resolved: false,
                                offset: Some(anon_offset),
                                bit_offset: None,
                                bit_size: None,
                                access: self.default_access.borrow().clone(),
                            });
                            return;
                        }
                        let (children, truncated) = self.children_capped(tui, tuo, MAX_MEMBERS);
                        if truncated {
                            self.warn(
                                "extraction truncated: anonymous aggregate member list exceeded cap"
                                    .to_string(),
                            );
                        }
                        visiting.push((tui, tuo));
                        for (ctag, coff) in children {
                            if members.len() > MAX_MEMBERS {
                                self.warn(format!(
                                    "extraction truncated: aggregate member count exceeded {MAX_MEMBERS} during anonymous flattening; layout marked unresolved"
                                ));
                                break;
                            }
                            if ctag == gimli::DW_TAG_member {
                                self.extract_member(
                                    tui,
                                    coff,
                                    anon_offset,
                                    depth + 1,
                                    visiting,
                                    members,
                                );
                            }
                        }
                        visiting.pop();
                        return;
                    }
                }
            }
        }

        let suppress = name.is_empty();
        if suppress {
            self.suppress_anon.set(true);
        }
        let mut visiting = Vec::new();
        let rendered = self
            .render_ref(unit_idx, &type_v, 0, &mut visiting, self.current_tier.get())
            .unwrap_or_else(|| Rendered::unknown("unknown"));
        if suppress {
            self.suppress_anon.set(false);
        }

        let (offset, bit_offset) = if let Some(dbo) = data_bit_offset {
            // DWARF5: total bit offset from object start.
            (Some(dbo / 8 + base_offset), Some(dbo % 8))
        } else if let (Some(bit_size), Some(legacy)) = (bit_size, legacy_bit_offset) {
            // DWARF4 legacy: bit offset from the MSB (big-endian
            // numbering) of the allocation unit on little-endian.
            let unit_bits = self
                .type_byte_size(unit_idx, &type_v)
                .map(|n| n.saturating_mul(8));
            match (member_offset, unit_bits) {
                (Some(off), Some(unit_bits)) if unit_bits >= legacy + bit_size => {
                    let within = if self.little_endian {
                        unit_bits - legacy - bit_size
                    } else {
                        legacy
                    };
                    (Some(off), Some(within))
                }
                _ => (member_offset, None),
            }
        } else {
            (member_offset, None)
        };

        members.push(AggregateMember {
            name,
            ty: rendered.canonical.render(),
            declared_type: rendered.declared.render(),
            resolved: rendered.resolved,
            offset,
            bit_offset: if bit_size.is_some() { bit_offset } else { None },
            bit_size,
            access: access_name(attr_u64(&av(&entry, gimli::DW_AT_accessibility)))
                .or_else(|| self.default_access.borrow().clone()),
        });
    }

    fn type_byte_size(
        &self,
        unit_idx: usize,
        type_v: &Option<AttributeValue<R<'a>>>,
    ) -> Option<u64> {
        // Iterative with a visiting set: a cyclic typedef chain
        // (hostile DWARF) must terminate, not stack-overflow.
        let mut current = self.resolve_ref(unit_idx, type_v.as_ref()?)?;
        let mut visiting: Vec<(usize, UnitOffset)> = Vec::new();
        loop {
            if visiting.contains(&current) || visiting.len() > MAX_TYPE_DEPTH {
                self.warn(
                    "extraction truncated: cyclic DWARF type reference; member size unresolved"
                        .to_string(),
                );
                return None;
            }
            visiting.push(current);
            let entry = self.units[current.0].entry(current.1).ok()?;
            if let Some(size) = attr_u64(&av(&entry, gimli::DW_AT_byte_size)) {
                return Some(size);
            }
            // Typedef/qualified: follow DW_AT_type.
            let inner = av(&entry, gimli::DW_AT_type)?;
            current = self.resolve_ref(current.0, &inner)?;
        }
    }
}

/// DW_AT_calling_convention (DW_CC_*) name when stated. Values
/// 0x40+ are vendor/user-defined (clang ms_abi = 193); record the
/// number rather than guessing a name.
fn calling_convention_name(value: Option<u64>) -> Option<String> {
    let value = value?;
    Some(match value {
        0x01 => "normal".to_string(),
        0x02 => "program".to_string(),
        0x03 => "nocall".to_string(),
        0x04 => "pass_by_reference".to_string(),
        0x05 => "pass_by_value".to_string(),
        0x08 => "GNU_renesas_sh".to_string(),
        0x09 => "GNU_borland_fastcall_i386".to_string(),
        0x0a => "GNU_borland_stdcall_i386".to_string(),
        0x0b => "GNU_borland_pascal_i386".to_string(),
        0x0c => "GNU_borland_ms_abi_i386".to_string(),
        0x0d => "GNU_borland_ms_abi_x86_64".to_string(),
        0x0e => "GNU_borland_sysv_abi_x86_64".to_string(),
        other => format!("dw-cc-{other}"),
    })
}

/// Public-header visibility signal for an aggregate definition:
/// declared in a header under an `include/` directory (but not
/// `include/internal/` or `include/private/`), or in a header in
/// the compilation directory itself (source-tree-root public
/// headers like zlib.h). Sufficient, not necessary: absence
/// never downgrades below direct_pointer handling. Internal
/// headers beside sources (crypto/bio/bio_local.h, amalgamation
/// .c files) do not signal.
fn public_header_signal(path: &str, comp_dir: Option<&str>) -> bool {
    let normalized = path.replace('\\', "/");
    let components: Vec<&str> = normalized.split('/').filter(|c| !c.is_empty()).collect();
    let Some(file) = components.last() else {
        return false;
    };
    let is_header = file.ends_with(".h")
        || file.ends_with(".hpp")
        || file.ends_with(".hh")
        || file.ends_with(".hxx")
        || !file.contains('.');
    if !is_header {
        return false;
    }
    // System/dependency headers are not this library's public ABI,
    // and *_local/*_internal headers are internal by convention.
    if normalized.starts_with("/usr/") || normalized.contains("/usr/include/") {
        return false;
    }
    let stem = file.rsplit_once('.').map(|(s, _)| s).unwrap_or(file);
    if stem.ends_with("_local") || stem.ends_with("_internal") {
        return false;
    }
    if let Some(pos) = components.iter().position(|c| *c == "include") {
        match components.get(pos + 1) {
            // include/foo.h: public header directly under include/.
            Some(next) if pos + 1 == components.len() - 1 => {
                let _ = next;
                return true;
            }
            // include/<project>/foo.h signals only when <project>
            // matches the versioned source-root name in comp_dir
            // (e.g. openssl-3.0.13 -> include/openssl/). Other
            // subdirectories (include/crypto/, include/internal/)
            // are internal in real libraries and must not upgrade:
            // a visible suspicious beats a gate-killing breaking.
            Some(dir) => {
                if let Some(comp_dir) = comp_dir {
                    for component in comp_dir.replace('\\', "/").split('/') {
                        if let Some((name, version)) = component.split_once('-') {
                            if version.chars().next().is_some_and(|c| c.is_ascii_digit())
                                && name == *dir
                            {
                                return true;
                            }
                        }
                    }
                }
                return false;
            }
            None => return false,
        }
    }
    if let Some(comp_dir) = comp_dir {
        let comp = comp_dir.replace('\\', "/");
        let dir = normalized
            .rsplit_once('/')
            .map(|(dir, _)| dir)
            .unwrap_or("");
        if dir == comp.trim_end_matches('/') {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod decompress_tests {
    use super::decompress_section;
    use std::io::Write;

    fn zlib_section(uncompressed: &[u8], claimed: u64) -> Vec<u8> {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(uncompressed).unwrap();
        let payload = encoder.finish().unwrap();
        // Legacy .zdebug_* form: "ZLIB" + big-endian claimed size.
        let mut raw = b"ZLIB".to_vec();
        raw.extend_from_slice(&claimed.to_be_bytes());
        raw.extend_from_slice(&payload);
        raw
    }

    #[test]
    fn decompress_respects_total_budget() {
        let data = vec![0u8; 4096];
        let raw = zlib_section(&data, data.len() as u64);
        // Within budget: succeeds.
        assert_eq!(
            decompress_section(".zdebug_info", &raw, true, true, 8192)
                .unwrap()
                .len(),
            4096
        );
        // Budget already spent by earlier sections: rejected before
        // decompressing, even though the section alone is small.
        let err = decompress_section(".zdebug_info", &raw, true, true, 1024).unwrap_err();
        assert!(format!("{err:#}").contains("budget"), "{err:#}");
    }

    #[test]
    fn decompress_huge_claim_tiny_payload_errors_cleanly() {
        // Header claims 1 GiB, payload decompresses to 4 bytes:
        // clean size-mismatch error, no claimed-size allocation.
        let raw = zlib_section(b"tiny", 1 << 30);
        let err = decompress_section(".zdebug_info", &raw, true, true, 2 << 30).unwrap_err();
        assert!(format!("{err:#}").contains("expected"), "{err:#}");
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;

    #[test]
    fn sanitize_debuglink_name_rules() {
        assert_eq!(
            sanitize_debuglink_name(b"libz.so.1.debug").as_deref(),
            Some("libz.so.1.debug")
        );
        for bad in [
            &b""[..],
            b"../evil.debug",
            b"/tmp/evil.debug",
            b"sub/dir.debug",
            b"back\\slash.debug",
            b"..",
            b".",
            b"with\x01control.debug",
            b"\xff\xfe.debug",
        ] {
            assert_eq!(sanitize_debuglink_name(bad), None, "{bad:?}");
        }
        assert_eq!(sanitize_debuglink_name(&vec![b'a'; 256]), None);
        assert!(sanitize_debuglink_name(&vec![b'a'; 255]).is_some());
    }

    #[test]
    fn echoable_name_charset() {
        assert!(echoable_debuglink_name("libz.so.1.debug"));
        assert!(echoable_debuglink_name("libstdc++.so.6.debug"));
        assert!(!echoable_debuglink_name("with space.debug"));
        assert!(!echoable_debuglink_name("quote'.debug"));
        assert!(!echoable_debuglink_name(""));
    }

    #[test]
    fn candidate_order_is_gdb_order() {
        let roots = vec![PathBuf::from("/roots/one")];
        let candidates = candidate_paths(
            Path::new("/usr/lib/libtest.so"),
            Some("libtest.so.debug"),
            Some("abcdef1234"),
            &roots,
            Some(Path::new("/usr/lib/debug")),
        );
        let paths: Vec<String> = candidates
            .iter()
            .map(|c| c.path.display().to_string())
            .collect();
        // Canonicalisation of a nonexistent binary falls back to the
        // given directory, so beside/mirrored shapes are exact.
        #[cfg(unix)]
        assert_eq!(
            paths,
            vec![
                "/roots/one/.build-id/ab/cdef1234.debug",
                "/usr/lib/debug/.build-id/ab/cdef1234.debug",
                "/usr/lib/libtest.so.debug",
                "/usr/lib/.debug/libtest.so.debug",
                "/roots/one/usr/lib/libtest.so.debug",
                "/usr/lib/debug/usr/lib/libtest.so.debug",
            ]
        );
        #[cfg(not(unix))]
        assert_eq!(paths.len(), 6);
        assert_eq!(candidates[0].origin, "build-id");
        assert_eq!(candidates[2].origin, "debuglink");
    }

    #[test]
    fn mirrored_path_strips_root_and_prefix() {
        #[cfg(unix)]
        let mirrored = mirrored_path(
            Path::new("/root"),
            Path::new("/usr/lib64"),
            "libtest.so.debug",
        );
        #[cfg(unix)]
        assert_eq!(mirrored, PathBuf::from("/root/usr/lib64/libtest.so.debug"));
        #[cfg(windows)]
        {
            let mirrored = mirrored_path(
                Path::new("D:\\debugroot"),
                Path::new("\\\\?\\C:\\libs\\x64"),
                "libtest.so.debug",
            );
            assert_eq!(
                mirrored,
                PathBuf::from("D:\\debugroot\\libs\\x64\\libtest.so.debug")
            );
        }
    }

    #[test]
    fn short_build_id_forms_no_candidate() {
        let candidates = candidate_paths(
            Path::new("/usr/lib/libtest.so"),
            None,
            Some("ab"),
            &[],
            Some(Path::new("/usr/lib/debug")),
        );
        assert!(candidates.is_empty());
    }
}
