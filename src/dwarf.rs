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
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use gimli::{
    AttributeValue, DebugInfoOffset, Dwarf, EndianSlice, RunTimeEndian, SectionId, Unit, UnitOffset,
};

use crate::signature::{
    collapse_whitespace, normalize_base_type, Aggregate, AggregateBase, AggregateMember, Parameter,
    Quals, Signature, SignatureMap, TypeExpr,
};

type R<'a> = EndianSlice<'a, RunTimeEndian>;
/// Reachable aggregate: (canonical name, DIE, used-by-value).
type AggregateRef = (String, (usize, UnitOffset), bool);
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
    /// "embedded", "external-file", or "dsym".
    pub origin: String,
}

struct SliceSource {
    sections: Vec<(String, Vec<u8>)>,
    little_endian: bool,
    arch: Option<String>,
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
/// Source priority: explicit `--debug-info`, embedded DWARF, then a
/// sibling `<file>.dSYM` bundle. Returns `None` when no debug info
/// exists (stripped binary) — signatures are enrichment, never a
/// requirement. PE binaries have no DWARF path (PDB is v0.4, see
/// `pdb.rs`); passing `--debug-info` for one is a clean error.
pub fn collect_signatures(
    binary_bytes: &[u8],
    format: &str,
    exports: &[ExportRef],
    binary_path: Option<&Path>,
    debug_info: Option<&Path>,
) -> Result<Option<DwarfOutcome>> {
    if format == "PE" {
        if debug_info.is_some() {
            return Err(anyhow!(
                "--debug-info does not apply to PE binaries; use --pdb for PDB signature extraction"
            ));
        }
        return Ok(None);
    }

    if let Some(path) = debug_info {
        let (slices, origin) = load_external(path)?;
        return Ok(Some(parse_slices(slices, exports, origin)?));
    }

    let embedded = embedded_slices(binary_bytes, format)?;
    if embedded.iter().any(|s| s.has_debug_info()) {
        return Ok(Some(parse_slices(embedded, exports, "embedded")?));
    }

    if let Some(path) = binary_path {
        let dsym = PathBuf::from(format!("{}.dSYM", path.display()));
        if dsym.is_dir() {
            let (slices, origin) = load_external(&dsym)?;
            return Ok(Some(parse_slices(slices, exports, origin)?));
        }
    }
    Ok(None)
}

fn parse_slices(
    slices: Vec<SliceSource>,
    exports: &[ExportRef],
    origin: &str,
) -> Result<DwarfOutcome> {
    let mut signatures = BTreeMap::new();
    let mut aggregates: BTreeMap<String, Aggregate> = BTreeMap::new();
    for slice in &slices {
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
        let (matched, slice_aggregates) = parse_slice(slice, &slice_exports)
            .with_context(|| format!("cannot parse DWARF debug info ({origin})"))?;
        for (key, sig) in matched {
            signatures.entry(key).or_insert(sig);
        }
        for aggregate in slice_aggregates {
            merge_aggregate(&mut aggregates, aggregate);
        }
    }
    Ok(DwarfOutcome {
        signatures,
        aggregates: aggregates.into_values().collect(),
        origin: origin.to_string(),
    })
}

/// Load an explicit `--debug-info` path: a `.dSYM` bundle directory
/// or a separate ELF/Mach-O file carrying DWARF.
fn load_external(path: &Path) -> Result<(Vec<SliceSource>, &'static str)> {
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
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&dwarf_dir)
            .with_context(|| format!("cannot read '{}'", dwarf_dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_file())
            .collect();
        entries.sort();
        for entry in entries {
            let bytes = std::fs::read(&entry)
                .with_context(|| format!("cannot read '{}'", entry.display()))?;
            slices.extend(
                slices_from_bytes(&bytes).with_context(|| {
                    format!("cannot parse debug info file '{}'", entry.display())
                })?,
            );
        }
        if !slices.iter().any(|s| s.has_debug_info()) {
            return Err(anyhow!("no DWARF debug info found in '{}'", path.display()));
        }
        return Ok((slices, "dsym"));
    }
    let bytes = std::fs::read(path)
        .with_context(|| format!("cannot read debug info '{}'", path.display()))?;
    let slices = slices_from_bytes(&bytes)
        .with_context(|| format!("cannot parse debug info '{}'", path.display()))?;
    if !slices.iter().any(|s| s.has_debug_info()) {
        return Err(anyhow!(
            "no DWARF debug info (.debug_info) in '{}'",
            path.display()
        ));
    }
    Ok((slices, "external-file"))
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
    let mut total: u64 = 0;
    for sh in &elf.section_headers {
        let Some(name) = elf.shdr_strtab.get_at(sh.sh_name) else {
            continue;
        };
        let is_debug = name.starts_with(".debug_") || name.starts_with(".zdebug_");
        if !is_debug || sh.sh_size == 0 {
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
            decompress_section(name, raw, elf.is_64, elf.little_endian)?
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
    Ok(SliceSource {
        sections,
        little_endian: elf.little_endian,
        arch: elf_arch_name(elf.header.e_machine),
    })
}

/// Decompress an ELF compressed debug section (zlib). Handles both
/// the modern `SHF_COMPRESSED` header and legacy `.zdebug_*`.
fn decompress_section(name: &str, raw: &[u8], is_64: bool, little_endian: bool) -> Result<Vec<u8>> {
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
    if expected > MAX_DEBUG_BYTES {
        return Err(anyhow!(
            "compressed section '{name}' claims an implausible size"
        ));
    }
    let mut decoder = flate2::read::ZlibDecoder::new(payload);
    let mut out = Vec::with_capacity(usize::try_from(expected).unwrap_or(0));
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
        Ok(SliceSource {
            sections,
            little_endian: macho.little_endian,
            arch: mach_arch_name(macho.header.cputype),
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

    fn children_of(&self, unit_idx: usize, offset: UnitOffset) -> Vec<(gimli::DwTag, UnitOffset)> {
        let mut out = Vec::new();
        if let Ok(mut tree) = self.units[unit_idx].entries_tree(Some(offset)) {
            if let Ok(root) = tree.root() {
                let mut children = root.children();
                while let Ok(Some(child)) = children.next() {
                    out.push((child.entry().tag(), child.entry().offset()));
                    if out.len() > MAX_PARAMETERS * 4 {
                        break;
                    }
                }
            }
        }
        out
    }

    fn render_type(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        depth: usize,
        visiting: &mut Vec<(usize, UnitOffset)>,
        by_value: bool,
    ) -> Rendered {
        if depth > MAX_TYPE_DEPTH || visiting.contains(&(unit_idx, offset)) {
            return Rendered::unknown("unknown");
        }
        visiting.push((unit_idx, offset));
        let result = self.render_type_inner(unit_idx, offset, depth, visiting, by_value);
        visiting.pop();
        result
    }

    fn render_ref(
        &self,
        unit_idx: usize,
        v: &Option<AttributeValue<R<'a>>>,
        depth: usize,
        visiting: &mut Vec<(usize, UnitOffset)>,
        by_value: bool,
    ) -> Option<Rendered> {
        let v = v.as_ref()?;
        let (ui, uo) = self.resolve_ref(unit_idx, v)?;
        Some(self.render_type(ui, uo, depth, visiting, by_value))
    }

    fn render_type_inner(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        depth: usize,
        visiting: &mut Vec<(usize, UnitOffset)>,
        by_value: bool,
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
            ctx.render_ref(unit_idx, &type_v, depth + 1, visiting, by_value)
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
                match self.render_ref(unit_idx, &type_v, depth + 1, visiting, false) {
                    Some(r) => Rendered {
                        canonical: TypeExpr::Pointer(Box::new(r.canonical), Quals::default()),
                        declared: TypeExpr::Pointer(Box::new(r.declared), Quals::default()),
                        resolved: r.resolved,
                    },
                    None => Rendered::named("void*", "void*"),
                }
            }
            gimli::DW_TAG_reference_type => {
                match self.render_ref(unit_idx, &type_v, depth + 1, visiting, true) {
                    Some(r) => Rendered {
                        canonical: TypeExpr::Reference(Box::new(r.canonical)),
                        declared: TypeExpr::Reference(Box::new(r.declared)),
                        resolved: r.resolved,
                    },
                    None => Rendered::unknown("unknown"),
                }
            }
            gimli::DW_TAG_rvalue_reference_type => {
                match self.render_ref(unit_idx, &type_v, depth + 1, visiting, true) {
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
                        Some(n) => format!("{kw} {}", collapse_whitespace(n)),
                        None => match byte_size_v.and_then(|v| v.udata_value()) {
                            Some(size) => format!("{kw} <anonymous, {size} bytes>"),
                            None => format!("{kw} <anonymous>"),
                        },
                    };
                    if name.is_some() || !self.suppress_anon.get() {
                        self.collect
                            .borrow_mut()
                            .push((canonical, (unit_idx, offset), by_value));
                    }
                }
                match name {
                    Some(n) => {
                        let mut text = format!("{kw} {}", collapse_whitespace(&n));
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
                for (ctag, coff) in self.children_of(unit_idx, offset) {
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
                            resolved: r.resolved,
                        }
                    }
                    None => Rendered::unknown("unknown"),
                }
            }
            gimli::DW_TAG_subroutine_type => {
                let (ret_c, ret_d, mut resolved) = match inner(self, visiting) {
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
                for (ctag, coff) in self.children_of(unit_idx, offset) {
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
                            match self.render_ref(unit_idx, &ptype_v, depth + 1, visiting, true) {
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
                let class = self.render_ref(unit_idx, &containing_v, depth + 1, visiting, false);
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
                match self.render_ref(unit_idx, &import_v, depth + 1, visiting, by_value) {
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
            ),
            Err(_) => (None, None, None, None, None, None, None, None, None),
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
                        .filter(|(t, _)| *t == gimli::DW_TAG_namespace)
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
            match self.render_ref(unit_idx, &type_v, 0, &mut visiting, true) {
                Some(r) => (r.canonical.render(), r.declared.render(), r.resolved, true),
                None => ("void".to_string(), "void".to_string(), true, false),
            };

        let mut parameters: Vec<Parameter> = Vec::new();
        let mut variadic = false;
        for (ctag, coff) in self.children_of(unit_idx, offset) {
            match ctag {
                gimli::DW_TAG_formal_parameter => {
                    if parameters.len() >= MAX_PARAMETERS {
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
                        .render_ref(unit_idx, &ptype_v, 0, &mut visiting, true)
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
        let noexcept = if self
            .children_of(unit_idx, offset)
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
            usable: true,
            signature: Signature {
                source: "dwarf".to_string(),
                matched_by: String::new(),
                class: None,
                return_type,
                return_declared_type,
                return_type_resolved,
                parameters,
                variadic,
                calling_convention: None,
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

    fn walk(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        ancestors: &mut Ancestors,
        subprograms: &mut Vec<(usize, UnitOffset, Ancestors)>,
        parents: &mut HashMap<(usize, UnitOffset), (usize, UnitOffset)>,
        aggregate_dies: &mut HashMap<String, Vec<(usize, UnitOffset)>>,
    ) -> Result<()> {
        if ancestors.len() > MAX_DIE_DEPTH {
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
                aggregate_dies
                    .entry(format!("{kw} {}", collapse_whitespace(n)))
                    .or_default()
                    .push((unit_idx, offset));
            }
        }
        ancestors.push((tag, name));
        for (_, coff) in self.children_of(unit_idx, offset) {
            parents.insert((unit_idx, coff), (unit_idx, offset));
            self.walk(
                unit_idx,
                coff,
                ancestors,
                subprograms,
                parents,
                aggregate_dies,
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
) -> Result<(SignatureMap, Vec<Aggregate>)> {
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
    };
    let mut subprograms = Vec::new();
    let mut parents = HashMap::new();
    let mut aggregate_dies = HashMap::new();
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
    // Containing class of matched member functions is reachable
    // (pointer-only usage: `this` is a pointer).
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
                            format!("{kw} {}", collapse_whitespace(&name)),
                            *parent,
                            false,
                        ));
                    }
                }
                break;
            }
            current = *parent;
        }
    }
    let aggregates = ctx.extract_aggregates(reachable);
    Ok((out, aggregates))
}

// ---------------------------------------------------------------------------
// Aggregate layout extraction (v0.5, schema v3)
// ---------------------------------------------------------------------------

/// Merge one aggregate into a name-keyed map: identical layouts
/// merge, conflicting resolved layouts mark the aggregate
/// unresolved (picking one would be guessing), by_value is ORed.
pub(crate) fn merge_aggregate(map: &mut BTreeMap<String, Aggregate>, aggregate: Aggregate) {
    match map.get_mut(&aggregate.name) {
        None => {
            map.insert(aggregate.name.clone(), aggregate);
        }
        Some(existing) => {
            existing.by_value |= aggregate.by_value;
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
                let by_value = existing.by_value;
                *existing = aggregate;
                existing.by_value = by_value;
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
    fn children_capped(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        cap: usize,
    ) -> Vec<(gimli::DwTag, UnitOffset)> {
        let mut out = Vec::new();
        if let Ok(mut tree) = self.units[unit_idx].entries_tree(Some(offset)) {
            if let Ok(root) = tree.root() {
                let mut children = root.children();
                while let Ok(Some(child)) = children.next() {
                    out.push((child.entry().tag(), child.entry().offset()));
                    if out.len() > cap {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Extract layouts for reachable aggregates, transitively
    /// following member/base types. Bounded by MAX_AGGREGATES;
    /// hitting the cap marks remaining aggregates unresolved,
    /// never silently truncates.
    fn extract_aggregates(&self, reachable: Vec<AggregateRef>) -> Vec<Aggregate> {
        let mut by_name: BTreeMap<String, Aggregate> = BTreeMap::new();
        let mut queue: Vec<AggregateRef> = reachable;
        let mut seen_dies: std::collections::HashSet<(usize, UnitOffset)> =
            std::collections::HashSet::new();
        // The same aggregate is defined in many CUs; extracting
        // every copy is quadratic on real libraries. Extract at
        // most a few copies per name (enough to detect conflicting
        // definitions), then only merge usage flags.
        let mut extracted_per_name: HashMap<String, usize> = HashMap::new();
        while let Some((name, die, by_value)) = queue.pop() {
            if by_name.len() >= MAX_AGGREGATES && !by_name.contains_key(&name) {
                merge_aggregate(
                    &mut by_name,
                    Aggregate {
                        name: name.clone(),
                        kind: name.split(' ').next().unwrap_or("struct").to_string(),
                        size: None,
                        alignment: None,
                        by_value,
                        resolved: false,
                        bases: Vec::new(),
                        members: Vec::new(),
                        virtual_functions: None,
                    },
                );
                continue;
            }
            if !seen_dies.insert(die) {
                if let Some(existing) = by_name.get_mut(&name) {
                    existing.by_value |= by_value;
                }
                continue;
            }
            let count = extracted_per_name.entry(name.clone()).or_insert(0);
            // Cap only once resolved: declaration-only copies must
            // not block finding the definition in another CU.
            if *count >= 4 && by_name.get(&name).is_some_and(|a| a.resolved) {
                if let Some(existing) = by_name.get_mut(&name) {
                    existing.by_value |= by_value;
                }
                continue;
            }
            *count += 1;
            self.collect.borrow_mut().clear();
            let mut aggregate = self.extract_layout(&name, die);
            aggregate.by_value = by_value;
            merge_aggregate(&mut by_name, aggregate);
            for nested in self.collect.borrow_mut().drain(..) {
                queue.push(nested);
            }
        }
        let mut out: Vec<Aggregate> = by_name.into_values().collect();
        out.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
        out
    }

    fn extract_layout(&self, name: &str, die: (usize, UnitOffset)) -> Aggregate {
        let (unit_idx, offset) = die;
        let unresolved = |kind: &str| Aggregate {
            name: name.to_string(),
            kind: kind.to_string(),
            size: None,
            alignment: None,
            by_value: false,
            resolved: false,
            bases: Vec::new(),
            members: Vec::new(),
            virtual_functions: None,
        };
        // Follow specification to the definition DIE when present.
        let (unit_idx, offset) = self.follow_specification(unit_idx, offset);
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
            for die in sorted.iter().take(4) {
                if !candidate_dies.contains(die) {
                    candidate_dies.push(*die);
                }
            }
        }
        for (unit_idx, offset) in candidate_dies {
            for (ctag, coff) in self.children_capped(unit_idx, offset, MAX_MEMBERS) {
                match ctag {
                    gimli::DW_TAG_member => {
                        self.extract_member(unit_idx, coff, 0, &mut members);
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
                    return unresolved(kind);
                }
            }
        }
        members.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then(a.offset.cmp(&b.offset))
                .then(a.ty.cmp(&b.ty))
        });
        members.dedup_by(|a, b| a.name == b.name && a.offset == b.offset && a.ty == b.ty);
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
        let rendered = self.render_ref(unit_idx, &type_v, 0, &mut visiting, true)?;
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

    fn extract_member(
        &self,
        unit_idx: usize,
        offset: UnitOffset,
        base_offset: u64,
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
                        for (ctag, coff) in self.children_capped(tui, tuo, MAX_MEMBERS) {
                            if ctag == gimli::DW_TAG_member {
                                self.extract_member(tui, coff, anon_offset, members);
                            }
                        }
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
            .render_ref(unit_idx, &type_v, 0, &mut visiting, true)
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
        let (ui, uo) = self.resolve_ref(unit_idx, type_v.as_ref()?)?;
        let entry = self.units[ui].entry(uo).ok()?;
        if let Some(size) = attr_u64(&av(&entry, gimli::DW_AT_byte_size)) {
            return Some(size);
        }
        // Typedef/qualified: follow DW_AT_type.
        let inner = av(&entry, gimli::DW_AT_type);
        self.type_byte_size(ui, &inner)
    }
}
