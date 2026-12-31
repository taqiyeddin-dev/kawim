//! PDB signature extraction (v0.4).
//!
//! Reads procedure symbols and CodeView types from a PDB file via the
//! `pdb` crate, renders canonical signatures with the shared renderer
//! in `signature.rs`, and matches them to PE exports. Design:
//! `docs/design-pdb-signatures.md`. Settled points that shape this
//! code:
//!
//! - Identity first: the PDB GUID must equal the PE CodeView (RSDS)
//!   GUID exactly, the RSDS age must not exceed the PDB info-stream
//!   age, and the DBI age (when non-zero) must equal the RSDS age.
//!   Any mismatch is a hard error — a stale PDB must never produce
//!   confident wrong signatures. There is no `--force-pdb`.
//! - Matching is exact name, then RVA (through the PDB address map,
//!   so OMAP remapping is honored), with an ICF guard: an RVA shared
//!   by distinct procedures never attaches by address. No demangling
//!   or undecoration anywhere.
//! - PDB procedure types do not preserve typedef names, so
//!   `declared_type` equals the canonical type. Reconstructing
//!   typedefs from `S_UDT` records would be guessing and is not done.
//! - Malformed or hostile input produces clean errors or unsigned
//!   exports, never panics and never partial contracts. Work is
//!   bounded by explicit caps mirroring `dwarf.rs`.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Cursor;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use pdb::{FallibleIterator, PrimitiveKind, SymbolData, TypeData, TypeIndex};

use crate::dwarf::merge_aggregate;
use crate::dwarf::ExportRef;
use crate::read_file_capped;
use crate::signature::{
    collapse_whitespace, dedupe_exact_members, Aggregate, AggregateBase, AggregateMember,
    Parameter, Quals, Reachability, Signature, SignatureMap, TypeExpr,
};

const MAX_MODULES: usize = 100_000;
const MAX_PROCEDURES: usize = 2_000_000;
const MAX_PUBLICS: usize = 2_000_000;
const MAX_PARAMETERS: usize = 1024;
const MAX_TYPE_DEPTH: usize = 64;
const MAX_DEBUG_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_DEBUG_DIR_ENTRIES: usize = 1024;
const MAX_RSDS_PATH: usize = 32 * 1024;
/// `IMAGE_DEBUG_DIRECTORY` entry size in bytes.
const DEBUG_DIR_ENTRY_SIZE: usize = 28;
/// `IMAGE_DEBUG_TYPE_CODEVIEW`.
const DEBUG_TYPE_CODEVIEW: u32 = 2;

/// Signatures keyed by `(name, arch)` symbol-group identity.
pub struct PdbOutcome {
    pub signatures: SignatureMap,
    pub aggregates: Vec<Aggregate>,
    /// "external-file" (explicit `--pdb`) or "sibling" (discovered).
    pub origin: String,
    pub warnings: Vec<String>,
}

/// CodeView identity carried by the PE debug directory.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CodeView {
    /// RSDS record: GUID in Windows mixed-endian layout, age, and
    /// the recorded PDB path's basename (discovery hint only).
    Rsds {
        guid: [u8; 16],
        age: u32,
        pdb_basename: Option<String>,
    },
    /// A CodeView record exists but in an unsupported form
    /// (NB10 / PDB 2.0, Portable PDB, unknown signature).
    Unsupported(String),
    /// No CodeView record at all.
    None,
    /// The debug directory itself is malformed.
    Malformed(String),
}

impl CodeView {
    fn describe(&self) -> String {
        match self {
            CodeView::Rsds { guid, age, .. } => {
                format!("GUID {}, age {age}", format_guid(guid))
            }
            CodeView::Unsupported(what) => format!("unsupported CodeView format ({what})"),
            CodeView::None => "no CodeView record".to_string(),
            CodeView::Malformed(why) => format!("malformed debug directory ({why})"),
        }
    }
}

/// Format GUID bytes (Windows mixed-endian layout) the way debuggers
/// print them: first three fields little-endian, last eight bytes as-is.
fn format_guid(guid: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes(guid[0..4].try_into().unwrap_or([0; 4]));
    let d2 = u16::from_le_bytes(guid[4..6].try_into().unwrap_or([0; 2]));
    let d3 = u16::from_le_bytes(guid[6..8].try_into().unwrap_or([0; 2]));
    format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15]
    )
}

/// Collect PDB signatures for `exports` of a PE binary.
///
/// Source priority: explicit `--pdb`, then a same-stem sibling PDB,
/// then the RSDS basename beside the binary. Returns `None` when no
/// PDB exists (the normal vendor-DLL case). A PDB that exists but
/// does not verify against the binary is a hard error, whether it
/// was passed explicitly or discovered — silently ignoring it would
/// report "no signatures" for a setup clearly meant to have them.
pub fn collect_signatures(
    binary_bytes: &[u8],
    format: &str,
    exports: &[ExportRef],
    binary_path: Option<&Path>,
    pdb_path: Option<&Path>,
    forced_types: &[String],
) -> Result<Option<PdbOutcome>> {
    if format != "PE" {
        if pdb_path.is_some() {
            return Err(anyhow!(
                "--pdb does not apply to {format} binaries; PDB is the PE debug format (use --debug-info for DWARF)"
            ));
        }
        return Ok(None);
    }

    let codeview = read_codeview(binary_bytes);
    let binary_name = binary_path
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "binary".to_string());

    // Resolve which PDB file to use, if any.
    let (path, origin) = match pdb_path {
        Some(path) => (path.to_path_buf(), "external-file"),
        None => match discover_sibling(binary_path, &codeview) {
            Some(path) => (path, "sibling"),
            None => {
                // No PDB: no signatures. A malformed debug directory
                // or unsupported CodeView form is not an error here —
                // there is nothing the user asked us to verify.
                return Ok(None);
            }
        },
    };

    // A PDB was selected; from here every failure is a hard error.
    let rsds = match &codeview {
        CodeView::Rsds { guid, age, .. } => (*guid, *age),
        other => {
            return Err(anyhow!(
                "cannot verify PDB '{}' against '{binary_name}': the binary carries {} \
                 (no CodeView identity to verify against); refusing to trust unverified signatures",
                path.display(),
                other.describe()
            ));
        }
    };

    let (signatures, aggregates, warnings) =
        load_and_match(&path, &binary_name, rsds, exports, forced_types)?;
    Ok(Some(PdbOutcome {
        signatures,
        aggregates,
        origin: origin.to_string(),
        warnings,
    }))
}

/// Same-stem sibling (`foo.dll` → `foo.pdb`), then the RSDS basename
/// beside the binary when it differs.
fn discover_sibling(binary_path: Option<&Path>, codeview: &CodeView) -> Option<PathBuf> {
    let binary_path = binary_path?;
    let dir = binary_path.parent().unwrap_or_else(|| Path::new("."));
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(stem) = binary_path.file_stem() {
        candidates.push(dir.join(format!("{}.pdb", stem.to_string_lossy())));
    }
    if let CodeView::Rsds {
        pdb_basename: Some(base),
        ..
    } = codeview
    {
        let candidate = dir.join(base);
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Parse the PE debug directory ourselves: goblin exposes only the
/// first entry, and real DLLs carry several (CodeView, POGO,
/// VC_FEATURE, REPRO, ...) in no guaranteed order.
fn read_codeview(bytes: &[u8]) -> CodeView {
    let pe = match goblin::pe::PE::parse(bytes) {
        Ok(pe) => pe,
        Err(e) => return CodeView::Malformed(format!("cannot parse PE: {e}")),
    };
    let Some(optional) = &pe.header.optional_header else {
        return CodeView::None;
    };
    let Some(debug_dir) = optional.data_directories.get_debug_table() else {
        return CodeView::None;
    };
    if debug_dir.virtual_address == 0 || debug_dir.size == 0 {
        return CodeView::None;
    }
    let size = debug_dir.size as usize;
    if !size.is_multiple_of(DEBUG_DIR_ENTRY_SIZE) {
        return CodeView::Malformed(format!(
            "debug directory size {size} is not a multiple of {DEBUG_DIR_ENTRY_SIZE}"
        ));
    }
    let count = size / DEBUG_DIR_ENTRY_SIZE;
    if count > MAX_DEBUG_DIR_ENTRIES {
        return CodeView::Malformed(format!(
            "debug directory has {count} entries (limit {MAX_DEBUG_DIR_ENTRIES})"
        ));
    }
    // Map the directory RVA to a file offset through the sections.
    let dir_offset = match rva_to_offset(&pe, debug_dir.virtual_address) {
        Some(offset) => offset,
        None => {
            return CodeView::Malformed(format!(
                "debug directory RVA {:#x} is not mapped by any section",
                debug_dir.virtual_address
            ))
        }
    };
    let Some(dir_bytes) = bytes.get(dir_offset..dir_offset.saturating_add(size)) else {
        return CodeView::Malformed("debug directory extends past end of file".to_string());
    };

    let mut found: Option<CodeView> = None;
    for entry in dir_bytes.as_chunks::<DEBUG_DIR_ENTRY_SIZE>().0 {
        let read_u32 = |at: usize| -> u32 {
            u32::from_le_bytes(entry[at..at + 4].try_into().unwrap_or([0; 4]))
        };
        let entry_type = read_u32(12);
        if entry_type != DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let size_of_data = read_u32(16) as usize;
        let pointer_to_raw = read_u32(24) as usize;
        let Some(data) = bytes.get(pointer_to_raw..pointer_to_raw.saturating_add(size_of_data))
        else {
            return CodeView::Malformed("CodeView record extends past end of file".to_string());
        };
        let parsed = parse_codeview_record(data);
        // Several RSDS entries must agree on GUID+age (the recorded
        // basename may differ); anything else conflicts.
        let agrees = match (&found, &parsed) {
            (
                Some(CodeView::Rsds {
                    guid: g1, age: a1, ..
                }),
                CodeView::Rsds {
                    guid: g2, age: a2, ..
                },
            ) => g1 == g2 && a1 == a2,
            (Some(existing), _) => existing == &parsed,
            (None, _) => false,
        };
        match (&found, &parsed) {
            (None, _) => found = Some(parsed),
            (Some(_), _) if agrees => {}
            (Some(existing), _) => {
                // Several RSDS entries must agree; picking one
                // arbitrarily could verify against the wrong identity.
                return CodeView::Malformed(format!(
                    "conflicting CodeView records ({} vs {})",
                    existing.describe(),
                    parsed.describe()
                ));
            }
        }
    }
    found.unwrap_or(CodeView::None)
}

fn rva_to_offset(pe: &goblin::pe::PE<'_>, rva: u32) -> Option<usize> {
    for section in &pe.sections {
        let start = section.virtual_address;
        let span = section.virtual_size.max(section.size_of_raw_data);
        if rva >= start && rva < start.saturating_add(span) {
            let delta = rva - start;
            if delta >= section.size_of_raw_data {
                return None; // in the virtual tail, not in the file
            }
            return usize::try_from(section.pointer_to_raw_data.checked_add(delta)?).ok();
        }
    }
    // Debug directories occasionally live in the headers (RVA ==
    // file offset there).
    if rva < 0x1000 {
        return Some(rva as usize);
    }
    None
}

fn parse_codeview_record(data: &[u8]) -> CodeView {
    if data.len() < 4 {
        return CodeView::Malformed("CodeView record too short".to_string());
    }
    match &data[0..4] {
        b"RSDS" => {
            // RSDS + GUID(16) + age(4) + PDB path (NUL-terminated).
            if data.len() < 24 {
                return CodeView::Malformed("RSDS record too short".to_string());
            }
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&data[4..20]);
            let age = u32::from_le_bytes(data[20..24].try_into().unwrap_or([0; 4]));
            let path_bytes = &data[24..];
            if path_bytes.len() > MAX_RSDS_PATH {
                return CodeView::Malformed(format!(
                    "RSDS PDB path is {} bytes (limit {MAX_RSDS_PATH})",
                    path_bytes.len()
                ));
            }
            let end = path_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(path_bytes.len());
            let path = String::from_utf8_lossy(&path_bytes[..end]).into_owned();
            // Basename only, splitting on both separators; the full
            // path leaks build-machine layout and is never recorded.
            let basename = path
                .rsplit(['\\', '/'])
                .next()
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            CodeView::Rsds {
                guid,
                age,
                pdb_basename: basename,
            }
        }
        b"NB10" => CodeView::Unsupported("NB10 (PDB 2.0)".to_string()),
        // Portable PDB debug directory payloads start with "BSJB"
        // (metadata root) in the CodeView entry for .NET assemblies.
        b"BSJB" => CodeView::Unsupported("Portable PDB (.NET)".to_string()),
        other => CodeView::Unsupported(format!("signature {:?}", String::from_utf8_lossy(other))),
    }
}

/// One procedure symbol collected from the PDB.
#[derive(Debug, Clone)]
struct Procedure {
    name: String,
    rva: Option<u32>,
    type_index: TypeIndex,
    param_names: Vec<String>,
}

/// Read, verify, and match a PDB file. Every failure here is a hard
/// error: the caller selected this PDB explicitly or by discovery.
fn load_and_match(
    pdb_path: &Path,
    binary_name: &str,
    rsds: ([u8; 16], u32),
    exports: &[ExportRef],
    forced_types: &[String],
) -> Result<(SignatureMap, Vec<Aggregate>, Vec<String>)> {
    // Bounded read on the opened handle; special files rejected (M1).
    let bytes = read_file_capped(pdb_path, MAX_DEBUG_BYTES, "PDB")
        .with_context(|| format!("cannot read PDB '{}'", pdb_path.display()))?;

    // The `pdb` crate is memory-safe but contains `unreachable!()`
    // paths reachable from hostile records (e.g. invalid pointer
    // mode bits). A panic must become a clean error, never a crash:
    // run the parse under catch_unwind with the panic hook silenced
    // for the duration.
    let exports_owned: Vec<ExportRef> = exports.to_vec();
    let forced_owned: Vec<String> = forced_types.to_vec();
    let result = catch_panic(|| parse_and_match(&bytes, rsds, &exports_owned, &forced_owned));
    match result {
        Ok(Ok(signatures)) => Ok(signatures),
        Ok(Err(e)) => Err(e.context(format!(
            "cannot use PDB '{}' for '{binary_name}'",
            pdb_path.display()
        ))),
        Err(()) => Err(anyhow!(
            "cannot parse PDB '{}' for '{binary_name}': malformed PDB (parser rejected the file)",
            pdb_path.display()
        )),
    }
}

/// Run `f`, converting a panic into `Err(())` without printing the
/// default panic message. The hook is process-global; restoring it
/// after the call keeps the window small. A concurrent panic on
/// another thread during that window would lose its message but
/// still unwind — acceptable for a CLI/library boundary guard.
fn catch_panic<T>(f: impl FnOnce() -> T) -> std::result::Result<T, ()> {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    std::panic::set_hook(previous);
    result.map_err(|_| ())
}

fn parse_and_match(
    bytes: &[u8],
    rsds: ([u8; 16], u32),
    exports: &[ExportRef],
    forced_types: &[String],
) -> Result<(SignatureMap, Vec<Aggregate>, Vec<String>)> {
    let (rsds_guid, rsds_age) = rsds;
    let mut pdb =
        pdb::PDB::open(Cursor::new(bytes)).map_err(|e| anyhow!("not a valid PDB file: {e}"))?;

    // Identity verification before any signature is read.
    let info = pdb
        .pdb_information()
        .map_err(|e| anyhow!("cannot read PDB information stream: {e}"))?;
    let pdb_guid = format!("{}", info.guid).to_uppercase();
    let expected_guid = format_guid(&rsds_guid);
    if pdb_guid != expected_guid {
        return Err(anyhow!(
            "PDB identity mismatch: binary expects GUID {expected_guid} age {rsds_age}, \
             but this PDB has GUID {pdb_guid} age {}; refusing to use signatures from a \
             different build (pass the matching PDB with --pdb, or remove the stale PDB)",
            info.age
        ));
    }
    if rsds_age > info.age {
        return Err(anyhow!(
            "PDB identity mismatch: binary expects GUID {expected_guid} age {rsds_age}, \
             but this PDB has info-stream age {}; refusing to use signatures from a \
             different build (pass the matching PDB with --pdb, or remove the stale PDB)",
            info.age
        ));
    }
    let dbi = pdb
        .debug_information()
        .map_err(|e| anyhow!("cannot read PDB debug information stream: {e}"))?;
    if let Some(dbi_age) = dbi.age() {
        if dbi_age != rsds_age {
            return Err(anyhow!(
                "PDB identity mismatch: binary expects GUID {expected_guid} age {rsds_age}, \
                 but this PDB has DBI age {dbi_age}; refusing to use signatures from a \
                 different build (pass the matching PDB with --pdb, or remove the stale PDB)"
            ));
        }
    }

    let address_map = pdb
        .address_map()
        .map_err(|e| anyhow!("cannot read PDB address map: {e}"))?;

    // Type stream: build the finder once (it indexes as it iterates).
    let types = pdb
        .type_information()
        .map_err(|e| anyhow!("cannot read PDB type information stream: {e}"))?;
    let mut finder = types.finder();
    // Aggregate definitions by canonical name, to resolve forward
    // references (PDB class hierarchies are often forward-ref only
    // at the use site; spike finding).
    let mut definitions: HashMap<String, Vec<TypeIndex>> = HashMap::new();
    {
        let mut iter = types.iter();
        let mut count = 0usize;
        while let Some(item) = iter
            .next()
            .map_err(|e| anyhow!("cannot parse PDB type stream: {e}"))?
        {
            finder.update(&iter);
            count += 1;
            if count > MAX_PROCEDURES * 4 {
                return Err(anyhow!(
                    "PDB type stream has more than {} records (limit)",
                    MAX_PROCEDURES * 4
                ));
            }
            if let Ok(data) = item.parse() {
                let (keyword, name, forward) = match &data {
                    TypeData::Class(class) => (
                        match class.kind {
                            pdb::ClassKind::Class => "class",
                            pdb::ClassKind::Struct => "struct",
                            pdb::ClassKind::Interface => "class",
                        },
                        class.name.to_string(),
                        class.properties.forward_reference(),
                    ),
                    TypeData::Union(union) => (
                        "union",
                        union.name.to_string(),
                        union.properties.forward_reference(),
                    ),
                    _ => continue,
                };
                if !forward {
                    definitions
                        .entry(aggregate_name(keyword, &name, 0))
                        .or_default()
                        .push(item.index());
                }
            }
        }
    }
    let ctx = TypeCtx {
        finder,
        definitions,
        collect: RefCell::new(Vec::new()),
        warnings: RefCell::new(BTreeSet::new()),
        current_tier: Cell::new(Reachability::ByValue),
    };

    // Procedure symbols from per-module streams, with parameter
    // names from the S_LOCAL param records that follow each one.
    let mut procedures: Vec<Procedure> = Vec::new();
    {
        let dbi = pdb
            .debug_information()
            .map_err(|e| anyhow!("cannot read PDB debug information stream: {e}"))?;
        let mut modules = dbi
            .modules()
            .map_err(|e| anyhow!("cannot list PDB modules: {e}"))?;
        let mut module_count = 0usize;
        while let Some(module) = modules
            .next()
            .map_err(|e| anyhow!("cannot list PDB modules: {e}"))?
        {
            module_count += 1;
            if module_count > MAX_MODULES {
                return Err(anyhow!("PDB has more than {MAX_MODULES} modules (limit)"));
            }
            let Some(module_info) = pdb
                .module_info(&module)
                .map_err(|e| anyhow!("cannot read PDB module info: {e}"))?
            else {
                continue;
            };
            let mut symbols = module_info
                .symbols()
                .map_err(|e| anyhow!("cannot read PDB module symbols: {e}"))?;
            let mut current: Option<usize> = None;
            while let Some(symbol) = symbols
                .next()
                .map_err(|e| anyhow!("cannot parse PDB module symbols: {e}"))?
            {
                match symbol.parse() {
                    Ok(SymbolData::Procedure(proc)) => {
                        if procedures.len() >= MAX_PROCEDURES {
                            return Err(anyhow!(
                                "PDB has more than {MAX_PROCEDURES} procedure symbols (limit)"
                            ));
                        }
                        procedures.push(Procedure {
                            name: proc.name.to_string().into_owned(),
                            rva: proc.offset.to_rva(&address_map).map(|r| r.0),
                            type_index: proc.type_index,
                            param_names: Vec::new(),
                        });
                        current = Some(procedures.len() - 1);
                    }
                    Ok(SymbolData::Local(local)) => {
                        if local.flags.isparam {
                            if let Some(index) = current {
                                // Names are display-only; cap the
                                // collection so hostile locals cannot
                                // grow memory without bound.
                                if procedures[index].param_names.len() <= MAX_PARAMETERS {
                                    procedures[index]
                                        .param_names
                                        .push(local.name.to_string().into_owned());
                                }
                            }
                        }
                    }
                    Ok(SymbolData::ScopeEnd) => current = None,
                    // Unparseable or irrelevant records are skipped:
                    // one bad record must not sink the file, and it
                    // never creates a signature.
                    _ => {}
                }
            }
        }
    }

    // Global data symbols (exported objects): collected from the
    // global stream below, matched to object exports so their
    // aggregate layout is recorded like DWARF (audit item 12).
    let mut data_symbols: Vec<(String, TypeIndex)> = Vec::new();
    // Public symbols (mangled name + RVA) from the global stream:
    // the thunk bridge for matching. pdb 0.8 has no separate
    // publics accessor; S_PUB32 records arrive here (spike-verified).
    let mut publics: Vec<(String, Option<u32>)> = Vec::new();
    {
        let globals = pdb
            .global_symbols()
            .map_err(|e| anyhow!("cannot read PDB global symbols: {e}"))?;
        let mut iter = globals.iter();
        while let Some(symbol) = iter
            .next()
            .map_err(|e| anyhow!("cannot parse PDB global symbols: {e}"))?
        {
            match symbol.parse() {
                Ok(SymbolData::Data(data)) if data.global => {
                    if data_symbols.len() < MAX_PUBLICS {
                        data_symbols.push((data.name.to_string().into_owned(), data.type_index));
                    }
                }
                Ok(SymbolData::Public(public)) if public.function || public.code => {
                    if publics.len() >= MAX_PUBLICS {
                        return Err(anyhow!(
                            "PDB has more than {MAX_PUBLICS} public symbols (limit)"
                        ));
                    }
                    publics.push((
                        public.name.to_string().into_owned(),
                        public.offset.to_rva(&address_map).map(|r| r.0),
                    ));
                }
                _ => {}
            }
        }
    }

    Ok(match_exports(
        &ctx,
        &procedures,
        &publics,
        &data_symbols,
        exports,
        forced_types,
    ))
}

/// Match exports to procedures: exact name (unique only), then RVA
/// (direct, or via a unique public-symbol bridge), with the ICF
/// guard refusing address matches shared by distinct procedures.
fn match_exports(
    ctx: &TypeCtx<'_>,
    procedures: &[Procedure],
    publics: &[(String, Option<u32>)],
    data_symbols: &[(String, TypeIndex)],
    exports: &[ExportRef],
    forced_types: &[String],
) -> (SignatureMap, Vec<Aggregate>, Vec<String>) {
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_rva: HashMap<u32, Vec<usize>> = HashMap::new();
    for (index, proc) in procedures.iter().enumerate() {
        by_name.entry(proc.name.as_str()).or_default().push(index);
        if let Some(rva) = proc.rva {
            by_rva.entry(rva).or_default().push(index);
        }
    }
    let mut public_by_name: HashMap<&str, Vec<Option<u32>>> = HashMap::new();
    for (name, rva) in publics {
        public_by_name.entry(name.as_str()).or_default().push(*rva);
    }

    let mut signatures: SignatureMap = BTreeMap::new();
    let mut reachable: Vec<(String, TypeIndex, Reachability)> = Vec::new();
    let mut conflicted: HashSet<(String, Option<String>)> = HashSet::new();
    for export in exports {
        if !export.is_function_like() || export.forwarded {
            continue;
        }
        let chosen = choose_procedure(export, procedures, &by_name, &by_rva, &public_by_name);
        let Some((index, matched_by)) = chosen else {
            continue;
        };
        ctx.collect.borrow_mut().clear();
        let Some(signature) = build_signature(ctx, &procedures[index], matched_by) else {
            continue;
        };
        reachable.extend(ctx.collect.borrow_mut().drain(..));
        let key = (export.name.clone(), export.arch.clone());
        match signatures.get(&key) {
            None => {
                signatures.insert(key, signature);
            }
            Some(existing) if *existing == signature => {}
            Some(_) => {
                // Two exports share one (name, arch) group but match
                // different signatures: refuse rather than pick one.
                conflicted.insert(key);
            }
        }
    }
    for key in conflicted {
        signatures.remove(&key);
    }
    // Exported data objects: unique global data symbol with the
    // export's name; its aggregate is by_value + public signal.
    let mut public_data_types: BTreeSet<String> = BTreeSet::new();
    for export in exports {
        if export.is_function_like() || export.forwarded {
            continue;
        }
        let matches: Vec<TypeIndex> = data_symbols
            .iter()
            .filter(|(name, _)| name == &export.name)
            .map(|(_, index)| *index)
            .collect();
        if matches.len() == 1 {
            ctx.collect.borrow_mut().clear();
            let _ = translate(ctx, matches[0], 0, &mut Vec::new(), Reachability::ByValue);
            for (name, index, tier) in ctx.collect.borrow_mut().drain(..) {
                public_data_types.insert(name.clone());
                reachable.push((name, index, tier));
            }
        }
    }
    // Force-collect declared public types (void* surface):
    // search every aggregate definition by name.
    for entry in forced_types {
        for (name, indices) in &ctx.definitions {
            if crate::contract::type_name_matches(entry, name) {
                for index in indices {
                    reachable.push((name.clone(), *index, Reachability::ByValue));
                }
            }
        }
    }
    let mut aggregates = ctx.extract_aggregates(reachable);
    for aggregate in &mut aggregates {
        if public_data_types.contains(&aggregate.name) {
            aggregate.public_signal = true;
            if aggregate.public_signal_reason.is_none() {
                aggregate.public_signal_reason =
                    Some("type of an exported data object".to_string());
            }
        }
        if forced_types
            .iter()
            .any(|entry| crate::contract::type_name_matches(entry, &aggregate.name))
        {
            aggregate.public_signal = true;
            aggregate.public_signal_reason = Some("declared with --public-type".to_string());
        }
    }
    let mut warnings: Vec<String> = ctx.warnings.borrow().iter().cloned().collect();
    if !aggregates.is_empty() {
        warnings.push(
            "PDB does not record declaration files, alignment, or typedef names; the public-header signal and declared typedef names are unavailable for PE aggregates"
                .to_string(),
        );
    }
    warnings.sort();
    warnings.dedup();
    (signatures, aggregates, warnings)
}

fn choose_procedure(
    export: &ExportRef,
    procedures: &[Procedure],
    by_name: &HashMap<&str, Vec<usize>>,
    by_rva: &HashMap<u32, Vec<usize>>,
    public_by_name: &HashMap<&str, Vec<Option<u32>>>,
) -> Option<(usize, &'static str)> {
    // 1. Exact name, unique among procedures (the C / extern "C" path).
    if let Some(candidates) = by_name.get(export.name.as_str()) {
        if candidates.len() == 1 {
            return Some((candidates[0], "name"));
        }
    }
    // 2. RVA: the export's own RVA, then the public-symbol bridge
    //    (export RVA points at a thunk; the public names the code).
    let mut candidate_rvas: Vec<u32> = Vec::new();
    if let Some(&address) = export.addresses.first() {
        if let Ok(rva) = u32::try_from(address) {
            candidate_rvas.push(rva);
        }
    }
    if let Some(publics) = public_by_name.get(export.name.as_str()) {
        if publics.len() == 1 {
            if let Some(rva) = publics[0] {
                if !candidate_rvas.contains(&rva) {
                    candidate_rvas.push(rva);
                }
            }
        }
    }
    for rva in candidate_rvas {
        let Some(candidates) = by_rva.get(&rva) else {
            continue;
        };
        // ICF guard: distinct procedures (name or type) sharing one
        // RVA are folded twins; attaching either signature would be
        // guessing. Identical duplicate records are one procedure.
        let distinct: HashSet<(&str, u32)> = candidates
            .iter()
            .map(|&i| (procedures[i].name.as_str(), procedures[i].type_index.0))
            .collect();
        if distinct.len() == 1 {
            return Some((candidates[0], "address"));
        }
        // Folded: refuse this RVA. Do not fall through to the bridge
        // RVA either — it names the same folded code.
        return None;
    }
    None
}

struct TypeCtx<'t> {
    finder: pdb::TypeFinder<'t>,
    definitions: HashMap<String, Vec<TypeIndex>>,
    collect: RefCell<Vec<(String, TypeIndex, Reachability)>>,
    warnings: RefCell<BTreeSet<String>>,
    current_tier: Cell<Reachability>,
}

impl TypeCtx<'_> {
    fn warn(&self, message: String) {
        self.warnings.borrow_mut().insert(message);
    }
}

impl TypeCtx<'_> {
    fn parse(&self, index: TypeIndex) -> Option<TypeData<'_>> {
        self.finder.find(index).ok()?.parse().ok()
    }

    fn is_no_type(&self, index: TypeIndex) -> bool {
        if index.0 == 0 {
            return true;
        }
        matches!(
            self.parse(index),
            Some(TypeData::Primitive(p))
                if p.kind == PrimitiveKind::NoType && p.indirection.is_none()
        )
    }

    fn is_void(&self, index: TypeIndex) -> bool {
        matches!(
            self.parse(index),
            Some(TypeData::Primitive(p))
                if p.kind == PrimitiveKind::Void && p.indirection.is_none()
        )
    }
}

/// Build a contract signature from a procedure, or `None` when the
/// procedure carries no usable type (assembly, malformed record):
/// unverifiable, never invented.
fn build_signature(ctx: &TypeCtx<'_>, proc: &Procedure, matched_by: &str) -> Option<Signature> {
    if proc.type_index.0 == 0 {
        return None;
    }
    let (return_index, argument_list, parameter_count, cc_byte, class, has_this) =
        match ctx.parse(proc.type_index)? {
            TypeData::Procedure(procedure) => (
                procedure.return_type,
                procedure.argument_list,
                procedure.parameter_count,
                procedure.attributes.calling_convention(),
                None,
                false,
            ),
            TypeData::MemberFunction(member) => {
                let class = match ctx.parse(member.class_type) {
                    Some(TypeData::Class(class)) => {
                        let keyword = match class.kind {
                            pdb::ClassKind::Class => "class",
                            pdb::ClassKind::Struct => "struct",
                            pdb::ClassKind::Interface => "class",
                        };
                        ctx.collect.borrow_mut().push((
                            aggregate_name(keyword, &class.name.to_string(), class.size),
                            member.class_type,
                            Reachability::ByValue,
                        ));
                        Some(collapse_whitespace(&class.name.to_string()))
                    }
                    _ => None,
                };
                (
                    Some(member.return_type),
                    member.argument_list,
                    member.parameter_count,
                    member.attributes.calling_convention(),
                    class,
                    member.this_pointer_type.is_some(),
                )
            }
            _ => return None,
        };

    let arguments = match ctx.parse(argument_list) {
        Some(TypeData::ArgumentList(list)) => list.arguments,
        _ => return None,
    };
    if arguments.len() > MAX_PARAMETERS {
        ctx.warn(format!(
            "extraction truncated: procedure '{}' has more than {MAX_PARAMETERS} parameters; signature not recorded",
            proc.name
        ));
        return None;
    }
    // parameter_count must agree with the argument list, allowing
    // the observed encoding variants: variadic marker counted or
    // not, and a lone `void` counted as zero.
    let count = parameter_count as usize;
    let variadic_marker = arguments
        .last()
        .map(|&last| ctx.is_no_type(last) && arguments.len() > 1)
        .unwrap_or(false);
    let lone_void = arguments.len() == 1 && ctx.is_void(arguments[0]);
    let count_ok = count == arguments.len()
        || (variadic_marker && count + 1 == arguments.len())
        || (lone_void && count == 0);
    if !count_ok {
        return None;
    }

    let mut parameters: Vec<Parameter> = Vec::new();
    let mut variadic = false;
    for (position, &argument) in arguments.iter().enumerate() {
        if ctx.is_no_type(argument) {
            if position + 1 == arguments.len() && arguments.len() > 1 {
                variadic = true;
            } else if arguments.len() == 1 {
                // Lone <no type>: zero parameters.
            } else {
                parameters.push(unknown_parameter());
            }
            continue;
        }
        if lone_void {
            continue;
        }
        let (expr, resolved) = translate(ctx, argument, 0, &mut Vec::new(), Reachability::ByValue);
        // Array parameters decay to pointers, matching C semantics
        // and the DWARF side.
        let expr = match expr {
            TypeExpr::Array(element, _) => TypeExpr::Pointer(element, Quals::default()),
            other => other,
        };
        let rendered = expr.render();
        parameters.push(Parameter {
            name: String::new(),
            ty: rendered.clone(),
            declared_type: rendered,
            resolved,
        });
    }
    if parameters.len() > MAX_PARAMETERS {
        ctx.warn(format!(
            "extraction truncated: procedure '{}' parameter list exceeded cap; signature not recorded",
            proc.name
        ));
        return None;
    }

    // Parameter names: display only. Drop a leading `this` for
    // member functions, truncate inlined-callee pollution to the
    // argument count, pad with empty names (spike amendments).
    let mut names: Vec<String> = proc.param_names.clone();
    if has_this && names.first().map(|n| n == "this").unwrap_or(false) {
        names.remove(0);
    }
    for (parameter, name) in parameters.iter_mut().zip(names.iter()) {
        parameter.name = name.clone();
    }

    let (return_type, return_resolved) = match return_index {
        Some(index) if !ctx.is_no_type(index) => {
            let (expr, resolved) = translate(ctx, index, 0, &mut Vec::new(), Reachability::ByValue);
            (expr.render(), resolved)
        }
        _ => {
            // No return type information: assembly-grade. With no
            // parameters either, there is no usable signature.
            if parameters.is_empty() && !variadic {
                return None;
            }
            ("unknown".to_string(), false)
        }
    };

    Some(Signature {
        source: "pdb".to_string(),
        matched_by: matched_by.to_string(),
        class,
        return_declared_type: return_type.clone(),
        return_type,
        return_type_resolved: return_resolved,
        parameters,
        variadic,
        calling_convention: Some(calling_convention_name(cc_byte)),
        // PDB does not record noexcept (clang-cl verified; MSVC
        // unverified): null, never guessed.
        noexcept: None,
    })
}

fn unknown_parameter() -> Parameter {
    Parameter {
        name: String::new(),
        ty: "unknown".to_string(),
        declared_type: "unknown".to_string(),
        resolved: false,
    }
}

/// CodeView calling-convention byte → contract string. Bytes pinned
/// by the spike against real clang-cl output; unknown values are
/// recorded verbatim as `cv-<n>` so a change is still diffed.
fn calling_convention_name(byte: u8) -> String {
    match byte {
        0x00 => "cdecl".to_string(),      // CV_CALL_NEAR_C
        0x02 => "pascal".to_string(),     // CV_CALL_NEAR_PASCAL
        0x04 => "fastcall".to_string(),   // CV_CALL_NEAR_FAST
        0x07 => "stdcall".to_string(),    // CV_CALL_NEAR_STD
        0x0b => "thiscall".to_string(),   // CV_CALL_THISCALL
        0x16 => "clrcall".to_string(),    // CV_CALL_CLRCALL
        0x18 => "vectorcall".to_string(), // CV_CALL_VECTORCALL
        0x1a => "syscall".to_string(),    // CV_CALL_NEAR_SYS
        other => format!("cv-{other}"),
    }
}

/// Primitive kind → canonical name, the same strings DWARF produces.
/// `None` renders `unknown` (unresolved): HRESULT and quad-precision
/// floats have no proven canonical equivalent and are not guessed.
fn primitive_name(kind: PrimitiveKind) -> Option<&'static str> {
    use PrimitiveKind::*;
    Some(match kind {
        Void => "void",
        Char | RChar => "char",
        UChar | U8 => "unsigned char",
        I8 => "signed char",
        WChar => "wchar_t",
        RChar16 => "char16_t",
        RChar32 => "char32_t",
        Short | I16 => "short",
        UShort | U16 => "unsigned short",
        Long => "long",
        ULong => "unsigned long",
        I32 => "int",
        U32 => "unsigned int",
        Quad | I64 => "long long",
        UQuad | U64 => "unsigned long long",
        Octa | I128 => "__int128",
        UOcta | U128 => "unsigned __int128",
        F32 => "float",
        F64 => "double",
        F80 => "long double",
        Bool8 | Bool16 | Bool32 | Bool64 => "bool",
        _ => return None,
    })
}

/// Aggregate display name with keyword prefix. Unnamed aggregates
/// render in the DWARF form `struct <anonymous, N bytes>` when the
/// size is known, so the same source agrees across formats.
/// Spellings observed in the spike: `<unnamed-tag>`,
/// `Outer::<unnamed-tag>`; `__unnamed` / `<anonymous` variants are
/// matched defensively.
fn aggregate_name(keyword: &str, name: &str, size: u64) -> String {
    let name = collapse_whitespace(name);
    if name.contains("<unnamed") || name.contains("__unnamed") || name.contains("<anonymous") {
        if size > 0 {
            format!("{keyword} <anonymous, {size} bytes>")
        } else {
            format!("{keyword} <anonymous>")
        }
    } else {
        format!("{keyword} {name}")
    }
}

/// Translate a CodeView type index into the shared `TypeExpr`.
/// Returns the expression and whether it is fully proven
/// (`resolved`). Depth-capped and cycle-checked; anything
/// unparseable, cyclic, or without a canonical form is `unknown`
/// with `resolved: false` — never guessed.
fn translate(
    ctx: &TypeCtx<'_>,
    index: TypeIndex,
    depth: usize,
    path: &mut Vec<u32>,
    tier: Reachability,
) -> (TypeExpr, bool) {
    let unknown = || (TypeExpr::Named("unknown".to_string()), false);
    if depth > MAX_TYPE_DEPTH || path.contains(&index.0) {
        ctx.warn(format!(
            "extraction truncated: PDB type nesting deeper than {MAX_TYPE_DEPTH} or cyclic; type marked unresolved"
        ));
        return unknown();
    }
    let Some(data) = ctx.parse(index) else {
        return unknown();
    };
    path.push(index.0);
    let result = translate_data(ctx, data, index, depth, path, tier);
    path.pop();
    result
}

fn translate_data(
    ctx: &TypeCtx<'_>,
    data: TypeData<'_>,
    index: TypeIndex,
    depth: usize,
    path: &mut Vec<u32>,
    tier: Reachability,
) -> (TypeExpr, bool) {
    let unknown = || (TypeExpr::Named("unknown".to_string()), false);
    match data {
        TypeData::Primitive(primitive) => {
            let Some(name) = primitive_name(primitive.kind) else {
                return unknown();
            };
            let base = TypeExpr::Named(name.to_string());
            if primitive.indirection.is_some() {
                (TypeExpr::Pointer(Box::new(base), Quals::default()), true)
            } else {
                (base, true)
            }
        }
        TypeData::Modifier(modifier) => {
            let (inner, resolved) = translate(ctx, modifier.underlying_type, depth + 1, path, tier);
            let quals = Quals {
                is_const: modifier.constant,
                is_volatile: modifier.volatile,
                is_restrict: false,
            };
            // Qualifiers on a pointer belong to the pointer itself
            // (`char* const`), matching the DWARF normalization.
            match inner {
                TypeExpr::Pointer(element, mut pointer_quals) => {
                    pointer_quals.is_const |= quals.is_const;
                    pointer_quals.is_volatile |= quals.is_volatile;
                    (TypeExpr::Pointer(element, pointer_quals), resolved)
                }
                other => (TypeExpr::Qualified(quals, Box::new(other)), resolved),
            }
        }
        TypeData::Pointer(pointer) => {
            // NOTE: `pointer_mode()` in pdb 0.8 panics
            // (`unreachable!()`) on mode bits 5..=7; the caller runs
            // under catch_unwind, and member modes are refused
            // below before any rendering.
            let mode = pointer.attributes.pointer_mode();
            let quals = Quals {
                is_const: pointer.attributes.is_const(),
                is_volatile: pointer.attributes.is_volatile(),
                // Pointer restrict exists in CodeView; excluded
                // from canonical types, same as DWARF.
                is_restrict: false,
            };
            match mode {
                pdb::PointerMode::Pointer => {
                    let (inner, resolved) =
                        translate(ctx, pointer.underlying_type, depth + 1, path, tier.demote());
                    (TypeExpr::Pointer(Box::new(inner), quals), resolved)
                }
                pdb::PointerMode::LValueReference => {
                    let (inner, resolved) =
                        translate(ctx, pointer.underlying_type, depth + 1, path, tier);
                    (TypeExpr::Reference(Box::new(inner)), resolved)
                }
                pdb::PointerMode::RValueReference => {
                    let (inner, resolved) =
                        translate(ctx, pointer.underlying_type, depth + 1, path, tier);
                    (TypeExpr::RValueReference(Box::new(inner)), resolved)
                }
                // Pointer-to-member has no DWARF-side canonical
                // form in v0.3/v0.4; inventing one would
                // manufacture differences.
                pdb::PointerMode::Member | pdb::PointerMode::MemberFunction => unknown(),
            }
        }
        TypeData::Class(class) => {
            let keyword = match class.kind {
                pdb::ClassKind::Class => "class",
                pdb::ClassKind::Struct => "struct",
                pdb::ClassKind::Interface => "class",
            };
            let name = aggregate_name(keyword, &class.name.to_string(), class.size);
            ctx.collect.borrow_mut().push((name.clone(), index, tier));
            (TypeExpr::Named(name), true)
        }
        TypeData::Union(union) => {
            let name = aggregate_name("union", &union.name.to_string(), union.size);
            ctx.collect.borrow_mut().push((name.clone(), index, tier));
            (TypeExpr::Named(name), true)
        }
        TypeData::Enumeration(enumeration) => {
            let (underlying, resolved) =
                translate(ctx, enumeration.underlying_type, depth + 1, path, tier);
            let name = collapse_whitespace(&enumeration.name.to_string());
            let rendered = if name.contains("<unnamed") || name.contains("__unnamed") {
                format!("enum <anonymous> : {}", underlying.render())
            } else {
                format!("enum {name} : {}", underlying.render())
            };
            (TypeExpr::Named(rendered), resolved)
        }
        TypeData::Array(array) => {
            let (element, resolved) = translate(ctx, array.element_type, depth + 1, path, tier);
            // Dimensions are aggregated byte sizes (`[16, 64]` for
            // `float[4][4]`); element counts need the element size,
            // known only for primitives and sized aggregates.
            // Unknown counts render `[]`, never a guessed number.
            (array_expr(ctx, &array, element), resolved)
        }
        TypeData::Procedure(procedure) => {
            // Function-pointer target.
            let (return_type, return_resolved) = match procedure.return_type {
                Some(index) if !ctx.is_no_type(index) => {
                    translate(ctx, index, depth + 1, path, Reachability::ByValue)
                }
                _ => (TypeExpr::Named("void".to_string()), true),
            };
            let Some(TypeData::ArgumentList(list)) = ctx.parse(procedure.argument_list) else {
                return unknown();
            };
            if list.arguments.len() > MAX_PARAMETERS {
                ctx.warn(
                    "extraction truncated: function type parameter list exceeded cap; type marked unresolved"
                        .to_string(),
                );
                return unknown();
            }
            let mut params = Vec::new();
            let mut variadic = false;
            let mut resolved = return_resolved;
            for (position, &argument) in list.arguments.iter().enumerate() {
                if ctx.is_no_type(argument) {
                    if position + 1 == list.arguments.len() && list.arguments.len() > 1 {
                        variadic = true;
                    } else if list.arguments.len() > 1 {
                        params.push(TypeExpr::Named("unknown".to_string()));
                        resolved = false;
                    }
                    continue;
                }
                if list.arguments.len() == 1 && ctx.is_void(argument) {
                    continue;
                }
                let (expr, ok) = translate(ctx, argument, depth + 1, path, Reachability::ByValue);
                resolved &= ok;
                let expr = match expr {
                    TypeExpr::Array(element, _) => TypeExpr::Pointer(element, Quals::default()),
                    other => other,
                };
                params.push(expr);
            }
            (
                TypeExpr::Function {
                    ret: Box::new(return_type),
                    params,
                    variadic,
                },
                resolved,
            )
        }
        // MemberFunction as a type (pointer-to-member-function
        // target), Bitfield outside a field list, field-list
        // members, and anything else: no canonical form.
        _ => unknown(),
    }
}

/// Build the (possibly nested) array expression for an `LF_ARRAY`.
/// Counts are proven only when every dimension ratio divides
/// exactly; otherwise one unknown-count array.
fn array_expr(ctx: &TypeCtx<'_>, array: &pdb::ArrayType, element: TypeExpr) -> TypeExpr {
    let unknown = || TypeExpr::Array(Box::new(element.clone()), None);
    let Some(element_size) = type_size(ctx, array.element_type, 0) else {
        return unknown();
    };
    if element_size == 0 || array.dimensions.is_empty() || array.dimensions.len() > 8 {
        return unknown();
    }
    // Innermost count first: dim[0] / element_size, then
    // dim[i] / dim[i-1] for each outer dimension.
    let mut counts: Vec<u64> = Vec::new();
    let mut previous = element_size;
    for &dimension in &array.dimensions {
        let dimension = dimension as u64;
        if dimension == 0 || !dimension.is_multiple_of(previous) {
            return unknown();
        }
        counts.push(dimension / previous);
        previous = dimension;
    }
    let mut expr = element;
    for count in counts {
        expr = TypeExpr::Array(Box::new(expr), Some(count));
    }
    expr
}

/// Recorded byte size of a type, when the PDB proves it.
fn type_size(ctx: &TypeCtx<'_>, index: TypeIndex, depth: usize) -> Option<u64> {
    if depth > MAX_TYPE_DEPTH {
        return None;
    }
    match ctx.parse(index)? {
        TypeData::Primitive(primitive) => {
            if primitive.indirection.is_some() {
                return None; // pointer size depends on the target
            }
            use PrimitiveKind::*;
            Some(match primitive.kind {
                Void => 0,
                Char | RChar | UChar | I8 | U8 | Bool8 => 1,
                WChar | RChar16 | Short | UShort | I16 | U16 | Bool16 | F16 => 2,
                RChar32 | Long | ULong | I32 | U32 | F32 | Bool32 => 4,
                Quad | UQuad | I64 | U64 | F64 | Bool64 => 8,
                Octa | UOcta | I128 | U128 | F128 => 16,
                F80 => 10,
                _ => return None,
            })
        }
        TypeData::Class(class) if class.size > 0 => Some(class.size),
        TypeData::Union(union) if union.size > 0 => Some(union.size),
        TypeData::Enumeration(enumeration) => {
            type_size(ctx, enumeration.underlying_type, depth + 1)
        }
        TypeData::Modifier(modifier) => type_size(ctx, modifier.underlying_type, depth + 1),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Aggregate layout extraction (v0.5, schema v3)
// ---------------------------------------------------------------------------

const MAX_AGGREGATES: usize = 100_000;
const MAX_MEMBERS: usize = 100_000;
const MAX_FIELD_LIST_CHAIN: usize = 1024;

fn pdb_access(value: u8) -> Option<String> {
    match value {
        1 => Some("private".to_string()),
        2 => Some("protected".to_string()),
        3 => Some("public".to_string()),
        _ => None,
    }
}

impl TypeCtx<'_> {
    fn extract_aggregates(
        &self,
        reachable: Vec<(String, TypeIndex, Reachability)>,
    ) -> Vec<Aggregate> {
        let mut by_name: BTreeMap<String, Aggregate> = BTreeMap::new();
        let mut queue = reachable;
        // Best tier at which each type index was extracted; a
        // stronger reach re-extracts so nested types inherit it.
        let mut seen: HashMap<u32, Reachability> = HashMap::new();
        while let Some((name, index, tier)) = queue.pop() {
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
            match seen.get(&index.0) {
                Some(&seen_tier) if tier <= seen_tier => {
                    if let Some(existing) = by_name.get_mut(&name) {
                        let merged = existing.tier().max(tier);
                        existing.set_tier(merged);
                    }
                    continue;
                }
                _ => {}
            }
            seen.insert(index.0, tier);
            // Resolve forward reference to definition record(s).
            let candidates: Vec<TypeIndex> = match self.parse(index) {
                Some(TypeData::Class(class)) if class.properties.forward_reference() => self
                    .definitions
                    .get(&name)
                    .cloned()
                    .unwrap_or_else(|| vec![index]),
                Some(TypeData::Union(union)) if union.properties.forward_reference() => self
                    .definitions
                    .get(&name)
                    .cloned()
                    .unwrap_or_else(|| vec![index]),
                _ => vec![index],
            };
            for candidate in candidates {
                if candidate != index {
                    match seen.get(&candidate.0) {
                        Some(&seen_tier) if tier <= seen_tier => continue,
                        _ => {}
                    }
                    seen.insert(candidate.0, tier);
                }
                self.collect.borrow_mut().clear();
                self.current_tier.set(tier);
                let mut aggregate = self.extract_layout(&name, candidate);
                aggregate.set_tier(tier);
                merge_aggregate(&mut by_name, aggregate);
                for nested in self.collect.borrow_mut().drain(..) {
                    queue.push(nested);
                }
            }
        }
        let mut out: Vec<Aggregate> = by_name.into_values().collect();
        out.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
        out
    }

    fn extract_layout(&self, name: &str, index: TypeIndex) -> Aggregate {
        let unresolved = |kind: &str| Aggregate {
            name: name.to_string(),
            kind: kind.to_string(),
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
        let (kind, size, fields) = match self.parse(index) {
            Some(TypeData::Class(class)) => {
                if class.properties.forward_reference() {
                    return unresolved(match class.kind {
                        pdb::ClassKind::Struct => "struct",
                        _ => "class",
                    });
                }
                (
                    match class.kind {
                        pdb::ClassKind::Struct => "struct",
                        _ => "class",
                    },
                    class.size,
                    class.fields,
                )
            }
            Some(TypeData::Union(union)) => {
                if union.properties.forward_reference() {
                    return unresolved("union");
                }
                ("union", union.size, Some(union.fields))
            }
            _ => return unresolved("struct"),
        };

        let mut bases = Vec::new();
        let mut members = Vec::new();
        let mut vtable_slots: Vec<(u32, String)> = Vec::new();
        let mut has_vftable = false;
        let mut vtable_incomplete = false;

        let mut field_list = fields;
        let mut chain = 0usize;
        while let Some(list_index) = field_list {
            chain += 1;
            if chain > MAX_FIELD_LIST_CHAIN {
                self.warn(format!(
                    "extraction truncated: aggregate '{name}' field list chain exceeded {MAX_FIELD_LIST_CHAIN}; layout marked unresolved"
                ));
                return unresolved(kind);
            }
            let Some(TypeData::FieldList(list)) = self.parse(list_index) else {
                break;
            };
            field_list = list.continuation;
            for field in list.fields {
                match field {
                    TypeData::Member(member) => {
                        if members.len() > MAX_MEMBERS {
                            self.warn(format!(
                                "extraction truncated: aggregate '{name}' has more than {MAX_MEMBERS} members; layout marked unresolved"
                            ));
                            return unresolved(kind);
                        }
                        members.push(self.extract_member(&member));
                    }
                    TypeData::BaseClass(base) => {
                        let (expr, _) = translate(
                            self,
                            base.base_class,
                            0,
                            &mut Vec::new(),
                            self.current_tier.get(),
                        );
                        bases.push(AggregateBase {
                            name: expr.render(),
                            offset: Some(u64::from(base.offset)),
                            virtual_base: false,
                            vbase_vtable_offset: None,
                            access: pdb_access(base.attributes.access()),
                        });
                    }
                    TypeData::VirtualBaseClass(base) => {
                        let (expr, _) = translate(
                            self,
                            base.base_class,
                            0,
                            &mut Vec::new(),
                            self.current_tier.get(),
                        );
                        bases.push(AggregateBase {
                            name: expr.render(),
                            offset: None,
                            virtual_base: true,
                            vbase_vtable_offset: Some(u64::from(base.virtual_base_offset)),
                            access: pdb_access(base.attributes.access()),
                        });
                    }
                    TypeData::VirtualFunctionTablePointer(_) => has_vftable = true,
                    TypeData::Method(method) => {
                        if method.attributes.is_virtual()
                            || method.attributes.is_pure_virtual()
                            || method.attributes.is_intro_virtual()
                        {
                            match method.vtable_offset {
                                Some(slot) => {
                                    vtable_slots.push((slot, method.name.to_string().into_owned()))
                                }
                                None => vtable_incomplete = true,
                            }
                        }
                    }
                    TypeData::OverloadedMethod(overloaded) => {
                        if let Some(TypeData::MethodList(list)) = self.parse(overloaded.method_list)
                        {
                            for entry in list.methods {
                                if entry.attributes.is_virtual()
                                    || entry.attributes.is_pure_virtual()
                                    || entry.attributes.is_intro_virtual()
                                {
                                    match entry.vtable_offset {
                                        Some(slot) => vtable_slots
                                            .push((slot, overloaded.name.to_string().into_owned())),
                                        None => vtable_incomplete = true,
                                    }
                                }
                            }
                        }
                    }
                    // StaticMember / Nested / Enumerate: not layout.
                    _ => {}
                }
            }
        }
        members.sort_by(|a, b| {
            a.offset
                .cmp(&b.offset)
                .then(a.bit_offset.cmp(&b.bit_offset))
                .then(a.name.cmp(&b.name))
                .then(a.bit_size.cmp(&b.bit_size))
                .then(a.ty.cmp(&b.ty))
                .then(a.declared_type.cmp(&b.declared_type))
                .then(a.access.cmp(&b.access))
                .then(a.resolved.cmp(&b.resolved))
        });
        // Exact-duplicate descriptions are one member; same-name
        // alternatives differing in any field are kept.
        dedupe_exact_members(&mut members);
        let virtual_functions = if vtable_incomplete || (has_vftable && vtable_slots.is_empty()) {
            None
        } else if vtable_slots.is_empty() {
            Some(Vec::new())
        } else {
            vtable_slots.sort();
            vtable_slots.dedup();
            Some(vtable_slots.into_iter().map(|(_, n)| n).collect())
        };
        Aggregate {
            name: name.to_string(),
            kind: kind.to_string(),
            size: Some(size),
            // PDB has no alignment field; never derived.
            alignment: None,
            by_value: false,
            reachability: String::new(),
            public_signal: false,
            public_signal_reason: None,
            decl_file: None,
            resolved: true,
            bases,
            members,
            virtual_functions,
        }
    }

    fn extract_member(&self, member: &pdb::MemberType<'_>) -> AggregateMember {
        // Bitfield members point at an LF_BITFIELD record.
        if let Some(TypeData::Bitfield(bitfield)) = self.parse(member.field_type) {
            let (expr, resolved) = translate(
                self,
                bitfield.underlying_type,
                0,
                &mut Vec::new(),
                self.current_tier.get(),
            );
            let rendered = expr.render();
            return AggregateMember {
                name: member.name.to_string().into_owned(),
                declared_type: rendered.clone(),
                ty: rendered,
                resolved,
                offset: Some(member.offset),
                bit_offset: Some(u64::from(bitfield.position)),
                bit_size: Some(u64::from(bitfield.length)),
                access: pdb_access(member.attributes.access()),
            };
        }
        let (expr, resolved) = translate(
            self,
            member.field_type,
            0,
            &mut Vec::new(),
            self.current_tier.get(),
        );
        let rendered = expr.render();
        AggregateMember {
            name: member.name.to_string().into_owned(),
            declared_type: rendered.clone(),
            ty: rendered,
            resolved,
            offset: Some(member.offset),
            bit_offset: None,
            bit_size: None,
            access: pdb_access(member.attributes.access()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_formatting_windows_layout() {
        // Fixture GUID from the spike, pinned against llvm-readobj.
        let bytes = [
            0x4c, 0x6f, 0x6e, 0x3f, 0xc7, 0x80, 0x75, 0xa7, 0x4c, 0x4c, 0x44, 0x20, 0x50, 0x44,
            0x42, 0x2e,
        ];
        assert_eq!(format_guid(&bytes), "3F6E6F4C-80C7-A775-4C4C-44205044422E");
    }

    #[test]
    fn calling_convention_bytes_pinned() {
        // Spike-observed bytes; 0x0b is thiscall, not vectorcall.
        assert_eq!(calling_convention_name(0x00), "cdecl");
        assert_eq!(calling_convention_name(0x04), "fastcall");
        assert_eq!(calling_convention_name(0x07), "stdcall");
        assert_eq!(calling_convention_name(0x0b), "thiscall");
        assert_eq!(calling_convention_name(0x18), "vectorcall");
        assert_eq!(calling_convention_name(0x63), "cv-99");
    }

    #[test]
    fn primitive_table_entry_by_entry() {
        use PrimitiveKind::*;
        let cases = [
            (Void, Some("void")),
            (Char, Some("char")),
            (RChar, Some("char")),
            (UChar, Some("unsigned char")),
            (I8, Some("signed char")),
            (U8, Some("unsigned char")),
            (WChar, Some("wchar_t")),
            (RChar16, Some("char16_t")),
            (RChar32, Some("char32_t")),
            (Short, Some("short")),
            (I16, Some("short")),
            (UShort, Some("unsigned short")),
            (U16, Some("unsigned short")),
            (Long, Some("long")),
            (ULong, Some("unsigned long")),
            // T_INT4/T_UINT4 must stay distinct from T_LONG/T_ULONG:
            // conflating them renders every `int` as `long`.
            (I32, Some("int")),
            (U32, Some("unsigned int")),
            (Quad, Some("long long")),
            (I64, Some("long long")),
            (UQuad, Some("unsigned long long")),
            (U64, Some("unsigned long long")),
            (F32, Some("float")),
            (F64, Some("double")),
            (F80, Some("long double")),
            (Bool8, Some("bool")),
            // Not guessed: no proven canonical equivalent.
            (HRESULT, None),
            (F128, None),
            (NoType, None),
        ];
        for (kind, expected) in cases {
            assert_eq!(primitive_name(kind), expected, "kind {kind:?}");
        }
    }

    #[test]
    fn aggregate_naming() {
        assert_eq!(aggregate_name("struct", "Point", 8), "struct Point");
        assert_eq!(
            aggregate_name("struct", "demo::Widget", 4),
            "struct demo::Widget"
        );
        assert_eq!(
            aggregate_name("struct", "Outer::<unnamed-tag>", 16),
            "struct <anonymous, 16 bytes>"
        );
        assert_eq!(aggregate_name("union", "__unnamed", 0), "union <anonymous>");
        // Typedef'd anonymous struct is named by the typedef (spike).
        assert_eq!(
            aggregate_name("struct", "anon_point_t", 8),
            "struct anon_point_t"
        );
    }

    #[test]
    fn codeview_record_parsing() {
        let mut record = b"RSDS".to_vec();
        record.extend_from_slice(&[1u8; 16]);
        record.extend_from_slice(&3u32.to_le_bytes());
        record.extend_from_slice(b"C:\\build\\out\\foo.pdb\0");
        match parse_codeview_record(&record) {
            CodeView::Rsds {
                age, pdb_basename, ..
            } => {
                assert_eq!(age, 3);
                assert_eq!(pdb_basename.as_deref(), Some("foo.pdb"));
            }
            other => panic!("expected RSDS, got {other:?}"),
        }
        assert!(matches!(
            parse_codeview_record(b"NB10...."),
            CodeView::Unsupported(_)
        ));
        assert!(matches!(
            parse_codeview_record(b"RS"),
            CodeView::Malformed(_)
        ));
    }
}
