# Design: PDB signature extraction (v0.4.0)

Status: **implemented and published as v0.4.0** (merged in PR #9 after Linux/Windows/macOS CI success incl. MSVC fixture generation; GitHub Release and crates.io published). Spike
run 2026-12-27, findings folded in below ("Spike results");
implementation followed the same gate as v0.3.0: design → spike →
implementation → merge only on green CI on Linux, Windows, and
macOS. This document supersedes the PDB sketch in
[design-dwarf-pdb-signatures.md](design-dwarf-pdb-signatures.md) (which
remains the record for DWARF v0.3.0 and for the shared schema,
canonical rendering, and classification rules).

Implementation amendments (recorded during implementation, each
verified against fixtures):

- Enum rendering matches the existing DWARF string form
  `enum Mode : int` (spaces around the colon), not `enum Mode: int`
  as sketched in the type table below.
- `parameter_count` agreement allows the observed encoding
  variants: variadic marker counted or not, lone `void` counted as
  zero. Any other mismatch still records no signature.
- The `pdb` crate contains `unreachable!()` paths reachable from
  hostile records (invalid pointer-mode bits); extraction runs
  under `catch_unwind` so a parser panic becomes a clean error,
  never a crash.
- PE data exports are recorded with kind `object` (the spike
  amendment's "classify as data"), and kind comparison maps
  `object`/`export` together so contracts extracted before v0.4
  do not report a breaking kind change for the relabeling alone;
  ELF function-vs-object changes remain breaking.

## User principle

**Everything shipped must be ready and error-free.** Concretely, as in
the DWARF design and unchanged for PDB:

- No known false positives are accepted as "documented behavior". If a
  case can produce a wrong verdict, it is handled correctly or
  reported as unverifiable — never guessed.
- No feature ships half-wired: CLI, contract schema, verify
  classification, report formats (text/Markdown/JSON), docs, and tests
  land together or not at all.
- `main` stays green: format check, Clippy with warnings denied, and
  the full test suite pass on Linux, Windows, and macOS before merge.
  A queued, skipped, or cancelled CI run is not a pass.
- Errors are clean and actionable. A mismatched, truncated, or hostile
  PDB produces a clear message and a non-zero exit — never a panic,
  never a partial contract file, never silently wrong signatures.
- Output is deterministic: same input, byte-identical contract.
- Honest status: what PDB cannot express is stated as a limitation,
  not papered over. In particular PDB does not preserve typedef names
  in procedure types (see "Declared types" below); the design says so
  instead of pretending parity with DWARF.

## Why, and what already exists

kawim v0.3.1 extracts DWARF signatures on ELF/Mach-O and classifies
signature changes (breaking / suspicious / compatible, plus opt-in
strict mode). PE binaries — the format where vendor DLLs without
source are most common — get exports, sizes, and x86/x86-64 constants,
but no signatures: `--pdb` is currently a clean, explicit error
(`src/contract.rs`). v0.4.0 closes that gap with the PDB debug format,
reusing everything downstream of extraction:

- Contract schema v2 already admits PDB: `signature.source` accepts
  `"pdb"`, `matched_by` accepts `"linkage_name" | "address" | "name"`,
  `debug_info.kind` is a free string, and `calling_convention` exists
  precisely because PDB records it. **No schema change is needed and
  none is made.** `extract` keeps writing schema v2; `verify` keeps
  accepting v1 and v2.
- The canonical renderer (`src/signature.rs`: `TypeExpr`, `Quals`,
  `normalize_base_type`, `collapse_whitespace`, `strip_restrict`) is
  shared. PDB types are translated into `TypeExpr` and rendered by the
  same code, so the same C/C++ type produces the same string from
  DWARF and PDB — the cross-format equivalence test below proves it.
- Classification, coverage reporting, strict mode, and the
  `--min-signature-coverage` gate operate on `Signature` values and
  need no PDB-specific branches. The only new code is a PDB reader
  (`src/pdb.rs`, mirroring `src/dwarf.rs`) plus wiring in
  `build_contract` and CLI help text.

## Environment facts verified while writing this design

Checked on the development host (Ubuntu, clang/LLVM 23.1.8), not
assumed:

- `clang-cl` and `lld-link` are **not on PATH**, but exist at
  `/usr/lib/llvm-23/bin/{clang-cl,lld-link,llvm-pdbutil,llvm-readobj}`.
  There is no MSVC (`cl`, `link`, `dumpbin` absent; `/usr/bin/link` is
  GNU coreutils), no mingw cross-compiler, and no Wine.
- With those tools a real PE+PDB fixture **can** be produced locally:
  `clang-cl /c /Z7 /O2 f.c` then
  `lld-link /dll /debug /pdb:f.pdb /out:f.dll /nodefaultlib /noentry f.obj`
  yields a DLL whose CodeView debug directory carries RSDS + GUID +
  age 1 + PDB path, and a PDB with TPI, globals, and publics streams.
  `/nodefaultlib /noentry` is required because no MSVC import/static
  libraries exist on this host (`libcmt.lib` missing otherwise);
  fixtures must therefore avoid CRT dependencies.
- Observed in that fixture (C, x64, `/O2`), via `llvm-pdbutil dump`:
  - `size_t` parameter → primitive `unsigned __int64` (type index
    `0x0023`). The typedef name is **gone** from the procedure type.
  - A user typedef `typedef unsigned long my_size;` as return type →
    primitive `unsigned long`. Also gone.
  - Variadic `...` → a trailing argument with `<no type>` in
    `LF_ARGLIST`.
  - `enum Mode` → `LF_ENUM` with underlying type `int`; the field list
    holds the enumerators.
  - `struct Point` parameter → `LF_STRUCTURE` forward reference
    (`options: forward ref`, size 0) pointing at the full definition
    record; both are named `Point` (no `struct` keyword in the name).
  - Function pointer parameter → `LF_POINTER` to `LF_PROCEDURE`
    (`int (void*, const char*)*`).
  - `const char*` → `LF_POINTER` → `LF_MODIFIER (const)` → `char`.
  - Procedure symbols are `S_GPROC32` in the module symbol stream with
    name `process`, type index, and section:offset address
    (`0001:0000`); parameter names/types are `S_LOCAL` records flagged
    `param` following the procedure symbol. Exports (`process`,
    RVA `0x1000`) match by name and by RVA after section mapping.
- Observed in a C++ fixture (same toolchain):
  - Member function → `LF_MFUNCTION` with class type, `this` type
    (`const Widget*` shape), `this adjust = 0`, calling convention
    `cdecl` on x64. Static member function → `LF_MFUNCTION` with
    `this type = <no type>`.
  - Class name in TPI is qualified (`demo::Widget`) with a unique name
    (`.?AUWidget@demo@@`).
  - `S_GPROC32` names are **qualified but unmangled**
    (`demo::Widget::add`), while PE exports are MSVC-mangled
    (`?add@Widget@demo@@QEBAHH@Z`). Name matching alone therefore
    cannot attach C++ signatures; RVA matching (or publics, below) is
    the primary C++ path. This mirrors the DWARF spike finding that
    the obvious name key is not the real one.
  - `S_UDT` records exist in the global stream for typedefs
    (`handle_t` → `unsigned long`) and classes
    (`demo::Widget` → its `LF_STRUCTURE`), but procedure argument
    lists reference the underlying type index directly, not the UDT.
    There is no record linking a specific parameter to `handle_t`.

These observations are clang-cl/lld-link output. MSVC output is
expected to be equivalent in structure (same CodeView records) but is
**unverified** until the spike and the Windows CI fixture run; every
place this design depends on MSVC-specific behavior is marked as a
spike check.

## Scope

In scope for v0.4.0:

- PE32 and PE32+ (x86, x86-64, ARM64, ARM) DLLs/executables with a
  matching PDB (MSF 7.0, RSDS CodeView record).
- `--pdb <path>` on `extract`, `verify`, and `inspect --signatures`;
  same-stem auto-discovery (`foo.dll` → `foo.pdb` beside it), and
  CodeView-path basename discovery (below).
- Exact identity verification (GUID + age) before any signature is
  read; mismatch is a hard error.
- Signatures for exported functions from `LF_PROCEDURE` /
  `LF_MFUNCTION`, matched by name, then RVA, with an ICF guard.
- Calling conventions recorded and diffed.
- Coverage `N/M` reported exactly as for DWARF.

Out of scope (explicit clean errors or documented absence, never
half-support):

- PDB 2.0 / NB10 CodeView records and Portable PDB (.NET): clean error
  naming the unsupported format. kawim's scope is the C/C++ ABI.
- Symbol-server / network fetching: kawim stays offline. The user
  downloads the PDB; kawim verifies it.
- Struct layout/size diffing, `noexcept`, default arguments: not
  recorded, same as DWARF v0.3. (PDB records more of this than DWARF;
  using it is a later design, not smuggled into v0.4.)
- Split DWARF, ARM64 constants: unrelated, unchanged.

## Library: the `pdb` crate

Use the **`pdb`** crate (getsentry/pdb), the established Rust PDB
parser, pinned to the current major version at implementation time
and recorded in `Cargo.toml`/`Cargo.lock` like every other dependency.
No second PE parser: PE structure comes from goblin, already a
dependency. The `pdb` crate is used only for the PDB file itself.

API surface this design relies on (all public, documented on docs.rs):

- `pdb::PDB::open(source)` where `source: Read + Seek`. kawim passes
  `std::io::Cursor<&[u8]>` over bytes it read itself, so file-size
  limits are enforced before parsing and no mmap is involved.
- `pdb.pdb_information()` → `PDBInformation { guid: Uuid, age: u32,
  signature: u32, .. }` for identity verification.
- `pdb.debug_information()` → `DebugInformation` (DBI stream):
  `age()`, `machine_type()`, and module iteration
  (`modules()` → `Module { module_name, .. }`), plus
  `pdb.module_info(&module)` → per-module symbol stream.
- `pdb.global_symbols()` → `SymbolTable` over the global symbol
  records (`S_PROCREF`, `S_UDT`, `S_GDATA32`, …).
- Publics: pdb 0.8.0 (pinned by spike) has no `public_symbols()`
  method; `S_PUB32` records (mangled names + section:offset + flags)
  are collected from the `global_symbols()` stream, verified in the
  spike (see "Spike results").
- `pdb.address_map()` → `AddressMap` translating PDB
  section:offset (`PdbInternalSectionOffset`) to RVA, including OMAP
  remapping when present. All RVA matching goes through
  `AddressMap::rva(...)`; hand-rolled section arithmetic is forbidden
  because OMAP (optimized binaries) would silently mis-match.
- `pdb.type_information()` → `TypeInformation`; `types.iter()` /
  `types.get(index)` yields `TypeData` variants: `Primitive`,
  `Class` (LF_CLASS/LF_STRUCTURE/LF_INTERFACE), `Union`,
  `Enumeration`, `Pointer`, `Modifier`, `Procedure`, `MemberFunction`,
  `ArgumentList`, `Array`, `Bitfield`, field-list members, etc.
  `TypeIndex` values below `0x1000` are primitives.
- `Symbol::parse()` → `SymbolData` variants: `Procedure`
  (`ProcedureSymbol`: name, type index, offset, len, flags),
  `Public` (`PublicSymbol`: name, offset, function/code flags),
  `ProcedureReference`, `Udt`, `Data`, `Local`, `Thunk`, ….
- `FallibleIterator` for all streams; every `next()` error is a clean
  kawim error with context, never `unwrap`.

Version-pinning rule: the spike records the exact `pdb` crate version
used and re-verifies each API above against it. If a needed record
kind is unparseable by the crate (it returns an error or an
`Unknown` variant), that is a spike finding with a design amendment —
not a silent skip in implementation.

## CodeView identity: GUID + age, exact, mandatory

### Reading the PE side

goblin parses the debug directory but exposes only the **first**
`IMAGE_DEBUG_DIRECTORY` entry (`pe.debug_data`), and real DLLs carry
several entries (CodeView, POGO, VC_FEATURE, REPRO, …) in no
guaranteed order. Trusting entry 0 would miss the CodeView record on
exactly the real-world binaries that matter. Therefore kawim parses
the debug directory itself, bounded and checked:

1. From goblin: optional-header data directory index 6
   (`IMAGE_DIRECTORY_ENTRY_DEBUG`: RVA + size) and the section table.
2. Map RVA → file offset through sections (same checked arithmetic as
   constants extraction; unmapped RVA = clean error if `--pdb` was
   given explicitly, "no CodeView record" otherwise).
3. Iterate `size / 28` entries (28 = `IMAGE_DEBUG_DIRECTORY` size),
   capped at 1024 entries; size not a multiple of 28 is malformed →
   clean error under explicit `--pdb`, ignored-with-no-signatures
   otherwise (see error policy).
4. For each entry with `Type == 2` (`IMAGE_DEBUG_TYPE_CODEVIEW`), read
   `SizeOfData` bytes at `PointerToRawData` (bounds-checked against
   the file). Parse the signature:
   - `RSDS` → GUID (16 bytes, Windows mixed-endian layout), age (u32
     LE), PDB path (NUL-terminated, may be absolute, may be empty).
     This is the only supported form.
   - `NB10` (PDB 2.0) or Portable PDB → record "unsupported CodeView
     format" for error reporting; not a match candidate.
5. If several RSDS entries exist (rare; some linkers emit one per
   image), they must agree on GUID+age; disagreement is a clean error
   under explicit `--pdb` and no-signatures otherwise. Picking one
   arbitrarily could verify against the wrong identity.

The PDB path from RSDS is a **hint for discovery only** (basename),
never trusted as a location and never recorded in the contract (it
leaks build-machine paths; determinism and privacy, as settled in the
DWARF design).

### Verifying the PDB side

Identity rule, following Microsoft's own validation
(`PDB1::OpenValidate4` semantics) rather than a naive equality that
would reject legitimately incrementally-linked PDBs:

- GUID: PDB info-stream GUID must equal the RSDS GUID **exactly**
  (byte-for-byte after GUID field-order normalization; compare as
  `uuid::Uuid` values, with the RSDS bytes interpreted in Windows
  GUID layout — the spike pins the byte order with a fixture whose
  GUID is known from `llvm-readobj`).
- Age: RSDS age must be **≤** PDB info-stream age, **and** the DBI
  header age, when non-zero, must equal the RSDS age exactly. (The
  info-stream age counts PDB writes and can run ahead after
  incremental links; the DBI age is the one tied to the image.)
- Any violation is a **hard error** naming both files and both
  identities (GUIDs and ages), exit 1, no contract written. Never a
  warning, never a fallback to "use it anyway", never a fallback to
  no-signatures when the user explicitly passed `--pdb`. A stale PDB
  producing wrong signatures is exactly the failure this feature must
  not have — this sentence from the original sketch is kept verbatim
  in intent.

Amendment note: the original sketch said "GUID + age must match"
without distinguishing the two ages. The rule above is the precise
form of that requirement; a PDB that Microsoft's debugger would
reject is rejected, and one it would accept for the right image is
accepted. The spike must include an incrementally-linked pair
(info age > RSDS age, DBI age == RSDS age) if one can be produced
with lld-link/MSVC; if it cannot be produced, the rule stands as
written and the untested branch is disclosed in the release notes'
limitations, not silently assumed.

### Discovery and precedence

For a PE binary, in order:

1. Explicit `--pdb <path>`: must exist, must parse, must verify.
   Any failure is a hard error. No auto-discovery fallback.
2. Same-stem sibling: `<binary-stem>.pdb` next to the binary
   (`foo.dll` → `foo.pdb`; also try the RSDS basename next to the
   binary if it differs, e.g. `foo.pdb` vs `foo_release.pdb`).
   If found, it must verify; a same-stem PDB that fails identity is a
   hard error, **not** silently ignored — silently ignoring it would
   report "no signatures" for a setup the user clearly intended to
   have signatures, and the mismatch is exactly what they need to
   know. (Contrast: no PDB found at all is the normal stripped case
   and is not an error.)
3. Nothing found: no signatures, `debug_info.kind = "none"`, coverage
   `0/M`. Not an error. This is the common vendor-DLL case.

`debug_info.origin` values for PDB: `"external-file"` for explicit
`--pdb`, `"sibling"` for auto-discovered. (DWARF origins are
`"embedded" | "external-file" | "dsym"`; `"sibling"` is new but the
field is a free string and old contracts are unaffected.)
`debug_info.kind = "pdb"`.

Wrong-flag errors, symmetric with DWARF: `--pdb` for a non-PE file is
a clean explicit error; `--debug-info` for a PE file remains a clean
explicit error (message updated to point at `--pdb`). Passing both
`--pdb` and `--debug-info` is a clean error regardless of format.

## Symbol collection

Three record sources, each with a defined role. No source is trusted
beyond its role.

### Procedure symbols (the signatures)

From per-module symbol streams (`debug_information().modules()` +
`module_info`), collect `S_GPROC32` / `S_LPROC32` (and `_ID`/`_DPC`
variants the crate parses as `ProcedureSymbol`):

- name (qualified, unmangled for C++; plain for C),
- type index → `LF_PROCEDURE` or `LF_MFUNCTION`,
- section:offset → RVA via `AddressMap`,
- code length,
- parameter names from the `S_LOCAL` records flagged `param` that
  follow the procedure record within its scope (until `S_END`),
  in order. Parameter names are display-only, never diffed as
  breaking — same rule as DWARF. If locals are absent or optimized
  away (common at `/O2` for some parameters), names are empty
  strings; the signature is still valid. Names are **never** taken
  from anywhere else, and a name count mismatch against the argument
  list truncates/pads with empty names rather than failing: names
  must not be able to break extraction.
- Thunks (`S_THUNK32`, `ThunkSymbol`) are **not** signatures: a thunk
  export (incremental-link thunk, delay-load thunk) records no
  signature from the thunk itself. If the export RVA points at a
  thunk whose target procedure is identifiable by RVA equality with
  a procedure symbol, that procedure's signature may attach by the
  normal RVA rule; otherwise the export stays unsigned. Guessing
  through thunk bytes is forbidden.

`S_LPROC32` (local/static) procedures are collected too: an exported
function can be a local symbol in its module (exported via `.def`
file or `/EXPORT`), and excluding locals would lose exactly those.
Matching rules below decide what attaches; collection is inclusive,
attachment is strict.

Assembly procedures: MASM-produced procedures typically have no type
index or a type index resolving to a procedure with no arguments and
`void`/no return information. The DWARF assembly rule applies
unchanged: a procedure whose type carries no usable signature
(no type index, type index 0 / `<no type>`, or return type
`T_NOTYPE` with zero parameters) records **no signature** and does
not count in the coverage numerator. It is unverifiable, not
"a function taking nothing".

### Public symbols (the mangled-name bridge)

From the publics stream, collect `S_PUB32` records flagged as
function/code: mangled name + section:offset → RVA. Their sole role
is matching: an export whose name equals a public symbol's name
identifies the RVA of that export's code even when the export table
RVA points at a thunk or the procedure symbol name is unmangled.
Publics carry no types and never create signatures by themselves.

### Global stream (references and UDTs)

From `global_symbols()`:

- `S_PROCREF` / `S_LPROCREF`: name + module + symbol offset. Role:
  cross-check and fallback resolution to the module procedure record
  when module iteration order or duplicate names make direct
  collection ambiguous. If a `S_PROCREF` resolves to a procedure
  already collected, it adds nothing; it never creates a second,
  possibly conflicting signature for the same procedure.
- `S_UDT`: typedef/class name → type index. Role: **declared-type
  display only**, under the strict limits in "Declared types" below.
  UDTs never affect the canonical comparison type.
- `S_GDATA32` and other data symbols: ignored in v0.4 (object
  exports get no signature, same as DWARF). Recorded here so the
  omission is a decision, not an oversight.

Duplicate procedure records for the same RVA (identical code folding,
COMDAT folding, multiple modules): see the ICF guard under Matching.
Duplicate records with the same name but different RVAs (static
functions in different modules): name matching must refuse ambiguity
(below); RVA matching is unaffected.

## Type translation: CodeView → `TypeExpr`

Every type index reachable from a matched procedure is translated
recursively, depth-capped (64, same as DWARF `MAX_TYPE_DEPTH`), with
cycle detection on the current path (aggregates render by name, so
cycles through members never recurse; cycles through pointer/
modifier chains are malformed and yield `unknown`, below).

| CodeView record | Translation |
|---|---|
| Primitive (`TypeIndex < 0x1000`) | Named, via the primitive table below |
| `LF_MODIFIER` | `Qualified(const/volatile)` around referent. No restrict bit exists; nothing to exclude — restrict simply never appears from PDB, which is why DWARF excludes it from canonical types |
| `LF_POINTER` mode=pointer | `Pointer(referent, pointer's own const/volatile)`; pointer kind (ptr32/ptr64/…) is **not** rendered — bitness is a property of the binary, already in `arch`, and rendering it would break cross-format equivalence |
| `LF_POINTER` mode=lvalue-ref / rvalue-ref | `Reference` / `RValueReference` |
| `LF_POINTER` mode=member / member-function | `unknown` (pointer-to-member has no DWARF-side canonical form in v0.3; rendering an invented form would manufacture differences). Unresolved rule applies |
| `LF_ARRAY` | `Array(element, count)` where count = byte size / element size when both are known and divide evenly; otherwise `Array(element, None)`. Array parameters decay: see below |
| `LF_CLASS` / `LF_STRUCTURE` | Named `struct <qualified name>`; `LF_CLASS` with class semantics renders `class <name>` only when the record kind is LF_CLASS — see aggregate naming below |
| `LF_UNION` | Named `union <qualified name>` |
| `LF_ENUM` | Named `enum <qualified name>: <underlying canonical>` — underlying type is part of the ABI and is recorded, exactly as DWARF renders `enum Mode: unsigned int` |
| `LF_PROCEDURE` | `Function { ret, params, variadic }` (function-pointer target) |
| `LF_MFUNCTION` | As a parameter type (pointer to member function): `unknown`, same reason as member pointers. As a procedure's own type: the signature itself (below) |
| `LF_BITFIELD` | Only valid inside field lists; as a parameter/return type it is malformed → `unknown` |
| `LF_ALIAS` | Follow to referent for canonical type; alias name is a declared-type candidate under the UDT rules below |
| Forward reference aggregate | Named by its qualified name; the definition record is **not** expanded (members are not diffed in v0.4). Forward-ref vs definition of the same name render identically, so `/Z7` vs `/Zi` or header-order differences cannot create false changes |
| Anything else / unparseable / cyclic / depth exceeded | `unknown`, `resolved: false` |

### Primitive table

CodeView primitives map to the same canonical names DWARF produces.
The table is exhaustive for the primitives a C/C++ compiler emits and
unit-tested entry by entry, like the DWARF synonym table. Settled
entries (spike confirms each against real output; additions follow
the same rule — observed, then added, never guessed):

- `T_VOID` → `void`, `T_BOOL08` → `bool`, `T_CHAR` → `char`,
  `T_RCHAR` → `char`, `T_UCHAR` → `unsigned char`,
  `T_WCHAR` → `wchar_t`, `T_CHAR16` → `char16_t`,
  `T_CHAR32` → `char32_t`, `T_CHAR8` → `char8_t`
- `T_SHORT` → `short`, `T_USHORT` → `unsigned short`,
  `T_LONG` → `long`, `T_ULONG` → `unsigned long`,
  `T_QUAD` → `long long`, `T_UQUAD` → `unsigned long long`,
  `T_INT4` → `int`, `T_UINT4` → `unsigned int`,
  `T_INT8` → `long long`, `T_UINT8` → `unsigned long long`
- `T_REAL32` → `float`, `T_REAL64` → `double`,
  `T_REAL80` → `long double` (x87; DWARF side renders `long double`
  for the same source type on x86 — spike verifies),
  `T_REAL128` → `long double` is **not** assumed: quad precision has
  no MSVC source type; if observed, it renders `unknown` until a
  fixture proves the equivalence
- `T_HRESULT` → `long` is **not** assumed either: `HRESULT` is a
  typedef in source and normally arrives as `long`; the primitive
  form, if observed, renders `unknown` until proven
- Pointer primitives (`T_32PVOID`, `T_64PVOID`, `T_PVOID`, …) →
  `Pointer(Named("void"))` with the pointee primitive translated
  recursively (`T_64PCHAR` → `char*`, etc.), never a special string
- `T_NOTYPE` / `<no type>` → the variadic marker in argument lists;
  anywhere else → `unknown`

The `__int64` spellings need care: clang-cl emitted
`unsigned __int64` for `size_t` on x64 (primitive `T_UINT8`-family),
while the DWARF side resolves `size_t` to `unsigned long` on LP64
and would resolve it to `unsigned long long` on LLP64/Windows. For
cross-format equivalence the canonical form must be one string:
`long long` / `unsigned long long` (the table above). A source-level
`__int64` parameter and a `long long` parameter are the same ABI type
and correctly compare equal; the declared-type display may show
`__int64` only if a UDT/alias actually records it (it normally does
not). This is a deliberate canonicalization, recorded here so it is
not re-decided silently.

### Aggregate naming

DWARF renders `struct Point`, `class Widget`, `union Value`,
`enum Mode: unsigned int`, with qualified names (`demo::Widget`
inside the name). PDB records carry the qualified name without the
keyword (`Point`, `demo::Widget`) and the keyword in the record kind.
Translation therefore prefixes by kind: LF_STRUCTURE → `struct `,
LF_CLASS → `class `, LF_UNION → `union `, LF_ENUM → `enum ` +
`: underlying`. Known asymmetry, accepted and bounded: C++ `struct`
vs `class` is not an ABI distinction, but DWARF distinguishes them by
tag and PDB by record kind, and both compilers record the source
keyword — so the same source yields the same prefix on both sides.
Changing `struct` to `class` in a header between versions would read
as a type change on both DWARF and PDB today; that is pre-existing
v0.3 behavior, not a PDB regression, and fixing it belongs to a
separate canonicalization design if ever wanted.

Anonymous aggregates: PDB names them `<unnamed-type-…>` /
`__unnamed` variants depending on compiler. DWARF renders
`struct <anonymous, N bytes>`. For equivalence, any aggregate whose
name matches the unnamed patterns renders
`struct <anonymous, N bytes>` (kind prefix accordingly) with byte
size from the definition record when known, else
`struct <anonymous>`. The spike enumerates the actual unnamed
spellings from clang-cl and MSVC; patterns not observed are not
invented — an unrecognized name renders verbatim and follows the
normal comparison rules.

Template names arrive pre-rendered (`std::vector<int>`) in both
formats; `collapse_whitespace` normalization applies identically.

### Declared types: the honest asymmetry

DWARF preserves typedefs: `declared_type: "size_t"`,
`type: "unsigned long"`, `resolved: true`. **PDB procedure types do
not.** The argument list references the underlying type index
directly (verified above: `size_t` → `unsigned __int64` primitive,
`my_size` → `unsigned long` primitive). `S_UDT` records prove a
typedef exists somewhere in the program; they do not prove a given
parameter was declared with it. Attaching `size_t` to a parameter
because an S_UDT named `size_t` points at the same primitive would be
guessing — `unsigned long long` parameters declared without the
typedef would be mislabeled, and two parameters of the same primitive
with different typedefs would be indistinguishable. Under the user
principle, kawim does not guess.

Settled semantics for PDB signatures:

- `declared_type` = the canonical rendered type (same string as
  `type`), except where a type record itself carries a declared name
  that is part of the type, not a typedef: aggregates and enums
  (already in the canonical string). `restrict` never appears.
- `resolved: true` whenever translation succeeded, because the
  canonical type is fully proven by the type record — there is no
  unresolved typedef layer. `resolved: false` only for `unknown`
  translations (member pointers, unparseable records, cycles).
- Consequence for diffing, stated plainly: a typedef rename
  (`size_t` → `my_size`, same underlying type) is invisible from PDB
  — correctly compatible, since the ABI did not change. A typedef
  retarget (`handle_t`: `unsigned long` → `void*`) **is** visible,
  because the underlying type in the argument list changes. The
  both-differ rule still applies mechanically: with
  `declared_type == type` on the PDB side, a real type change differs
  in both and is breaking; an internal aggregate tag rename with
  unchanged public typedef is the one case where PDB cannot reproduce
  DWARF's compatible verdict, because PDB never recorded the public
  typedef name on the parameter. If the tag itself is renamed, the
  canonical string changes and verify reports breaking. This is a
  known, bounded false-positive risk inherent to the PDB format, not
  to kawim's reading of it; it is disclosed in README limitations.
  Mitigation considered and rejected: reconstructing declared types
  from S_UDT by type-index equality — rejected as guessing, above.
  The spike measures how often exported signatures in a real PDB
  contain aggregate parameters whose names are internal tags
  (`*_st` pattern) to size the risk with data.
- Cross-format consequence: the same source extracted via DWARF and
  via PDB yields identical canonical `type` strings (the equivalence
  test asserts this) but may differ in `declared_type` (`size_t` vs
  `unsigned long long`). Contracts are therefore **not** byte-equal
  across formats, and verify of a PE binary against an ELF-extracted
  contract (or vice versa) is not a supported workflow — contracts
  are per-binary-lineage, as they already are in practice. The
  equivalence test compares canonical types, parameter counts,
  variadic, class, and calling-convention-normalized forms, not whole
  contracts.

### Calling conventions

`LF_PROCEDURE` / `LF_MFUNCTION` carry a CodeView calling-convention
byte. Mapping to contract strings (exhaustive for values a C/C++
compiler emits; anything else → `unknown` convention recorded
verbatim as `cv-<n>` so a change is still diffed, never dropped):

| CodeView | Contract string |
|---|---|
| `CV_CALL_NEAR_C` `0x00` (cdecl) | `cdecl` |
| `CV_CALL_NEAR_FAST` `0x04` | `fastcall` |
| `CV_CALL_NEAR_STD` `0x07` | `stdcall` |
| `CV_CALL_THISCALL` `0x0b` | `thiscall` |
| `CV_CALL_CLRCALL` | `clrcall` |
| `CV_CALL_VECTORCALL` `0x18` | `vectorcall` |
| `CV_CALL_NEAR_SYS` | `syscall` |
| others | `cv-<decimal>` |

x64 reality: MSVC and clang-cl emit `cdecl` for the unified x64
convention (verified in fixture). It is recorded as-is; both sides
record the same way, so diffing is exact. `__vectorcall` on x64 is
real and distinct and records `vectorcall`. On x86, `stdcall` /
`fastcall` / `thiscall` are ABI-distinct and a change is breaking
under the existing rule (both recorded, different → breaking).
DWARF rarely records a convention (`null`), and null-vs-value is not
a change — so a DWARF contract verified against a PDB binary does
not manufacture convention changes. `this` adjustment
(`LF_MFUNCTION.this_adjust`) is **not** recorded: it is a property of
the class layout/inheritance, not of the exported function's
interface as kawim models it, and DWARF has no counterpart field.
A change in this-adjustment without any signature change is a layout
change, belonging to the future layout design. Recorded here as a
decision, with the spike confirming non-zero values occur only for
multiple-inheritance member functions.

### Member functions and `class`

`LF_MFUNCTION` class type → `class: "<qualified name>"` (no keyword
prefix; DWARF records `demo::Widget` the same way). The implicit
`this` is never a parameter; `LF_MFUNCTION` argument lists already
exclude it (verified: `add(int)` has one argument). Const-ness of
the method lives in the `this` type (`const Widget*`); DWARF v0.3
does not record method const-ness either, so v0.4 does not invent a
field for it — a const→non-const method change is invisible in both
formats today, disclosed as a shared limitation, not a PDB one.
Static member functions arrive as `LF_MFUNCTION` with no `this` type
(verified) or as `LF_PROCEDURE` depending on compiler; both attach
with `class` set when the class type is present, `null` otherwise.
Overloads are distinct exports (distinct mangled names, distinct
RVAs) and attach independently; no demangling is performed anywhere
in matching or display. The exported name in the contract stays the
mangled name, exactly as DWARF keeps the linkage name.

### Variadic and argument-list edge cases

- Trailing `<no type>` argument → `variadic: true`, argument dropped
  (verified shape). `<no type>` anywhere else → that parameter is
  `unknown`, `resolved: false`.
- Empty argument list and single `void` argument both mean zero
  parameters, `variadic: false`. (C `f()` unspecified-args has no
  distinct PDB encoding from `f(void)` in procedure types; kawim
  records what the debug info proves.)
- Argument count in `LF_PROCEDURE` must match the `LF_ARGLIST`
  length; mismatch is malformed → the signature is `unknown`-grade:
  no signature recorded for that export (unverifiable), extraction
  of other exports continues. One bad record must not sink the file,
  and must not produce a guessed signature either.
- Array parameters: CodeView records the declared array type where
  DWARF records the decayed pointer (spike verifies per compiler).
  Canonicalization rule, settled now: a parameter whose translated
  type is `Array(elem, _)` at the top level renders as
  `Pointer(elem)` in both `type` and `declared_type`, matching C
  parameter decay and the DWARF side. Without this, every
  `int values[16]` parameter would false-diff across formats.
  Return types and nested arrays are unaffected.

## Matching exports to procedures

Exports come from goblin's PE export table as today (named exports
only; ordinal-only exports are skipped by existing code and stay
skipped). Each export has a name and an RVA. Matching order, first
success wins, `matched_by` recorded:

1. **Exact name** (`matched_by: "name"`): export name equals a
   procedure symbol name, and that name is unique among procedure
   symbols. This is the C path (`process` == `process`) and the
   `extern "C"` path. Decorated x86 C names (`_process@8` stdcall,
   `_process` cdecl) do **not** equal procedure names; they fall
   through to RVA matching rather than being undecorated by string
   surgery — undecoration rules have enough edge cases (fastcall
   `@f@8`, vectorcall `f@@8`) that a wrong strip could attach the
   wrong signature, while RVA matching is exact. No demangling, no
   undecoration, anywhere.
2. **RVA** (`matched_by: "address"`): export RVA equals a procedure
   symbol's RVA (via `AddressMap`), or equals a public symbol's RVA
   whose name equals the export name and whose RVA then equals a
   procedure's RVA (the thunk-bridge case). This is the primary C++
   path (mangled export, unmangled procedure name, same RVA —
   verified shape) and the decorated-x86 path.
3. No unique-name fallback beyond rule 1. DWARF needed a guarded
   unique-C-name fallback because addresses could be absent; PDB
   procedure symbols always carry section:offset, so RVA is always
   available and a looser name rule would only add risk.

**ICF guard (analogue of the DWARF guard):** if more than one
distinct procedure symbol shares the candidate RVA (identical COMDAT
folding under `/OPT:ICF`, the default in release links), RVA matching
is refused for that export unless exactly one of those procedures
also matches by exact name (rule 1 already handled that case) — the
export stays without a signature rather than risk attaching another
function's. Folded functions genuinely share code; their signatures
may differ, and picking one would be guessing. The spike measures
ICF frequency on a real PDB (procedures sharing an RVA among
exports) to size the coverage cost. Name-matched signatures are
unaffected by folding.

**Ambiguity refusals, all-or-nothing per export:** duplicate
procedure names (rule 1 refuses, rule 2 may still attach), duplicate
public names with different RVAs (bridge refuses), procedure RVA
matching multiple exports (each export evaluates independently; two
exports at one RVA with one procedure attach the same signature to
both — that is correct, they are aliases of one function — unless
the ICF guard above triggered). Every refusal leaves the export
unsigned and counts against coverage; refusals are never errors.

Forwarded exports (`reexport` in goblin, e.g. `NTDLL.RtlFoo`) have
no code in this image: no signature, counted in coverage denominator
as today (kind `export`). Delay-load and bound imports are not
exports and are untouched.

Signature storage is per `(name, arch)` group as today; PE has one
arch per file, so this is mechanical. Coverage denominator is
exported function-like groups (`function | ifunc | export` kinds),
numerator those with a usable signature — identical accounting to
DWARF, so `--min-signature-coverage` and strict mode behave the same
on PE.

## Errors and hostile-input limits

Error policy, by how the PDB was reached:

| Situation | Explicit `--pdb` | Auto-discovered sibling | No PDB |
|---|---|---|---|
| PDB file missing/unreadable | hard error | n/a (not discovered) | no signatures |
| Not a PDB (bad MSF magic) | hard error | hard error | — |
| GUID/age mismatch | hard error | hard error | — |
| PE has no CodeView record | hard error ("binary carries no CodeView identity to verify against") | hard error if sibling exists (cannot verify → cannot trust) | no signatures |
| NB10 / Portable PDB | hard error naming format | hard error naming format | no signatures |
| Truncated/corrupt streams | hard error with stream context | hard error | — |
| One malformed type/procedure record | that export unsigned; extraction continues | same | — |

Rationale for hard errors on auto-discovery: a sibling PDB is a
statement of intent by whoever laid out the directory. Silently
ignoring a mismatched one reports coverage 0/M with no explanation
and invites the user to trust a verify that never saw signatures.
The error message always names the binary, the PDB, and both
identities, and says how to proceed (remove the PDB, or pass the
correct one with `--pdb`). There is no `--force-pdb` escape hatch in
v0.4; adding one would need its own design argument against the
stale-PDB failure mode.

Limits (mirroring `src/dwarf.rs` caps; exceeding any is a clean
error, never OOM or panic):

- PDB file size ≤ 2 GiB (`MAX_DEBUG_BYTES` parity), checked from
  metadata before reading; read fully into memory as `Cursor`.
- Procedure symbols collected ≤ 2,000,000; public symbols ≤
  2,000,000; UDTs ≤ 2,000,000; modules ≤ 100,000.
- Parameters per signature ≤ 1024 (contract validation already
  enforces this on read; extraction enforces it on write).
- Type translation depth ≤ 64; argument-list length ≤ 1024;
  debug-directory entries ≤ 1024; RSDS path length ≤ 32 KiB and
  only its basename is ever used.
- All offset/RVA arithmetic checked (`checked_add` etc.); section
  mapping failures are clean errors or unsigned exports per the
  table, never wraps.
- The `pdb` crate's own parse errors are wrapped with context
  (`cannot parse PDB '<path>': …`) and never `unwrap`ed. Fuzz-style
  hostile fixtures (truncated at every stream boundary, absurd
  counts, cyclic type indices, GUID-flipped) extend the existing
  malformed-input suite; zero panics, no partial contract (atomic
  write already guarantees the latter).

Determinism: iteration over hash maps never reaches output; matches
are collected into the same `BTreeMap<(name, arch), Signature>` as
DWARF. Same DLL+PDB → byte-identical contract, asserted by test.

## CLI surface

No new flags. Existing flags become functional for PE:

```text
kawim extract <file.dll> [--output <file>] [--pdb <path>]
kawim verify  <file.dll> --against <contract.yaml> [--pdb <path>]
                         [--strict-signatures] [--min-signature-coverage N]
kawim inspect <file.dll> [--signatures] [--pdb <path>]
```

Help text changes: `--pdb` loses "(planned for v0.4; currently a
clean error)" and describes identity verification; `--debug-info`
error for PE points at `--pdb`. Default `inspect` output and JSON
schema unchanged; `inspect --signatures` on PE without PDB reports
coverage 0/M exactly as stripped ELF does. Exit codes unchanged
(0 ok, 2 breaking/coverage-gate, 1 error). Strict mode and coverage
gate need no changes and are tested on PE fixtures explicitly,
because "works by construction" is not a test.

## Testing plan

All required, not aspirational. Fixtures are checked in (DLL+PDB
pairs) so tests run on every CI platform, following the DWARF fixture
model; regeneration commands are documented in
`tests/fixtures/README.md`.

### Fixture generation

Two producers, both required, because clang-cl/lld-link and MSVC are
different compilers and kawim must read both:

1. **clang-cl + lld-link** (Linux host, verified feasible above):
   `clang-cl /c /Z7 /O2 fixture.c`, `lld-link /dll /debug
   /pdb:fixture.pdb /nodefaultlib /noentry`. Also `/O0` (`/Od`) and
   a `/Zi`-style variant if clang-cl supports separate PDB
   generation distinctly from `/Z7` (spike checks; if indistinguishable
   in output, one variant suffices and the README says why).
2. **MSVC `cl.exe` + `link.exe`** on the Windows CI runner: a
   checked-in batch/CMake-free script (`tests/fixtures/make_pdb_fixtures.bat`
   or PowerShell) compiles the same sources with `/Zi /O2 /LD` and
   `/Od`, producing DLL+PDB pairs that are **regenerated in CI and
   tested in place**, plus one MSVC-produced pair checked into the
   repo (generated once on the runner, committed) so Linux/macOS CI
   also test MSVC-shaped PDBs. If committing an MSVC-produced binary
   raises licensing concerns, the fallback is: Windows CI regenerates
   and tests; other platforms test clang-cl fixtures only; and the
   limitation is stated in the PR. The spike resolves which; the
   design does not silently assume either.

mingw is **not** a PDB producer (it emits DWARF in PE, or CodeView
only via `-gcodeview` + lld, which is clang/lld again) and is not
used. Fixture sources reuse `fixture.c` / `fixture.cpp` shapes
(pointers, const, typedefs, struct by value, enum, function pointer,
variadic, array parameter, namespaces, overloads, methods, static
methods, templates) with `__declspec(dllexport)` variants in
`fixture_pe.c` / `fixture_pe.cpp`, plus breakage variants mirroring
the DWARF pairs (parameter removed, return type changed, typedef
retargeted, parameter renamed).

### Required tests

- **C fixture coverage**: every exported function in the PE C fixture
  gets a correct signature (100% asserted), at `/Od` and `/O2`, from
  both producers. Expected signatures asserted string-exact,
  including `size_t` → `unsigned long long` canonical form and
  variadic handling.
- **C++ fixture**: overloads attach independently by RVA; methods
  record `class`, exclude `this`; static methods attach; template
  instantiations render normalized names.
- **Cross-format equivalence** (the v0.4 gate from the original
  design): same C source as ELF+DWARF (gcc and clang) and PE+PDB
  (clang-cl and MSVC) yields identical canonical `type` strings,
  parameter counts, variadic flags, and class fields for every
  exported function. Declared types may differ (typedef asymmetry,
  above) and the test asserts canonical equality specifically, with
  the declared-type differences enumerated in the test so they are
  reviewed, not hidden. Constructs that cannot be made to agree by
  the settled canonicalizations follow the unresolved rule until
  they can — and block release if they are common-case constructs,
  per the definition of done.
- **Identity**: wrong-GUID PDB → hard error naming both identities;
  age violations (RSDS age > info age; DBI age ≠ RSDS age) → hard
  error; correct pair via `--pdb`, via sibling discovery, via RSDS
  basename discovery; sibling mismatch → hard error; no PDB →
  coverage 0/M, exit 0; `--pdb` on ELF and `--debug-info` on PE →
  clean errors; both flags → clean error.
- **Matching**: decorated x86 stdcall/fastcall exports attach by RVA;
  ICF-folded pair (fixture built with `/OPT:ICF` and two identical
  exported functions with different signatures) → both unsigned
  unless name-matched, coverage reflects it, no wrong signature
  attached; forwarded export unsigned; duplicate static names do
  not cross-attach.
- **Classification on PE**: breakage pairs → breaking + exit 2;
  parameter rename → compatible; typedef retarget → breaking;
  PDB-vs-no-PDB verify → suspicious + exit 0 by default, breaking
  under `--strict-signatures`; coverage gate boundaries on PE.
- **Calling conventions**: x86 fixture with `__stdcall`, `__fastcall`,
  `__thiscall` (method), x64 `__vectorcall` → recorded strings exact;
  convention change pair → breaking.
- **Hostile inputs**: truncated PDB (multiple cut points), flipped
  GUID byte, absurd stream counts, cyclic type indices, PDB that is
  actually an ELF/text file, DLL with forged debug directory
  (unmapped RVA, oversized entries). Clean errors or unsigned
  exports per policy; zero panics; no partial contract.
- **Determinism**: repeated extract byte-identical; schema v1/v2
  contracts verify against PE binaries; v2 PDB contract round-trips.
- **Real-world validation** before release (spike + final): extract +
  verify on a real DLL+PDB pair (below), manually review every
  breaking verdict in a version-pair diff for false positives.

### Real-world pair: spike candidates

In preference order, with licensing/availability stated honestly:

1. **OpenSSL Windows build from source** with MSVC or clang-cl on the
   Windows CI runner (or clang-cl locally): same project as the DWARF
   validation, thousands of exports, assembly procedures present
   (the `AES_encrypt` analogue), internal-tag aggregates present.
   Build time is the cost; the spike timeboxes it. This is the
   primary candidate because redistribution is unproblematic and the
   DWARF numbers (99.80% / 100%) give a direct comparison.
2. **Microsoft symbol server** (`msdl.microsoft.com`) PDB for a system
   DLL: availability is public for debugging, but redistribution of
   the PDB/DLL pair in the repo is **not** assumed permitted; usable
   for local spike measurement only, never checked in, and the spike
   report records coverage numbers without shipping the files.
3. **Chromium / Mozilla symbol servers**: same terms caution as (2);
   local measurement only.

The spike report must state which pair was used, coverage N/M,
ICF-refusal count, assembly-procedure count, aggregate-tag risk
census, and runtime — the same measurement discipline as the DWARF
spike.

## Spike plan (before implementation)

Throwaway code outside the kawim repo (`~/workspace/kawim-spike-pdb/`),
timeboxed, nothing published. The spike answers, with measurements,
every item this design marked as a spike check:

1. `pdb` crate version pinned; API surface above verified against it
   (especially publics access and `AddressMap` OMAP behavior).
2. GUID byte order pinned against `llvm-readobj` output on a fixture.
3. clang-cl vs MSVC record-shape differences for the fixture sources
   (argument lists, array decay encoding, unnamed aggregates,
   static methods, `/Z7` vs `/Zi`, incremental-link ages if
   producible).
4. Real-world coverage on the OpenSSL Windows pair: N/M, ICF
   refusals, assembly procedures, internal-tag aggregate census,
   runtime, memory.
5. Cross-format canonical equality on the C fixture, ELF vs PE,
   listing every mismatch and its canonicalization fix or
   unresolved-rule disposition.
6. Whether an MSVC-produced fixture pair can be checked in
   (licensing) or must be CI-regenerated only.

Spike findings are written into this document as amendments before
implementation starts. If coverage on the real pair is poor
(< 95% of exported functions, excluding assembly and ICF refusals
which are counted separately), or cross-format equality fails on
common constructs, the design is revisited first — same gate as
DWARF.

## Definition of done

v0.4.0 is done only when **all** hold:

1. `cargo fmt --check` clean.
2. `cargo clippy --all-targets -- -D warnings` clean.
3. Full test suite passes on Linux, Windows, and macOS in CI, run
   completed and green — queued/skipped/cancelled does not count;
   CI annotations contain no warnings. The Windows job additionally
   regenerates MSVC PDB fixtures and runs the PDB tests against
   them; a skipped regeneration is a failure, not a pass.
4. Every test in the testing plan exists and passes, including
   cross-format equivalence and identity hard-errors.
5. README, PLAN, and CHANGELOG describe exactly what shipped,
   including the typedef/declared-type asymmetry and the
   internal-tag-rename limitation, in the same change. Stale status
   wording ("--pdb is a clean error", "PDB planned") is removed
   everywhere it appears.
6. No known false positives, no known panics on hostile inputs, no
   partial-output failure modes.
7. The change is reviewed as a whole before merge; merge only on
   green CI on all three platforms. Publishing (tag, Release,
   crates.io) only on the user's explicit approval for this release.

## Risks and false-positive analysis

- **Stale/mismatched PDB** → wrong signatures with high confidence.
  Mitigated by mandatory GUID+age verification and hard errors.
  Residual risk: a PDB with correct identity but post-processed
  contents (stripped publics, `pdbcopy` private-to-public) — identity
  still verifies, coverage drops, signatures present are still the
  linker's. Acceptable; coverage reporting makes it visible.
- **ICF folding** → attaching a folded twin's signature. Mitigated by
  the ICF guard; cost is coverage, measured in the spike.
- **OMAP remapping** → RVA mismatch on optimized binaries. Mitigated
  by mandatory `AddressMap` use; spike verifies on a real optimized
  DLL, not only fixtures.
- **Internal aggregate tag rename** → false breaking (typedef name
  absent from PDB parameters). Inherent to the format; disclosed;
  census in spike sizes it. Not mitigated by guessing from S_UDT.
- **Typedef invisibility** → false negative on typedef rename.
  Correct behavior (ABI unchanged); retargets are still caught.
- **Compiler record-shape drift** (clang-cl vs MSVC, future MSVC) →
  unparseable records degrade to unsigned exports / `unknown`, never
  to invented signatures. Fixture tests from both producers pin the
  current shapes.
- **x86 decoration** → name mismatch. Mitigated by RVA matching; no
  undecoration guessing.
- **Method const-ness / this-adjust / noexcept changes** → invisible.
  Shared with DWARF v0.3; disclosed limitations, future design.
- **Hostile PDB** → parser panics/OOM. Mitigated by caps, checked
  arithmetic, wrapped errors, hostile fixtures. The `pdb` crate is
  memory-safe Rust; residual risk is logic-level (absurd counts),
  covered by caps.

## Rejected alternatives

- **Demangle/undecorate to match by name**: rejected. RVA matching is
  exact and always available; demangling adds a dependency and a
  class of wrong-attachment bugs for zero coverage gain.
- **Reconstruct declared typedefs from S_UDT**: rejected as guessing
  (see Declared types). Display nicety is not worth false labels.
- **Warn-and-continue on identity mismatch**: rejected. It reopens
  the stale-PDB failure mode the feature exists to prevent.
- **Symbol-server fetching built in**: rejected for v0.4. kawim stays
  offline; fetching also raises redistribution/terms questions per
  server. Users fetch; kawim verifies.
- **`object` crate for PE parsing**: rejected; goblin plus a bounded
  manual debug-directory walk covers the need, consistent with the
  DWARF decision against a second parser.
- **Hand-rolled PDB/MSF parser**: rejected. MSF + TPI + DBI is a
  large, sharp-edged format; the `pdb` crate is maintained and
  battle-tested by Sentry's symbolication stack.
- **Recording `this_adjust` / method const-ness in new schema
  fields**: rejected for v0.4. Schema v2 stays frozen; layout-adjacent
  facts belong to the layout design with DWARF parity considered.

## Milestones

1. **Spike** (this document's spike plan) → findings folded in as
   amendments.
2. **v0.4.0 — PDB complete**: `src/pdb.rs`, CLI wiring, fixtures from
   both producers, full testing plan, real-world validation, docs.
3. **Later, separate designs**: struct layout/size diffing (DWARF +
   PDB), split DWARF, ARM64 constants, debuginfod/symbol-server
   fetching. Each with its own design and definition of done.

## Spike results (2026-12-27)

Throwaway prototype in `~/workspace/kawim-spike-pdb/` (pdb crate
**0.8.0** pinned, goblin 0.9, kawim's own `signature.rs` renderer
included by path), clang-cl/lld-link 23.1.8 fixtures, nothing
published, no kawim code changed. Gate verdict: **pass with
amendments** — real coverage 100%, cross-format equality holds modulo
enumerated data-model differences (below); no common construct failed
for a PDB-reading reason.

### Measurements

- C fixture (mirror of DWARF `fixture.c`, `__declspec(dllexport)`):
  **10/10** signatures at `/Od` and `/O2`, `/Z7` and `/Zi` identical.
- C++ fixture: **9/9** at `/Od` and `/O2` (overloads, const methods,
  static method, template, references; implicit copy/move assignment
  operators of a dllexported class are also exported and signed).
- Extra constructs: **10/10** (union, nested unnamed struct, anonymous
  typedef struct, `__vectorcall`, `wchar_t`, `long double`, `void()`,
  array parameter, `const char* const*`).
- x86 decorated: **4/4** by RVA (`_std_add@8`, `@fast_add@8`,
  `cdecl_add` by name); x86 C++ method `thiscall` byte `0x0b`, static
  method `cdecl`.
- ICF: two identical C functions folded to one RVA attach correctly
  by exact name; two identical C++ methods folded to one RVA are
  **refused** by the ICF guard (0/6 signed in that fixture, no wrong
  signature) — guard works as designed.
- Assembly export (llvm-ml64, no CodeView procedure): unsigned,
  counted in denominator, no invented signature.
- Real pair: OpenSSL Windows cross-build was **blocked locally**
  (`Configure VC-WIN64A` refuses non-Windows perl; no MSVC CRT
  headers on host). Substitute real pair built from official
  mbedTLS 3.6.2 source with clang `--target=x86_64-pc-windows-msvc
  -gcodeview` + lld-link `/debug /opt:icf,ref` (101/108 library files;
  7 platform files excluded, CRT/platform stubs not exported):
  **1190/1190 exported functions signed (100%)**, 0 ICF refusals,
  0 unknown parameters, ~25 ms extraction. Internal-tag census:
  **186/1190 exports (15.6%)** contain a `*_s` aggregate tag parameter
  (142 tag parameters, mostly PSA `psa_*_s` behind `*_t` typedefs) —
  the disclosed tag-rename false-positive risk is real and sized,
  not hypothetical.
- GUID byte order pinned: RSDS bytes interpreted in Windows
  mixed-endian layout equal both `llvm-readobj` PDBGUID and the PDB
  info-stream GUID (`6042AA07-2D3C-B6D5-…` fixture).
- Publics: pdb 0.8.0 has **no `public_symbols()` method**;
  `S_PUB32` records arrive in the `global_symbols()` stream
  (mbedtls: 3553 publics, 1248 function-flagged). Design amended:
  collect publics from the global stream.
- Calling-convention bytes observed: `cdecl 0x00`, `fastcall 0x04`,
  `stdcall 0x07`, `thiscall 0x0b`, `vectorcall 0x18` — the table's
  names stand, these byte values are now pinned (an earlier draft
  guess of vectorcall `0x0b` was wrong; `0x0b` is thiscall).
- Primitive pinning: `int` arrives as `T_INT4` (`I32` → `int`),
  `long` as `T_LONG` (→ `long`), `unsigned` as `T_UINT4`,
  `size_t` as `T_UQUAD` (→ `unsigned long long`). Conflating
  `I32`/`Long` renders every `int` as `long` — table must keep them
  distinct, as written.
- Array parameters arrive already decayed (`int*`) from clang-cl; no
  `LF_ARRAY` parameter observed. Decay rule stays as a guard.
- Unnamed aggregates: nested unnamed is `Outer::<unnamed-tag>`;
  a typedef'd anonymous struct is named by the typedef
  (`struct anon_point_t`), **not** `<unnamed-…>`. DWARF renders the
  latter `struct <anonymous, 8 bytes>` — enumerated mismatch below.
- `/Z7` vs `/Zi`: indistinguishable in the linked PDB (same streams,
  same signatures); one fixture variant suffices.
- Incremental link: lld-link regenerates the GUID and keeps age 1 on
  relink, so info-age > RSDS-age could not be produced locally; that
  branch remains MSVC-only unverified, disclosed per design.
- Member pointers / pointer-to-member-function render `unknown`,
  `resolved: false`, as designed. `enum class Color : unsigned char`
  renders `enum demo::Color: unsigned char`. `class` vs `struct`
  keyword follows record kind.
- Parameter names: `S_LOCAL` param records include a leading `this`
  for member functions, and at `/O2` inlined callees' locals pollute
  the list (509/1190 mbedTLS exports had more names than parameters;
  first-N names were correct in spot checks). Amendment: drop a
  leading `this` when the type is `LF_MFUNCTION` with a this-pointer,
  then truncate to the argument count (pad with empty names).
- Data exports (vtables `??_7…@@6B@`) are unsigned and would inflate
  the coverage denominator; DWARF excludes object symbols.
  Amendment: classify PE exports whose RVA lies in a non-executable
  section (or whose public symbol is not code/function-flagged) as
  data and exclude them from the function denominator.
- `LF_POINTER` attributes carry a restrict bit (design said only
  `LF_MODIFIER` lacks one). Amendment: pointer restrict is excluded
  from canonical rendering, same as DWARF; `const char* restrict`
  parameter arrived without it from clang-cl regardless.

### Cross-format equivalence (ELF/DWARF vs PE/PDB, same source)

Identical canonical types for: pointers/const/volatile, struct by
value, function pointer, variadic, bool, references, overloads,
methods + `class`, static method, template, union, array decay,
`const char* const*`, `void()`. Enumerated differences, all
data-model or pre-existing DWARF behavior, none a PDB-reading error:

1. `size_t`: DWARF/LP64 `unsigned long` vs PDB/LLP64
   `unsigned long long` (checksum, process, Widget::compute).
2. Plain `enum` underlying: clang/ELF `unsigned int` vs clang-cl
   `int` (set_mode).
3. `wchar_t`: ELF canonical `int` (4-byte) vs PDB `wchar_t` (2-byte).
4. `long double`: ELF `long double` (x87 80-bit) vs PDB `double`
   (MSVC semantics).
5. Anonymous typedef struct: DWARF `struct <anonymous, 8 bytes>` vs
   PDB `struct anon_point_t`.
6. `use_widget` parameter: DWARF `struct Widget*` (unqualified,
   pre-existing DWARF rendering) vs PDB `struct demo::Widget*`.
   (Resolved in local v0.6.0: DWARF names are namespace-qualified.)

Amendment: the equivalence test asserts canonical equality modulo
exactly this enumerated list (each entry justified in the test), not
byte equality across data models. Contracts remain per-lineage.

### Still unverified (Windows CI / MSVC)

Update: MSVC record shapes are now CI-regenerated and asserted on
Windows (PR #9 onward). Still unverified: OMAP remapping on a real MSVC
optimized DLL (lld emits no OMAP); incremental-link age pair;
MSVC unnamed-aggregate spellings; whether an MSVC-produced fixture
pair may be checked in (licensing) or must be CI-regenerated;
OpenSSL Windows pair coverage (assembly procedures, `*_st` tags) —
mbedTLS substitute measured 100% but has no assembly exports.
