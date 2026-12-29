# Design: DWARF/PDB signature extraction

Status: **v0.3.0 (DWARF) implemented and published** (merged to `main`
in PR #2 after Linux/Windows/macOS CI success; GitHub Release `v0.3.0`
and crates.io publication followed); **v0.4.0 (PDB) implemented and published** (see
[design-pdb-signatures.md](design-pdb-signatures.md), which
supersedes the PDB sketch below). The
spike amendments below are folded into the relevant sections.

## User principle

**Everything shipped must be ready and error-free.** Concretely:

- No known false positives are accepted as "documented behavior".
  If a case can produce a wrong verdict, it is handled correctly or
  reported as unverifiable — never guessed.
- No feature ships half-wired: CLI, contract schema, verify
  classification, report formats (text/Markdown/JSON), docs, and
  tests land together or not at all.
- `main` stays green: format check, Clippy with warnings denied, and
  the full test suite pass on Linux, Windows, and macOS before merge.
  A queued, skipped, or cancelled CI run is not a pass.
- Errors are clean and actionable. Malformed binaries, malformed
  debug info, and mismatched PDBs produce a clear message and a
  non-zero exit — never a panic, never a partial contract file.
- Output is deterministic: same input, byte-identical contract.

## Why

kawim v0.2.0 knows which symbols a binary exports, their GNU versions,
sizes, and immediate constants. It cannot see the interface callers
actually compile against: parameter types, return type, calling
convention. A vendor can change `int process(const char*, size_t)` to
`int process(const char*)` and v0.2.0 reports nothing breaking.

Debug info carries exactly that interface:

- **DWARF** (ELF `.debug_*` sections, Mach-O `__DWARF` segment,
  external `.dSYM` bundles, split `.dwp`/`.dwo`): `DW_TAG_subprogram`
  DIEs with `DW_AT_type` (return type) and `DW_TAG_formal_parameter`
  children.
- **PDB** (separate `.pdb` file referenced by a PE's CodeView debug
  directory): `S_GPROC32`/`S_LPROC32` symbols whose type index
  resolves to `LF_PROCEDURE`/`LF_MFUNCTION` records (return type,
  argument list, calling convention).

Extracting signatures turns verify's breaking-change detection from
surface-level to ABI-level, and unlocks struct size/layout diffing
later from the same type graph.

## Honest constraints

1. **Debug info is optional in the real world.** Stripped vendor
   libraries and DLLs shipped without PDBs are the common case.
   Signatures are enrichment layered on the v0.2.0 contract, never a
   requirement; kawim stays fully useful with zero signatures.
2. **Absence of evidence is not a change.** Signature in the contract
   but no debug info in the new binary = `suspicious`
   ("signature unverifiable"), never `breaking`. The reverse is
   `compatible`/informational.
3. **Every signature records provenance**: source (`dwarf`/`pdb`) and
   match method (`linkage_name`/`address`/`name`).
4. **Coverage is always reported** ("signatures for N/M exported
   functions") in extract and verify output, all formats.
5. **No guessing.** An unresolvable type is recorded as `unknown`
   with its raw name when available, and any comparison involving
   `unknown` is `suspicious`, not breaking and not compatible.

## Contract schema v2

- `extract` always writes **schema_version: 2**.
- `verify` accepts **1 and 2**; v1 contracts have no signatures and
  signature diffing is skipped for them. This is tested.
- `signature` is an optional per-symbol field, omitted when absent,
  so contracts for stripped binaries differ from v1 only in the
  version number and the `debug_info` block.

```yaml
source:
  file: libfoo.so
  format: ELF
  debug_info:
    kind: dwarf            # none | dwarf | pdb
    origin: embedded       # embedded | external-file | dsym | split
    signatures: 812        # exported functions with a signature
    functions: 940         # exported functions total
symbols:
  - name: process
    kind: function
    binding: global
    size: 412
    constants: ["0x1000"]
    signature:
      source: dwarf
      matched_by: linkage_name
      class: null          # containing class for member functions
      return_type: "int"
      return_declared_type: "int"
      return_type_resolved: true
      parameters:
        - name: input
          type: "const char*"
          declared_type: "const char*"
          resolved: true
        - name: length
          type: "unsigned long"
          declared_type: "size_t"
          resolved: true
      variadic: false
      calling_convention: null
```

Settled schema decisions:

- **Types are canonical strings**, not a nested AST: contracts stay
  human-diffable and stable across kawim versions.
- **Typedefs are resolved for comparison, preserved for display.**
  `type` holds the resolved canonical type used by verify;
  `declared_type` holds what the header/debug info declared
  (`size_t`). `size_t` ↔ `unsigned long` on LP64 is therefore
  correctly *not* a change, while reports still show the familiar
  name. If resolution cannot prove the underlying type, `type`
  falls back to the declared name **and the explicit `resolved:
  false` flag says so** (`return_type_resolved` for the return
  type). Verify never infers resolution from the string: `size_t`
  with `resolved: false` compared against `unsigned long` with
  `resolved: true` is `suspicious` (unverifiable), while the same
  pair with both resolved is a proven non-change. Identical
  `type` + `declared_type` on both sides is no change regardless of
  the flag; any difference where either side is unresolved is
  `suspicious`, never breaking. This identical-text rule is a
  deliberate trade-off, recorded here so no later reviewer redecides
  it silently: if a typedef's target changed internally *and*
  resolution failed on both sides, kawim reports no change — a
  theoretical false negative accepted to guarantee zero false
  positives, with the reported signature coverage and the
  `resolved: false` flags making the blind spot visible in every
  report.
- **Member functions** record `class: "Widget"` separately; the
  symbol name stays the exported (mangled) name. The implicit `this`
  is never a parameter.
- **Parameter names** are recorded for readability and never diffed
  as breaking; a rename is at most an informational note.
- **`calling_convention: null`** means not recorded / platform
  default. Null-vs-value is not a change; value-vs-different-value
  is breaking.
- No paths and no PDB GUIDs are recorded in the contract
  (determinism and privacy). PDB identity is verified at extract
  time.
- Contract writing is **atomic**: write to a temporary file in the
  target directory, then rename. A failed extract leaves no partial
  or truncated contract behind.

## Canonical type rendering

One renderer shared by DWARF and PDB: the same C/C++ type produces
the same string from both sources. This equivalence is covered by
tests using equivalent C fixtures compiled to ELF+DWARF and PE+PDB.

- Base types: debug-info name, resolved through typedefs for `type`
  as described above, then normalized through a fixed synonym table
  so compiler spelling differences cannot create false changes:
  `signed int`/`signed` → `int`, `long int` → `long`,
  `long long int` → `long long`, `short int` → `short`,
  `unsigned` → `unsigned int`, `long unsigned int` →
  `unsigned long`, `long long unsigned int` →
  `unsigned long long`, `short unsigned int` → `unsigned short`,
  `__int128 unsigned` → `unsigned __int128`, `_Bool` → `bool`
  (additions observed on OpenSSL in the spike). The table is exhaustive
  for C/C++ fundamental types and unit-tested entry by entry; a base
  type name outside the table and outside known platform types is
  kept verbatim and, if it differs across versions, follows the
  unresolved rule rather than guessing equivalence.
- Qualifiers in fixed order (`const`, `volatile`), then the type;
  pointers append `*` with their own qualifiers
  (`const char* const`). `restrict` is recorded in
  `declared_type` only and excluded from the canonical comparison
  type: DWARF can express it (`DW_TAG_restrict_type`, DWARF 3+) but
  PDB `LF_MODIFIER` has no restrict bit, and compilers differ in
  emitting it, so comparing it would manufacture false changes
  across toolchains. A restrict-only difference is reported as an
  informational note, never breaking. The gcc-vs-clang fixture
  (below) must prove this handling before v0.3 ships.
- References `T&` / `T&&`; arrays `T[N]` / `T[]`;
  function pointers `R (*)(P1, P2)`, function references `R (&)(P1)`.
  Rendering is declarator-aware (a small internal type structure,
  not string concatenation): the spike showed naive rendering
  produces `int (void*, ...)*` for a function pointer. Arrays of
  pointers, pointers to arrays, and nested function pointers must
  parenthesize correctly and are unit-tested.
- `_Atomic(T)` for `DW_TAG_atomic_type` (288 DIEs in OpenSSL
  libcrypto; real, not theoretical).
- Aggregates by qualified name: `struct Point`, `union Value`,
  `enum Mode`, `class Widget`, `std::vector<int>`
  (whitespace-normalized). Anonymous aggregates render as
  `struct <anonymous, 24 bytes>` with byte size when known.
  Member/layout diffing is a separate later design; v0.3/v0.4 do not
  expand members, which also makes cyclic types (linked lists)
  safe: rendering is depth-limited and aggregates render by name.
- `void` parameter list = zero parameters; `...` sets
  `variadic: true`.
- Scope is the **C/C++ ABI**. Rust DWARF type encodings are rendered
  through the same rules; kawim does not claim Rust-level semantic
  diffing.

## DWARF extraction (v0.3)

Library: **`gimli`** for DWARF parsing. Section access via goblin,
which kawim already depends on; adding a second object-format parser
requires a written justification in the PR.

Sources, in priority order:

1. Embedded DWARF (ELF `.debug_*`, Mach-O `__DWARF`).
2. `--debug-info <path>`: a `.dSYM` bundle or a separate ELF/Mach-O
   carrying DWARF. Split DWARF (`.dwp`/`.dwo`) given explicitly is a
   clean error in v0.3.0 ("not yet supported; planned v0.3.x" —
   not delivered in v0.3.x; still unimplemented as of local v0.6.0,
   skeleton/debuglink/zstd cases now warn explicitly) —
   the spike did not prove it reliable, so it is not half-supported.
3. Auto-discovery next to the binary: `<file>.dSYM` (Mach-O).
   Split DWARF (`.dwp`/`.dwo`) was planned for **v0.3.x**, not
   v0.3.0 (not delivered there; still unimplemented as of local
   v0.6.0): the
   `.dwp` CU index is the most delicate part of gimli, and under
   this document's own definition of done it must not hold the
   first DWARF release hostage. Network fetching (debuginfod) is
   out of scope: kawim stays offline.

Algorithm:

1. Walk all compilation units; collect `DW_TAG_subprogram`
   definitions. Resolve `DW_AT_specification` and
   `DW_AT_abstract_origin` references so optimized/C++ code — where
   the concrete DIE carries locations and the abstract DIE carries
   the signature — yields one merged signature.
2. Read `DW_AT_linkage_name` (fallback `DW_AT_name`), return type
   from `DW_AT_type` (absent = `void`), parameters from
   `DW_TAG_formal_parameter` children in order, skipping
   `DW_AT_artificial` (the C++ `this`, recorded via `class` from the
   containing DIE instead), `DW_TAG_unspecified_parameters` sets
   variadic.
3. Match to exports. Spike reality: **C functions have no
   `DW_AT_linkage_name`** in gcc or clang output (0/5377 on
   libcrypto), so the real primary key for C is address; linkage
   name is the C++ path. Order: linkage name when present, then
   `DW_AT_low_pc` == export address, then unique `DW_AT_name` as
   fallback — name fallback only when the CU language
   (`DW_AT_language`) is C (or the name is unique and unmangled),
   never by demangled name alone (overloads collide). Addresses
   must resolve `DW_FORM_addrx` through `.debug_addr`
   (`gimli::Dwarf::address`): clang emits addrx, gcc emits plain
   addresses, both are mandatory. Record `matched_by`.
   **Assembly subprograms are not signatures:** a definition whose
   return type is an unnamed `DW_TAG_unspecified_type` with no
   parameters (11 in libcrypto, e.g. `AES_encrypt`) records no
   signature and does not count in the coverage numerator.
   **ICF guard:** if more than one
   subprogram shares the candidate address (identical code folding
   in lld/gold merges distinct functions onto one address), address
   matching is refused for that export — it stays without a
   signature rather than risk attaching another function's. Linkage
   name matching is unaffected and covers the normal case.
4. Fat Mach-O: each slice's DWARF attaches to that arch's symbol
   entries, mirroring per-arch constants. Within one `(name, arch)`
   group — which may hold several GNU-version entries, as
   `group_symbols` in contract.rs already models — the signature is
   a property of the group: it is stored identically on every entry
   of the group (consistent with how constants are compared per
   group), and verify compares it once per group, never once per
   version entry.
5. Inlined instances (`DW_TAG_inlined_subroutine`) are not
   definitions and are ignored. DWARF5 type units are followed via
   `DW_AT_signature`; if a referenced type unit is genuinely absent,
   the affected type is `unknown` under the no-guessing rule.

## PDB extraction (v0.4)

Library: **`pdb`** crate. CLI: `--pdb <path>`; auto-discovery of a
same-stem `.pdb` next to the DLL.

**Identity check is mandatory and exact**: the PE CodeView debug
directory GUID + age must match the PDB. Mismatch is a hard error
naming both files and both identities — never a warning, never a
silent fallback. A stale PDB producing wrong signatures is exactly
the failure this feature must not have.

Algorithm:

1. Collect `S_GPROC32`/`S_LPROC32` procedure symbols and
   `S_PROCREF` references from the global symbol stream.
2. Resolve each procedure's type index: `LF_PROCEDURE` for free
   functions, `LF_MFUNCTION` for member functions (class recorded in
   `class`; `this` is not a parameter).
3. Arguments from `LF_ARGLIST`; types rendered by the shared
   canonical renderer (primitives, `LF_POINTER`, `LF_MODIFIER`,
   `LF_CLASS`/`LF_STRUCTURE`/`LF_ENUM` by name, `LF_ARRAY`,
   `LF_PROCEDURE` for function pointers, typedef/`S_UDT` resolution
   for `declared_type`).
4. Calling convention recorded from the procedure record. MSVC x64
   emits `cdecl` for the unified x64 convention; recorded as-is —
   diffing is still exact because both sides record the same way.
5. Match to PE exports by name, falling back to RVA.

## CLI surface

```text
kawim extract <file> [--output <file>] [--filter <text>]
                     [--debug-info <path>] [--pdb <path>]
kawim verify  <file> --against <contract.yaml> [--format ...]
                     [--debug-info <path>] [--pdb <path>]
kawim inspect <file> [--filter <text>] [--json] [--signatures]
                     [--debug-info <path>] [--pdb <path>]
```

`inspect --signatures` ships in v0.3 with the rest; default inspect
output is unchanged. Passing `--pdb` for a non-PE file or
`--debug-info` for a PE file is a clean, explicit error.

## Verify classification

When both sides have a signature:

| Change | Class |
|---|---|
| Return type changed | breaking |
| Parameter count changed | breaking |
| Parameter type changed: **both** `declared_type` and canonical `type` differ, both resolved | breaking |
| Canonical type differs but `declared_type` identical (internal tag rename) | compatible (informational) |
| Variadic flag changed | breaking |
| Calling convention changed (both recorded) | breaking |
| Parameter renamed only | compatible (informational) |
| Typedef renamed, same resolved type | compatible |
| Either side `unknown` or `resolved: false` and types differ | suspicious (unverifiable) |
| Restrict-only difference | compatible (informational) |

When only one side has a signature: present→absent is `suspicious`
(unverifiable), absent→present is `compatible`. Breaking signature
changes render the full old → new signature in every format, e.g.
`process: int (const char*, size_t) -> int (const char*)`.
Exit codes unchanged: 0 ok, 2 breaking, 1 error.

## Testing plan

All of the following are required, not aspirational:

- **C fixtures** at `-O0` and `-O2` with `-g`: pointers, const,
  typedefs, struct by value, enum, function pointer, variadic,
  array parameter decay. Every exported function in the fixture must
  get a correct signature (100% fixture coverage, asserted).
- **C++ fixtures**: namespaces, overloads, methods (class recorded,
  `this` excluded), references, templates.
- **Cross-format equivalence** (v0.4, with PDB): the same C source
  as ELF+DWARF and PE+PDB yields identical canonical signature
  strings. Not applicable to v0.3.0, which has no PDB reader.
- **Cross-compiler equivalence**: the same C source compiled with
  gcc and with clang (both ELF+DWARF, same target) verifies with
  **zero changes**. This is the test that catches base-type
  spelling differences (`long int` vs `long`) and qualifier
  emission differences (`restrict`) that the cross-format test
  cannot see. Required, not optional; if a compiler pair cannot be
  made to agree by normalization, the differing construct follows
  the unresolved rule until it can. **Where it runs:** this test is
  a Linux CI job, where real gcc and real clang coexist. On macOS
  the `gcc` driver is clang, and Windows runners normally have no
  gcc, so requiring the pair there would either fake the test or
  permanently skip it — both violate the definition of done. The
  test therefore detects the actual compilers (by `--version`
  output, not by driver name) and is a required, non-skippable job
  on Linux; macOS and Windows rely on the cross-format equivalence
  test and the full unit suite. A skip anywhere else must print its
  reason and is treated as a failure in review, not a pass.
- **Breakage pairs**: one signature change per pair → breaking +
  exit 2. Parameter-rename and typedef-rename pairs → compatible +
  exit 0. Stripped-vs-unstripped → suspicious + exit 0.
- **Schema compatibility**: v1 contract verifies correctly; v2
  contract round-trips byte-identically; extract is deterministic
  across repeated runs.
- **Hostile inputs**: truncated `.debug_info`, cyclic type DIEs,
  absent type units, truncated PDB, wrong-GUID PDB, absurd counts.
  Clean errors or `unknown` handling; zero panics; no partial
  contract file left behind. Extends the existing malformed-input
  suite.
- **Real-world validation** before release: extract + verify on a
  real library with debug info (e.g. OpenSSL debug build) and on
  the same library stripped; manually review every breaking verdict
  for false positives. Any false positive found is fixed or
  reclassified before release — it does not ship as a known issue.

## Definition of done

A version (v0.3 DWARF, v0.4 PDB) is done only when **all** hold:

1. `cargo fmt --check` clean.
2. `cargo clippy --all-targets -- -D warnings` clean.
3. Full test suite passes on Linux, Windows, and macOS in CI, with
   the run completed and green — queued/skipped/cancelled does not
   count, and CI annotations contain no warnings.
4. Every test in the testing plan above exists and passes.
5. README, PLAN, and CHANGELOG describe exactly what shipped,
   including limitations, in the same change.
6. No known false positives, no known panics on hostile inputs, no
   partial-output failure modes.
7. The change is reviewed as a whole before merge; merge happens
   only on green CI.

## Milestones

1. **Spike (timeboxed, throwaway)**: gimli reads one C fixture
   end-to-end; confirms goblin section access is sufficient. The
   spike also runs immediately against a real OpenSSL debug build
   and measures signature coverage (N/M exported functions) plus a
   census of every DWARF tag/type shape the renderer meets. This
   surfaces renderer gaps — unexpected type encodings, abstract
   origins, unresolved typedefs — before the schema freezes, not
   during final real-world validation. Spike findings are written
   into this document before v0.3.0 implementation starts; if
   coverage on OpenSSL is poor, the design is revisited first.
2. **v0.3.0 — DWARF complete**: schema v2 (including the explicit
   `resolved` flags), canonical renderer with base-type synonym
   normalization, ELF + Mach-O embedded DWARF, `.dSYM`
   auto-discovery, `--debug-info`, `inspect --signatures`,
   classification, full testing plan including gcc-vs-clang
   zero-change verification, real-world validation.
3. **Split DWARF** (planned v0.3.x, not delivered; still
   unimplemented as of local v0.6.0): `.dwp`/`.dwo` auto-discovery
   with the same definition of done, shipped only when its own
   tests pass.
4. **v0.4.0 — PDB complete**: `--pdb` with exact GUID/age check,
   `LF_PROCEDURE`/`LF_MFUNCTION`, calling conventions, cross-format
   equivalence tests, Windows CI fixture.
5. **Later, separate designs**: struct layout/size diffing;
   debuginfod fetching. Each gets its own design document and the
   same definition of done.

## Spike findings (2026-12-25) — folded into the sections above

The eight amendments from this spike (matching order, addrx,
assembly signatures, both-differ rule, synonym additions, atomic
type, declarator-aware rendering, Mach-O verification gate) are
merged into the design sections above; this section remains as the
measurement record. Mach-O `__DWARF` access via goblin, unproven
by the spike, is verified in v0.3.0 by a checked-in Mach-O fixture
plus dSYM generated with clang/ld64.lld/dsymutil and exercised by
tests on every platform.

Throwaway spike in `~/workspace/kawim-spike/` (outside the kawim
repo; no kawim code changed, nothing published). Environment:
Ubuntu 24.04 x86_64, gcc 13.3.0, clang 23.1.8, rustc 1.101.0,
gimli 0.32.3, goblin 0.9.3. System OpenSSL 3.0.13 libraries are
stripped (`.gnu_debuglink` only, no dbgsym package available), so
OpenSSL 3.0.13 was built from the official source tarball with
`-g -O1` (gcc) for measurement; the built `libcrypto.so.3` /
`libssl.so.3` are kept in the spike directory.

### Coverage (measured, re-run verified)

| Target | Exported functions | Matched | Usable signatures |
|---|---|---|---|
| C fixture, gcc/clang × -O0/-O2 | 10 | 10/10 (address) | 10/10 |
| C++ fixture, gcc/clang -O2 | 3 | 3/3 (linkage + address) | 3/3 |
| OpenSSL libcrypto.so.3 (debug build) | 5377 | 5377/5377 (address) | 5366/5377 (99.80%) |
| OpenSSL libssl.so.3 (debug build) | 517 | 517/517 (address) | 517/517 |

Export counts cross-checked against `kawim inspect --json`
(libcrypto: 5377 functions + 4 version symbols; libssl: 517 + 1).
Spike runtime: 0.36 s for libcrypto (901 CUs, 31260 subprograms),
0.09 s for libssl. Coverage is excellent; the design's premise
holds on a real library.

"Usable" excludes 11 libcrypto exports whose subprogram DIEs come
from assembly compilation units (GNU AS producer, e.g.
`AES_encrypt`, `RC4`, `OPENSSL_cleanse`): return type is an unnamed
`DW_TAG_unspecified_type` and there are no parameters. These must
**not** count as signatures (see amendments).

### goblin vs `object` decision

**goblin is sufficient for ELF** and no second parser is needed:
section headers + `shdr_strtab` located every `.debug_*` section
for both gcc and clang output, and `dynsyms` gave the export list
with addresses matching `kawim inspect` exactly. gimli loaded
directly from goblin-located section slices. Not proven by this
spike: Mach-O `__DWARF` section access via goblin (no Mach-O
fixture available on this Linux host) — v0.3.0 must verify it with
a real Mach-O fixture in CI before claiming support, per the
definition of done.

### Matching realities (design amendments required)

1. **C functions have no `DW_AT_linkage_name`** in either gcc or
   clang output (0/10 fixture, 0/5377 libcrypto matched by linkage;
   all matched by address). Linkage-name matching is a C++-only
   path. The algorithm's real primary key for C is
   `DW_AT_low_pc` == export address, with unique `DW_AT_name` as
   fallback. The design text should say so, and name fallback must
   check the CU language (`DW_AT_language`) before trusting a bare
   name in C++ units.
2. **Clang emits `DW_FORM_addrx`** for `DW_AT_low_pc`; addresses
   must be resolved through `.debug_addr` (`gimli::Dwarf::address`)
   or clang-built libraries match nothing by address. GCC emits
   plain addresses. Both forms are mandatory to support.
3. **Assembly subprograms** (unspecified return type, no
   parameters) are not signatures: record no signature, exclude
   from coverage numerator, classify present→absent transitions
   involving them as unverifiable.
4. **Opaque typedefs may have no `DW_AT_type` at all**
   (`CRYPTO_RWLOCK` in 8 exported libcrypto signatures): the
   `resolved: false` path is real and exercised; those parameters
   correctly render declared-name-only.
5. **Aggregate typedef canonicalization risk**: resolving
   `BN_MONT_CTX*` to `struct bn_mont_ctx_st*` exposes internal tag
   names; an internal tag rename with unchanged public typedef
   would read as breaking. Recommended amendment: a parameter type
   is breaking only when **both** `declared_type` and canonical
   `type` differ (and both sides resolved). This also subsumes the
   typedef-rename case symmetrically.
6. **Base-type synonym table additions** observed in the wild:
   `short unsigned int` → `unsigned short`,
   `__int128 unsigned` → `unsigned __int128`,
   `long long int` → `long long` (already implied),
   `signed char` (keep; clang/gcc agree). Full observed set:
   gcc `long int`, `long unsigned int`, `long long unsigned int`;
   clang `long`, `unsigned long`, `unsigned long long`; both
   `_Bool`, `unsigned int`, `unsigned char`, `char`, `int`.
7. **`DW_TAG_atomic_type` is real** (288 DIEs in libcrypto, C11
   `_Atomic`): renderer must handle it (spike renders
   `_Atomic(T)`; cross-compiler spelling to be pinned by fixture).
8. **Function-pointer rendering needs structure**, not string
   concatenation: naive rendering produced `int (void*, ...)*`
   instead of `int (*)(void*, ...)`. The renderer should build
   declarator-aware strings (or a tiny internal type enum) even
   though the contract stores strings.

### gcc vs clang (same C fixture, -O0 and -O2)

Canonical signatures were **byte-identical** between gcc and clang
at both optimization levels after synonym normalization and
restrict exclusion (10/10 functions). Raw differences confirmed:
base-type spellings above; both compilers emit
`DW_TAG_restrict_type` for the `restrict` parameter (declared
`const char* restrict` in both), so restrict exclusion is about
PDB/cross-toolchain safety, not gcc/clang disagreement. Array
parameter `int values[16]` decays to `int*` in both. Typedef
`size_t` resolves to `unsigned long` in both. Census differences
(section sets, `DW_TAG_call_site` counts, gcc's extra declaration
DIE at -O2) do not affect signatures.

### Renderer census on libcrypto (what v0.3 must handle)

All DIE tags seen: array, atomic, base, call_site,
call_site_parameter, compile_unit, const, dwarf_procedure (12),
enumeration, enumerator, formal_parameter, inlined_subroutine,
label, lexical_block, member, pointer, restrict, structure,
subprogram, subrange, subroutine, typedef, union,
unspecified_parameters, unspecified_type, variable, volatile.
Type tags actually rendered: array (85), atomic (63), base
(47022), const (25861), enumeration (194), pointer (68327),
restrict (575), structure (37017), subroutine (2260), typedef
(44196), union (73), unspecified_type (250). Unresolved renders:
454/225923 (0.20%), concentrated in opaque typedefs and assembly
units; only 8 exported signatures contain an unresolved parameter
(all `CRYPTO_RWLOCK*`) plus the 11 assembly signatures above.
`DW_AT_abstract_origin` was followed 15 times in libcrypto,
`DW_AT_specification` 0 times there but 4 times in the gcc C++
fixture — both paths are exercised and required. No ICF-ambiguous
addresses were observed (0 in all targets); the guard stays as
designed. Example extracted signatures:
`EVP_Digest(const void*, size_t, unsigned char*, unsigned int*,
const EVP_MD*, ENGINE*)`, `BN_add(BIGNUM*, const BIGNUM*, const
BIGNUM*)`, `SSL_read`-family in libssl — all correct against the
public headers.

### Verdict

Design stands; coverage (99.80–100% usable) far exceeds the
threshold for revisiting. Before v0.3.0 implementation, fold the
eight amendments above into the relevant sections (matching order,
addrx, assembly signatures, both-differ rule, synonym additions,
atomic type, declarator-aware rendering, Mach-O verification
gate). Unverified by this spike: Mach-O/dSYM, split DWARF, PDB,
ARM64, and clang-built OpenSSL (fixture-level clang only).
