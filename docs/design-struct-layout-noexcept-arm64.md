# Design: struct layout, noexcept, and ARM64 constants

Status: **layout+noexcept implemented and published as v0.5.0 (schema v3); v0.5.1 was a docs-status correction; ARM64 constants designed only, not implemented. noexcept recorded coverage remains 0/N (no producer encodes it); v0.6.4 adds one-directional unwind/LSDA provenance (`noexcept_proven`, ELF only): terminate-on-escape callsite evidence proves non-throwing, disappearance is suspicious, absence is unverified — leaf functions remain ambiguous.** Spike passed with amendments (folded in below). Implementation amendment: there is no standard `DW_AT_thrown_types` attribute; the DWARF mechanism is `DW_TAG_thrown_type` child entries, so thrown-type children record `noexcept: false`, absence records `null`, and no current DWARF producer yields `true`. PDB records `null`.
Gate order
as before: design → spike → implementation → publish only on explicit
approval, merge only after Linux, Windows, and macOS CI each actually
run and succeed.

## Why

Three user-confirmed gaps in v0.4.0, each a real breaking change that
currently verifies as `OK`:

1. **Struct layout.** Inserting a field between existing fields of a
   C struct, signature unchanged, passes. Every caller compiled
   against the old offsets now reads/writes the wrong bytes.
2. **noexcept.** Removing `noexcept` from a C++ function changes its
   contract (callers may now receive an exception where termination
   was guaranteed; function-pointer type identity changes in C++17)
   and passes.
3. **ARM64 constants.** Immediate constants are extracted only on
   x86/x86-64; on AArch64 they are recorded empty (documented), so a
   changed magic constant, limit, or version check passes.

## User principle

Everything shipped must be ready and error-free: no known false
positives accepted as documented behavior, no guessing presented as
fact, honest coverage numbers, and a queued/skipped/cancelled CI job
is never a pass. Where the debug info simply does not contain a fact
(noexcept, below), the design records `unknown` and says so, rather
than inventing a heuristic verdict.

## Empirical findings while writing this design (2026-12-27)

Verified in this environment (gcc 13.3.0, clang/clang-cl/lld 23.1.8),
not assumed:

- **DWARF does not encode noexcept.** gcc and clang, `-O0` and `-O2`,
  DWARF 4 and 5 (`-gdwarf-5 -g3` included): `plain`, `noexcept`,
  `noexcept(false)`, and `throw()` subprograms are indistinguishable;
  no `DW_AT_thrown_types` / `DW_TAG_thrown_type` children are emitted.
  Even function-pointer typedefs `int (*)(int) noexcept` vs
  `int (*)(int)` deduplicate to one `DW_TAG_subroutine_type`. This
  matches LLVM's own note that noexcept is not encoded in DWARF.
- **PDB does not encode noexcept either.** clang-cl fixture:
  `plain`/`ne`/`nef` share one `LF_PROCEDURE` record; `Widget::f`
  (noexcept) and `Widget::g` share one `LF_MFUNCTION`. The
  `CV_funcattr_t` byte has only cxxreturnudt/ctor/ctorvbase bits —
  there is no noexcept bit to read. MSVC mangled names from clang-cl
  are also identical (`?ne@@YAHH@Z` = `?plain@@YAHH@Z` shape).
- **DWARF layout data is complete and consistent.** gcc and clang
  agree on `Point {int x; long y; unsigned flags:3; char tag}`:
  byte_size 0x18, offsets 0/8, bitfield `DW_AT_data_bit_offset 0x80`
  + `DW_AT_bit_size 3`, tag at 0x11. Inheritance:
  `DW_TAG_inheritance` with `DW_AT_data_member_location`, artificial
  `_vptr` member (gcc `_vptr.Derived`, clang `_vptr$Derived` — the
  name differs, so artificial members must be excluded by
  `DW_AT_artificial`, never matched by name).
- **PDB layout data is complete.** clang-cl/lld-link fixture:
  `LF_STRUCTURE` sizeof, `LF_FIELDLIST` with `LF_MEMBER` offsets,
  `LF_BITFIELD` (type, bit offset, #bits), `LF_BCLASS` (base type,
  offset, access), `LF_VFUNCTAB`, `LF_UNION` with all members at
  offset 0, forward refs pointing at the definition record.
- **AArch64 fixture generation works here.** `clang
  --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -shared`
  produces a real AArch64 ELF (the user's environment linker lacked
  AArch64; this one does not). Observed encodings: `movz`+`movk`
  chains building 0x12345678 / 0x0badf00d / 64-bit
  0x123456789abcdef0 in 4 instructions, `add #0x1, lsl #12`,
  logical-immediate `and #0xff00`, `adrp`+`ldr` for a double
  constant and for a GOT address — the last two are
  indistinguishable by shape alone, which drives the literal-pool
  rule below.

## Shared schema decision: v3

Extract writes **schema_version 3**; verify accepts 1, 2, and 3.
Additive-in-v2 was rejected: an old kawim reading a v2 contract with
new fields would silently ignore them (serde unknown-field
tolerance) and report `OK` on exactly the breaking changes this
design exists to catch. A version bump makes old readers fail
cleanly with "unsupported schema_version 3". Schema v1/v2 contracts
verify as today; layout/noexcept diffing is skipped for them and the
report says so (same pattern as signatures under v1). Strict mode
with a pre-v3 contract follows the existing rule: explicit error
asking to re-extract, never a vacuous pass.

New contract content:

- Per signature: `noexcept: true | false | null` (null = not
  recorded in debug info; see §2 — this will be the common case).
- Top-level `aggregates:` list (not per-symbol; one entry per
  aggregate, referenced by the canonical type strings already in
  signatures), each with provenance and usage flags (§1).
- Coverage: `debug_info` summary gains `layouts`/`aggregates`
  counts and `noexcept_known`/`functions`, reported in extract and
  verify in text, Markdown, and JSON, exactly like signature
  coverage today. ARM64 constants need no schema change: the
  existing `constants` list simply stops being empty on AArch64.

Determinism: aggregates sorted by (kind, qualified name); members in
offset order (declaration order breaks ties, e.g. union members);
no paths, no DIE offsets, no PDB record indices in the contract.

---

## 1. Struct layout

### Which aggregates are recorded

Only aggregates **reachable from exported signatures**: return and
parameter types, transitively through members, bases, array
elements, and function-pointer parameters, plus the containing
class of member functions. Pointer pointees are included — a caller
dereferencing `Point*` depends on the offsets just as much as a
by-value caller. Recording *all* aggregates in the debug info was
rejected: internal types churn constantly, would flood the contract
and the diff with non-ABI noise, and create false breaking reports
for types no caller can name. Reachability is bounded (depth and
count caps mirroring `dwarf.rs` hostile-input limits); hitting a cap
marks the aggregate unresolved, never silently truncates the list.

Each aggregate records usage flags computed during reachability:
`by_value` (appears by value or reference anywhere reachable) vs
pointer-only. This drives the appended-field rule below.

### Recorded shape

```yaml
aggregates:
  - name: "struct Point"        # canonical, as rendered in signatures
    kind: struct                 # struct | class | union
    size: 24                     # bytes; null if forward-declared only
    alignment: null              # only when debug info states it
    by_value: true
    resolved: true               # false: forward decl / ambiguous / capped
    bases:
      - { name: "struct Base", offset: 0, virtual: false, access: public }
    members:
      - { name: x, type: int, declared_type: int, resolved: true,
          offset: 0, access: public }
      - { name: flags, type: unsigned int, declared_type: unsigned int,
          resolved: true, offset: 16, bit_offset: 0, bit_size: 3,
          access: public }
    virtual_functions: []        # vtable slot order, when known
```

Member `type`/`declared_type`/`resolved` reuse the signature rules
verbatim (canonical rendering, typedef resolution, both-differ).
Static members are excluded (they are not layout): DWARF
`DW_TAG_member` with `DW_AT_declaration`/`DW_AT_external`, PDB
`LF_STMEMBER` (a different record kind, so exclusion is structural).
Artificial members (`_vptr`, `__vftable`) are excluded by flag/kind,
never by name — gcc and clang spell them differently (verified
above). Anonymous nested aggregates are flattened the way the
language does: their members appear with absolute offsets, and the
anonymous aggregate itself is also recorded if reachable by name
through a typedef. Bitfields record byte offset + bit offset within
the allocation unit + width; the allocation-unit type is the member
type. `alignment` is recorded only when stated (`DW_AT_alignment`;
PDB has no alignment field, so PDB layouts record null) — deriving
alignment from size/members was rejected as guessing: packed and
over-aligned types would be misreported. Packed-ness itself is
visible through member offsets, which are recorded exactly.

### Extraction

- **DWARF** (`gimli`, existing section plumbing): walk from each
  signature's type DIEs; `DW_TAG_structure_type` / `class_type` /
  `union_type` with `DW_AT_byte_size`, children `DW_TAG_member`
  (`DW_AT_data_member_location` — constant form or
  `DW_OP_plus_uconst` expression, both handled; other expressions =
  unresolved member), `DW_AT_bit_size`/`DW_AT_data_bit_offset`
  (DWARF5) and legacy `DW_AT_bit_offset` (DWARF4, converted),
  `DW_TAG_inheritance` (`DW_AT_data_member_location`,
  `DW_AT_virtuality` for virtual bases), `DW_AT_accessibility`,
  `DW_AT_declaration` = forward declaration. Specification/
  abstract-origin merging reuses the existing machinery. The same
  aggregate defined in several CUs must merge: identical layouts
  merge silently; *conflicting* layouts for one qualified name
  (ODR violation or same-named internal types) mark it unresolved —
  picking one would be guessing.
- **PDB** (`pdb` crate, existing TPI plumbing): `LF_STRUCTURE` /
  `LF_CLASS` / `LF_UNION`, follow forward-ref to definition,
  `LF_FIELDLIST` entries `LF_MEMBER` (offset, access attrs),
  `LF_BITFIELD`, `LF_BCLASS` / `LF_IVBCLASS` / `LF_VBCLASS`
  (virtual base offset fields), `LF_VFUNCTAB` presence. Field lists
  can chain via `LF_INDEX`; follow with a cap. The `pdb` crate's
  `TypeData::Class`/`Union` already expose size, field list, and
  derived/vtable info; member-level parsing follows the spike's
  approach.
- **Vtable slots:** DWARF `DW_AT_vtable_elem_location` on virtual
  subprograms inside the class DIE; PDB `LF_ONEMETHOD` /
  `LF_METHOD` vftable offsets. Record ordered slot names when
  complete; if either side is incomplete, record null rather than a
  partial order. Slot comparison is part of layout diffing (below).

### Classification

| Change | Verdict |
|---|---|
| Member inserted/removed/reordered shifting any existing offset | **breaking** |
| Member offset, bit offset/width, or type (both-differ rule) changed | **breaking** |
| Base added/removed, base offset or virtuality changed | **breaking** |
| Vtable slot order/count changed, vtable appears/disappears | **breaking** |
| Size changed, aggregate used by value/reference | **breaking** |
| Size grew by appending members at the end, existing offsets unchanged, pointer-only usage | suspicious |
| Members appended inside existing tail padding (size unchanged, offsets unchanged) | compatible (informational) |
| Member renamed, same offset/type | compatible (informational; source-level break only) |
| Explicit padding member added/removed, nothing else moves | compatible |
| Access changed (public→private) with layout unchanged | suspicious (source/API break, not binary) |
| Layout present in contract, absent/unresolved in new binary | suspicious; breaking under `--strict-signatures` |
| Layout newly available | compatible |
| Alignment stated on both sides and changed | **breaking**; stated on one side only: no change (like calling convention null rule) |
| Aggregate renamed, layout fingerprint identical, signature both-differ already compatible | compatible (internal-tag rule, no double-count) |

The appended-field split is the one judgment call, made explicitly:
appending is the standard ABI-extension idiom for opaque
pointer-only types, so calling it breaking would false-positive on
well-behaved libraries; but for by-value types size *is* ABI
(caller allocation, array stride, calling convention register
classes), so it is breaking there. Pointer-only append is
suspicious, not compatible, because a caller that allocates the
struct itself (common in C APIs despite pointer parameters) still
breaks — the tool cannot prove opacity, so it must not claim
safety. Strict mode reclassifies the unverifiable rows, consistent
with `design-strict-verify.md`; it does not reclassify the
pointer-only-append suspicious row (that is a proven change with
uncertain impact, not blindness).

Internal-tag interaction: layouts are keyed by canonical name, so an
internal tag rename (`struct foo_s` → `struct foo_impl`) would
otherwise read as aggregate removed+added. The fingerprint rule
above pairs removed/added aggregates with identical layout
(size, bases, member offsets/types, ignoring member names) and
reports a rename, compatible — the same zero-false-positive
trade-off as the signature both-differ rule, with the same disclosed
blind spot. On PDB, where declared types equal canonical types, this
pairing is also what prevents the known 15.6%-of-exports tag risk
(measured in the PDB spike) from becoming layout false positives.

Opaque/forward-declared aggregates record `resolved: false`,
`size: null`, no members, and count in layout coverage denominator.
They are never diffed as if empty structs.

### Cross-format equivalence

DWARF and PDB layouts of the same source are **not** generally
identical: LP64 vs LLP64 (`long` 8 vs 4 bytes — verified: `Point`
is 24 bytes in both fixtures above only because `long long` was
used on the PE side), bitfield allocation units, empty-base
optimization, `[[no_unique_address]]`, and MSVC vs Itanium vtable/
RTTI layout genuinely differ. The equivalence test therefore
asserts equality only on constructs with identical layout by
construction (fixed-width integer members, explicit padding) and
enumerates the differences elsewhere, mirroring the signature
equivalence list. Verify never compares a DWARF contract against a
PDB binary expecting layout equality across data models; if it
happens, differences report as changes — that is correct behavior
for a real ABI difference, and the report names both sources.

---

## 2. noexcept

### The honest constraint

As verified above, **neither DWARF (gcc/clang) nor PDB (clang-cl)
records noexcept**, in subprogram DIEs, subroutine types, procedure
records, funcattr bits, or mangled names. There is no attribute to
read. Any design claiming general noexcept detection from debug
info today would be false. What can be built honestly:

1. A tri-state field `noexcept: true | false | null` on every
   signature, populated only from sources that actually state it.
2. Coverage reporting so the blindness is visible, and strict-mode
   integration so users who require the guarantee can fail CI on
   `null` instead of silently passing.
3. Spike checks for the remaining possible sources (below) before
   implementation; if one proves real, it plugs into the same field.

### Sources, in order

- **DWARF `DW_AT_thrown_types` / `DW_TAG_thrown_type` children** on
  a subprogram or subroutine type, if present: empty specification
  (attribute present, no thrown types) = `true`; non-empty =
  `false`; absent = `null`. gcc/clang do not emit it (verified),
  but the DWARF standard defines it and other producers may; reading
  it is correct and free. Function-pointer parameter types get the
  same treatment inside canonical rendering only if the spike finds
  a producer that emits it — otherwise subroutine types stay as-is.
- **MSVC PDB / mangling**: unverified locally (no MSVC here). The
  spike must compile the noexcept fixture with real MSVC in Windows
  CI and dump TPI + exports. Prior expectation is negative
  (funcattr has no bit; clang-cl mangling is MSVC-compatible and
  shows no difference), but expectation is not evidence.
- **Rejected: eh_frame/LSDA heuristics.** A noexcept function that
  calls a throwing function gets a terminate landing pad; a plain
  function may too (cleanup, `noexcept` callees, `-fexceptions`
  shapes), and a leaf noexcept function has no LSDA at all. Both
  false positives and false negatives are structural, not tunable.
  Recording a guess as `true`/`false` violates the user principle.
  The same applies to PE unwind/`__CxxFrameHandler` FuncInfo shapes.
- **Rejected for now: user annotation** (`--noexcept-list file`).
  It would work, but it makes the contract depend on a side file
  the binary cannot corroborate; revisit only if users ask.

### Classification

| Old → New | Verdict |
|---|---|
| `true` → `false` | **breaking** (contract weakened) |
| `false` → `true` | compatible (contract strengthened) |
| `true`/`false` → `null` | suspicious (unverifiable); breaking under strict |
| `null` → `true`/`false` | compatible (newly recorded) |
| `null` → `null` | no change, counted in coverage as unknown |

`throw()` and `noexcept` are the same `true`; `noexcept(false)` is
`false`, identical to no specification where a source distinguishes
them. C functions are `null` unless a source states otherwise —
C has no noexcept, and recording `true` for C would fabricate a
guarantee the language does not make (a C function can still
longjmp or call back into throwing C++).

Coverage line, e.g. `noexcept recorded for 0/517 signatures` on a
typical DWARF library today. That number being zero is the honest
state of the ecosystem, and printing it is the feature: users
learn their debug info cannot answer the question, instead of
trusting an `OK` that never checked. `--min-signature-coverage`
does not gate noexcept; a separate gate is rejected until a real
source exists to gate on.

---

## 3. ARM64 constants

### Decoder choice

Only immediates are needed, and AArch64 is fixed-width 4-byte
instructions. Options evaluated:

- **capstone** (C library via `capstone-sys`): complete, but a C
  build dependency on all three CI platforms, against the project's
  pure-Rust pattern (iced-x86, gimli, pdb, goblin).
- **bad64**: bindings to Binary Ninja's C++ disassembler; same
  native-dependency problem.
- **yaxpeax-arm / disarm64**: pure Rust, real AArch64 decoders.
  Viable, but a full decoder dependency to read a handful of
  immediate fields, with its own correctness surface.
- **Hand-rolled subset decoder** (chosen, spike-gated): ~300 lines
  of bit-pattern matching for exactly the immediate-bearing
  encodings below. Fixed width makes this tractable and hostile-
  input-safe (every 4-byte word either matches a pattern or is
  skipped; no length decoding, no panic paths). Missing an encoding
  loses a constant (false negative, same class as today); it cannot
  invent one if patterns are exact. The spike must diff the subset
  decoder against `llvm-objdump` output on a real AArch64 library
  and enumerate every immediate-bearing instruction it skips; if
  the skipped set contains a common constant idiom, the design
  falls back to yaxpeax-arm.

### What is recorded

Same semantics and filtering as x86 (`extract_constants`): sorted,
deduplicated, capped at 64, trivial magnitudes ≤ 255 and all-ones
mask idioms excluded, hex strings in the contract. Encodings:

- **Wide immediates** `movz`/`movn`/`movk`: tracked per register.
  `movz`/`movn` starts a construction, `movk` updates a 16-bit
  lane; the constructed value is emitted when the register is read
  by a non-`movk` instruction, overwritten, or at function end —
  never the partial lanes (verified idiom: 0x12345678 built as
  `movz #0x5678; movk #0x1234, lsl #16`; emitting lanes would
  report 0x5678/0x1234 noise and false-diff against a different
  lane split of the same constant). `movn` initial value is the
  bitwise-not form. 32-bit (`w`) constructions zero-extend;
  sign-extension is not guessed.
- **Add/subtract immediate** (12-bit, optional `lsl #12`): recorded
  when the destination is not a stack-pointer adjustment
  (`add/sub sp, sp, #imm` excluded — frame size is not behavior)
  and not part of an `adrp` pair (below). `cmp`/`cmn` (subs/adds
  with xzr destination) recorded, sign-extended for `cmp` against
  negative values as the encoding presents them.
- **Logical immediates** (`and`/`orr`/`eor`/`ands` bitmask):
  decoded with the standard N/immr/imms algorithm; the resulting
  mask is recorded subject to the same trivial/mask filtering as
  x86 (verified: `and #0xff00`).
- **Literal loads** `ldr` (literal, incl. FP `ldr d0, =const`):
  the literal-pool word is read from the file image when it lies
  inside a mapped segment/section, and recorded as its bit pattern
  (integer or FP bits, same as x86 FP immediates). **Excluded**
  when the literal is relocated (ELF `R_AARCH64_ABS64` etc. against
  that slot, Mach-O rebase/bind info, PE base relocations) — a
  relocated literal is an address, and addresses are not behavior.
  Unrelocated literal that merely looks like an address is recorded;
  that residual risk is the same class as x86 absolute immediates
  and is disclosed.
- **Excluded always:** `adrp`/`adr` + paired `add`/`ldr` address
  materialization (GOT/PLT/global addresses — verified shape above;
  the `add` half is suppressed by tracking adrp destinations),
  branch/call offsets, load/store offsets (struct field offsets and
  stack slots are layout noise, matching x86 displacement
  exclusion), `svc`/`hlt`/`brk` immediates, bitfield
  `ubfm`/`sbfm`/`bfm` positions (recorded only via logical-mask
  equivalence if the spike shows compilers emit them for masks;
  default excluded), SIMD modified immediates (`movi`) until the
  spike measures their frequency — listed as unverified, not
  silently dropped from the design.

Function boundaries reuse existing logic: ELF `st_size`, PE
runtime-function data, Mach-O stop-at-`ret` (`ret` encoding
0xd65f03c0 and `ret` with register; tail-call `b` does not stop
extraction, matching x86 behavior). Big-endian AArch64
(`aarch64_be`) is out of scope and records empty constants with the
arch named in the contract, as today for non-x86.

### False-positive prevention

The x86-vs-ARM64 equivalence expectation is semantic, not literal:
the same source compiled for both should yield the same *magic*
constants, but compilers legitimately differ (constant synthesis,
`cmp` against register vs immediate, literal pool vs movk). The
test asserts equality on the fixture set where both ISAs materialize
the constant, and enumerates known divergences; it does not promise
cross-ISA constant equality in general. Within AArch64, gcc-vs-clang
zero-change on the same source is required, as with signatures —
that is the false-positive gate that matters, since verify compares
same-arch builds in practice.

---

## Sequencing

Recommended split, designed together but shipped separately:

1. **v0.5.0 — struct layout + noexcept tri-state, schema v3.**
   These close proven breaking-change blindness and share the
   schema bump and coverage plumbing.
2. **A later release (version not yet assigned) — ARM64 constants.**
   v0.5.1 shipped as a docs-status correction and v0.6.0 (local)
   carries validation/audit fixes; ARM64 constants remain designed
   only, not implemented. No schema change;
   decoder spike risk is independent and must not block layout.

Shipping all three in one release was rejected: the ARM64 decoder
spike could delay the layout fix, and a schema-v3 release should
have one clear story for contract consumers.

## Spike plans (before implementation)

- **Layout spike:** prototype reachable-aggregate extraction on
  OpenSSL libcrypto (DWARF) and the mbedTLS PE/PDB pair; measure
  reachable aggregate count, contract size growth, unresolved rate,
  internal-tag fingerprint pairing rate, and gcc-vs-clang layout
  equality on the C/C++ fixtures at -O0/-O2. Gate: gcc-vs-clang
  zero layout diffs on fixtures; unresolved reachable aggregates
  < 5% on the real pair, else the design returns for revision.
- **noexcept spike:** MSVC fixture in Windows CI (TPI dump +
  exports), Apple clang Mach-O check, and one `DW_AT_thrown_types`
  producer search. Gate is informational: whatever sources exist
  plug in; if none, ship tri-state + coverage as designed and say
  so in release notes.
- **ARM64 spike:** subset decoder vs `llvm-objdump` on a real
  AArch64 library (cross-built OpenSSL or mbedTLS), enumerate
  skipped immediate idioms, measure constants-per-function vs the
  x86_64 build of the same source. Gate: no common idiom skipped;
  gcc-vs-clang (cross) zero constant diffs on fixtures.

## Testing plan

- Layout fixtures: field insert/remove/append-in-padding/
  append-growing (by-value and pointer-only), reorder, rename,
  bitfield width/offset change, base class offset/virtual change,
  vtable slot swap, union member change, opaque→defined,
  internal-tag rename, conflicting same-name aggregates, packed
  struct, anonymous nested aggregate — each as an extract/verify
  pair asserting the table verdict, on DWARF (gcc+clang) and PDB
  (clang-cl; MSVC regenerated in Windows CI, skip = failure).
- noexcept fixtures: thrown-types synthetic DWARF (hand-built DIEs
  in unit tests, since no local producer emits it), tri-state
  classification table, strict reclassification, coverage counts.
- ARM64 fixtures: checked-in AArch64 ELF (clang+lld, regeneration
  commands documented like PE fixtures), movk chains, literal pool
  FP/integer, relocated literal exclusion, adrp suppression,
  logical masks, cmp immediates; hostile truncations.
- Schema: v1/v2 contracts still verify; v3 rejected cleanly by
  design intent (documented), strict + pre-v3 = explicit error;
  deterministic round-trip byte-identical.
- Real-library: OpenSSL layout coverage + self-verify zero
  breaking; stripped verify layout-unverifiable suspicious count
  equals reachable aggregate count.

## Definition of done

- `cargo fmt --check` and `cargo clippy --all-targets -- -D
  warnings` clean; full tests pass on Linux, Windows, and macOS in
  completed green CI (each actually ran); no CI warnings.
- Required tests above exist and pass; gcc-vs-clang zero-change
  holds for layout and ARM64 constants.
- README, PLAN, CHANGELOG describe shipped behavior and limits in
  the same change, including the noexcept honesty note and removal
  of stale "struct layout/noexcept not recorded" and "constants
  x86-only" wording wherever it describes current behavior.
- No known false positives; hostile inputs produce clean errors,
  never panics; contract writes remain atomic.
- Publish/merge only on explicit user approval per release.

## Rejected alternatives

- Recording all aggregates, not just reachable ones (noise, false
  breaking on internal churn).
- Additive schema v2 fields (old readers silently ignore — the
  exact failure being fixed).
- eh_frame/LSDA or unwind-info noexcept heuristics (structural
  false positives and negatives).
- Deriving alignment or packed-ness instead of recording stated
  facts and exact offsets.
- capstone/bad64 native dependencies for ARM64; full decoder
  dependency before the subset spike proves insufficiency.
- Emitting movk partial lanes as constants (encoding noise).
- One combined release for all three features (spike risk coupling).

## Unverified items

- MSVC noexcept encoding (TPI, mangling): still unverified.
  MSVC layout record shapes are now partly covered by Windows CI
  fixture regeneration.
- Apple clang Mach-O noexcept/layout specifics (dSYM aggregates).
- `DW_AT_thrown_types` producers in the wild; frequency assumed
  near zero.
- ARM64 SIMD `movi` immediate frequency and `ubfm` mask idiom
  frequency in real libraries: ARM64 spike measurement.
- Virtual-base (`LF_VBCLASS`) offset semantics vs DWARF virtual
  inheritance equivalence on real MSVC hierarchies.
- Contract size growth on a large library (layout spike gate).

## Spike results (2026-12-27, layout + noexcept)

Throwaway prototype in `~/workspace/kawim-spike-layout/` (readelf-based
DWARF reachable-aggregate extractor + clang-cl PDB fixtures inspected
via `llvm-pdbutil dump -types`); no kawim code changed, nothing
published. **Gate verdict: pass with amendments** — gcc-vs-clang zero
layout diffs holds, but the unresolved-rate gate as written fails on
real libraries for a benign, measurable reason (below), so the gate
and coverage model are amended, not waived silently.

### Fixtures (gcc/clang, -O0/-O2, DWARF)

C fixture (struct/union/nested/anonymous/typedef-anonymous/opaque/
packed/aligned/bitfield): 9 reachable aggregates, **zero layout diffs
gcc-vs-clang at both opt levels**. C++ fixture (inheritance, virtual
functions, class access, virtual base): 6 reachable aggregates, zero
diffs after one normalization amendment: virtual-base
`DW_AT_data_member_location` is an expression whose vtable-offset
constant is spelled `DW_OP_lit24` (gcc) vs `DW_OP_constu: 24`
(clang); record `offset: null, virtual: true,
vbase_vtable_offset: 24`, never the raw expression length. Bitfield
normalization confirmed: `DW_AT_data_bit_offset 128` = byte offset
16, bit offset 0. Inserted-field pair: member inserted at offset 4,
size unchanged — layout diff detects what signature diff cannot.
Appended-in-padding pair: extra member at offset 18 inside size 24 —
compatible row applies. `demo::Leaf` initially emitted as
declaration-only by both compilers until constructed in the TU:
reachable-but-unresolved can be compiler emission choice, not only
source opacity.

### Real library (OpenSSL debug build, DWARF)

libcrypto: 515 reachable aggregates from 5377 exported subprograms;
88 unresolved (**17.1%**, gate was <5% — **failed as written**).
libssl: 91 reachable, 38 unresolved (41.8%). Analysis: 77 of
libcrypto's 88 are `stack_st_*` macro-opaque types, the rest named
opaque handles (`ssl_st`, `ossl_*_st`, …); **unresolved by-value
aggregates: 0 in both libraries** — every unresolved aggregate is
pointer-only, i.e. opaque by API design. Amendment: coverage is
reported split (resolved / unresolved-pointer-only /
unresolved-by-value); the implementation gate is unresolved-by-value
<5% (measured 0%), and unresolved-pointer-only is disclosed, not
gated. Strict mode reclassifies resolved→unresolved; opaque in both
contracts is no change. Contract size: current libcrypto contract
3.2 MB; aggregates section ≈263 KB YAML (**≈8% growth**) — acceptable,
no cap needed beyond existing hostile limits. Fingerprint pairing:
17 collision groups covering 69 resolved aggregates (many ASN.1
structs share `{int, ptr}` shape) — amendment: fingerprint rename
pairing requires a **unique** candidate on both sides; ambiguous
pairing reports removed+added (suspicious), never guesses. One
anonymous-union same-fingerprint/different-member-names case confirms
conflict detection must ignore member names.

### PDB equivalence (clang-cl fixtures)

C fixture layouts match DWARF except enumerated differences:
bitfield allocation (MSVC `tag` at offset 20 vs Itanium 17, same
size 24), anonymous nested members flattened into parent field list
(`anon1`/`anon2` as direct members — DWARF keeps an anonymous
aggregate member; normalization: flatten anonymous-aggregate members
with absolute offsets on the DWARF side too), typedef-anonymous
named by typedef (`AnonTd`), packed/aligned attributes absent
without MSVC spellings (sizes 8/1 vs 5/16 — fixture artifact, not a
format limit). C++: `demo::Base`/`Derived` definitions absent from
PDB (forward-ref only, self-referential) despite defined methods —
PDB unresolved rate will exceed DWARF on class hierarchies;
virtual-base sizes differ (Leaf 32 PDB vs 24 DWARF, Mid 24 vs 16) as
enumerated. `LF_VBCLASS`/`LF_IVBCLASS` present as designed.

### noexcept census

`DW_AT_thrown_types` occurrences: **0** across all fixtures,
libcrypto (5377 subprograms), libssl (517), and system
libstdc++/libm (stripped, no DWARF). No producer found locally;
tri-state + coverage ships as designed, expected `0/N`. MSVC and
Apple clang remain unverified (Windows/macOS CI spike), as designed.

### Unverified remainder

MSVC layout/noexcept record shapes, Apple clang Mach-O aggregates,
virtual-base equivalence on real MSVC hierarchies, PDB unresolved
rate on a real DLL (mbedTLS pair), `DW_AT_thrown_types` producers in
the wild.
