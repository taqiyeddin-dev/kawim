# Design: validation fixes — internal layout, DWARF cutoff, const-only changes

Status: **implemented locally as v0.6.0 (2026-12-28); not yet
published.** Acceptance gate passes on the validation pairs
(compatible upgrades exit 0 with debug info; OpenSSL 1.1.1→3.0
exits 2 with const-only records out of the breaking count;
SQLite signature coverage full; no extraction warnings).
Amendments found by the gate: the public-header signal is
narrower than §1.3 as written — `include/<subdir>/` signals only
when `<subdir>` matches the versioned source-root name (OpenSSL
internal headers live under `include/crypto/`), system headers
and `*_local` headers never signal, the signal upgrades
`direct_pointer` only (never `transitive`), and anonymous
aggregates (paired by kind+size only) are never breaking on
their own. PDB has no declaration-file signal, so PDB public
visibility comes from `--public-type` or by-value reachability. Written 2026-12-28 after the
independent accuracy validation of v0.5.0 against OpenSSL, SQLite, and
zlib (`~/workspace/kawim-validation/REPORT.md`, outside the repo).
Target release: **v0.6.0** (schema v4, see §4). Gate order as before:
design → revalidation spike on the same library pairs → implementation
→ merge only on Linux/Windows/macOS CI success.

> **Out of scope, explicitly: `noexcept`.** Removing `noexcept` from a
> C++ function still verifies as OK with zero recorded coverage
> (`noexcept recorded for 0/N`), because neither DWARF nor PDB encodes
> it (gcc/clang/clang-cl, verified by spike). This document does not
> fix that, and the v0.6.0 acceptance gate must not be read as covering
> it. The tri-state design, evidence, and open producer question live
> in [design-struct-layout-noexcept-arm64.md](design-struct-layout-noexcept-arm64.md)
> §2; any future noexcept work starts there, not here.

## 0. Evidence

The validation verdict: symbol layer exact in every pair/direction;
known OpenSSL 1.1.1→3.0 break caught decisively; but every
ABI-guaranteed-compatible upgrade tested **with debug info** exited 2
BREAKING, while the same upgrades stripped exited 0:

| Upgrade | Breaking | Nature |
|---|---:|---|
| OpenSSL libcrypto 3.0.13→3.5.1 | 29 | 27 internal layout + 2 const-only |
| OpenSSL libssl 3.0.13→3.5.1 | 15 | 15 internal layout |
| SQLite 3.40.1→3.45.3 / 3.45.3→3.49.2 / 3.40.1→3.49.2 | 14 / 8 / 20 | 100% internal layout |
| zlib 1.3.1 rebuilt `-DLIT_MEM` (same ABI) | 1 | `internal_state` behind opaque pointer |

Plus: SQLite signature coverage 222–224/265–269 with no warning
(§2), and ~365/382 signature-breaking records on the real OpenSSL
1.1.1→3.0 break being const-only changes (§3), burying the genuine
breaks. A gate that fails compatible upgrades only when *more*
information is available will be disabled in production. These three
fixes are classification/reachability fixes; extraction itself was
accurate everywhere it ran.

Non-goals for v0.6.0 (ranked issues 4–8, separate work): suspicious
noise from `__LINE__` constants, public structs reached via
`void*`/varargs, SONAME recording, stripped/strict enumeration
summarization, detail defects. ARM64 constants remain their own
release; sequencing vs v0.6.0 is the user's call, but these fixes
gate production trust and should land first.

## 1. Internal/opaque aggregate layout classified breaking

### 1.1 Why the current rule fails

v0.5.0 records every aggregate reachable from exported signatures,
transitively through members and bases, and classifies layout
changes breaking except append-growing pointer-only (suspicious).
Reachability through an opaque handle pulls in the library's private
structs: `struct bio_st`/`ssl_st` behind `BIO*`/`SSL*`, SQLite's
`Parse`/`Vdbe` behind `sqlite3*`, zlib's `internal_state` behind
`z_stream.state`. Of 108–112 SQLite contract aggregates only ~11 are
public definitions. Internal structs change routinely in compatible
releases — that is what "opaque" means — so the rule manufactures
breaking verdicts on exactly the upgrades a gate must pass.

### 1.2 The observability question

A layout change can only break a consumer who can observe the layout:
allocate the aggregate, embed it, take its size, or access members at
compiled-in offsets. Without headers, kawim cannot know the public
API surface for certain — this is the same wall every ABI tool hits:

- **libabigail/abidiff** treats types reachable from exported symbols
  as ABI and relies on **suppression files** (`.abignore`) maintained
  by distros to silence internal types. It does not solve opacity
  automatically.
- **abi-compliance-checker** takes the public **headers** as input;
  header visibility *is* its definition of public ABI.

kawim's input is the binary alone, so the design must (a) classify by
the strongest observability evidence the binary itself carries, and
(b) offer the suppression/allowlist escape hatch both tools
converged on. Perfect separation is impossible; the goal is: no
false breaking on opaque internals, no silent pass on observable
layout, and every downgrade visible in the report.

### 1.3 Reachability tiers (new recorded evidence)

Replace the single `by_value: bool` with a recorded reachability
tier per aggregate, computed during extraction as the *strongest*
path by which any exported signature reaches it:

- **`by_value`** — passed/returned by value, embedded as member/base/
  array element of a `by_value` aggregate, or the containing class of
  exported member functions (vtable + `this` layout are observable
  to derived classes and callers). References count here, as today:
  a caller binding a reference must have a complete object.
- **`direct_pointer`** — named in an exported signature only behind
  a pointer (parameter, return, function-pointer parameter), or
  embedded behind a pointer member of a `by_value` aggregate.
  This tier mixes two populations kawim cannot fully separate:
  opaque handles (`SSL*`, `sqlite3*`) and caller-allocated public
  structs (`z_stream*`, `sqlite3_module*`, `gz_header*`).
- **`transitive`** — reached only through a pointer member/base of
  a `direct_pointer` or `transitive` aggregate (`internal_state`
  via `z_stream.state`, `Parse` via `sqlite3` internals). No
  consumer can name this type through the exported interface at
  all; reaching it required dereferencing an opaque object.

Propagation rules: member/base/array embedding inherits the parent's
tier (embedding in a `by_value` aggregate is `by_value`; embedding
in a `direct_pointer` aggregate stays `direct_pointer` — the caller
allocating the outer struct also allocates the inner one); crossing
a pointer demotes `by_value → direct_pointer` and
`direct_pointer → transitive`; `transitive` never promotes.
Function-pointer parameters in signatures/members propagate like
signature parameters. The tier is the maximum over all paths
(`by_value` > `direct_pointer` > `transitive`), OR-merged across
CUs exactly as `by_value` is today.

### 1.4 Public-visibility signals (upgrade evidence)

Within `direct_pointer`, these binary-carried signals indicate the
consumer is expected to see the definition. Any one upgrades the
aggregate to **observable** (breaking classification, §1.5):

1. **Declaration file is a public header.** DWARF `DW_AT_decl_file`
   (PDB: module/source info where available) resolves to a path
   containing an `include/` component, or a `.h`/`.hpp` file that
   is not under a source-internal directory. This is the
   abi-compliance-checker proxy. Known limits, disclosed: SQLite
   amalgamation builds declare everything in `sqlite3.c`, so no
   SQLite aggregate upgrades by this signal; OpenSSL internal
   headers (`bio_local.h`) sit beside public ones in some layouts.
   The signal is therefore *sufficient, not necessary*, and its
   absence never downgrades below `direct_pointer` handling.
2. **Exported data object** of the aggregate type (or array of it):
   consumers link against its size/layout directly.
3. **Containing class of exported member functions** (already
   `by_value` tier; listed for completeness).
4. **User allowlist**: `--public-type <name>` (repeatable) on
   extract, recorded in the contract; and `--suppress-type <name>`
   for the inverse (known-internal types the user wants silenced
   entirely). This is the abidiff suppression-file lesson: the
   library maintainer knows; let them say so once, in the contract,
   not per verify run. Both flags also accepted on verify as
   overrides, reported as such.

Signals deliberately **rejected**: name patterns (`*_st`, `*_s`
internal-tag suffixes — OpenSSL-specific folklore, would misfire on
other libraries and silently change meaning per project); member
type composition heuristics; presence of accessor functions;
`sizeof` constants in code (unattributable). No guessing: an
aggregate with no signal stays `direct_pointer`, visibly.

### 1.5 Classification

Layout change kinds keep the v0.5.0 table (insert/remove/reorder/
offset/type/base/vtable = layout change; append-in-padding =
compatible; append-growing = size change; rename = compatible).
Severity is then decided by tier:

| Tier | Layout change | Append-growing | Resolved→absent/unresolved |
|---|---|---|---|
| `by_value` / observable | **breaking** | **breaking** | suspicious (strict: breaking) |
| `direct_pointer` | **suspicious** (`layout_changed_pointer_only`) | suspicious (as today) | suspicious (strict: breaking) |
| `transitive` | **compatible/info** (`internal_layout_changed`, grouped count, detail on request) | compatible/info | compatible/info |

Rationale and honest trade-offs:

- `direct_pointer` downgrade to suspicious is the core fix: opaque
  handle internals (`bio_st` member removed) no longer fail the
  gate, but the change is still reported, named, and counted —
  never silent. The cost: a genuine break in a caller-allocated
  public struct with no visibility signal (`z_stream` field
  inserted, amalgamation-built `sqlite3_module`) also reads
  suspicious instead of breaking. That is a *visible* false
  negative at exit 0, mitigated by signals 1–4 and by strict mode
  (below). The validation evidence says the current false-positive
  direction is the one that kills adoption; a suspicious record a
  maintainer can allowlist is recoverable, a gate disabled in
  production is not.
- `transitive` changes are not consumer-observable by construction;
  reporting them as individual suspicious records would recreate
  the noise problem (SQLite ~93 internal aggregates). They are
  counted in the summary (`internal layout changes: N`) and listed
  in JSON / `--format` detail, but do not affect exit code or the
  suspicious count. `--strict-signatures` promotes `transitive`
  to suspicious and `direct_pointer` layout changes to breaking —
  strict remains the opt-in "treat every doubt as failure" mode,
  consistent with its existing semantics.
- Append-in-padding stays compatible at every tier; rename pairing
  unchanged; fingerprint pairing must not pair across tiers.
- Coverage reporting splits by tier: resolved/unresolved counts
  for `by_value`, `direct_pointer`, `transitive` separately.
  Unresolved `by_value` remains the alarming number; unresolved
  `transitive` is expected (forward-declared internals) and must
  not dilute it.

### 1.6 What must not be lost (regression fixtures)

- Struct by value with inserted field → breaking (the original
  user-reported gap; existing fixture).
- Caller-allocated public struct behind pointer **with** public
  header decl file → breaking.
- Same without signal → suspicious, named, exit 0; strict → breaking.
- Opaque handle internal change → suspicious (direct) / info
  (transitive), exit 0.
- Embedded member aggregate of a by-value struct → breaking.
- C++ class with vtable slot change → breaking (containing class).
- `--public-type` / `--suppress-type` round-trip through contract.

## 2. Silent DWARF tail cutoff (SQLite 222/265)

### 2.1 Root cause — found in code, reproduced by inspection

`children_of` in `src/dwarf.rs` caps **every** DIE's child list:

```rust
while let Ok(Some(child)) = children.next() {
    out.push(...);
    if out.len() > MAX_PARAMETERS * 4 { break; }   // 4096
}
```

That cap was sized for parameter/member lists, but `walk()` uses
the same helper to traverse the compilation-unit root. The SQLite
amalgamation is a single CU whose root has **4527 children**
(verified 2026-12-28 with `llvm-dwarfdump-23` on the validation
build `libsqlite3-3.45.3.so`: 4527 DIEs at depth 1). The walk
therefore never visits the last ~430 root children, which include
the tail subprograms — exactly the observed clean DIE-order split
at ~80k entries and the 43–47 missing exports (`sqlite3_malloc`
among them). No warning exists because `children_of` returns a
plain `Vec` and the truncation is indistinguishable from a
complete list at every call site. The same silent cap applies to
aggregate member lists, parameter lists, and array dimensions.

This is the worst failure shape for this tool: not an error, not a
false verdict on present data, but *missing* data presented as
complete — producing misleading `signature_unverifiable` churn when
functions cross the cutoff between releases and false breaking
under `--strict-signatures`.

### 2.2 Fix design

1. **Separate traversal from capped lists.** `walk()` gets an
   uncapped child iterator bounded instead by a global DIE budget
   (`MAX_TOTAL_DIES`, proposed 20M — two orders above the largest
   observed CU, far below memory danger) and the existing
   `MAX_DIE_DEPTH`. Exceeding the budget is a **hard error**
   (`DWARF too large: … DIEs, refusing partial extraction`),
   never partial results. Hostile-input safety is preserved by
   the budget + `MAX_DEBUG_BYTES` + depth cap; recursion in
   `walk` becomes explicit-stack iteration if depth×breadth
   stack use is a concern (measure in spike).
2. **Every remaining cap reports.** `children_of` becomes
   `children_capped(...) -> (Vec<_>, truncated: bool)` (the
   aggregate path already has a `children_capped` helper; unify).
   Callers: parameter lists (cap stays, truncation marks the
   signature unresolved + warning), member lists (truncation
   marks the aggregate unresolved + warning), array dimensions
   (unresolved + warning). No call site may ignore the flag —
   enforce by type (`#[must_use]` wrapper or tuple destructure).
3. **Warnings are first-class output.** Extraction collects
   `warnings: Vec<String>`; extract prints them to stderr and
   records them in the contract (`debug_info.warnings`, additive);
   verify surfaces contract warnings and its own extraction
   warnings in text/markdown/JSON and the summary line. Coverage
   numbers are always printed next to any truncation warning so
   222/265 can never again read as a property of the library.
4. **Strict mode**: any truncation warning in either contract or
   new binary is breaking under `--strict-signatures` (the data
   needed for a strict verdict provably does not exist). Default
   mode: warning + suspicious `extraction_truncated` record.
5. **Audit the other silent caps** in the same change:
   `MAX_AGGREGATES` (already marks unresolved — add warning),
   aggregate DIE `take(4)` definition sampling (document + warn
   on conflict-sampling), `MAX_PARAMETERS` break in parameter
   extraction, PDB field-list caps. Rule going forward, to be
   stated in code review checklist: **a cap that can bind on
   real-world input must be loud; a cap that only binds on
   hostile input must error.** Silence is not an option either way.

### 2.3 Acceptance

SQLite 3.40.1/3.45.3/3.49.2 signature coverage becomes
265–269/265–269 minus only genuinely unsigned exports (expected
full coverage; any remainder named with reason). A synthetic
fixture with >4096 root children (generated C file, checked in
as source + regeneration note) extracts all signatures. A
hostile fixture exceeding `MAX_TOTAL_DIES` errors cleanly.
Truncation-warning fixture (member cap) warns in extract, verify,
and JSON, and breaks under strict.

## 3. Const-only signature changes classified breaking

### 3.1 Evidence and semantics

OpenSSL 3.0.13→3.5.1: 2/2 breaking records const-only.
1.1.1→3.0: ~365/382 signature-breaking records const-only,
burying 148 kind changes and real return-type changes.
Const-qualification is not part of the machine ABI: calling
convention, register/stack layout, and mangling (for free
functions) are unchanged. But it is part of the *source* contract,
and direction matters:

| Change | ABI | Source effect | Classification |
|---|---|---|---|
| Top-level param const add/remove (`int` ↔ `const int`, `char*` ↔ `char* const`) | same; ignored in function type (C/C++) | none | **compatible** (info) |
| Top-level return const add/remove | same | none for scalars/pointers by value | **compatible** (info) |
| Param pointee const **added** (`char*` → `const char*`) | same | widening: accepts strictly more | **compatible** |
| Param pointee const **removed** (`const char*` → `char*`) | same | narrowing: callers passing `const char*` no longer compile (C++) / warn (C) | **suspicious** |
| Return pointee const **added** (`char*` → `const char*`) | same | narrowing: callers can no longer write through result | **suspicious** |
| Return pointee const **removed** | same | widening | **compatible** |
| Reference pointee const (`T&` ↔ `const T&` param) | same | as pointee rules above | per direction |
| Member-function const (`void f()` → `void f() const`) | same registers; **different mangled name** in C++ | overload set changes | symbol-level already; signature record **suspicious**, not double-breaking |
| Nested pointer const (`char**` → `const char**`) | same | *unsafe* conversion in C++ (would permit writing const through alias) | **suspicious** always, either direction |
| `volatile` add/remove anywhere | same | observable semantics (MMIO, signal) | **suspicious** (unchanged from today) |
| Member type const-only (layout) | layout identical | as pointee rules by position | compatible/suspicious per above, never breaking alone |

Strict mode promotes the suspicious const rows to breaking;
compatible rows stay compatible (strict is about unverifiability
and doubt, not about re-litigating proven-compatible changes —
same principle as append-in-padding).

### 3.2 Implementation shape

In `compare_type` (`src/contract.rs`), before the both-differ
breaking rule: if canonical and declared types are equal after
removing `const` tokens (token-aware, not substring — `const`
inside a named type like `struct constable` must not strip),
classify by the table using position (return vs parameter index)
and direction (which side has const at which pointer level).
Pointer-level analysis works on the canonical rendered form,
whose grammar kawim itself produces (`const char*`, `char* const`,
`const char* const*`); a small parser for that grammar, unit-tested
against renderer output, is safer than string heuristics. If
parsing fails or const differs at depth ≥2 in a way the table
doesn't cover, fall back to **suspicious**, never breaking, never
silent. Unresolved sides keep today's rule (suspicious). The
both-differ rule is untouched for non-const differences: a change
that is const *and* type (`const char*` → `int*`) is still
breaking. `restrict` handling already exists and is the model.

Report wording must say what happened: `parameter 2 const added:
char* -> const char* (ABI-compatible)` as compatible;
`return const added: … (callers can no longer write through the
result)` as suspicious. Counts: const-compatible records grouped
in summary like other compatible records, so 365 records become
one line plus detail on request — the burying problem is
presentation as much as classification.

## 4. Schema and versioning

- **v0.6.0, schema v4.** Extract writes v4; verify accepts 1–4.
  Rationale mirrors v3: a v0.5.0 binary reading a v4 contract
  would ignore `reachability` and classify internal layout
  breaking again — silently wrong verdicts from old tools are
  exactly what schema bumps exist to prevent. v4 changes:
  `aggregates[].reachability` (`by_value|direct_pointer|transitive`,
  replacing `by_value` bool; observable-signal flag
  `public_signal: bool` + `decl_file` basename when present),
  `debug_info.warnings`, contract-level `public_types` /
  `suppressed_types` allowlists.
- **Old contracts**: v3 contracts verify with new classification
  using `by_value` as the only tier evidence (pointer-only →
  `direct_pointer` handling; transitive distinction unavailable,
  disclosed in report: `contract predates reachability tiers;
  re-extract for full classification`). v1/v2 unchanged. Strict
  mode against pre-v4 contract: explicit re-extract error, same
  as strict against pre-v3 today — strict must not run on
  evidence known to be incomplete.
- **Const fix and DWARF cutoff fix need no schema change** and
  apply to all contract versions at verify time (const) /
  extraction time (cutoff). If release pressure demands, they can
  ship as v0.5.1 ahead of v0.6.0 (superseded: v0.5.1 shipped as a
  docs-status correction; all three bundled in local v0.6.0); the
  design does not depend on
  bundling. Recommendation: bundle — one revalidation gate, one
  announcement that the production-gate verdict changed.
- JSON report: additive fields (`reachability`, tier-split
  coverage, `warnings`, grouped internal-layout count). Default
  text output changes where classification changes; that is the
  point of the release and must be in CHANGELOG prominently.

## 5. Revalidation gate (acceptance, not aspiration)

Same pairs, same builds as the 2026-12-28 validation, rerun as
the spike before implementation is declared done and again as
release acceptance. The gate is binary:

**Must pass (exit 0, debug info present):**
- OpenSSL libcrypto + libssl 3.0.13→3.5.1
- SQLite 3.40.1→3.45.3, 3.45.3→3.49.2, 3.40.1→3.49.2
- zlib 1.2.13→1.3→1.3.1 and `-DLIT_MEM` rebuild probe
- All self-verifies; stripped variants unchanged from v0.5.0

**Must still break (exit 2):**
- OpenSSL libcrypto + libssl 1.1.1w→3.0.13, with const-only
  records no longer in the breaking count and genuine breaks
  (kind, return type, removed symbols) still present
- Reverse SQLite pairs (true symbol removals)
- Fixtures: by-value insert, observable-pointer insert,
  strict-mode direct-pointer insert

**Must be honest:**
- SQLite signature coverage full or remainder named; zero
  silent truncations anywhere in the matrix
- Every downgraded layout change visible as suspicious/info
  with tier named; summary counts reconcile (no inconsistent
  totals — validation detail defect, fix in passing)
- Suspicious volume reported per pair; no target set for
  issue-4 noise in this release, but it must not grow

If any must-pass pair still exits 2, the tier/signal rules go
back to design — not to a suppression list for OpenSSL/SQLite
specifically. The fix must generalize or it is not a fix.

## 6. Definition of Done

- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
  clean; full tests pass on Linux, Windows, macOS in completed
  green CI (queued/skipped/cancelled does not count); MSVC PDB
  fixture regeneration includes a direct-pointer layout fixture.
- New fixtures: tier propagation (by-value/direct/transitive
  chains), public-header signal, allowlist/suppression,
  >4096-root-children CU, truncation warning + strict,
  const direction table (each row), nested-pointer const.
- Revalidation gate §5 green, report updated with before/after
  table; README/PLAN/CHANGELOG/design docs state new
  classification and its disclosed trade-off (caller-allocated
  struct without signal = suspicious, strict/allowlist to
  promote) in the same change. No stale status wording.
- No known false positives on the validation matrix; no silent
  caps (grep-audited); hostile inputs error, never partial.
- Whole change reviewed before merge; merge only on green CI
  on all three platforms; publish only on explicit approval.

## 7. Open questions (all resolved as implemented)

1. Bundle all three in v0.6.0 — resolved: bundled locally;
   v0.5.1 was used for a docs-status correction instead.
2. `transitive` as info-only by default — resolved: implemented
   as compatible internal notes, suspicious under strict.
3. Allowlist flags naming — resolved: `--public-type` /
   `--suppress-type` shipped locally.
