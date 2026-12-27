# kawim — plan

Behavioral contract diffing for closed-source binaries: given two versions
of a vendor library (`.so` / `.dll` / `.dylib`) with no source code, report
what changed in its public behavior and whether the change breaks callers.

A hash says "the file changed". kawim aims to say "the file changed, and
`InitDevice` now rejects input it used to accept".

## Honest technical notes

These constrain every phase; the tool must never claim more than it proves.

- **Exported symbols are only the surface.** Names, addresses, sizes, and
  GNU symbol versions are reliably extractable. Parameter types, return
  types, struct layouts/sizes, and pre/postconditions are *not* in the
  export table. They require debug info (DWARF on ELF/Mach-O, PDB on PE)
  when present, or disassembly heuristics that are approximate by nature.
  Contract fields must record where each fact came from and how confident
  it is.
- **goblin already parses ELF, PE, and Mach-O**, so cross-platform
  `inspect` is in the MVP. LIEF is not needed unless goblin proves
  insufficient for a specific structure.
- **Addresses are not behavior.** `st_value`/RVA/offset change between
  builds for innocent reasons (relinking). Diffing must treat address and
  size changes as weak signals, not breaking changes by themselves.
- **Symbolic execution (angr) and fuzzing (AFL++) are optional depth**,
  not prerequisites. They produce witnesses/preconditions for a few
  functions at high cost; the product must be useful without them.
- **Malformed input must never panic.** Vendor binaries can be truncated,
  packed, or hostile. Every parser error becomes a clean error message.

## Phases

### Phase 0 — Setup ✅
Repository, Rust toolchain, CI skeleton. Cost: 0.

### Phase 1 — MVP: `inspect` ✅
- `kawim inspect <file> [--filter <text>] [--json]`
- Exported symbols for ELF (defined, global/weak, default/protected
  visibility, GNU versions), PE (named exports), Mach-O (export trie,
  including fat binaries).
- Deterministic sorted output, stable JSON schema, graceful errors,
  tests including malformed/truncated inputs.
- Verified: symbol counts match `nm -D --defined-only` on libc/libz.

### Phase 2 — Cross-platform ✅
ELF, PE, and Mach-O (including fat binaries) work from the MVP via
goblin; CI runs on Linux, Windows, and macOS.

### Phase 3 — Contract extraction ✅ (v0.2.0)
- `kawim extract <file> [--output foo.contract.yaml] [--filter <text>]`
- Contract schema v1 (YAML, deterministic: no timestamps, basename
  only): per-symbol name, kind, binding, GNU version + default flag,
  arch, size, and immediate constants from x86/x86-64 disassembly
  (iced-x86), mapped through ELF PT_LOAD segments, PE sections, and
  Mach-O segments. Non-x86/object/version symbols record no constants.
- DWARF signatures landed in v0.3.0 (schema v2, see Phase 4b);
  PDB signatures in v0.4.0 (Phase 4d, published); struct layouts +
  noexcept tri-state in v0.5.0 (Phase 4e, implemented locally, not
  yet published). Still open: split DWARF and constants for ARM64. Design:
  [docs/design-dwarf-pdb-signatures.md](docs/design-dwarf-pdb-signatures.md).

### Phase 4 — Verify & diff ✅ (v0.2.0)
- `kawim verify <new> --against foo.contract.yaml [--format text|markdown|json]`
- Classification: breaking (symbol removed, kind changed, default GNU
  version lost), suspicious (size/constants/binding/version-set
  changed), compatible (symbol/constants added). Address-only changes
  ignored.
- Exit codes for CI: 0 = ok, 2 = breaking, 1 = error.
- Still open: diffing two real versions of one library at scale
  (e.g. OpenSSL 1.1 vs 3.0) and tuning classification against human
  judgment.

### Phase 4b — DWARF signatures ✅ (v0.3.0, local; publishing after review + green CI)
- Contract schema v2 (`verify` still accepts v1): per-symbol
  signature with source/match provenance, class, return and
  parameter types as resolved canonical + declared strings with
  explicit `resolved` flags, variadic, calling convention.
- DWARF via gimli+goblin: ELF embedded (incl. compressed sections),
  Mach-O `__DWARF`/`.dSYM` auto-discovery, `--debug-info` external
  files. Matching by linkage name, then address (`.debug_addr`
  addrx resolved, ICF guard), then unique C name. Assembly
  subprograms are not signatures. Coverage N/M always reported.
- `inspect --signatures`; atomic contract writes; signature
  classification with the both-differ rule (no false breaking on
  typedef/internal-tag renames; unresolved = suspicious).
- Verified: C/C++ fixtures gcc+clang × -O0/-O2 at 100% coverage,
  gcc-vs-clang zero signature changes, OpenSSL 3.0.13 debug build
  libcrypto 5366/5377 (99.80%) and libssl 517/517, stripped verify
  0 breaking. Mach-O fixture + dSYM checked in and tested.
- Still open at the time: PDB (landed in Phase 4d), split DWARF,
  ARM64 constants, struct layout diffing.

### Phase 4c — Strict verify ✅ (v0.3.1, local; publishing after review + green CI)
- Opt-in `--strict-signatures` on `verify`: signature findings that
  are unverifiable (stripped new binary, unresolved differing types)
  become breaking with exit 2, clearly marked as strict-reclassified
  rather than proven changes. Default classification is unchanged.
- `--min-signature-coverage <0-100>` gates the new binary's
  signature coverage in the same release. Schema v1 / zero-signature
  contracts with strict mode are an explicit error, never a vacuous
  pass. Design:
  [docs/design-strict-verify.md](docs/design-strict-verify.md).

### Phase 4d — PDB signatures ✅ (v0.4.0, published)
- PE signature extraction from PDB: `--pdb` + same-stem sibling
  auto-discovery, mandatory exact CodeView GUID+age identity check
  (mismatch = hard error), `LF_PROCEDURE`/`LF_MFUNCTION` via the
  `pdb` crate, shared canonical renderer, matching by exact name
  then RVA with an ICF guard, calling conventions recorded.
- Honest asymmetry: PDB procedure types do not preserve typedef
  names, so `declared_type` equals the canonical type and an
  internal aggregate tag rename can read as breaking; disclosed,
  not guessed around via `S_UDT`.
- Gate order as v0.3.0: design → spike (mbedTLS real pair
  1190/1190 signed, cross-format ELF-vs-PE canonical equality
  modulo enumerated data-model differences) → implementation.
  Merge only on green CI on Linux, Windows, and macOS (Windows CI
  regenerates MSVC fixtures; skip is a failure). MSVC record
  shapes, OMAP on a real MSVC optimized DLL, incremental-link age
  pairs, and OpenSSL Windows coverage remain unverified until that
  CI runs. Design:
  [docs/design-pdb-signatures.md](docs/design-pdb-signatures.md).

### Phase 4e — Struct layout, noexcept, ARM64 constants (layout+noexcept implemented locally as v0.5.0, not yet published; ARM64 constants designed, not implemented)
- Design: [docs/design-struct-layout-noexcept-arm64.md](docs/design-struct-layout-noexcept-arm64.md).
  User-confirmed gaps: struct field insertion, noexcept removal, and
  ARM64 constant changes currently verify as OK.
- Struct layout: aggregates reachable from exported signatures only
  (DWARF members/bases/bitfields/vtable slots; PDB LF_MEMBER/
  LF_BCLASS/LF_BITFIELD), schema v3, appended-field rule split by
  by-value vs pointer-only usage, internal-tag fingerprint pairing.
- noexcept: verified empirically that DWARF (gcc/clang) and PDB
  (clang-cl) do not encode it; tri-state `true|false|null` recorded
  only from sources that state it, coverage reported, strict mode
  fails on unknown. No eh_frame heuristics.
- ARM64 constants: hand-rolled subset decoder (movz/movk chains,
  add/cmp/logical immediates, unrelocated literal pools; adrp
  address materialization excluded), spike-gated against
  llvm-objdump; no schema change.
- Sequencing: v0.5.0 layout+noexcept (schema v3) implemented
  locally after design → spike → implementation; ARM64 constants
  separately, not in v0.5.0. Publishing awaits explicit approval
  and Linux/Windows/macOS CI.

### Phase 5 — Deeper analysis (optional, planned)
- Symbolic execution (angr) for preconditions on selected functions.
- Guided fuzzing (AFL++) to collect witness inputs.
- Only if Phases 1–4 have users asking for it. Not required for the
  tool to be useful, and not part of the current release.

### Phase 6 — Distribution (release automation ready; published on GitHub Releases and crates.io)
GitHub Releases with per-platform binaries + SHA256: the release
workflow (`.github/workflows/release.yml`) is in place — pushing
a `v*` tag builds and tests on Linux x86_64, Windows x86_64, and
macOS arm64 + Intel, then publishes archives and `SHA256SUMS` with
notes from CHANGELOG. The first tag/release and the crates.io publish
have **not** happened yet; they wait for user review. Homebrew tap and
winget/Scoop remain planned. No paid code signing initially; open
source + checksums are the trust story.

### Phase 7 — Funding (parallel, after MVP)
NLnet/NGI Zero grant application (open tooling for supply-chain binary
auditing), GitHub Sponsors, Open Collective.

### Phase 8 — Commercial (after launch)
Pro reports/policy features, paid vendor-update audits, enterprise
support. Only after evidence of demand; the open core stays free.

## Non-goals

- Antivirus/malware detection, exploitation, decompilation to source.
- Supporting static archives (`.a`/`.lib`) before shared libraries work.
- Guessing signatures and presenting guesses as facts.
