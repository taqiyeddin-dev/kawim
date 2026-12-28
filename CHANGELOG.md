# Changelog

All notable changes to kawim are documented here. This project is an
initial MVP, not the final product.

## 0.5.1

- Documentation correction: README and release text now correctly state v0.5.0 was published; no code or behavior changes.

## 0.5.0

Published on GitHub Releases and crates.io.

- Struct/class/union **layout diffing** (contract schema v3):
  aggregates reachable from exported signatures are recorded with
  size, stated alignment, bases (offset/virtual), members (offset,
  bitfield position/width, type, access), and virtual-function
  slot order, from DWARF and PDB. Inserted/removed/reordered
  fields and offset/type changes are breaking; a field appended
  inside existing padding is compatible; an appended field that
  grows the aggregate is breaking when used by value and
  suspicious when only used through pointers (opacity unproven).
  Member renames and unique-fingerprint aggregate renames are
  compatible. Layout coverage is reported split into resolved /
  unresolved-pointer-only / unresolved-by-value; a layout resolved
  in the contract but absent or unresolved in the new binary is
  suspicious by default and breaking under `--strict-signatures`.
- **noexcept tri-state**: each signature records
  `noexcept: true|false|null`. DWARF and PDB as produced by
  gcc/clang/clang-cl do not encode noexcept (verified
  empirically), so in practice this is `null` with coverage
  reported as `noexcept recorded for 0/N` — kawim says it does not
  know instead of implying "no change". Where a source does state
  it (DWARF thrown-type entries record `false`), true→false is
  breaking, known→unknown is suspicious (breaking under strict),
  unknown→known is compatible.
- Schema v3 extract; `verify` accepts schema v1–v3. Layout and
  noexcept diffing is skipped for pre-v3 contracts and the report
  says so; `--strict-signatures` against a pre-v3 contract is an
  explicit error asking for a re-extract.
- Validated on OpenSSL libcrypto (410 reachable aggregates, 335
  resolved, 75 unresolved pointer-only, 0 unresolved by-value;
  self-verify clean) and the mbedTLS Windows pair (150 aggregates,
  145 resolved). MSVC layout shapes are regenerated and asserted
  in Windows CI; Apple-clang Mach-O aggregates and real-MSVC
  virtual-base equivalence remain unverified. ARM64 immediate
  constants are still not extracted (separate release).

## 0.4.0

Published on GitHub Releases and crates.io.

- PDB function signatures for PE binaries: `kawim extract`,
  `verify`, and `inspect --signatures` accept `--pdb <path>`, and a
  same-stem sibling PDB (or the RSDS basename beside the binary) is
  auto-discovered. The PDB is verified exactly against the
  binary's CodeView GUID/age before any signature is read; a
  mismatch — explicit or auto-discovered — is a hard error naming
  both identities. There is no `--force-pdb`.
- Signatures come from `LF_PROCEDURE`/`LF_MFUNCTION` via the `pdb`
  crate, rendered by the same canonical renderer as DWARF, matched
  to exports by exact name then RVA (address-map/OMAP aware) with
  an ICF guard: folded twins never attach by address. Calling
  conventions are recorded and diffed. Coverage, strict mode, and
  `--min-signature-coverage` behave on PE exactly as on ELF/Mach-O.
- Honest asymmetry: PDB procedure types do not preserve typedef
  names, so `declared_type` equals the canonical type. A typedef
  rename is invisible (ABI unchanged), a typedef retarget is still
  caught, and an internal aggregate tag rename behind a public
  typedef can read as breaking from PDB — a bounded PDB-format
  limitation, disclosed in the README.
- PE data exports (vtables, exported variables in non-executable
  sections) are now kind `object` and excluded from the signature
  coverage denominator, like ELF object symbols. Contracts from
  earlier versions that recorded them as `export` do not report a
  kind change for the relabeling alone. Forwarded exports remain
  kind `export`, counted and unsigned.
- Validated on a real mbedTLS 3.6.2 Windows DLL+PDB pair:
  1190/1190 exported functions signed. MSVC-produced fixtures are
  regenerated and tested in Windows CI; MSVC record shapes, OMAP
  on a real MSVC optimized DLL, and OpenSSL Windows coverage are
  unverified until that CI runs.

## 0.3.1

- Strict verify (opt-in): `kawim verify --strict-signatures`
  reclassifies unverifiable signatures (stripped new binary, missing
  debug info, unresolved differing types, class recorded on one
  side) from suspicious to breaking with exit code 2, marked
  `strict_reclassified` in JSON and worded "unverifiable in strict
  mode" in text/Markdown — never claimed as a proven change.
  Default classification and reports are unchanged from v0.3.0.
- `--min-signature-coverage <0-100>` gates the new binary's
  signature coverage with exact integer arithmetic; a failed gate
  is a report-level failure with exit code 2.
- `--strict-signatures` against a schema v1 or zero-signature
  contract is an explicit error (exit 1) asking for re-extraction;
  the coverage threshold alone works with any contract.
- Identical unresolved type text remains "no change" even in
  strict mode (documented blind spot, avoids false positives on
  opaque types in real libraries).

## 0.3.0

- DWARF function signatures: `kawim extract` now writes contract
  schema v2 with per-symbol signatures when DWARF debug info is
  present (ELF embedded including compressed sections, Mach-O
  `__DWARF`/`.dSYM` auto-discovery, or `--debug-info <path>`), plus
  debug-info provenance and signature coverage in
  `source.debug_info`. Schema v1 contracts remain readable by
  `verify` (signature diffing skipped for them).
- Signatures record source/match provenance, containing class,
  return and parameter types as resolved canonical + declared
  strings with explicit `resolved` flags, and the variadic flag.
  Typedefs resolve for comparison and are preserved for display;
  `restrict` is declared-only. Assembly subprograms do not count
  as signatures.
- `kawim verify` classifies signature changes: breaking (parameter
  count, variadic, calling convention, class, or a type where both
  declared and canonical types differ and both sides resolved),
  suspicious (signature unverifiable — stripped binary or
  unresolved type), compatible (signature newly available,
  parameter/typedef renames, restrict-only and internal-tag-name
  changes). Coverage is reported in text, Markdown, and JSON.
- `kawim inspect --signatures [--debug-info <path>]`: list exported
  symbols with DWARF signatures and coverage. Default inspect
  output and JSON schema are unchanged.
- Release automation: pushing a `v*` tag builds and tests on Linux
  x86_64, Windows x86_64, and macOS arm64 + Intel, then publishes
  per-platform archives plus `SHA256SUMS` to GitHub Releases.
- Contract files are written atomically. `--pdb` is a clean error
  in v0.3 (PDB extraction planned for v0.4); split DWARF
  (`.dwp`/`.dwo`) is a clean error (planned for v0.3.x).

## 0.2.0

- `kawim extract <file> [--output <file>] [--filter <text>]`: extract a
  deterministic YAML behavioral contract (schema v1) — exported
  symbols with kind, binding, GNU version/default flag, arch, size,
  and immediate constants from x86/x86-64 disassembly (iced-x86).
  ELF, PE, and Mach-O (including fat binaries) are supported;
  non-x86 architectures record empty constants.
- `kawim verify <file> --against <contract.yaml> [--format
  text|markdown|json]`: compare a binary against a contract and
  classify changes as breaking / suspicious / compatible.
  Address-only changes are ignored.
- CI-friendly exit codes for `verify`: 0 = no breaking changes,
  2 = breaking changes found, 1 = error.
- Library API: `extract`, `extract_bytes`, `parse_contract`,
  `verify`, `compare_contracts`, and report renderers.

## 0.1.0

- `kawim inspect <file> [--filter <text>] [--json]`: list exported
  symbols of ELF, PE, and Mach-O binaries (including fat Mach-O and
  GNU symbol versions), with deterministic output, a stable JSON
  schema, and graceful errors on malformed input.
