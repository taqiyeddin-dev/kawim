# Changelog

All notable changes to kawim are documented here. kawim is pre-1.0:
the contract schema and classification rules may still change
between 0.x releases; each entry states what is implemented and
what remains open.

## 0.8.1 — 2026-12-31

- **Contract readability fix:** aggregates whose debug info carries
  same-name members — union alternatives at the same offset, as in
  glibc's `__jmp_buf_tag` with two `__saved_mask` members — are now
  accepted and normalized instead of rejected as malformed.
  Extraction merges members that are exact duplicates (name,
  offset, type, bitfield shape); verification accepts same-name
  alternatives and normalizes contracts already written by earlier
  versions on load, so an extracted contract is always readable by
  `verify`. Layout diffing matches members by full identity, and
  removing, retyping, or moving a same-name member is still
  breaking. No contract schema change.
- **Witness small comparison constants:** `kawim witness` now also
  tries small immediates (magnitude at most 255) that appear in
  `cmp`/`test` instructions, plus and minus one, so behavior gated
  on a small threshold such as `x == 42` is reachable by the input
  corpus. Contract constants keep their magnitude floor; contracts
  and verdict semantics are unchanged. Thresholds formed by
  `sub`/`add` arithmetic are not learned.

## 0.8.0 — 2026-12-31

- **Separate debug file discovery (verdict change):** stripped ELF
  binaries now have their separate debug file found automatically
  via `.gnu_debuglink` and GNU build-id, searched in gdb's order
  (`.build-id` layout, beside the binary, `.debug` subdirectory,
  mirrored path) under repeatable `--debug-dir` roots (at most 16)
  and `/usr/lib/debug` on Unix. A candidate is attached only after
  positive identity verification (build-id and/or debuglink CRC,
  architecture, ELF class/endianness); mismatches are skipped,
  never attached, and explicit `--debug-info` mismatch stays a
  hard error. Libraries that previously verified UNVERIFIED at
  exit 2 solely because the debug file was never looked for now
  recover signatures and can exit 0 once debug packages
  (dbgsym/debuginfo) are installed; when no matching file exists
  the verdict stays UNVERIFIED at exit 2 with a not-found warning
  naming the remedy. `--no-debug-discovery` restores the previous
  behaviour for machine-independent contracts. This changes what
  the default verdict certifies in the field, so it belongs in a
  minor release, not a patch.
- Contract `source.debug_info.origin` gains `debuglink` and
  `build-id`; kind/origin read `none`/`none` when no DWARF was
  read (previously a misleading `dwarf`/`embedded`). The
  unresolved-debuglink warning text changes from "not followed
  (not implemented)" to a not-found message; contracts recorded
  with the old text still verify UNVERIFIED, with a re-extract
  remedy stated for the contract side. Both-sides-unresolved
  merges into one suspicious finding (summary counts change).
  Per-symbol `signature_available` findings are suppressed when
  the contract recorded no signatures, replaced by a verdict
  qualification ("signatures not compared: contract recorded
  none, new binary has M/N", qualified OK at exit 0).
- Library API: `ExtractOptions` gains `debug_dirs` and
  `debug_discovery` fields (breaking for downstream struct-literal
  construction without `..Default::default()`); `Contract`,
  `Report` and `VerifyReport` gain a non-serialized
  `transient_notes` field. Flag combinations that would silently
  do nothing (`--debug-info` with `--debug-dir`, `--pdb` with
  `--debug-dir`, nonexistent `--debug-dir`, more than 16 roots)
  are clean errors; `inspect --debug-dir` implies `--signatures`.

## 0.7.0 — 2026-12-31

- **Default verdict changed (noexcept, quantified):** the
  default `verify` verdict now states exactly how many C++
  functions (Itanium- or MSVC-mangled names) have noexcept
  neither recorded in debug info nor proven by unwind/LSDA
  evidence, per side, instead of a generic qualification; the
  JSON report carries `noexcept_unverified_contract` /
  `noexcept_unverified_current` counts. Exit code stays 0 in
  default mode. This changes what the default verdict means —
  it now certifies only the checked surface with the unchecked
  C++ noexcept surface counted — which is why this is a minor
  (breaking, in 0.x) release, not a patch.
- **`--strict-noexcept` is the strict mode:** with it, any such
  C++ function on either side makes the verdict **UNVERIFIED
  at exit 2**; partial proof elsewhere does not soften it.
  For anyone relying on strict mode, the exit code for an
  unproven-noexcept surface changes from 0 (default) to 2.
  Measurement on real C++ libraries
  (`docs/noexcept-strict-measurement.md`) found 67–100% of
  exported C++ functions unproven — libstdc++ 4322/4502,
  absl 1188/1223, snappy and boost_locale 100% — so a strict
  default would fail every such library against itself; strict
  is therefore opt-in. C symbols are unaffected (no noexcept
  surface), loss of recorded noexcept values stays UNVERIFIED
  in both modes, and C++ functions exported as `extern "C"`
  carry no mangled name and cannot be identified as C++ from
  the binary alone.
- CI and release workflows pin the Rust toolchain to 1.101.0
  instead of floating `stable`, so a new clippy lint in a
  future stable cannot break CI unannounced; toolchain bumps
  are now deliberate.

## 0.6.5 — 2026-12-31

- `witness --budget` now fills the remaining budget with seeded
  random input combinations after the fixed corpus, so a larger
  budget always tries more inputs instead of stopping at the
  corpus size.

## 0.6.4 — 2026-12-31

- **noexcept provenance** (ELF only): unwind/LSDA evidence that
  terminates on escape (gcc empty callsite table under the C++
  personality; clang landing pad calling the terminate helper)
  records `noexcept_proven` per symbol. Disappearance in the new
  binary is suspicious (`noexcept_provenance_lost`), never
  breaking; appearance is compatible. Absence is unverified,
  never noexcept=false — leaf noexcept functions leave no trace.
  Coverage reports recorded and proven counts separately, and
  the verdict qualifies itself when noexcept is only partially
  proven. PE/Mach-O remain explicitly unverified for noexcept.


- **Behavioral witnesses** (new opt-in subcommand): `kawim witness --old <file> --new <file>` executes
  both binaries in child harness processes (synchronous
  request/reply over a dedicated pipe the target's stdout/stderr
  cannot forge, load handshake before the first call,
  crash/timeout attribution, respawn, scrubbed environment,
  unique scratch directory per harness, rlimits that fail the
  spawn if they cannot be applied, process-group kill on
  timeout/restart) and reports proven behavioral differences as
  **breaking, proven** with a minimized input and exit code 2.
  The harness is not a sandbox: target code runs as the same
  user with full filesystem and network access. A library that
  cannot be loaded (wrong architecture, PE/Mach-O on Linux,
  unresolved dependencies) is a run error (exit 1), never a
  crash witness. Inputs are deterministic (seeded) and derived
  from signatures plus extracted constants ±1. `errno` is
  compared only on error-indicating returns, version-reporting
  functions (whole-token `version` names, not `conversion_rate`)
  are expected-change (never breaking-proven), pointer returns
  compare null/nonnull, out-buffers are 0xA5-prefilled,
  NUL-terminated, and compared over the first 64 bytes only,
  and nondeterministic or stateful functions are detected by a
  symmetric repeat-call check on both sides and claim no
  witness (slow-varying time-like functions are a stated
  limitation); a witness is emitted only if the difference
  reproduces from fresh harness state after minimization.
  `float`, `long double`, and function-pointer signatures are
  skipped with stated reasons instead of being called with the
  wrong ABI. The report states the symbol selection mode and
  flags `--unsafe-probe` guessed signatures. `--format`
  accepts text, markdown, and JSON; `--budget`/`--timeout`
  below 1 and unknown `--symbol` names are errors, and
  duplicate `--symbol` names are deduplicated. No witness
  within budget exits 0, worded as coverage, not compatibility.
  Linux only in this version: Windows/macOS return an explicit
  unsupported-platform error rather than an unsafe fallback.
  `verify` never executes anything.

- Discovery metadata for lib.rs/crates.io: keywords are now
  `binary`, `abi`, `dwarf`, `symbols`, `elf`; categories remain
  `command-line-utilities` and `development-tools`. README gains CI/crates.io/docs.rs/lib.rs/license badges and project links.

## 0.6.3 — 2026-12-31

- **UNVERIFIED verdict** (verdict/exit-code behavior change):
  `verify` no longer reports a clean `Result: OK` when a recorded
  surface could not be checked at all. If the contract recorded
  signatures (or `noexcept` values) and the new binary yields none,
  or either side declares debug info kawim did not read
  (`.gnu_debuglink` not followed, split DWARF, unsupported DWARF
  compression) with zero signatures recovered, the result is
  `Result: UNVERIFIED` with the explicit reason, a
  `debug_info_unresolved` suspicious record where applicable, an
  `unverified` list in JSON, and **exit code 2** (previously exit 0
  with `Result: OK`). The findings themselves remain suspicious,
  not proven breaking, and summary counts are unchanged; partial
  signature loss remains suspicious at exit 0, and
  `--min-signature-coverage 0` no longer re-certifies a totally
  unchecked surface. `noexcept` unrecorded on both sides (0/N)
  now qualifies the verdict line (`OK for the checked surface
  only … noexcept unverified`) without changing the exit code,
  since no producer encodes it and there is nothing the user can
  supply to fix that; likewise a plain symbol-only verify
  (0 signatures on both sides, no debug link) stays exit 0 with
  the qualification stated. Any suspicious finding also removes
  the clean-OK wording.

## 0.6.2 — 2026-12-30

- **Security audit fixes** (behavior changes noted): inputs,
  contracts, PDB files, and external DWARF/dSYM files are now read
  with a bounded read on the opened handle and non-regular files
  (e.g. `/dev/zero`, FIFOs) are rejected instead of being read
  unbounded on a metadata-length promise. Symbol names and other
  untrusted text are escaped for control characters in text and
  markdown reports (terminal escape injection); JSON is unchanged.
  Contracts with excessive YAML nesting depth are rejected by a
  linear pre-check before parsing. Compressed DWARF sections share
  one total decompressed-size budget and no longer pre-allocate
  the claimed size. Struct/class aggregate pairing is indexed
  instead of quadratic. Atomic contract writes preserve an
  existing file's permissions. The deprecated `serde_yaml`
  dependency is replaced by the maintained `yaml_serde`;
  contract output is byte-identical for existing fixtures.
  Publishing workflows: manual dispatch must run from a version
  tag ref, checkouts no longer persist credentials, the
  `cargo-audit` version is pinned, and the missing-archive
  release note no longer asserts an unverified cause. No
  classification verdict changes: the same binaries produce the
  same compatible/suspicious/breaking results; only hostile or
  malformed inputs that previously hung, exhausted memory, or
  injected terminal escapes are now rejected or escaped.
  `noexcept` remains unrecorded (0/N coverage) and ARM64
  constants remain unimplemented, as before.

## 0.6.1 — 2026-12-29

- **`lea` displacement constants** (behavior change): a large
  displacement in `lea` with a register base is now collected as a
  behavioral constant, like an immediate — previously
  `lea 0xdead0002(%rdi)` recorded `constants: []`. Memory-access
  displacements and RIP-relative `lea` remain excluded as layout
  noise. Contracts extracted with earlier versions may gain
  constants on re-extraction; a changed `lea` displacement now
  reports as a constants change instead of passing silently.

## 0.6.0 — 2026-12-29

- **Publishing is gated on three-platform CI** (process fix, no
  behavior change): `release.yml` and `publish-crates.yml` now run
  the reusable CI suite (Linux, Windows, macOS) and their
  build/publish jobs `needs:` it, so a tag alone can no longer
  publish if any platform fails, is cancelled, or is skipped.
  Manual `workflow_dispatch` publishing must name the version
  explicitly and is checked against `Cargo.toml` like a tag.

- **Audit major/minor fixes** (behavior changes noted): constants
  scan caps (64 KiB scan, 64 kept, 512-byte unknown-size cap) and
  ordinal-only PE exports now warn instead of silently evicting or
  skipping; non-x86 architectures record an explicit
  constants-unavailable warning (ARM64 constants remain
  unimplemented). Function-size movement is compatible (not ABI),
  object size stays suspicious; a breaking signature change no
  longer double-reports the same edit's size/constants movement;
  summary counts unchanged symbol groups and unchanged aggregates
  separately; text reports cap enumeration at 100 changes per
  severity (JSON/Markdown complete). Anonymous aggregates are
  never breaking alone, strict included (previously a removed
  anonymous layout promoted to breaking under strict); bitfield
  details name byte/bit offsets. DWARF aggregate/enum names are
  namespace-qualified (`struct demo::Widget`, matching PDB
  spelling; previously unqualified, so same-named types in
  different namespaces collided) — re-extract contracts to pick up
  qualified names. A local DWARF variable can no longer shadow or
  block an exported data object. The public-visibility signal
  records its reason (`public_signal_reason`); PDB exported data
  objects collect their aggregate, and PDB's missing
  declaration-file/alignment/typedef data is an explicit warning.
  Contract parsing is bounded before YAML allocation (64 MiB size
  cap, anchor/alias caps, unknown kind/binding/format and
  duplicate symbol/member rejection, unknown-field rejection);
  input files are size-capped before reading. Split DWARF
  skeleton units, unfollowed `.gnu_debuglink`, and
  zstd-compressed debug sections warn and degrade instead of
  failing or staying silent (split DWARF itself remains
  unsupported). DWARF calling conventions are recorded when
  stated. `struct` <-> `class` at identical layout is a compatible
  note, not breaking. Atomic contract writes use an unpredictable
  O_EXCL temp file and fsync the directory. Workflow actions are
  SHA-pinned (Dependabot keeps them current), push CI is main-only
  to avoid duplicate macOS runner queues, and CI runs
  `cargo audit`. ARM64 immediate constants are still not
  extracted, and split DWARF is still unsupported; neither is in
  this release.
- **Library identity recorded and compared** (behavior change):
  contracts now record `source.library_name` (ELF `DT_SONAME`,
  PE export-directory DLL name, Mach-O `LC_ID_DYLIB` install
  name; schema v4). A changed or removed identity is breaking
  even when every symbol is identical — consumers load by that
  name; previously a SONAME-only change verified OK. Verifying
  a binary of a different format or architecture than the
  contract is now an explicit error instead of a misleading
  symbol diff.
- **Typedef retarget is breaking in DWARF too** (behavior
  change): `typedef int handle_t` -> `typedef long handle_t`
  previously verified compatible because the declared name was
  unchanged; only an aggregate tag rename behind an unchanged
  typedef remains compatible. PDB already caught this; DWARF
  now agrees. A typedef rename with the same underlying type
  remains compatible.
- **`--public-type` force-collects; unmatched allowlist entries
  warn** (behavior change): a declared public type is collected
  from debug info even when no exported signature names it
  (the `void*`/varargs ABI surface, e.g. `sqlite3_api_routines`),
  in both DWARF and PDB. A `--public-type`/`--suppress-type`
  entry matching no aggregate now produces an explicit
  unmatched warning in the contract/report instead of silently
  doing nothing.
- **Reachability tiers for layout classification** (contract
  schema v4): aggregates are recorded as `by_value`,
  `direct_pointer` (named in an exported signature only behind a
  pointer), or `transitive` (reached only through pointer members
  of other aggregates — internal by construction). Layout changes
  are breaking for by-value/observable aggregates, suspicious for
  direct-pointer aggregates without a public-visibility signal,
  and compatible internal notes (grouped count) for transitive
  aggregates. `--strict-signatures` promotes direct-pointer layout
  changes to breaking and transitive ones to suspicious. Public
  signals: definition in a public header (`include/<file>`,
  `include/<project>/` matching the versioned source root, or a
  header at the compilation directory root; system headers,
  `*_local` headers, and other `include/` subdirectories such as
  `include/crypto/` do not signal), exported data object type,
  containing class of exported member functions, and the new
  repeatable `--public-type <name>` / `--suppress-type <name>`
  flags on `extract` (recorded in the contract) and `verify`
  (reported overrides). Anonymous aggregates pair by kind+size
  only and are never breaking on their own. Disclosed trade-off:
  a caller-allocated public struct with no signal reads suspicious,
  not breaking — visible, and promotable with `--public-type` or
  strict mode.
- **DWARF extraction no longer truncates silently**: the CU walk
  is uncapped under a global DIE budget (exceeding it is a hard
  error refusing partial extraction), fixing tail subprograms
  being lost on large single-CU libraries (SQLite signature
  coverage is now full). Every remaining cap reports an extraction
  warning, stored in the contract (`debug_info.warnings`), printed
  by `extract`/`inspect`, and surfaced by `verify` in text,
  Markdown, and JSON; truncation is suspicious by default and
  breaking under `--strict-signatures`.
- **Const-only signature changes classified by direction**:
  parameter pointee const added and return pointee const removed
  are compatible widenings; the reverse directions, nested-pointer
  const, and volatile changes are suspicious (breaking under
  strict); top-level const is compatible. Const plus a real type
  change remains breaking.
- Schema v4 extract; `verify` accepts schema v1–v4. Schema v3
  contracts verify with reduced tiers and the report discloses
  it; `--strict-signatures` against a pre-v4 contract is an
  explicit error asking for a re-extract.
- Revalidated on the same OpenSSL/SQLite/zlib pairs that exposed
  these defects: every ABI-compatible upgrade now exits 0 with
  debug info, OpenSSL 1.1.1→3.0 still exits 2 with const-only
  records out of the breaking count, SQLite signature coverage is
  full, and no extraction warnings occur on those pairs.
- **External DWARF identity is verified** (behavior change):
  `--debug-info` files and auto-discovered `.dSYM` bundles are
  checked against the binary by GNU build-id, `.gnu_debuglink`
  CRC32, Mach-O UUID, and architecture. A mismatch is a hard
  error naming both identities — signatures from a different
  build are never attached — mirroring the PDB GUID+age check.
  When no identity evidence exists, extraction succeeds with an
  explicit "identity could not be verified" warning instead of
  silence. Previously a wrong debug file attached confident
  wrong signatures, and an architecture mismatch yielded zero
  signatures silently.
- **Hostile cyclic DWARF cannot crash extraction**: anonymous
  aggregate flattening and member-size type following now carry
  depth/cycle/member budgets (a self-referential anonymous
  aggregate or typedef previously overflowed the stack), the CU
  walk's child collection is bounded by the DIE budget before
  allocating, and type rendering has a global budget against
  DAG-shaped type graphs. Cycles degrade to unresolved types
  with an extraction warning.
- **noexcept limitation unchanged**: removing `noexcept` still
  verifies as OK with zero recorded coverage
  (`noexcept recorded for 0/N`), because neither DWARF nor PDB
  encodes it. This release does not fix that.

## 0.5.1

Published on crates.io (2026-12-28). Corrective release:
documentation status text only, no code or behavior changes. The
GitHub Release currently contains only the source archives — the
macOS arm64 build repeatedly failed to acquire a runner, so the
four platform archives and `SHA256SUMS` are still missing pending
a successful re-run; this entry will be updated when they are
attached. Install with `cargo install kawim`, or use the v0.5.0
archives.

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
  regenerated and tested in Windows CI, which has run green
  (PR #9). OMAP on a real MSVC optimized DLL, incremental-link age
  pairs, and OpenSSL Windows coverage remain unverified.

## 0.3.1

Published on GitHub Releases and crates.io.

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

Published on GitHub Releases and crates.io.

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
  (`.dwp`/`.dwo`) is a clean error. It was planned for v0.3.x, was
  not delivered there, and remains unimplemented as of 0.6.0
  (local); no release is currently scheduled for it.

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

[0.6.0]: https://github.com/taqiyeddin-dev/kawim/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/taqiyeddin-dev/kawim/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/taqiyeddin-dev/kawim/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/taqiyeddin-dev/kawim/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/taqiyeddin-dev/kawim/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/taqiyeddin-dev/kawim/releases/tag/v0.3.0
