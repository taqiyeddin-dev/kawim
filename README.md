# kawim

[![CI](https://github.com/taqiyeddin-dev/kawim/actions/workflows/ci.yml/badge.svg)](https://github.com/taqiyeddin-dev/kawim/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/kawim.svg)](https://crates.io/crates/kawim)
[![docs.rs](https://docs.rs/kawim/badge.svg)](https://docs.rs/kawim)
[![lib.rs](https://img.shields.io/badge/lib.rs-kawim-blue.svg)](https://lib.rs/crates/kawim)
[![License: MIT OR Apache-2.0](https://img.shields.io/crates/l/kawim.svg)](#license)

**See Beyond the Binary**

- crates.io: https://crates.io/crates/kawim
- lib.rs: https://lib.rs/crates/kawim
- Documentation: https://docs.rs/kawim
- Repository: https://github.com/taqiyeddin-dev/kawim
- Releases: https://github.com/taqiyeddin-dev/kawim/releases

kawim is a behavioral contract diffing tool for closed-source binaries.

A checksum tells you a vendor's library *changed*. kawim aims to tell you
*what* changed in its public behavior — which exported functions appeared
or disappeared, which constants moved, and which changes are compatible,
suspicious, or breaking — without needing the source code.
Classification shipped in v0.2.0 and has since gained signature,
struct-layout, and const-direction diffing (below).

## Installation

### Pre-built binaries

Download the archive for your platform from
[GitHub Releases](https://github.com/taqiyeddin-dev/kawim/releases),
verify it against the release's `SHA256SUMS` file, extract it, and put
the `kawim` binary on your `PATH`. Release archives are built by
GitHub Actions for Linux (x86_64), Windows (x86_64), and macOS
(Apple Silicon and Intel).

Note: the v0.5.1 GitHub Release contains only source archives —
its platform builds repeatedly failed to acquire runners (noted
in the release notes). Pre-built archives with `SHA256SUMS` are
available for current releases; for v0.5.1 use
`cargo install kawim --version 0.5.1`.

### Cargo

```sh
cargo install kawim
```

### From source

```sh
git clone https://github.com/taqiyeddin-dev/kawim
cd kawim
cargo build --release
./target/release/kawim --help
```

## Quick Start

```sh
# 1. See what a library exports (add --signatures for debug-info signatures)
kawim inspect libfoo.so --signatures

# 2. Snapshot its behavioral contract before an update
kawim extract libfoo.so --output foo.contract.yaml

# 3. Verify the vendor's new version against that contract.
#    Exit code 0 = no breaking changes in the checked surface,
#    2 = breaking or UNVERIFIED, 1 = error.
kawim verify libfoo_v2.so --against foo.contract.yaml
```

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## What kawim is not

- Not an antivirus: it does not look for malicious code.
- Not a hacking tool: it does not attack systems.
- Not a decompiler: it does not reconstruct source code.

It is a comparison tool for the public interface of a binary you already
have the right to use.

## Status: v0.8.1

v0.8.1 fixes contract readability for aggregates with same-name union-alternative members (as in glibc `__jmp_buf_tag`), so contracts extracted from such libraries verify instead of being rejected as malformed, and teaches `witness` small `cmp`/`test` comparison constants. v0.8.0 adds separate debug file discovery: stripped ELF binaries have their debug file found automatically via `.gnu_debuglink` and GNU build-id in standard locations (`--debug-dir` roots and `/usr/lib/debug`), identity-verified before use, so distro libraries with debug packages installed recover signatures instead of verifying UNVERIFIED for a file that was never looked for; `--no-debug-discovery` restores the previous behaviour. v0.7.0 changes the default verdict: it now quantifies the unproven C++ noexcept surface per side instead of a generic qualification, and adds `--strict-noexcept` as the opt-in strict mode where any unproven C++ noexcept is UNVERIFIED at exit 2 (measurement on real C++ libraries found 67-100% of exported C++ functions unproven, so strict is not the default). v0.6.5 makes `witness --budget` fill the remaining budget with seeded random input combinations after the fixed corpus, so a larger budget always tries more inputs. v0.6.4 adds behavioral witnesses (`kawim witness`, Linux only) and noexcept provenance from unwind/LSDA evidence (ELF only): a callsite action that terminates on escape proves a function non-throwing, disappearance of that evidence is suspicious, and absence remains unverified — leaf noexcept functions leave no trace and stay undetectable. v0.6.3 fixes verdict honesty: total signature loss or an unresolved debug link now reports UNVERIFIED with exit 2 instead of a clean OK, and unrecorded noexcept qualifies the verdict. v0.6.2 is a security-audit corrective release (bounded input reads, terminal-escape sanitization, YAML nesting limit, DWARF decompression budget, maintained YAML dependency); no classification verdict changes. v0.6.1 adds `lea` displacement constants. v0.6.0 (reachability-tier layout classification, loud extraction
caps, const-direction classification, library-identity comparison,
audit fixes, schema v4) is published on crates.io
(`cargo install kawim`). v0.5.1 was a documentation-status
corrective release; its GitHub Release has only source archives
(see Installation). v0.5.0 and earlier are published with full
platform archives. Known gaps remain open in v0.8.1: noexcept is proven only
where unwind evidence exists (leaf functions are ambiguous, PE/Mach-O
unverified), witnesses run on Linux only, immediate constants are
x86/x86-64 only — ARM64 constants are designed, not implemented —
and split DWARF, zstd-compressed DWARF and debuginfod fetching are
not implemented. See `docs/design-debuglink-discovery.md` for the
discovery design and its stated limits.

This is not the final product. It implements exported-symbol
extraction, behavioral-contract extraction, compatibility
verification/diffing, and — when DWARF or PDB debug info is
present — function signature extraction and ABI-level diffing.
Behavioral witnesses (below) shipped in v0.6.4; symbolic
execution is still planned.

- `kawim inspect <file>` lists the **exported symbols** of an ELF
  (`.so`), PE (`.dll`/`.exe`), or Mach-O (`.dylib`) binary, including
  GNU symbol versions on ELF. `--signatures` adds function
  signatures (DWARF on ELF/Mach-O, PDB on PE) and coverage.
- `kawim extract <file>` writes a deterministic **YAML behavioral
  contract** (schema v4): per symbol, its kind, binding, GNU
  version, size, immediate constants from x86/x86-64 disassembly,
  and its signature when debug info exists; plus layouts of
  aggregates reachable from those signatures.
- `kawim verify <new-file> --against <contract.yaml>` compares a newer
  binary against a contract and classifies every change as
  **breaking**, **suspicious**, or **compatible**. Schema v1–v3
  contracts remain readable (layout/noexcept diffing is skipped
  for v1/v2, reduced tiers are disclosed for v3, and the report
  says so).
- `kawim witness --old <file> --new <file>` (opt-in, Linux only in
  this version; other platforms get an explicit unsupported error)
  executes both binaries in child harness processes —
  `verify` never executes anything — feeding deterministic inputs
  derived from signatures and extracted constants (±1) to common
  exported functions. The harness is **not a sandbox**: target code
  runs as the same user with full filesystem and network access
  (scrubbed environment, unique scratch working directory per
  harness, resource limits, and process-group kill on
  timeout/restart only keep a crashing or hanging target from
  taking the comparison down with it); only run binaries you
  trust. A library the harness cannot load (wrong architecture,
  PE/Mach-O on Linux, unresolved dependencies) is a run error
  (exit 1), never a witness. A differing outcome that reproduces
  from fresh harness state is reported as **breaking, proven**
  with the minimized input (exit 2); version-reporting functions
  (whole-token `version` names such as `lib_version_number`, not
  `conversion_rate`) are an expected-change class, never
  breaking-proven; `errno` is compared only on error-indicating
  returns; out-buffers are compared over the first 64 bytes only;
  nondeterministic or stateful functions are detected by a
  symmetric repeat-call check on both sides and claim no witness.
  The report states how symbols were selected (explicit
  `--symbol`, `--all`, statically suspicious/breaking, or a
  bounded default sample) and flags any `--unsafe-probe` guessed
  signature. No witness within budget exits 0 and is worded as
  coverage, not proof of compatibility. Single calls only;
  member/variadic/struct-by-value/`float`/`long double`/
  function-pointer/mixed double-integer signatures are skipped
  with stated reasons. `--format` accepts `text`, `markdown`,
  and `json`; `--budget` and `--timeout` must be at least 1, and
  an unknown `--symbol` name is an error.

Signatures come from DWARF on ELF/Mach-O — embedded `.debug_*`,
`__DWARF` sections / `.dSYM` bundles (auto-discovered next to the
binary), a discovered separate debug file for stripped ELF
binaries (`.gnu_debuglink` / build-id searched in gdb's order:
`.build-id` layout, beside the binary, `.debug` subdirectory,
mirrored path under `--debug-dir` roots and `/usr/lib/debug`),
or an explicit `--debug-info <path>` — and from PDB on PE:
an explicit `--pdb <path>` or a same-stem sibling PDB, verified
exactly against the binary's CodeView GUID/age before any signature
is read. A mismatched PDB is a hard error, never a warning: a stale
PDB must not produce confident wrong signatures. Calling
conventions recorded in PDB are diffed. PDB procedure types do not
preserve typedef names, so for PDB signatures `declared_type`
equals the canonical type; a typedef rename is invisible (the ABI
did not change), a typedef retarget is still caught, and renaming
an internal aggregate tag behind a public typedef can read as
breaking from PDB where DWARF would call it compatible — a bounded
limitation of the PDB format, disclosed rather than guessed around.
A discovered debug file is trusted only after identity
verification (build-id and/or debuglink CRC, architecture, ELF
class/endianness); a candidate that does not verify is skipped,
never attached. Identity proves consistency, not authenticity: a
crafted debug file can carry a copied build-id and matching CRC,
so discovery is not a defence against an attacker who can write
into a searched location. Because discovery depends on what is
installed, the same binary extracted on a machine with debug
packages (dbgsym/debuginfo) records signatures and without them
records none; `source.debug_info.origin` (`debuglink` /
`build-id` / `embedded` / `external-file` / `dsym` / `none`) says
which happened, and `--no-debug-discovery` restores
machine-independent extraction for CI. Stripped
binaries without a found debug file simply have no signatures — coverage is always reported
(`signatures for N/M exported functions`) and absence is classified
as unverifiable, never as proven breaking. But unverifiable is not
OK: if the contract recorded signatures and the new binary yields
none, or either side declares debug info kawim did not read (an
unresolved `.gnu_debuglink`, split DWARF, unsupported DWARF
compression) with zero signatures recovered, the verdict is
`Result: UNVERIFIED` with exit code 2 — kawim will not certify a
surface it never examined. Partial signature loss stays suspicious
at exit 0. For CI gates that
can demand debug info, `verify --strict-signatures` treats
unverifiable signatures as breaking (exit 2, clearly marked as
strict-reclassified, not proven changes), and
`--min-signature-coverage <0-100>` gates the new binary's coverage.
Strict mode against a contract with no signatures is an explicit
error. Identical unresolved type text remains "no change" even in
strict mode — a documented blind spot that avoids false positives
on opaque types. Struct/class/union layouts reachable from exported signatures are
diffed (member offsets, bitfields, bases, vtable slot order):
inserting a field is breaking even when the signature is unchanged
for by-value and otherwise observable aggregates, suspicious for
aggregates named only behind a pointer with no public-visibility
signal, and a compatible internal note for aggregates reached
only transitively through other aggregates' pointer members
(internal by construction). Appending inside existing padding is
compatible; appending a field that grows the aggregate follows
the same tiers. `--public-type <name>` and `--suppress-type
<name>` (repeatable, on `extract` and `verify`) let the library
maintainer declare visibility explicitly; `--public-type` also
force-collects a type no exported signature names (the `void*`
ABI surface), and an allowlist entry matching nothing warns
explicitly instead of silently doing nothing. The contract
records the library identity (`DT_SONAME` / DLL name / install
name); changing or removing it is breaking, and verifying a
binary of a different format or architecture than the contract
is an explicit error. A typedef retarget behind an unchanged
name (`typedef int handle_t` -> `typedef long handle_t`) is
breaking; only an aggregate tag rename behind a typedef is
compatible. Const-only signature
changes are classified by direction: widening const is compatible,
narrowing const is suspicious, never breaking on its own.
Extraction caps are loud: any truncation is a warning in the
contract and the verify report, suspicious by default and breaking
under `--strict-signatures`. `noexcept` is recorded as a
tri-state, but DWARF/PDB as produced by gcc/clang/clang-cl do not
encode it, so coverage normally reads `noexcept recorded for 0/N`;
unwind/LSDA evidence additionally proves some ELF functions
non-throwing. Since v0.7.0, the default verdict states
exactly how many C++ functions have noexcept neither recorded
nor proven, per side, instead of a generic qualification;
`--strict-noexcept` is the strict mode, where any such function
makes the verdict **UNVERIFIED at exit 2**. Measurement on real
C++ libraries found 67–100% of exported C++ functions unproven
(see `docs/noexcept-strict-measurement.md`), so strict is
opt-in: a strict default would fail every such library against
itself. C symbols are unaffected, and loss of recorded
noexcept values stays UNVERIFIED in both modes. Not implemented yet
(see [PLAN.md](https://github.com/taqiyeddin-dev/kawim/blob/main/PLAN.md)): split DWARF `.dwp`/`.dwo`, default
arguments, and pre/postconditions.
Constants are only extracted on x86/x86-64; other architectures
record an empty list (signatures work on any architecture with
DWARF/PDB debug info). kawim will not pretend otherwise.

## Usage

```sh
# List exported symbols of a shared library
kawim inspect /usr/lib/x86_64-linux-gnu/libc.so.6

# Only symbols matching a substring
kawim inspect /usr/lib/x86_64-linux-gnu/libc.so.6 --filter malloc

# Machine-readable output
kawim inspect libfoo.so --json > libfoo.json

# List exported symbols with signatures and coverage
kawim inspect libfoo.so --signatures
kawim inspect foo.dll --signatures          # PDB sibling auto-discovered
kawim inspect foo.dll --signatures --pdb foo.pdb

# Extract a behavioral contract from the version you ship today
kawim extract libfoo.so --output foo.contract.yaml

# Separate debug info for stripped ELF binaries is discovered
# automatically (.gnu_debuglink / build-id, standard locations);
# add search roots or opt out explicitly:
kawim extract libfoo.so --debug-dir /path/to/debug/root --output foo.contract.yaml
kawim extract libfoo.so --no-debug-discovery --output foo.contract.yaml

# With separate debug info (ELF debug file or .dSYM bundle;
# identity-verified by build-id / debuglink CRC / UUID)
kawim extract libfoo.so --debug-info libfoo.so.debug --output foo.contract.yaml
kawim extract libfoo.dylib --debug-info libfoo.dylib.dSYM --output foo.contract.yaml

# PE with an explicit PDB (identity-verified against the DLL)
kawim extract foo.dll --pdb foo.pdb --output foo.contract.yaml

# Later, verify the vendor's update against that contract
kawim verify libfoo_v2.so --against foo.contract.yaml
kawim verify libfoo_v2.so --against foo.contract.yaml --format markdown
kawim verify libfoo_v2.so --against foo.contract.yaml --format json

# CI gate: unverifiable signatures/layouts and extraction
# truncations count as breaking; require 95% signature coverage
kawim verify libfoo_v2.so --against foo.contract.yaml --strict-signatures --min-signature-coverage 95

# Declare visibility explicitly (repeatable, on extract and verify);
# --public-type also force-collects a type reached only via void*
kawim extract libfoo.so --public-type ApiRoutines --suppress-type InternalState --output foo.contract.yaml
```

### inspect

Human-readable output:

```text
/lib/x86_64-linux-gnu/libc.so.6 (ELF)
3136 exported symbol(s)
  ...
  0x00000000000ad730       796  function global malloc@@GLIBC_2.2.5
  ...
```

JSON output schema (stable within 0.x):

```json
{
  "file": "libfoo.so",
  "format": "ELF",
  "count": 1,
  "symbols": [
    {
      "name": "InitDevice",
      "address": 4660,
      "size": 64,
      "kind": "function",
      "binding": "global",
      "version": null,
      "default_version": true,
      "arch": null
    }
  ]
}
```

`address` is the value stored in the file (ELF `st_value`, PE RVA,
Mach-O export offset), not a runtime address after relocation/ASLR.
`size` is 0 when the format does not record one. `version` is the GNU
symbol version on ELF, otherwise `null`; `default_version` distinguishes
the default version (`@@`) from compatibility versions (`@`). `arch` is
set only for fat Mach-O binaries. Version-definition symbols (e.g. an ABS
symbol named `GLIBC_2.10`) are reported with kind `version`.

### extract: the contract (schema v4)

Contracts are deterministic — no timestamps, no absolute paths
(basename only) — so they diff cleanly in git:

```yaml
# kawim behavioral contract (schema v4)
# Deterministic snapshot of a binary's exported interface.
# Verify a newer binary with: kawim verify <file> --against <this file>
schema_version: 4
tool: kawim
tool_version: 0.6.0
source:
  file: libz.so.1
  format: ELF
  library_name: libz.so.1
  debug_info:
    kind: dwarf
    origin: embedded
    signatures: 102
    functions: 102
    noexcept_known: 0
    aggregates: 3
    layouts_resolved: 3
    layouts_unresolved_pointer_only: 0
    layouts_unresolved_by_value: 0
    layouts_by_value_resolved: 3
    layouts_by_value_unresolved: 0
    layouts_direct_pointer_resolved: 0
    layouts_direct_pointer_unresolved: 0
    layouts_transitive_resolved: 0
    layouts_transitive_unresolved: 0
    # warnings: [...]  (only when extraction hit a cap)
symbols:
- name: adler32_combine
  kind: function
  binding: global
  version: ZLIB_1.2.2
  default_version: true
  arch: x86_64
  size: 224
  constants:
  - '0xfff0'
  - '0x1ffe1'
  - '0xf00e10d2fc5cd'
  signature:
    source: dwarf
    matched_by: address
    class: null
    return_type: unsigned long
    return_declared_type: uLong
    return_type_resolved: true
    parameters:
    - name: adler1
      type: unsigned long
      declared_type: uLong
      resolved: true
    # ...
    variadic: false
    calling_convention: null
    noexcept: null
aggregates:
- name: struct z_stream_s
  kind: struct
  size: 112
  reachability: direct_pointer
  public_signal: true
  public_signal_reason: declared in public header zlib.h
  decl_file: zlib.h
  resolved: true
  members:
  - name: next_in
    type: unsigned char*
    declared_type: Bytef*
    resolved: true
    offset: 0
    access: public
  # ...
# public_types: [...] / suppressed_types: [...] appear only when declared
```

Per symbol: `name`, `kind`, `binding`, `version` (omitted when
unversioned), `default_version`, `arch` (when known), `size` (0 when
the format does not record one), `constants` — immediate constants
from disassembling the function body on x86/x86-64, as hex strings —
and `signature` when debug info provided one. A signature
records its source and match method, containing class, return type
and parameters as both resolved canonical types (`type`, used for
comparison) and declared types (`declared_type`, typedef names and
`restrict` preserved, used for display), an explicit `resolved`
flag per type, the variadic flag, calling convention, and the
`noexcept` tri-state. `source.library_name` records the library
identity (SONAME / DLL name / install name) when the binary states
one. The `source.debug_info` block records provenance (`embedded`,
`external-file`, `dsym`, `sibling`, or `none`), signature/layout/
noexcept coverage, and extraction `warnings` when a cap bound.
Top-level `aggregates` records reachable layouts with reachability
tier, public-visibility signal and its recorded reason, declaration
file basename, and members; `public_types`/`suppressed_types`
record maintainer declarations when given. Contract files are written atomically.
Trivial immediates (magnitude <= 255, and all-ones masks like
`0xffffffff`) are excluded as noise; memory displacements are excluded
because they are mostly layout addresses. At most 64 constants are
kept per symbol (smallest values after sorting); hitting any
constants cap records an extraction warning instead of evicting
silently. Object/version symbols record `constants: []`; non-x86
architectures record `constants: []` plus an explicit warning that
constants diffing is unavailable for that architecture.

`--filter <text>` extracts a subset for inspection; extract the full
contract for `verify`, or unfiltered symbols will report as added.

### verify: classification and exit codes

Symbols are matched by `(name, arch)`; several GNU versions of one
symbol form one group. Address-only changes are ignored — layout
changes between innocent rebuilds are not behavior changes.

| Severity | Changes |
|---|---|
| **breaking** | symbol removed; kind changed; default GNU version (`@@`) removed/changed; library identity (SONAME/DLL name/install name) changed or removed; typedef retarget behind an unchanged name; signature changed (parameter count, variadic, calling convention, class, or a type where both declared and canonical types differ and both sides resolved); layout change (insert/remove/reorder/offset/type) in a by-value or public-signal aggregate; `noexcept` true→false where recorded |
| **suspicious** | object size changed (both known); constants removed; binding changed; version set changed without losing the default; versioning introduced; signature present in contract but unverifiable in the new binary (stripped / unresolved type); declared debug info unread (unresolved `.gnu_debuglink`, split DWARF, unsupported compression) with zero signatures recovered; layout change in a direct-pointer aggregate with no public-visibility signal; const narrowing; extraction truncation/cap warning; layout resolved in contract but unresolved in new binary; `noexcept` known→unknown |
| **compatible** | symbol added; constants only added; function size changed (not ABI); signature newly available; parameter or typedef renamed; restrict-only or internal-tag-name changes; const widening; field appended inside existing padding; transitive-aggregate layout change (internal note); unmatched `--public-type`/`--suppress-type` entry (explicit warning) |

Under `--strict-signatures`, suspicious layout/truncation/
unverifiable findings are promoted to breaking (transitive layout
to suspicious). Independently of strict mode, **total** loss of a
recorded surface — contract signatures (or recorded `noexcept`
values) with none recoverable from the new binary, or declared
debug info unread with zero signatures on either side — makes the
verdict `Result: UNVERIFIED` at exit 2, with the reason stated and
an `unverified` list in JSON; the findings stay suspicious, not
proven breaking. Since v0.7.0, the default verdict
quantifies the unproven C++ noexcept surface
(`noexcept_unverified_contract` / `noexcept_unverified_current`
in JSON) and stays exit 0; `--strict-noexcept` makes any such
function UNVERIFIED at exit 2, so for strict-mode users the
exit code for that surface changes from 0 to 2. A plain
symbol-only verify (no signatures on either side and no debug
link) likewise stays exit 0 with the qualification stated.
Anonymous aggregates are never breaking alone, strict included.

Signature comparison never guesses: identical type text is no
change even when unresolved, and any other difference involving an
unresolved type is suspicious, never breaking. A typedef rename
with the same underlying type, and an internal struct-tag rename
behind an unchanged public typedef, are compatible — not false
breaking alarms.

```text
libz.so.1 (ELF) against contract from libz.so.1 (ELF)
Signatures: 102/102 exported functions in contract, 102/102 in new binary

BREAKING (0)

SUSPICIOUS (0)

COMPATIBLE (0)

Summary: 0 breaking, 0 suspicious, 0 compatible, 102 unchanged symbol group(s), 3 unchanged aggregate(s)
Result: OK for the checked surface only (no breaking changes; noexcept unverified (recorded for 0/102 signatures in contract, 0/102 in new binary))
```

Exit codes, for CI: **0** = no breaking changes in the checked
surface (the verdict line names any unchecked surface, e.g.
`noexcept` at 0/N), **2** = breaking changes found or verdict
UNVERIFIED (a recorded/declared surface could not be checked at
all), **1** = error (unreadable/malformed binary or contract,
unsupported contract schema version).

## Roadmap

1. **MVP** — `inspect` exported symbols (ELF/PE/Mach-O), filter, JSON. ✅
2. **Contract extraction** — `kawim extract`, YAML schema v1,
   x86/x86-64 immediate constants. ✅
3. **Verify & diff** — `kawim verify`, breaking/suspicious/compatible
   classification, text/Markdown/JSON reports, CI exit codes. ✅
4. **DWARF signatures** — schema v2, `inspect --signatures`,
   ABI-level signature diffing with coverage reporting. ✅ (v0.3.0)
5. **PDB signatures** — PE debug info with exact GUID/age checking.
   ✅ (v0.4.0, published)
6. **Struct layout diffing + noexcept tri-state** — schema v3. ✅ (v0.5.0, published)
7. **Validation/audit fixes** — reachability tiers, loud caps,
   const direction, library identity, schema v4. ✅ (v0.6.0,
   published)
8. **Split DWARF, ARM64 constants** — designed, not implemented.
9. **Behavioral witnesses** — v0.6.4 (Linux harness;
   Windows/macOS gated with an explicit unsupported error).
   Symbolic execution still planned.
10. **Distribution** — GitHub Releases ✅, crates.io ✅,
    lib.rs ✅; Homebrew, winget/Scoop planned.

See [PLAN.md](https://github.com/taqiyeddin-dev/kawim/blob/main/PLAN.md) for the full plan and [CHANGELOG.md](https://github.com/taqiyeddin-dev/kawim/blob/main/CHANGELOG.md)
for release notes.

## License

MIT OR Apache-2.0, at your option. See [LICENSE-MIT](LICENSE-MIT)
and [LICENSE-APACHE](LICENSE-APACHE).
Copyright (c) Taqiyeddin Maatlia.
