# kawim

**See Beyond the Binary**

kawim is a behavioral contract diffing tool for closed-source binaries.

A checksum tells you a vendor's library *changed*. kawim aims to tell you
*what* changed in its public behavior — which exported functions appeared
or disappeared, which constants moved, and eventually which changes are
compatible, suspicious, or breaking — without needing the source code.

## Installation

### Pre-built binaries

Download the archive for your platform from
[GitHub Releases](https://github.com/taqiyeddin-dev/kawim/releases),
verify it against the release's `SHA256SUMS` file, extract it, and put
the `kawim` binary on your `PATH`. Release archives are built by
GitHub Actions for Linux (x86_64), Windows (x86_64), and macOS
(Apple Silicon and Intel).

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
#    Exit code 0 = no breaking changes, 2 = breaking, 1 = error.
kawim verify libfoo_v2.so --against foo.contract.yaml
```

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## What kawim is not

- Not an antivirus: it does not look for malicious code.
- Not a hacking tool: it does not attack systems.
- Not a decompiler: it does not reconstruct source code.

It is a comparison tool for the public interface of a binary you already
have the right to use.

## Status: v0.5.0 implemented locally, not yet published (inspect + extract + verify + DWARF/PDB signatures + struct layout + strict verify)

v0.4.0 is published on GitHub Releases and crates.io (`cargo install kawim`); v0.5.0 (struct layout diffing, noexcept tri-state, schema v3) is implemented locally and not yet published.

This is not the final product. It implements exported-symbol
extraction, behavioral-contract extraction, compatibility
verification/diffing, and — when DWARF or PDB debug info is
present — function signature extraction and ABI-level diffing. Deeper analysis
(symbolic execution, fuzzing witnesses) is still planned.

- `kawim inspect <file>` lists the **exported symbols** of an ELF
  (`.so`), PE (`.dll`/`.exe`), or Mach-O (`.dylib`) binary, including
  GNU symbol versions on ELF. `--signatures` adds function
  signatures (DWARF on ELF/Mach-O, PDB on PE) and coverage.
- `kawim extract <file>` writes a deterministic **YAML behavioral
  contract** (schema v3): per symbol, its kind, binding, GNU
  version, size, immediate constants from x86/x86-64 disassembly,
  and its signature when debug info exists; plus layouts of
  aggregates reachable from those signatures.
- `kawim verify <new-file> --against <contract.yaml>` compares a newer
  binary against a contract and classifies every change as
  **breaking**, **suspicious**, or **compatible**. Schema v1/v2
  contracts remain readable (layout/noexcept diffing is skipped
  for them and the report says so).

Signatures come from DWARF on ELF/Mach-O — embedded `.debug_*`,
`__DWARF` sections / `.dSYM` bundles (auto-discovered next to the
binary), or an explicit `--debug-info <path>` — and from PDB on PE:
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
limitation of the PDB format, disclosed rather than guessed around. Stripped
binaries simply have no signatures — coverage is always reported
(`signatures for N/M exported functions`) and absence is classified
as unverifiable, never as breaking by default. For CI gates that
can demand debug info, `verify --strict-signatures` treats
unverifiable signatures as breaking (exit 2, clearly marked as
strict-reclassified, not proven changes), and
`--min-signature-coverage <0-100>` gates the new binary's coverage.
Strict mode against a contract with no signatures is an explicit
error. Identical unresolved type text remains "no change" even in
strict mode — a documented blind spot that avoids false positives
on opaque types. Struct/class/union layouts reachable from exported signatures are
diffed (member offsets, bitfields, bases, vtable slot order):
inserting a field is breaking even when the signature is unchanged,
appending inside existing padding is compatible, and appending a
field that grows the aggregate is breaking for by-value use and
suspicious for pointer-only use. `noexcept` is recorded as a
tri-state, but DWARF/PDB as produced by gcc/clang/clang-cl do not
encode it, so coverage normally reads `noexcept recorded for 0/N`
and a noexcept-only change is not detected — kawim reports that it
does not know rather than implying no change. Not implemented yet
(see [PLAN.md](PLAN.md)): split DWARF `.dwp`/`.dwo`, default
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

# With separate debug info (ELF debug file or .dSYM bundle)
kawim extract libfoo.so --debug-info libfoo.so.debug --output foo.contract.yaml
kawim extract libfoo.dylib --debug-info libfoo.dylib.dSYM --output foo.contract.yaml

# PE with an explicit PDB (identity-verified against the DLL)
kawim extract foo.dll --pdb foo.pdb --output foo.contract.yaml

# Later, verify the vendor's update against that contract
kawim verify libfoo_v2.so --against foo.contract.yaml
kawim verify libfoo_v2.so --against foo.contract.yaml --format markdown
kawim verify libfoo_v2.so --against foo.contract.yaml --format json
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

### extract: the contract (schema v3)

Contracts are deterministic — no timestamps, no absolute paths
(basename only) — so they diff cleanly in git:

```yaml
schema_version: 3
tool: kawim
tool_version: 0.5.0
source:
  file: libz.so.1
  format: ELF
  debug_info:
    kind: dwarf
    origin: embedded
    signatures: 102
    functions: 102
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
flag per type, and the variadic flag. The `source.debug_info` block
records provenance (`embedded`, `external-file`, `dsym`, `sibling`,
or `none`)
and signature coverage. Contract files are written atomically.
Trivial immediates (magnitude <= 255, and all-ones masks like
`0xffffffff`) are excluded as noise; memory displacements are excluded
because they are mostly layout addresses. At most 64 constants are
kept per symbol (smallest values after sorting). Object/version
symbols and non-x86 architectures record `constants: []`.

`--filter <text>` extracts a subset for inspection; extract the full
contract for `verify`, or unfiltered symbols will report as added.

### verify: classification and exit codes

Symbols are matched by `(name, arch)`; several GNU versions of one
symbol form one group. Address-only changes are ignored — layout
changes between innocent rebuilds are not behavior changes.

| Severity | Changes |
|---|---|
| **breaking** | symbol removed; kind changed; default GNU version (`@@`) removed/changed; signature changed (parameter count, variadic, calling convention, class, or a type where both declared and canonical types differ and both sides resolved) |
| **suspicious** | size changed (both known); constants removed; binding changed; version set changed without losing the default; versioning introduced; signature present in contract but unverifiable in the new binary (stripped / unresolved type) |
| **compatible** | symbol added; constants only added; signature newly available; parameter or typedef renamed; restrict-only or internal-tag-name changes |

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

Summary: 0 breaking, 0 suspicious, 0 compatible, 102 unchanged
Result: OK (no breaking changes)
```

Exit codes, for CI: **0** = no breaking changes, **2** = breaking
changes found, **1** = error (unreadable/malformed binary or contract,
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
6. **Struct layout diffing + noexcept tri-state** — schema v3. ✅ (v0.5.0, implemented locally, not yet published)
7. **Split DWARF, ARM64 constants.**
8. **Deeper analysis (optional)** — symbolic execution, guided
   fuzzing witnesses.
9. **Distribution** — GitHub Releases, Homebrew, winget/Scoop, crates.io.

See [PLAN.md](PLAN.md) for the full plan and [CHANGELOG.md](CHANGELOG.md)
for release notes.

## License

MIT OR Apache-2.0
