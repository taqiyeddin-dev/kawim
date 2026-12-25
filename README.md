# kawim

**See Beyond the Binary**

kawim is a behavioral contract diffing tool for closed-source binaries.

A checksum tells you a vendor's library *changed*. kawim aims to tell you
*what* changed in its public behavior — which exported functions appeared
or disappeared, which constants moved, and eventually which changes are
compatible, suspicious, or breaking — without needing the source code.

## What kawim is not

- Not an antivirus: it does not look for malicious code.
- Not a hacking tool: it does not attack systems.
- Not a decompiler: it does not reconstruct source code.

It is a comparison tool for the public interface of a binary you already
have the right to use.

## Status: initial MVP (inspect + extract + verify)

This is an initial MVP, not the final product. It implements
exported-symbol extraction, behavioral-contract extraction, and
compatibility verification/diffing. Deeper analysis (symbolic
execution, fuzzing witnesses) is still planned.

- `kawim inspect <file>` lists the **exported symbols** of an ELF
  (`.so`), PE (`.dll`/`.exe`), or Mach-O (`.dylib`) binary, including
  GNU symbol versions on ELF.
- `kawim extract <file>` writes a deterministic **YAML behavioral
  contract**: per symbol, its kind, binding, GNU version, size, and
  immediate constants found by x86/x86-64 disassembly.
- `kawim verify <new-file> --against <contract.yaml>` compares a newer
  binary against a contract and classifies every change as
  **breaking**, **suspicious**, or **compatible**.

Not implemented yet (see [PLAN.md](PLAN.md)): parameter types, struct
layouts/sizes, and pre/postconditions — those are not in the export
table and need debug info (DWARF/PDB) or deeper analysis. Constants
are only extracted on x86/x86-64; other architectures record an empty
list. kawim will not pretend otherwise.

## Build

Requires a stable [Rust](https://rustup.rs) toolchain.

```sh
cargo build --release
./target/release/kawim --help
```

## Usage

```sh
# List exported symbols of a shared library
kawim inspect /usr/lib/x86_64-linux-gnu/libc.so.6

# Only symbols matching a substring
kawim inspect /usr/lib/x86_64-linux-gnu/libc.so.6 --filter malloc

# Machine-readable output
kawim inspect libfoo.so --json > libfoo.json

# Extract a behavioral contract from the version you ship today
kawim extract libfoo.so --output foo.contract.yaml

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

### extract: the contract (schema v1)

Contracts are deterministic — no timestamps, no absolute paths
(basename only) — so they diff cleanly in git:

```yaml
schema_version: 1
tool: kawim
tool_version: 0.2.0
source:
  file: libz.so.1
  format: ELF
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
```

Per symbol: `name`, `kind`, `binding`, `version` (omitted when
unversioned), `default_version`, `arch` (when known), `size` (0 when
the format does not record one), and `constants` — immediate constants
from disassembling the function body on x86/x86-64, as hex strings.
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
| **breaking** | symbol removed; kind changed; default GNU version (`@@`) removed/changed |
| **suspicious** | size changed (both known); constants removed; binding changed; version set changed without losing the default; versioning introduced |
| **compatible** | symbol added; constants only added |

```text
libz.so.1 (ELF) against contract from libz.so.1 (ELF)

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
4. **Deeper analysis (optional)** — DWARF/PDB signatures where debug
   info exists, symbolic execution, guided fuzzing witnesses.
5. **Distribution** — GitHub Releases, Homebrew, winget/Scoop, crates.io.

See [PLAN.md](PLAN.md) for the full plan and [CHANGELOG.md](CHANGELOG.md)
for release notes.

## License

MIT OR Apache-2.0
