# Changelog

All notable changes to kawim are documented here. This project is an
initial MVP, not the final product.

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
