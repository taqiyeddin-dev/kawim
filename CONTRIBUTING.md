# Contributing

## Build and test

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Rules that keep the tool honest

- Linux, Windows, and macOS CI must each actually run and pass
  before a merge or release. A queued, skipped, or cancelled job
  is not a pass.
- Status wording in README/PLAN/CHANGELOG/design docs is updated
  in the same change as the work it describes. Unimplemented
  features are stated as such (currently: `noexcept` detection at
  0/N coverage, ARM64 immediate constants, split DWARF).
- A classification change needs a test that fails before the fix
  and passes after, and a clear CHANGELOG entry when it changes a
  published verdict.
- Extraction caps warn; nothing truncates silently.
- Test fixtures are checked in with regeneration commands in
  `tests/fixtures/README.md`; add yours there.
