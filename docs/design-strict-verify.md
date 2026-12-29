# Design: strict verify (`--strict-signatures`)

Status: **implemented and published as v0.3.1** (merged to `main` in PR #6,
commit `86c61f0`, after Linux/Windows/macOS CI success; published to
crates.io via Trusted Publishing; GitHub Release `v0.3.1` created, with
platform archives built and attached by the Release workflow).
Shipping follows the definition of done at the end of this
document. One reconciliation during implementation: the additive
JSON policy fields are omitted in default mode (present whenever a
policy flag is given), because "always present" conflicted with
the byte-identical default-report requirement; byte-identical
default output won.
Amendment (local v0.6.0): strict mode requires a schema v4
contract (reachability tiers and extraction warnings); pre-v4
contracts get an explicit re-extract error.

## User principle

**Everything shipped must be ready and error-free.** Concretely for
this feature:

- The default classification does not change. A user who never passes
  the new flags gets byte-identical reports and the same exit codes
  as v0.3.0.
- Strict mode never invents a verdict. It does not claim a signature
  changed; it claims the signature **could not be verified**, and
  that the user opted to treat that blindness as a CI failure.
- No known false positives are accepted as documented behavior, in
  either mode.
- `main` stays green: format check, Clippy with warnings denied, and
  the full test suite pass on Linux, Windows, and macOS before merge.
  A queued, skipped, or cancelled CI run is not a pass.

## Problem

Since v0.3.0, a signature present in the contract but unverifiable in
the new binary — because the new binary is stripped, its debug info
is missing, or a type could not be resolved — is classified
`suspicious`, and `verify` exits 0. That is the honest default:
absence of evidence is not a change, and most vendor libraries ship
stripped, so making it breaking by default would fail nearly every
real verify run.

But the honest default has a real cost, identified by the user: a
genuine breaking signature change inside a stripped binary is
invisible, `suspicious` does not stop CI, and the breaking change
ships. A user who *can* demand debug info — their own builds, a
vendor contract that includes `.dSYM`/PDB/debug packages, a release
gate — needs a way to say: "unverifiable is not acceptable here."

Strict verify is that opt-in. It changes **policy**, not **facts**:
the same evidence, classified under a stricter rule the user chose.

## CLI surface

```text
kawim verify <file> --against <contract.yaml>
             [--format text|markdown|json]
             [--debug-info <path>] [--pdb <path>]
             [--strict-signatures]
             [--min-signature-coverage <0-100>]
```

- `--strict-signatures` is a boolean flag on `verify` only. It does
  not exist on `inspect` or `extract`; passing it there is a normal
  clap unknown-argument error.
- `--min-signature-coverage <N>` is an optional integer percentage,
  0–100 inclusive (see "Coverage threshold" below). It is
  independent of `--strict-signatures`: either, both, or neither may
  be given.
- Both flags compose with `--format` unchanged: text, Markdown, and
  JSON all render the same verdicts and the same counts. No format
  gets a different classification.
- Both flags compose with `--debug-info`/`--pdb` unchanged. Strict
  mode is precisely the mode in which supplying debug info matters
  most: `--debug-info` is how a stripped binary passes strict verify.
- Invalid coverage values (non-integer, negative, above 100) are a
  clean error with exit code **1**, parsed and validated by kawim
  itself rather than by clap's value parser, so the error follows
  kawim's exit-code contract instead of clap's usage-error code 2.
  The message names the flag and the accepted range.

### Exit codes (unchanged contract)

| Code | Meaning |
|---|---|
| 0 | No breaking changes under the selected policy |
| 2 | Breaking changes found, **including** strict-reclassified unverifiable signatures and a failed coverage gate |
| 1 | Error: unreadable/malformed binary or contract, unsupported schema, invalid flag value, strict mode against a contract with no signatures (below) |

No new exit code is introduced (see "Rejected alternatives").

## Semantics: what strict mode reclassifies

Strict mode reclassifies exactly one class of finding: **signature
findings that are `suspicious` because they are unverifiable**. In
the current code those are the `signature_unverifiable` changes,
produced in two situations:

1. The contract group has a signature and the new binary's group has
   none (stripped binary, missing `.dSYM`, ICF-refused match,
   assembly subprogram, …).
2. Both sides have a signature, but some compared element is
   unverifiable: a return/parameter type that differs while either
   side is `resolved: false` or `unknown`, or a containing class
   recorded on only one side.

Under `--strict-signatures`, each such change keeps its
`signature_unverifiable` kind and its detail text, but its severity
becomes `breaking`, it is marked as strict-reclassified (below), and
it drives exit code 2. Nothing else moves:

- Non-signature `suspicious` findings — size changed, constants
  removed, binding changed, version set changed, versioning
  introduced — **stay `suspicious` in strict mode**. Strict is about
  signature verifiability, not about promoting every heuristic
  signal to a failure. A user who wants those gated needs a
  different, separately designed policy.
- Proven breaking changes stay breaking, with their existing kinds
  (`signature_changed`, `symbol_removed`, …). Strict mode never
  relabels a proven change as unverifiable or vice versa.
- Compatible and informational findings stay compatible.

### Full classification table

Every signature case that exists in v0.3.0, default vs strict:

| Case | Default | Strict |
|---|---|---|
| Signature identical (incl. identical unresolved type text) | no change | no change |
| Return/parameter type changed, both declared and canonical differ, both resolved | breaking | breaking |
| Parameter count / variadic / recorded calling convention / class (both recorded) changed | breaking | breaking |
| Type differs, either side `resolved: false` or `unknown` | suspicious (`signature_unverifiable`) | **breaking** (`signature_unverifiable`, strict-reclassified) |
| Class recorded on one side only | suspicious (`signature_unverifiable`) | **breaking** (`signature_unverifiable`, strict-reclassified) |
| Signature in contract, absent in new binary | suspicious (`signature_unverifiable`) | **breaking** (`signature_unverifiable`, strict-reclassified) |
| Signature absent in contract, present in new binary | compatible (`signature_available`) | compatible |
| Signature absent on both sides | no change | no change (coverage threshold is the tool for this) |
| Symbol added, with or without signature | compatible (`symbol_added`) | compatible (coverage threshold is the tool for this) |
| Symbol removed | breaking (`symbol_removed`) | breaking |
| Parameter renamed only | compatible (`signature_note`) | compatible |
| Typedef renamed, same resolved type | compatible (`signature_note`) | compatible |
| Internal tag rename, declared type unchanged | compatible (`signature_note`) | compatible |
| Restrict-only difference | compatible (`signature_note`) | compatible |
| Calling convention recorded vs `null` | no change | no change |
| Non-signature suspicious (size/constants/binding/versions) | suspicious | suspicious |

Two rows deserve explicit justification, because a stricter-looking
choice exists and is rejected:

- **Identical unresolved type text stays "no change" even in strict
  mode.** This is the deliberate trade-off already recorded in the
  DWARF/PDB design: if a typedef's target changed internally and
  resolution failed on both sides, kawim cannot see it. Strict mode
  does not change what is knowable; failing every signature that
  merely *contains* an opaque type (e.g. OpenSSL's
  `CRYPTO_RWLOCK*`, present and identical on both sides) would make
  strict mode unusable on real libraries — a false-positive machine,
  which the user principle forbids. The blind spot stays visible via
  coverage and `resolved: false` flags in the contract.
- **Calling convention recorded vs `null` stays "no change".**
  `null` does not mean "debug info missing"; it means "not recorded
  / platform default", which is the normal DWARF state. Treating it
  as unverifiable would fail every DWARF-vs-PDB comparison and every
  contract extracted before a convention was recorded. It is a
  known-equal, not an unknown.

## Coverage threshold: `--min-signature-coverage`

**Decision: it ships in the same release as `--strict-signatures`.**
Justification: strict mode alone has a hole the user would hit
immediately — it only protects signatures that were in the contract.
A contract extracted from a partially stripped binary, or a new
binary that adds exported functions without debug info, passes
strict verify while large parts of the interface are unverified.
Shipping strict without the threshold would ship a gate with a known
gap and force a second design round; the threshold is small, its
semantics are settled below, and both flags serve the same CI-gate
use case.

### Semantics

- The threshold applies to the **new binary's** signature coverage:
  exported function groups with a usable signature, out of exported
  function groups total — exactly the `current` coverage already
  computed and reported in every verify run. It does not apply to
  the contract's coverage (the contract is the user's own baseline;
  strict mode's contract requirements are handled separately below).
- The comparison is exact integer arithmetic, never floating point:
  the gate passes iff `signatures * 100 >= threshold * functions`.
  Displayed percentages are derived for humans only (two decimal
  places) and never decide the verdict, so a coverage that displays
  as `100.00%` after rounding cannot silently pass or fail.
- **Zero exported functions** (`functions == 0`): the gate passes
  vacuously — there is nothing to verify — and reports show the
  coverage as `0/0` with no percentage. It is not an error: an
  object-only or empty-export binary is a legitimate verify target.
- **Threshold 0** always passes and is equivalent to not passing the
  flag, except that the gate is still reported. This gives CI a way
  to parameterize the threshold down to "off" without changing the
  command shape.
- A failed gate is a **report-level** failure, not a per-symbol
  change: no synthetic change entry with a fake symbol name is
  invented. It sets the report's coverage-gate result to failed,
  makes the overall result breaking, and drives exit code 2. The
  per-severity change counts are unaffected (see Reports).
- The gate is evaluated and reported even when breaking changes
  already exist; the report shows every reason the run failed, not
  just the first.

## Schema v1 and empty contracts under strict mode

**Decision: explicit error, exit code 1.** `--strict-signatures`
against a schema v1 contract fails before any comparison, with a
message that says the contract has no signatures and must be
re-extracted with a current kawim to use strict mode. The same error
applies to a schema v2 contract containing **zero signatures** (for
example, extracted from a stripped binary): strict mode against it
would verify nothing and pass, which is exactly the false assurance
strict mode exists to prevent. Silently ignoring the flag, or
passing vacuously, are both rejected: the user asked for a gate and
must be told the gate cannot exist with this contract.

`--min-signature-coverage` alone **is** allowed against schema v1
and zero-signature contracts: it measures the new binary, which is
well-defined regardless of the contract. Combined with
`--strict-signatures`, the strict error takes precedence and the run
fails with exit 1 before the gate is evaluated.

## Reports: text, Markdown, JSON

Reclassification must be visible and must not break the existing JSON
schema. All JSON changes are **additive fields only**; every existing
field keeps its name, type, and meaning, and `summary` counts always
equal the counts of the `changes` array by severity, in both modes.

### JSON additions

```json
{
  "strict_signatures": true,
  "min_signature_coverage": 95,
  "coverage_gate": {
    "threshold": 95,
    "signatures": 812,
    "functions": 940,
    "percent": 86.38,
    "passed": false
  },
  "summary": {
    "breaking": 3,
    "suspicious": 1,
    "compatible": 0,
    "unchanged": 900,
    "strict_reclassified": 2
  },
  "changes": [
    {
      "severity": "breaking",
      "symbol": "process",
      "change": "signature_unverifiable",
      "strict_reclassified": true,
      "detail": "signature unverifiable in strict mode (no debug info for new binary): was int (const char*, size_t)"
    }
  ]
}
```

- `strict_signatures` (bool) and `min_signature_coverage`
  (integer or `null`) are always present in the new schema, so a
  consumer can tell which policy produced a report. They are
  additive; old consumers ignoring unknown fields are unaffected.
- `coverage_gate` is present only when `--min-signature-coverage`
  was given. `percent` is a number with two-decimal precision, or
  `null` when `functions == 0`. `passed` is the exact-arithmetic
  verdict.
- `summary.strict_reclassified` counts changes whose severity strict
  mode raised. It is a subset of `summary.breaking`, never an
  additional count: `breaking + suspicious + compatible` still equals
  `changes.len()`.
- `change.strict_reclassified` is present and `true` only on
  reclassified changes, omitted otherwise (same pattern as `arch`).
  A proven breaking change never carries it. This is how a consumer
  distinguishes "proven breaking" from "unverifiable under strict"
  without parsing detail text.
- `has_breaking` semantics for the exit code become: any breaking
  change **or** a failed coverage gate. The summary counts do not
  absorb the gate; the gate has its own field.

### Text and Markdown

- The header gains one policy line, present only when a policy flag
  was given, e.g. `Strict signatures: on` and/or
  `Minimum signature coverage: 95% (actual 812/940 = 86.38%) — FAILED`.
  Default-mode output is byte-identical to v0.3.0.
- Reclassified changes appear in the BREAKING section (their
  severity is breaking) with detail text that says so plainly:
  `signature unverifiable in strict mode (…)`, never
  `signature changed`. Proven changes keep their existing wording.
  The two kinds of breaking are therefore distinguishable at a
  glance and by the `change` kind in JSON.
- The summary line keeps its existing shape and counts; when
  reclassifications exist it appends
  `(including N unverifiable under strict mode)`.
- The result line distinguishes the failure reasons:
  `Result: BREAKING CHANGES FOUND` for proven changes,
  `Result: FAILED (strict mode: N signature(s) unverifiable)` when
  only reclassifications failed the run,
  `Result: FAILED (signature coverage 86.38% below minimum 95%)` for
  a gate-only failure, and a combined line naming each applicable
  reason when several apply. `Result: OK (no breaking changes)` is
  unchanged, and is printed only when the run truly passes under
  the selected policy.
- Markdown mirrors text: same policy line, same sections, same
  result wording, with the existing escaping rules.

## Implementation sketch (settled, not open)

- A `VerifyOptions` struct (`strict_signatures: bool`,
  `min_signature_coverage: Option<u8>`) threaded through
  `verify_with_options` into `compare_contracts`; the existing
  `compare_contracts(old, new)` remains as a default-options wrapper
  so the library API and existing tests are untouched.
- Reclassification happens where `signature_unverifiable` changes are
  produced, driven by the option — not as a post-pass over the
  report — so counts, sorting, and rendering stay consistent by
  construction. `Change` gains `strict_reclassified: bool`
  (skipped in JSON when false); `VerifyReport` gains the additive
  fields above; `Summary` gains `strict_reclassified`.
- The schema-v1/zero-signature strict check runs after contract
  parsing and before binary extraction, so the error is fast and
  unambiguous.
- No contract schema change. Strict mode is a verify-time policy;
  contracts stay schema v2 and remain readable by v0.3.0.

## Testing plan

All required, not aspirational:

- **Stripped fixture**: contract from the unstripped C fixture,
  verify against `c_stripped.so` — default: suspicious + exit 0
  (existing test, unchanged); strict: breaking,
  `strict_reclassified: true`, exit 2, in text, Markdown, and JSON.
  Same pair with `--debug-info` supplying the DWARF: strict passes,
  exit 0.
- **Unresolved types**: a pair whose differing type is
  `resolved: false` on one side — default suspicious + exit 0;
  strict breaking + exit 2. Identical unresolved text on both sides:
  no change in both modes, exit 0.
- **Class one-sided**: suspicious by default, breaking in strict.
- **Proven breaking unchanged**: the existing breakage pairs produce
  identical kinds, counts, and exit 2 with and without strict, and
  no `strict_reclassified` marker.
- **Non-signature suspicious unchanged**: size/constants/binding
  pairs stay suspicious + exit 0 under strict.
- **Schema v1 + strict**: exit 1 with the re-extract message.
  Schema v2 with zero signatures + strict: exit 1. Schema v1 +
  coverage threshold only: runs and gates on the new binary.
- **Coverage gate**: exact-boundary cases (e.g. 19/20 at threshold
  95 passes, 18/20 fails), threshold 0, threshold 100 with full and
  partial coverage, zero-function binary passes vacuously with
  `percent: null`, invalid values (`-1`, `101`, `95.5`, `abc`) exit
  1. Gate failure with no other changes: exit 2, counts unchanged,
  `coverage_gate.passed == false`.
- **JSON schema**: default-mode JSON gains only the additive fields;
  counts equal the changes array in every mode; a consumer reading
  only v0.3.0 fields sees a consistent report.
- **Exit codes**: every case above asserts its exit code through the
  CLI test harness, not only library-level severities.
- **Real-world check** before release: strict verify of the OpenSSL
  debug contract against the stripped library fails with the
  expected reclassified count; against the debug build it passes;
  coverage gate at 99 passes libcrypto (99.80%) and at 100 fails it
  on the 11 assembly functions — confirming the gate measures what
  the documentation says it measures.

## Release vehicle

**v0.3.1.** Strict verify is additive and opt-in: no default
behavior change, no contract schema change, no library API break.
It fixes a real CI-gate gap in the current release and must not wait
for PDB (v0.4), which is a large, separately gated feature; coupling
them would delay a small, finished policy feature behind the biggest
remaining extraction work. The changelog entry states plainly that
default classification is unchanged and strict mode is opt-in.

## Rejected alternatives

- **Make unverifiable breaking by default.** Rejected: most vendor
  binaries ship stripped; the default would fail nearly every real
  run, train users to ignore or disable verify, and violate the
  honest-classification principle that absence of evidence is not a
  change. The DWARF/PDB design's constraint 2 stands.
- **A new exit code (e.g. 3 for unverifiable).** Rejected: CI
  systems overwhelmingly treat any non-zero as failure, so a third
  code buys nothing for gating while breaking the documented
  0/2/1 contract every existing consumer relies on. Users who want
  to distinguish read the JSON `strict_reclassified` marker.
- **Promote all `suspicious` to breaking in strict mode.**
  Rejected: size and constants heuristics are weak signals by
  design; promoting them would manufacture false failures and blur
  what "strict" means. Strict is scoped to signature verifiability.
- **Fail signatures containing any unresolved type, even identical
  on both sides.** Rejected: false positives on real libraries with
  opaque types; see the classification table notes.
- **Coverage threshold without strict mode (or vice versa).**
  Rejected: each alone leaves a known hole (contract-side blindness
  vs new-binary blindness); they ship together.
- **A config file or environment variable for policy.** Rejected
  for this release: flags are explicit in CI logs and reproducible;
  a config layer can be designed later if users ask.

## Definition of done

Strict verify is done only when **all** hold:

1. `cargo fmt --check` clean.
2. `cargo clippy --all-targets -- -D warnings` clean.
3. Full test suite passes on Linux, Windows, and macOS in CI, with
   the run completed and green — queued/skipped/cancelled does not
   count, and CI annotations contain no warnings.
4. Every test in the testing plan above exists and passes,
   including exit-code assertions through the CLI.
5. Default-mode reports are byte-identical to v0.3.0 for the
   existing fixture corpus (asserted by test).
6. README, PLAN, and CHANGELOG describe exactly what shipped,
   including the identical-unresolved-text blind spot, in the same
   change.
7. No known false positives in either mode, no panics on hostile
   inputs, no partial-output failure modes.
8. The change is reviewed as a whole before merge; merge happens
   only on green CI, and publishing waits for explicit user
   approval for that release.
