# Design: behavioral witnesses — executable proof of a break

Status: **implemented locally 2026-12-31 (Linux harness), not yet
published.** Spike passed 2026-12-31 with amendments (batched
harness, errno only on error-indicating returns, version functions
as expected-change, skip repeat-call after crash/timeout,
time-like nondeterminism stated). Windows/macOS harness is not
implemented: the subcommand returns an explicit
unsupported-platform error there rather than an unsafe fallback,
per §8.4. Merge only on Linux/Windows/macOS CI success; publish
only on explicit approval. This is a new capability layer, not a
fix, and must not be folded into a patch release.

> **Out of scope, explicitly:** `noexcept` (still 0/N, see
> [design-struct-layout-noexcept-arm64.md](design-struct-layout-noexcept-arm64.md)
> §2) and ARM64 constants (spike passed 2026-12-28, implementation
> not started). Witnesses do not close either gap and must not be
> presented as doing so.

## 0. Why

Every binary-compatibility tool, kawim included, stops at static
evidence: symbols, signatures, layouts, constants. Static evidence
can prove a contract changed; it cannot prove behavior changed. A
changed constant may be dead code. A suspicious record may be
harmless. The user is left with suspicion, not proof.

A **behavioral witness** is a concrete, reproducible counterexample:
one input, fed to the same exported function in the old and new
binary, producing observably different results. It converts
"suspicious" into "proven breaking, here is the input" — or, when no
witness is found within budget, it downgrades suspicion with stated
coverage instead of silence.

No shipping ABI tool does this. libabigail, abi-compliance-checker
and their peers are static-only. This is the layer that makes kawim
a category of one, provided it is honest about what execution can
and cannot prove (§7).

## 1. Shape of the feature

New opt-in subcommand, never part of default `verify`:

```
kawim witness --old libfoo.so.1 --new libfoo.so.2 \
              [--symbol NAME]... [--budget N] [--seed S] \
              [--timeout MS] [--format text|json]
```

- `--old`/`--new` are real binaries, not contracts. Witnessing is
  inherently two-binary; a contract cannot be executed. `verify`
  against a contract stays exactly as it is.
- Default symbol set: exported functions present in both binaries
  whose static verdict is suspicious or breaking, plus a sample of
  compatible ones when `--all` is given. Witnessing everything by
  default would waste budget where static proof already suffices.
- Exit codes follow the existing contract: `0` no witness found
  within budget, `2` at least one proven behavioral difference,
  `1` error. "No witness found" is never worded as "compatible";
  the report states inputs tried per symbol (§6).

## 2. Input generation

Inputs are derived from what kawim already knows: DWARF/PDB
signatures when present, symbol names and constants otherwise.

1. **Scalar parameters** (integers, enums, bool, char): boundary
   corpus first — 0, 1, -1, min, max, powers of two ±1 — then every
   immediate constant extracted from either binary's implementation
   of that function, ±1 around each. Constants are the highest-value
   seeds: a changed threshold constant is exactly where behavior
   diverges, and kawim already extracts them.
2. **Floating point**: 0, ±1, ±inf, NaN, denormals, and extracted
   FP constants when available.
3. **Pointers**: null, pointer to a zeroed buffer, pointer to a
   buffer filled with a known pattern, pointer to a valid C string
   from a small corpus (empty, short, long, non-ASCII). Buffer sizes
   from the pointed-to type when DWARF/PDB provides it; a fixed
   generous size otherwise, stated in the report.
4. **Structs by value**: zeroed, all-ones, and field-wise boundary
   values when layout is known. Unknown layout means the symbol is
   skipped with a stated reason, never guessed.
5. **No signature** (stripped, no debug info): only zero-argument
   and single-integer-argument probing is attempted, and only under
   `--unsafe-probe`. Default is skip with reason. Guessing arity
   against a closed-source binary is how witnesses become crashes.

Generation is deterministic: fixed corpus order, seeded PRNG
(`--seed`, default fixed) for the randomized tail. Same binaries,
same seed, same witnesses. A witness that cannot be reproduced is
worthless as evidence.

## 3. Execution model — isolation is non-negotiable

Calling arbitrary closed-source code in-process is unacceptable: it
can crash, hang, corrupt memory, write files, or phone home. The
design therefore never loads the target library into the kawim
process.

- Each binary runs in a **child harness process**, one per binary,
  spawned by kawim. The harness is a small helper shipped with
  kawim (same binary, hidden `__witness-harness` mode) that
  `dlopen`/`LoadLibrary`s the target, resolves one symbol, and
  executes one call per request over a pipe.
- **One call per harness lifetime is the safe default** for
  untrusted inputs; batching is an optimization only after the spike
  proves crash attribution stays exact. A crash is attributed to the
  input that caused it, recorded as an observable outcome
  (`crash: SIGSEGV`), and the harness is respawned.
- Per-call timeout (`--timeout`, default 250 ms). A hang is an
  observable outcome (`timeout`), not a stuck tool.
- The harness runs with a scratch working directory, no network
  namespace where the platform allows it, and resource limits
  (CPU, memory, file size) via `setrlimit` on Unix and job objects
  on Windows. Where a limit cannot be enforced, the report says so;
  it does not silently claim a sandbox.
- Environment is scrubbed to a fixed minimal set, identical for old
  and new, so environment differences cannot manufacture a witness.

This is also the security story for users: witnessing a vendor
binary must not become executing vendor code with the user's full
privileges by surprise. The subcommand prints what it will execute
and requires the explicit `witness` invocation; `verify` never
executes anything.

## 4. What counts as a difference

For each input, both harnesses return an outcome record:

- return value, bit-exact for integers, bit-pattern for floats
  (NaN payloads compared as "both NaN" unless `--strict-float`);
- bytes of every out-buffer / pointed-to region the signature marks
  writable, up to the stated size;
- `errno` / `GetLastError` after the call;
- outcome class: returned, crashed (signal/code), timed out.

A **witness** is any input where old and new outcome records differ
in a compared field. The report shows the input in full (hex for
buffers), both outcomes, and the differing field. Minimization is
attempted before reporting: shrink integers toward boundaries,
truncate buffers, zero fields — while the difference persists — so
the witness a human reads is the smallest one found, not the first.

Known false-witness sources, handled explicitly:

- **Pointers in output**: returned pointers and pointer fields in
  out-buffers differ by ASLR alone. Pointer-typed outputs are
  compared as null/non-null only, unless the pointee type is known
  and readable, in which case pointees are compared.
- **Uninitialized memory**: out-buffers are pre-filled with a fixed
  pattern in both harnesses; bytes the callee did not write compare
  equal by construction.
- **Time, randomness, global state**: functions whose output varies
  between two calls with the same input *on the same binary* are
  detected by a repeat-call check and marked `nondeterministic`;
  no witness is claimed for them. This check is mandatory, not
  optional — without it, `rand()`-adjacent functions manufacture
  breaks.
- **Stateful sequences**: v1 witnesses single calls only. A break
  that needs call A before call B is out of scope and stated as
  such; sequence witnessing is a later design.

## 5. Classification integration

Witness results feed the existing verdict vocabulary, they do not
replace it:

- Static breaking + witness found → **breaking, proven**, witness
  attached.
- Static suspicious + witness found → **breaking, proven**. This is
  the headline case: suspicion resolved by evidence.
- Static suspicious + no witness within budget → stays
  **suspicious**, annotated `no behavioral difference found in N
  inputs`. Never auto-downgraded to compatible: absence of a
  witness is coverage, not proof.
- Static compatible + witness found → **breaking, proven**, and
  flagged as a static-analysis miss worth a bug report. This case
  is the strongest argument for the feature: it catches what no
  static layer can see.
- Crash in new, clean return in old (same input) → breaking,
  proven. Crash in both → no witness; the input is invalid for
  both and proves nothing.

## 6. Reporting and coverage honesty

Per symbol: inputs tried, inputs skipped with reasons (unknown
signature, struct layout unknown, nondeterministic), budget spent,
witnesses found with minimized inputs. Per run: symbols witnessed /
skipped / total, seed, timeout, isolation limits actually enforced
on this platform. JSON format mirrors the text fields exactly.

The wording rule, same as the rest of kawim: never present
incomplete work as done. "No witness found" always carries its
budget. A skipped symbol is listed, not omitted.

## 7. What this cannot prove

Stated in the design so it is stated in the product:

- No witness within budget ≠ compatible. Input space is unbounded;
  coverage is a sample biased toward boundaries and extracted
  constants.
- Single-call witnessing misses stateful and ordering breaks.
- Side effects beyond return/out-buffers/errno (files, network,
  globals read by later calls) are not compared in v1.
- Functions requiring valid handles from an init sequence will
  mostly crash or error identically on both sides; they yield
  coverage, not witnesses, until sequence witnessing exists.
- Timing/performance differences are not witnesses.

## 8. Spike plan (before any implementation commitment)

On the existing validation pairs (OpenSSL, SQLite, zlib), locally:

1. Harness prototype: dlopen, one symbol, one call, crash/timeout
   attribution, respawn. Measure per-call overhead; decide
   one-call-per-process vs batching from data.
2. Witness hunt on a known behavioral break: OpenSSL 1.1.1→3.0
   functions whose constants changed; zlib `-DLIT_MEM` rebuild
   (static suspicious, behavior identical — must find **no**
   witness); SQLite compatible upgrade (must find no witness on
   compatible symbols, or every find is investigated as either a
   real behavior change or a false-witness bug).
3. False-witness audit: nondeterminism check effectiveness,
   pointer-output handling, uninitialized-memory pattern.
4. Windows/macOS harness feasibility: LoadLibrary + job objects,
   dyld + sandbox limits. If a platform cannot isolate, it ships
   without `witness` and says so, rather than shipping it unsafe.

Spike success criteria: at least one true witness on the OpenSSL
break, zero false witnesses on the compatible pairs, crash
attribution exact under a deliberately crashing input, and
per-symbol budget numbers that make a default run finish in
minutes, not hours, on libcrypto-scale symbol counts.

## 9. Risks and open questions

- **Executing vendor code** is a trust decision users must opt into
  per run. Mitigation: explicit subcommand, printed plan, isolation,
  no execution in `verify` ever.
- **Harness as attack surface**: the pipe protocol parses only
  fixed-shape records; target code never writes to kawim's memory.
- **Calling-convention coverage**: SysV and Windows x64 first;
  ARM64 witnessing depends on the same platform work as ARM64
  constants and is sequenced after it.
- **C++ symbols**: mangled names resolve fine; member functions
  need a `this` object — v1 skips them with reason unless the class
  layout is known and constructible as raw bytes, which is usually
  false. Stated, not guessed.
- **Budget defaults**: undecided until spike numbers exist. A
  default that takes an hour will be disabled; a default that tries
  ten inputs proves nothing. The spike decides.

## 10. Sequencing

1. This design, approved or amended.
2. Spike (§8), reported with evidence, including failures.
3. Implementation behind the subcommand, tests fail-before/pass-
   after per the audit rule, CHANGELOG noting the new verdict
   annotation (`breaking, proven`).
4. Merge only on Linux/Windows/macOS CI success; publish only on
   explicit approval, as with every release.
