# Design: separate debug file discovery (.gnu_debuglink / build-id)

Status: approved by the owner, implemented and published as
v0.8.0. Written after measuring the six stripped system
libraries libz, libsqlite3, libxml2, libpng16, libjpeg and
libcrypto against kawim v0.7.0.

## 1. Problem, measured

Distro binaries are stripped. Their DWARF lives in a separate debug
file (Debian/Ubuntu `*-dbgsym`, Fedora/RHEL `*-debuginfo`), referenced
by a `.gnu_debuglink` section (filename + CRC32) and usually also by a
GNU build-id note. kawim v0.7.0 does not follow either reference: it
warns "the separate debug file was not followed (not implemented)"
(`src/dwarf.rs`, the `__debuglink__` marker in `elf_slice`) and
recovers zero signatures.

Measured on 2026-12-31 with kawim 0.7.0 on the system copies:

| library | signatures | self-verify (against its own contract) |
|---|---|---|
| libz.so.1 | 0/88 | UNVERIFIED, exit 2 |
| libsqlite3.so.0 | 0/1403 | UNVERIFIED, exit 2 |
| libxml2.so.2 | 0/1694 | UNVERIFIED, exit 2 |
| libpng16.so.16 | 0/246 | UNVERIFIED, exit 2 |
| libjpeg.so.8 | 0/124 | UNVERIFIED, exit 2 |
| libcrypto.so.3 | 0/5363 | UNVERIFIED, exit 2 |

All six carry a build-id and a `.gnu_debuglink` whose filename is the
build-id-derived `<rest>.debug` name Debian uses; none carries any
`.debug_*` section. BREAKING is 0 in every self-verify; the failure is
purely the unresolved-debug-info verdict added in v0.6.3. That verdict
is honest — kawim must not certify a signature surface it did not
check — but without discovery it fires on the normal distro case
forever, even for a user who installed the debug packages, because
kawim never looks where those packages put the files. A gate that
always fails on unchanged libraries will be bypassed, which empties
the verdict of meaning. This is the same failure shape that ruled out
a strict-noexcept default in v0.7.0, with one difference: here the
missing evidence usually exists on disk, so the fix is to go and read
it, not to soften the verdict.

Two smaller defects measured in the same experiment, fixed as part of
this work:

- `extract` prints "(debug info: dwarf, embedded)" for these
  libraries although there is no debug info at all. The origin label
  comes from `parse_slices(..., "embedded", ...)` being reached
  whenever embedded slices carry warnings, even with zero debug
  sections. Origin must say `none` when no DWARF was read.
- The same unresolved-debuglink cause is counted twice in SUSPICIOUS
  (once for the contract side, once for the new-binary side) in a
  self-verify. The verdict stays UNVERIFIED; the duplicate finding
  should merge into one entry naming both sides.

What already works and must not regress: explicit `--debug-info`
reads a separate debug file and verifies its identity (build-id,
debuglink CRC32, architecture; mismatch is a hard error,
`verify_debug_identity`). A synthetic stripped library with its debug
file passed explicitly recovers 2/2 signatures and self-verifies exit
0; the same library with the debug file sitting next to it but no
flag recovers 0/2 and exits 2. Only discovery is missing.

## 2. Goal and non-goals

Goal: when an ELF binary has no embedded DWARF, automatically find
its separate debug file in the standard locations, verify identity
before trusting it, and extract signatures/layouts from it exactly as
`--debug-info` does today. When no matching file exists, keep the
v0.6.3 UNVERIFIED verdict, but with a warning that says what was
not found and what the user can install or pass.

Non-goals for this change:

- debuginfod / any network fetch of debug info. That is a large
  trust, privacy and reproducibility surface; if ever added it must
  be explicit opt-in, separately designed.
- Split DWARF (`.dwp`/`.dwo`) and zstd-compressed DWARF. They keep
  their current explicit warnings and UNVERIFIED treatment.
- Mach-O dSYM discovery beyond the existing sibling `<file>.dSYM`
  (no Spotlight, no DerivedData search), and PE symbol-server lookup.
  PDB sibling discovery already exists.
- Softening the verdict when both sides have zero signatures. That
  would reopen the v0.6.3 honesty hole; rejected in §8.
- Recording build-id in the contract as an identical-binary shortcut.
  Possibly useful later, separate decision (§8).

## 3. When discovery runs

Source priority in `collect_signatures` becomes:

1. Explicit `--debug-info` (unchanged, mismatch stays a hard error).
2. Embedded DWARF, if `.debug_info` is actually present.
3. Discovered separate debug file (this design, ELF only).
4. Sibling `<file>.dSYM` (Mach-O, unchanged).

Discovery runs only when embedded DWARF is absent. It has two entry
points, either of which is enough:

- `.gnu_debuglink` present: filename + expected CRC32
  (`elf_debuglink` already parses this).
- GNU build-id present without a debuglink: some stripped binaries
  carry only the note. The build-id path layout (§4) still finds
  their debug file.

If neither reference exists, behaviour is unchanged: no debug info,
origin `none`, no warning (a plain stripped binary with no declared
debug info keeps today's qualified-OK treatment; only
declared-but-unread debug info is UNVERIFIED).

A build-id alone is not a declaration that a separate debug file
exists — linkers stamp build-ids on binaries that never had debug
info split out. So build-id-only discovery that finds nothing is
silent: no warning, no UNVERIFIED, exactly like a plain stripped
binary. Only a `.gnu_debuglink` (an explicit declaration) that
cannot be satisfied produces the warning and the UNVERIFIED verdict.
This asymmetry is deliberate and tested (§9 item 5 covers the found
case; item 7 covers debuglink-not-found).

Note the current control flow returns the embedded outcome whenever
embedded slices carry warnings, which is how the debuglink warning
currently suppresses any further lookup. That branch must be
restructured: warnings alone no longer end the search. Embedded
unresolved warnings (debuglink, split DWARF, unsupported
compression) are carried into the search: if discovery succeeds and
recovers signatures, those warnings are dropped — the surface was
read after all, and keeping them would re-trigger UNVERIFIED on a
checked surface. If discovery fails, all causes are kept, but the
verdict emits one unresolved reason per side listing its causes,
never duplicated reasons for one unchecked surface.

## 4. Candidate locations, in order

Let `D` be the directory containing the binary as given on the
command line, `Dc` the directory of its canonicalised path (symlinks
resolved; `libz.so.1` → `libz.so.1.3` matters for mirrored paths),
`N` the debuglink filename (sanitised, §6), and `B` the build-id hex
split as `xx` + `rest`. Candidate paths, deduplicated, first verified
match wins:

In gdb's order (build-id layout first, then debuglink locations),
extended with the user roots of §5 before the system root:

1. `R/.build-id/xx/rest.debug` for each `--debug-dir` root `R`, in
   the order given (if build-id known).
2. `/usr/lib/debug/.build-id/xx/rest.debug` (if build-id known).
3. `D/N`, then `D/.debug/N` (if debuglink known).
4. `Dc/N`, then `Dc/.debug/N`, if different from step 3.
5. `R` + mirrored `Dc` + `/N` for each `--debug-dir` root `R`.
6. `/usr/lib/debug` + mirrored `Dc` + `/N`.

There is deliberately no flat `<root>/N` candidate: gdb does not
search one, and inventing extra shapes only widens the surface.
Mirrored paths are built component by component after stripping the
root/prefix from `Dc` — never `root.join(Dc)`, which in Rust
discards the root when `Dc` is absolute. On Windows the canonical
`\\?\` verbatim prefix and drive component are stripped the same
way, so cross-analysing a Linux binary from a copied debug tree
works there too; this is unit-tested with Windows-shaped inputs
under cfg, not assumed.
If canonicalising the binary path fails, `Dc` falls back to `D`
made absolute; discovery degrades to fewer candidates, never to an
error.

This follows the gdb separate-debug-file search order for a
single global debug directory; interleaving several `--debug-dir`
roots ahead of the system root is kawim's extension of it, not gdb
behaviour, and is documented as such. It matches gdb closely enough
(build-id layout under the global debug directories first, then the
executable directory, its `.debug` subdirectory, and the mirrored
path under the global debug directories), so files installed by
`*-dbgsym` / `*-debuginfo` packages are found where the distro put
them: Debian/Ubuntu install
`/usr/lib/debug/.build-id/xx/rest.debug`; Fedora/RHEL install both
that and the mirrored `/usr/lib/debug/usr/lib64/<name>.debug`.
Where both a system file and a developer's sibling file verify
against the same build identity, either carries the same DWARF for
the same build, so gdb's order costs nothing.

The candidate list is small and bounded (a handful of paths plus
two per `--debug-dir` root, roots capped in §6). No directory
walking, no globbing, no recursion. Order is deterministic and
documented. Each candidate that exists is a full bounded read
before it can be judged; §6 caps the total.

The system root `/usr/lib/debug` is searched only on Unix hosts;
on Windows it would resolve against the current drive and mean
nothing. `--debug-dir` roots and sibling candidates work on every
host, so cross-analysing a Linux binary with a copied debug tree
stays possible anywhere. A relative `--debug-dir` is taken relative
to the current working directory, like every other path argument.

`~/.debug` (some gdb builds search a per-user mirrored tree;
it is configure-dependent, not universal) is
deliberately not searched by default: reading from the user's home
directory unasked is a bigger surprise than reading the system debug
tree, and `--debug-dir ~/.debug` covers it explicitly. Revisit only
on user demand.

## 5. CLI surface

New repeatable option on `inspect`, `extract` and `verify`:

```
--debug-dir <DIR>   Additional root to search for separate debug
                    files (.build-id layout and mirrored paths),
                    repeatable, searched in the order given before
                    /usr/lib/debug.
```

On `verify` it applies to the new binary only; the contract side is
whatever was recorded at extract time, as today. Plumbing is new
fields on `ExtractOptions` (`debug_dirs: Vec<PathBuf>`,
`debug_discovery: bool`, default `true`), threaded to
`collect_signatures`; on PE binaries a non-empty `--debug-dir` is a
clean error, like `--debug-info`.

Discovery is on by default because the distro case is the point,
but it is never compulsory: `--no-debug-discovery` on `inspect`,
`extract` and `verify` (and `debug_discovery: false` for library
embedders) restores exactly today's behaviour, for CI that needs
machine-independent contracts. That dependence is real and stated
in the docs: the same binary extracted on a machine with debug
packages installed records signatures, and without them records
none; `source.debug_info.origin` says which happened. Path-less
library extraction (`extract_bytes`, no binary path) performs no
discovery at all — no sibling or mirrored candidates exist without
a path, and silently searching the system tree from a bytes-only
API would surprise embedders; callers who want discovery pass a
path. `witness` canonicalises both binaries before extracting, so
its sibling search uses the real file's directory, not a symlink's,
and it takes no `--debug-dir`: a debug tree reachable only via
roots helps `verify` but not `witness`, which is stated rather
than papered over.

Flag combinations are never silently ignored: `--debug-info`
together with `--debug-dir` is a clean error (explicit file or
search roots, not both); `--pdb` with `--debug-dir` errors like
`--pdb` with `--debug-info` today; a `--debug-dir` that does not
exist or is not a directory is a clean error up front, so a typo
cannot masquerade as "debug package not installed"; more than 16
roots is a clean error (§6 bounds). When embedded DWARF is present
and `--debug-dir` was given, the roots go unused and a transient
stderr note says so (§7), because the flag did nothing. `witness` needs no flag: it
extracts both sides through the same path, so discovered debug info
improves its signature recovery automatically. Adding a field to the
public `ExtractOptions` struct is a breaking change for downstream
struct-literal construction; acceptable in the same minor release
that changes verdicts (§7), and called out in CHANGELOG. No environment
variable: search behaviour must be reproducible from the command line
alone, and an env var silently changing verdicts in CI is exactly the
kind of invisible input kawim's verdict honesty exists to prevent.

Help text for `--debug-info` updates to state the new default:
embedded DWARF, then discovered separate debug file in standard
locations, then sibling dSYM. On `inspect`, `--debug-dir` implies
`--signatures` (today collection runs only when `--signatures`,
`--debug-info` or `--pdb` is given); silently ignoring the flag
would be a trap.

## 6. Identity verification and hostile input

A discovered file is trusted only after identity verification,
reusing `verify_debug_identity` with one deliberate difference from
the explicit path:

- Explicit `--debug-info`: mismatch is a hard error (the user pointed
  at that file; silently ignoring it would hide their mistake).
  Unchanged.
- Discovered candidate: mismatch means "not this binary's debug
  file" — skip the candidate, remember the rejection for the final
  warning, and keep searching. A stale file next to the binary must
  not block the correct system file, and must never be attached.

Acceptance requires positive identity evidence, stricter than the
explicit path (which warns when identity cannot be verified):

- If the binary has a build-id and the candidate carries one, they
  must be equal; inequality rejects the candidate.
- If a debuglink is present, the candidate's CRC32 must equal the
  recorded CRC32; inequality rejects the candidate.
- At least one of those two checks must actually pass. A candidate
  found by name with no verifiable identity (no build-id either side,
  no debuglink CRC match) is rejected, not attached with a warning.
  Discovery reads files the user did not name; attaching unverified
  signatures from them would be a new silent-trust surface.
- Architecture must match, as today. Candidate must be a regular file
  read through the existing bounded reader (`read_file_capped`,
  special files rejected, `MAX_DEBUG_BYTES` cap) and must contain
  `.debug_info`; anything else is skipped as not-a-debug-file.
  A candidate that exists but cannot be read (permissions, symlink
  loop, oversized) is skipped like a mismatch and named in the
  final warning by shape; discovery never fails the whole command
  because a searched location was unreadable. Candidate size is
  checked from metadata before reading, so an oversized planted
  file costs a `stat`, not a 2 GiB read. A build-id shorter than
  two bytes (four hex characters) forms no `.build-id` candidate;
  real build-ids are 16–20 bytes, anything shorter is malformed
  input, not a layout to guess at.
  Implementation note: `load_external` currently hard-errors on a
  file without `.debug_info`, which is right for an explicit path;
  discovery needs a non-erroring candidate loader that reports
  "not usable" so the search can continue. The explicit path keeps
  its hard errors.

Hostile debuglink filenames: the name comes from the binary, which
may be untrusted. It is used only as a single path component:
reject (treat as no usable debuglink name) if it is empty,
longer than 255 bytes, contains `/`, `\`, NUL or control characters,
or is `.`/`..`. No candidate path is ever built from unsanitised
input, so a crafted binary cannot make kawim read arbitrary paths
beyond the fixed candidate shapes. The mirrored path is built from
the binary's own canonical directory, which the user chose by naming
the binary. This deliberately deviates from gdb, which follows a
debuglink containing an absolute path: kawim will not read a path
chosen by the binary under inspection, however well it would verify.
Distro debuglinks are plain filenames, so nothing real is lost. A
rejected name still counts as declared-but-unread debug info: the
warning keeps the ".gnu_debuglink present but" prefix (§7) so the
verdict is UNVERIFIED, and the rejected name itself is not echoed
into the warning or the contract (it is attacker-controlled text;
the existing terminal sanitisation is not a reason to store it).

Identity here proves consistency, not authenticity: a crafted debug
file can carry a copied build-id and a matching CRC32. That bounds
the risk to someone who can already write into a searched location
(the binary's own directory, a `--debug-dir` root, or the system
debug tree); it does not make discovered DWARF trustworthy against
an attacker with that write access, and the documentation must say
so rather than imply verification means safety.

Symlinked debug files are followed (distro `.build-id` entries are
often symlinks into the mirrored tree); the bounded regular-file
reader already governs what is actually read. Candidates are
deduplicated by canonicalised file path, so the same file reached
via a `.build-id` symlink and via the mirrored path is read and
judged once.

Candidate failure semantics are uniform: every failure skips the
candidate and continues the search — unreadable, oversized,
malformed ELF, directory in place of the file, `.dwo`-named, no
`.debug_info`, identity mismatch, and even DWARF that fails to
parse after identity verification (a planted candidate with copied
identity and malformed DWARF must not deny service against the
correct system file behind it). Discovery itself never hard-errors
on a candidate; only the explicit `--debug-info` path keeps hard
errors. The candidate must be ELF: a Mach-O file with DWARF and a
matching CRC is rejected, never attached to an ELF binary. Multiple
`.gnu_debuglink` sections: the first wins, as `elf_debuglink`
already behaves; the rest are ignored.

`verify_debug_identity` as written cannot implement this: it
hard-errors and cannot say which check failed. It is refactored
into a verdict-returning form (verified / rejected-with-reason /
unverifiable) shared by both paths, with the explicit path mapping
rejection back to today's hard errors. Acceptance rules for a
discovered candidate, stated exactly: ELF class and endianness
must equal the binary's; architecture must be known on both sides
and equal (an exotic-arch binary whose arch kawim cannot name uses
explicit `--debug-info`, where today's warn-if-unverifiable rule
still applies); identity kinds must match (build-id is never
compared against a UUID string); and at least one identity check
(build-id equality, debuglink CRC equality) must pass, with no
check that was performed having failed.

Work is bounded like every other hostile-input surface: at most 16
`--debug-dir` roots, candidate bytes read across the whole search
share one `MAX_DEBUG_BYTES` cumulative budget (checked from
metadata before each read), and the recorded warning names at most
the first three rejected candidates by shape plus a count of the
rest. §4's candidate list is a handful of paths, but each existing
candidate is a full bounded read, and the design says so plainly.

## 7. Reporting, contract and verdict integration

- Origin and kind: `DwarfOutcome` gains an explicit `kind` field
  (`dwarf` when DWARF was read, `none` when it was not) instead of
  `build_contract` hardcoding `"dwarf"` for any outcome, and the
  origin doc comment grows the new values. Discovered files record
  origin `debuglink` or `build-id`
  (whichever candidate shape produced the accepted file) in
  `source.debug_info.origin`, kind stays `dwarf`. No absolute paths
  enter the contract, preserving its determinism rule. The
  misleading `embedded` label when nothing was read becomes `none`
  (kind `none`), matching the existing no-debug-info shape; the
  summary still carries the warnings, so the verdict logic keeps
  working, `extract` already prints "(no debug info)" for kind
  `none`, and `inspect --signatures` wording is updated to match
  instead of printing "(debug info: none, none)".
- Found and verified: no unresolved warning; signatures/layouts are
  extracted exactly as with `--debug-info`. Self-verify of a library
  whose debug package is installed returns to a normal verdict. If
  the accepted file contains DWARF but recovers zero signatures for
  the exported functions (assembly-only exports, mismatched symbol
  sets), coverage honestly reports 0/N and the existing
  zero-signature verdict rules apply; discovery does not manufacture
  a pass.
- Not found: the warning changes from "not followed (not
  implemented)" to state the fact and the remedy, e.g.
  ".gnu_debuglink present but the separate debug file '<name>' was
  not found in standard debug locations; install the debug symbols
  package (dbgsym/debuginfo) or pass --debug-info/--debug-dir".
  The name is echoed only if it is plain `[A-Za-z0-9._+-]`; any
  other sanitised name is described generically, because the
  warning is stored in the contract and JSON verbatim. The
  255-byte limit and the separator/control checks apply to the raw
  section bytes before decoding; a non-UTF-8 debuglink name is
  unusable and takes the rejected-name path above, never a
  lossy-decoded guess at a filename.
  Rejected candidates are named by basename and location shape
  only (e.g. "rejected 'libfoo.so.debug' beside the binary: CRC
  mismatch"), never by absolute path. On success these notes are
  transient stderr output only and are never recorded in the
  contract: two machines extracting the same binary with the same
  debug package must produce the same contract bytes even if one
  has a stale file sitting beside the binary. On failure the
  recorded warning names the rejections (first three by shape,
  plus a count), because then they are the diagnosis. This needs a
  transient-notes channel beside the recorded warnings in the
  outcome; the CLI prints both, the contract stores only recorded
  warnings. The warning keeps the
  ".gnu_debuglink present but" prefix, and the verdict filter in
  `contract.rs` is updated to match both the new text and the old
  "not followed (not implemented)" text, so contracts extracted by
  older kawim versions still verify UNVERIFIED instead of silently
  becoming clean.
- Verdict rules otherwise unchanged: declared-but-unread debug info
  with zero signatures recovered is UNVERIFIED exit 2 (suspicious, or
  breaking under `--strict-signatures`). The duplicate suspicious
  finding when both sides are unresolved merges into one entry
  naming both sides and each side's causes, whatever the causes
  are (old warning text against new, debuglink against split
  DWARF); the UNVERIFIED reasons still name each side and its 0/N
  count. The merge changes `summary.suspicious` (and
  `strict_reclassified` in strict mode) counts in JSON — a visible
  change, listed in CHANGELOG with the rest. Origin appears in the
  contract and inspect JSON only; verify JSON carries no origin
  field, and this design does not add one.
- JSON report: no schema change. Origin values `debuglink` /
  `build-id` are new strings in an existing field; warning text
  changes as above. Both called out in CHANGELOG.
- Migration, old contracts: a contract extracted before discovery
  (0 signatures, unresolved-debuglink warning recorded) still
  verifies UNVERIFIED on the contract side even when the new
  binary's debug file is now found — the contract itself recorded
  no signatures to compare against, and pretending otherwise would
  be the old dishonesty in new clothes. The remedy is re-extracting
  the contract with debug info available, and the UNVERIFIED reason
  for the contract side must say so ("re-extract the contract with
  debug symbols installed") instead of leaving the user stuck.
  Conversely, a contract with 0 signatures and no unresolved
  warning (plain stripped extract) verified against a binary whose
  signatures are now discovered currently reports each gained
  signature as compatible and can return a clean OK although no
  signature was ever compared. Discovery makes this common, so the
  verdict gains a qualification in exactly this case: "signatures
  not compared: contract recorded none, new binary has M/N" —
  qualified OK, exit 0 (the contract never declared a signature
  surface, so UNVERIFIED would be wrong), never a clean OK. In both
  migration cases the per-symbol `signature_available` compatible
  findings are suppressed when the contract recorded zero
  signatures — discovery would otherwise emit one compatible record
  per exported function (5,363 for libcrypto) into text and JSON
  for what is a single fact, already stated by the qualification.
  When the contract recorded some signatures, per-symbol
  `signature_available` stays as today.

Forward compatibility: a contract recorded with origin `debuglink`
or `build-id` parses under older kawim (origin is an opaque
string), but older kawim re-extracting the same binary still warns
UNVERIFIED, since it cannot discover. That is the honest behaviour
for the old version and needs no shim.

Versioning: this changes verdicts in the field (libraries that
exited 2 UNVERIFIED will exit 0 once their debug file is found, and
signature coverage appears where there was none). Per the rule
applied to v0.7.0, a change in the meaning of the default verdict
belongs in a minor release, not a patch: propose **v0.8.0**, with
CHANGELOG stating the verdict change, the new `--debug-dir` flag and
the warning-text change explicitly. Final version call is the
owner's at publish time; nothing publishes without his approval.

## 8. Alternatives considered

- **Soften the verdict when both sides have 0 signatures.** Rejected:
  it reopens the exact v0.6.3 hole (certifying an unchecked surface)
  and would make a real signature break invisible whenever the old
  contract was extracted without debug info.
- **Record build-id in the contract; identical build-id means
  identical binary, verdict OK.** True but narrow: it fixes
  self-verify only, not the actual upgrade-gate use, and adds
  contract schema surface. Deferred; can be proposed separately if
  self-verify without debug packages turns out to matter in practice.
- **debuginfod fetching.** Deferred per §2: network, trust and
  reproducibility need their own design and explicit opt-in.
- **Search `~/.debug` and `$DEBUGINFOD_URLS`-style environment
  configuration by default.** Rejected for now (§4, §5):
  reproducibility and least surprise; `--debug-dir` is the explicit
  escape hatch.

## 9. Test plan (fail-first, per standing rule)

Each behaviour-changing item gets a test that fails before the
change and passes after; items that pin existing behaviour
(embedded/explicit origins unchanged, explicit mismatch hard error)
are regression tests and are labelled as such, not dressed up as
fail-first. Fixtures are built with gcc/objcopy in the existing
Linux-gated style, plus pure unit tests for candidate generation in
a new `#[cfg(test)]` module in `dwarf.rs` so path logic — including
Windows-shaped mirrored paths, cfg-gated expectations — is covered
on all platforms.

1. Sibling debug file (`D/N`) discovered; signatures recovered;
   self-verify exit 0. (Fails today: 0/2, exit 2.)
2. `.debug` subdirectory (`D/.debug/N`) discovered.
3. `--debug-dir` root with `.build-id/xx/rest.debug` layout
   discovered, including a symlinked entry.
4. `--debug-dir` root with mirrored-path layout discovered.
5. Build-id-only binary (`-Wl,--build-id=sha1` stated explicitly,
   debuglink section removed with
   `objcopy --remove-section .gnu_debuglink`) discovered via the
   `.build-id` path; the same binary with no debug file anywhere
   is silent, no warning, no UNVERIFIED (§3 asymmetry).
6. Identity: with `--build-id=none` fixtures (so the `.build-id`
   candidate cannot pre-empt the sibling), a candidate with wrong
   CRC32 next to the binary is skipped and the correct
   `--debug-dir` mirrored candidate is used; the rejection is
   named in transient stderr and absent from the contract bytes.
   Candidate with mismatched build-id likewise. No candidate is
   ever attached without a passing identity check, and a verified
   candidate with malformed DWARF is skipped for the next one.
7. Not found anywhere: warning text is the new not-found form (no
   "not implemented"), verdict UNVERIFIED exit 2; strict mode with
   a signed contract and unresolved new binary is breaking, while
   strict mode with a signature-less contract keeps today's
   explicit re-extract error. Old-contract compatibility: a
   contract carrying the old "not followed (not implemented)"
   warning still verifies UNVERIFIED.
8. Hostile debuglink names (`../`, absolute path, separators,
   overlong, non-UTF-8): produced by byte-patching the
   `.gnu_debuglink` section of a fixture, since objcopy stores
   only basenames and cannot emit these; no read outside candidate
   shapes, clean warning, rejected name not echoed, no panic.
9. Origin labels: discovered → `debuglink`/`build-id`; no debug info
   at all → kind/origin `none` (regression test for the misleading
   `embedded` label); embedded and explicit origins unchanged.
10. Duplicate-finding merge: both sides unresolved produces one
    suspicious entry naming both sides, verdict still UNVERIFIED
    with per-side 0/N reasons.
11. Explicit `--debug-info` mismatch remains a hard error;
    `--debug-dir` on PE is a clean error like `--debug-info`;
    `inspect --debug-dir` without `--signatures` still collects
    signatures; `--debug-info` with `--debug-dir`, `--pdb` with
    `--debug-dir`, a nonexistent `--debug-dir`, and a 17th root
    are clean errors; `--no-debug-discovery` reproduces v0.7.0
    behaviour exactly on the synthetic sibling case.
11b. Migration: old contract (0 signatures + unresolved warning)
    against a binary with discovered signatures stays UNVERIFIED
    with the re-extract remedy in the reason; plain 0-signature
    contract against discovered signatures is qualified OK naming
    the uncompared surface, exit 0, never clean OK.
12. Real-library check: the six measured system libraries on a
    machine without debug packages still exit 2 with the new
    warning. A synthetic `--debug-dir` tree cannot stand in for
    their real debug files — identity verification would rightly
    reject anything not built from the same build — so end-to-end
    recovery on real distro libraries is validated only where real
    dbgsym/debuginfo packages are installed, which the current VM
    cannot do; that limitation is stated, not papered over, and
    items 1–6 carry the functional proof meanwhile.

Full suite, clippy `-D warnings` and fmt clean locally; then branch +
PR with Linux, Windows and macOS CI plus cargo audit all actually
running and succeeding before any merge, per standing rule. Path
logic must compile and unit-test on Windows/macOS even though
discovery itself is ELF/Linux-shaped; no platform cfg that leaves
dead code warnings.

## 10. Sequencing and open decisions

1. Owner reviews this design. Open decisions for him:
   - `--debug-dir` flag name and repeatability (proposed above).
   - Searching `/usr/lib/debug` by default at all (proposed yes;
     it is the whole point for distro libraries, and identity
     verification bounds the trust).
   - Merging the duplicate suspicious finding (proposed yes).
   - Version number at publish time (proposed v0.8.0, §7).
2. Implement locally, fail-first tests per §9, full local gates.
3. Report measured results on the six libraries plus synthetic
   trees; owner verifies.
4. Publish only on explicit approval, via branch and PR, three
   platforms plus audit green, Known gaps updated (debuglink
   discovery removed from gaps; split DWARF/zstd and debuginfod
   remain stated limits). README (unfollowed-debuglink passages and
   the suspicious-classification table), PLAN.md and CHANGELOG are
   updated in the same change; no stale "not followed" wording
   survives anywhere a reader would meet it.
