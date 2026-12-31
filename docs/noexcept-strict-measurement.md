# Full-strict noexcept verdict — measurement on real C++ libraries

Date: 2026-12-31. Question: if any C++ function with noexcept
neither recorded nor proven makes `verify` UNVERIFIED (exit 2),
how much of a real C++ library is classified unproven, and how
much of that is actually noexcept with no trace in the tables?

Method: local kawim (unreleased full-strict build) `extract` on
system libraries; exported C++ function groups (Itanium-mangled)
counted proven when `noexcept_proven` (unwind/LSDA) or a recorded
noexcept value is present. Self-verify = verify the library
against a contract extracted from itself (identical binary).

| Library | C++ functions | Proven | Unproven | Unproven % | Self-verify |
|---|---|---|---|---|---|
| libstdc++.so.6 | 4502 | 180 | 4322 | 96.0% | UNVERIFIED exit 2 |
| absl (64 libs) | 1223 | 35 | 1188 | 97.1% | — |
| boost_locale | 205 | 0 | 205 | 100% | — |
| boost_iostreams | 134 | 2 | 132 | 98.5% | — |
| boost_thread | 40 | 13 | 27 | 67.5% | UNVERIFIED exit 2 |
| snappy | 52 | 0 | 52 | 100% | UNVERIFIED exit 2 |
| absl_strings | 146 | 0 | 146 | 100% | — |
| absl_time | 100 | 0 | 100 | 100% | — |
| absl_status | 62 | 0 | 62 | 100% | — |
| absl_synchronization | 92 | 6 | 86 | 93.5% | — |

## Actually noexcept, no trace (lower bounds among the unproven)

- Destructors are implicitly noexcept: libstdc++ 629 of 4322
  unproven (14.6%), snappy 14/52, boost_locale 18/205,
  absl 62/1188, boost_thread 3/27. These are certainly noexcept
  (barring rare `noexcept(false)` declarations) and leave no
  LSDA trace when leaf/simple.
- Move-signature functions (`&&` in demangled name): libstdc++
  176 unproven; swap: 30. Usually noexcept, not certainly.
- Header cross-check (approximate): base names of unproven
  libstdc++ exports matching a `noexcept`/`_GLIBCXX_NOEXCEPT`
  declaration in /usr/include/c++/13: 1119 of 4322 (25.9%).
  Base-name matching overcounts (collisions, transaction
  clones), so treat as an upper-ish estimate, destructors as
  the hard lower bound.

## Conclusion

The full-strict default makes every measured real C++ library
fail verification against itself: 67–100% of exported C++
functions are unproven, because no producer encodes noexcept
and LSDA evidence exists only for a small minority. An override would be mandatory
routine use, which empties the gate of meaning and trains users
to pin it. A substantial share of the unproven are
in fact noexcept (destructors alone: ~15% in libstdc++).

Decision: full-strict is not the default. The mechanism ships
as opt-in `--strict-noexcept`; the default verdict quantifies
the unproven C++ noexcept counts instead of a generic
qualification. Because the default verdict's meaning changes
(and strict mode changes the exit code for that surface from
0 to 2), this is v0.7.0 — a breaking minor in 0.x semver —
not a patch.
