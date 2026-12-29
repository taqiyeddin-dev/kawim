# Security policy

## Supported versions

The latest published release (currently v0.5.1) is supported.
kawim is pre-1.0: fixes land in the next release; no backports are
promised for older 0.x versions.

## Reporting a vulnerability

Please report privately through GitHub private vulnerability
reporting (Security tab → "Report a vulnerability") rather than a
public issue. Include the smallest reproducing file you can share
and the exact command.

## Scope

kawim parses untrusted binaries, DWARF, PDB files, and contract
YAML. Crashes, hangs, excessive memory use, panics, partial
contracts, or wrong verdicts on malformed/hostile input are
security-relevant. kawim must never panic or emit a partial
contract on malformed input — a counterexample is a bug worth
reporting even without a security impact.

Please allow a fix and release before publishing details.
