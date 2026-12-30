//! Regression gate for audit item 7: publishing must not happen on a
//! tag alone. Both publish workflows must run the three-platform CI
//! suite (reusable `ci.yml`) and their publish/build jobs must
//! `needs:` it, so a failed/cancelled/skipped platform blocks any
//! release. `workflow_dispatch` must not skip the version check.

use std::fs;
use std::path::PathBuf;

fn workflow(name: &str) -> String {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), ".github", "workflows", name]
        .iter()
        .collect();
    // Normalize CRLF: Windows checkouts may rewrite line endings.
    fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .replace("\r\n", "\n")
}

/// The block of lines belonging to job `job` (from `  <job>:` up to
/// the next job at the same indent or EOF).
fn job_block<'a>(yaml: &'a str, job: &str) -> &'a str {
    let header = format!("\n  {job}:\n");
    let start = yaml
        .find(&header)
        .unwrap_or_else(|| panic!("job {job} not found"))
        + 1;
    let rest = &yaml[start + header.len() - 1..];
    let end = rest
        .match_indices('\n')
        .find(|(i, _)| {
            let line = &rest[i + 1..];
            line.starts_with("  ")
                && !line.starts_with("    ")
                && line[2..].contains(':')
                && !line[2..].starts_with('#')
        })
        .map(|(i, _)| start + header.len() - 1 + i)
        .unwrap_or(yaml.len());
    &yaml[start..end]
}

#[test]
fn ci_is_reusable_and_covers_three_platforms() {
    let ci = workflow("ci.yml");
    assert!(
        ci.contains("workflow_call:"),
        "ci.yml must be callable as a reusable workflow"
    );
    for os in ["ubuntu-latest", "windows-latest", "macos-latest"] {
        assert!(ci.contains(os), "ci.yml matrix missing {os}");
    }
    assert!(ci.contains("cargo test"), "ci.yml must run tests");
}

#[test]
fn publish_crates_needs_three_platform_ci() {
    let yaml = workflow("publish-crates.yml");
    let test = job_block(&yaml, "test");
    assert!(
        test.contains("uses: ./.github/workflows/ci.yml"),
        "publish-crates.yml test job must call reusable ci.yml"
    );
    let publish = job_block(&yaml, "publish");
    assert!(
        publish.contains("needs: test") || publish.contains("needs: [test]"),
        "publish job must need the three-platform test job"
    );
    assert!(
        !publish.contains("always()"),
        "publish job must not run when a platform fails/cancels/skips"
    );
    // Least-privilege OIDC stays on the publish job only.
    assert!(publish.contains("id-token: write"));
    assert!(!test.contains("id-token: write"));
}

#[test]
fn release_build_needs_three_platform_ci() {
    let yaml = workflow("release.yml");
    let test = job_block(&yaml, "test");
    assert!(
        test.contains("uses: ./.github/workflows/ci.yml"),
        "release.yml test job must call reusable ci.yml"
    );
    let build = job_block(&yaml, "build");
    assert!(
        build.contains("needs: test") || build.contains("needs: [test]"),
        "release build jobs must need the three-platform test job"
    );
    assert!(!build.contains("always()"));
    let publish = job_block(&yaml, "publish");
    assert!(
        publish.contains("needs: [test, build]"),
        "release publish job must need the test gate and the builds"
    );
    // Partial archive publishing is allowed only behind a successful
    // three-platform test gate: one platform that cannot acquire a
    // runner must not block the archives that did build.
    assert!(
        publish.contains("always() && needs.test.result == 'success'"),
        "release publish must require the test gate to have succeeded"
    );
}

#[test]
fn dispatch_cannot_skip_version_check() {
    let yaml = workflow("publish-crates.yml");
    assert!(
        yaml.contains("workflow_dispatch:"),
        "manual dispatch remains available"
    );
    assert!(
        yaml.contains("inputs.version"),
        "dispatch must take an explicit version input to check"
    );
    assert!(
        !yaml.contains("if: startsWith(github.ref, 'refs/tags/')"),
        "version check must not be skipped on workflow_dispatch"
    );
}

#[test]
fn actions_pinned_by_sha_and_no_duplicate_ci() {
    // Audit items 8/18: moving tags/branches are not pinned, and
    // push+pull_request duplicates queue scarce macOS runners.
    for name in ["ci.yml", "publish-crates.yml", "release.yml"] {
        let yaml = workflow(name);
        for line in yaml.lines() {
            let line = line.trim();
            if let Some(rest) = line
                .strip_prefix("- uses: ")
                .or(line.strip_prefix("uses: "))
            {
                if rest.starts_with("./") {
                    continue;
                }
                let (_, rev) = rest
                    .split_once('@')
                    .unwrap_or_else(|| panic!("{name}: unpinned action {rest}"));
                let rev = rev.split_whitespace().next().unwrap_or("");
                assert_eq!(rev.len(), 40, "{name}: action not SHA-pinned: {rest}");
                assert!(
                    rev.chars().all(|c| c.is_ascii_hexdigit()),
                    "{name}: action not SHA-pinned: {rest}"
                );
            }
        }
    }
    let ci = workflow("ci.yml");
    assert!(
        ci.contains("branches: [main]"),
        "push CI must be main-only; pull_request covers branches"
    );
    assert!(ci.contains("permissions:"), "ci.yml needs permissions");
    assert!(
        ci.contains("cargo audit"),
        "ci.yml must run cargo audit (audit item 21)"
    );
}

#[test]
fn dispatch_requires_tag_ref_and_no_persisted_credentials() {
    // m2: manual publish dispatch must run from a tag ref, so an
    // arbitrary branch cannot be published by naming a version.
    let publish = workflow("publish-crates.yml");
    assert!(
        publish.contains("startsWith(github.ref, 'refs/tags/v')"),
        "publish-crates dispatch must require a version tag ref"
    );
    // m3: checkout must not persist credentials in publish/release.
    for name in ["publish-crates.yml", "release.yml"] {
        let yaml = workflow(name);
        let checkouts = yaml.matches("actions/checkout@").count();
        let hardened = yaml.matches("persist-credentials: false").count();
        assert_eq!(
            checkouts, hardened,
            "{name}: every checkout needs persist-credentials: false"
        );
    }
}

#[test]
fn cargo_audit_version_pinned_and_release_note_neutral() {
    // m4: cargo-audit install must pin an exact version.
    let ci = workflow("ci.yml");
    assert!(
        ci.contains("cargo install cargo-audit --locked --version"),
        "ci.yml must pin the cargo-audit version"
    );
    // m6: the missing-archive note must not claim a runner cause
    // when the build may have failed for another reason.
    let release = workflow("release.yml");
    assert!(
        !release.contains("could not acquire a GitHub-hosted runner"),
        "release note must not assert an unverified runner cause"
    );
    assert!(
        release.contains("missing or failed"),
        "release note should state the neutral fact"
    );
}
