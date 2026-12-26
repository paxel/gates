# 1. One standard for every active repository

Date: 2026-11-15

## Status

Accepted.

## Context

An audit of the 21 active paxel repositories on 2026-11-15 found every concern solved in
several ways: six vulnerability scanners, five ways to keep coverage, badges from none to
nineteen, releases gated on alerts in five repositories and on nothing in others. Each was
added by a different agent session, and each looked green. The maintainer is a single person;
reviews, a second approver and a best-practices badge cannot exist.

## Decision

Every active repository has every check of the standard, unless it has nothing for that check
to look at (no such stack). The standard is `standard.toml`.

**Where the gates live (Q1, Q17).** Shared workflows in this public repository, pinned by SHA
(G4: semver tags, Dependabot bumps). An audit covers what workflows cannot hold: settings,
files, badges, lints and the Scorecard copy.

**Vulnerabilities and licences (Q2, Q3, G6, G7).** osv-scanner with `osv_gate.py` on every
stack; cargo audit, cargo deny, govulncheck and npm audit are removed. One licence allowlist:
MIT, MIT-0, 0BSD, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause,
ISC, Zlib, BSL-1.0, Unicode-3.0, CC0-1.0, Unlicense, bzip2-1.0.6, MPL-2.0, OFL-1.1,
Ubuntu-font-1.0, PSF-2.0 (since 1.3.0). Advisory and licence exceptions carry a reason and a
date.

**Coverage (Q4).** One ratchet script; one floor per measured part, raised to the measured
value minus 0.1; CI only checks; a badge per floor.

**Alerts (Q5, Q6).** The release and the weekly Security run fail on every open code-scanning
alert, of any tool and severity, and every open secret-scanning alert that the repository's
`code-scanning-ignores.toml` does not accept with a reason and a date. An accepted alert that
is in a file names that file, and the entry covers that file only; an entry without a file is
for an alert about the repository as a whole. Dependabot alerts do not count; osv-scanner
covers the same advisories.

**SonarQube Cloud findings (1.1.0).** SonarQube Cloud's quality gate looks at new code only, so
gates 1.0.0 was released with 32 open issues and a security rating of E. Since 1.1.0 every
open issue, of any type and severity, and every security hotspot to review counts like an
alert: it fails the release, the weekly Security run and CI's sonar job unless
`code-scanning-ignores.toml` accepts it, with tool "SonarQube Cloud", its rule and its file.
Nothing is marked as false positive, accepted or safe in SonarQube Cloud's web UI: the reason
and the date live in the repository. From 1.2.0 to 1.6.2 the quality gate's own verdict did not
fail the sonar job, because it cannot see what the file accepts; a release then went out with a
red quality gate (coverage on new code). Since 1.7.0 a red quality gate fails the sonar job, and
with it the merge, and the release needs a passed quality gate for the tagged commit, from its
newest analysis on the default branch or from its pull request; a commit without an analysis is not
released. The ignore file cannot accept a red quality gate: it is turned green or it blocks.

**No stored SonarQube Cloud token (since 1.8.0).** The sonar job trades its GitHub OIDC identity
for a token that can analyse one project for 30 minutes (secretless analysis), so no repository
stores a long-lived token. SonarQube Cloud's automatic analysis was rejected: it supports
neither Dart nor coverage. The caller's sonar job grants `id-token: write`. A pull request from a
fork gets no identity and cannot be analysed, as it could not read the secret before.

**Releases (Q7, Q8).** Every release file gets a build provenance attestation, the Sigstore
bundle and a CycloneDX SBOM; npm and PyPI packages get their registry's provenance;
registry-only libraries attach their packages to the GitHub release. Since 1.3.0 a Dart
package is published to pub.dev by the release, last, after the GitHub release, through the
Dart team's reusable workflow; its badge is a distribution badge.

**Releases from a pull request (since 1.5.0).** A release may be tagged on a pull request's
branch, after its checks ran there, and merged once it went through. The release gate
judges a tagged commit outside the default branch by the findings of the one open pull request
whose head it is (CodeQL's alerts on its merge ref, its SonarQube Cloud findings), on top of
the default branch's; a tag off the default branch without such a pull request fails. Such a
commit must also have passed every check the default branch's ruleset requires, the guarantee a
merge gives. A tagged commit of the default branch is judged by the default branch's findings,
as before. The default branch's ruleset allows merge commits only, so the released commit lands
in the default branch's history; squash and rebase would leave the tag beside it.

**When the workflows run (since 1.6.0).** Every test, CodeQL and SonarQube Cloud run on pull
requests; a push to a branch runs nothing, since its pull request runs the same jobs. Code
reaches the default branch only through a pull request, so it gets no run per commit: CI runs
there once per merge, because SonarQube Cloud keeps the default branch's analysis and its badges
current from it and needs the coverage the test jobs measure. CodeQL analyses the default branch
weekly and on demand, since new queries find things in unchanged code; its findings there may be
a week old after a merge. Scorecard runs weekly and on demand only: its score changes with a
setting or a workflow, and its `branch_protection_rule` trigger fires for classic branch
protection, which the rulesets replace. When a pull request is green and its milestone is
finished, the release is tagged on it, or it is merged when no release is planned yet.

**README (Q9).** One badge row in a fixed order: CI · Security · CodeQL · Scorecard · Sonar
quality gate · Coverage (per floor) · Fuzz · Release · License; Rust adds panic-free and
unsafe; then distribution badges; nothing else.

**Repositories without app code (Q10).** agent-skills, fdroid, homebrew-tap and scoop-bucket
get everything that applies, with a CI that checks what they hold.

**Manifests that are not a stack (since 1.4.0).** A repository lists the directories whose
manifests hold no code, such as the pins of tools installed into an image, as `[[NotStacks]]`
with a path and a reason in its `gates.toml`. The audit does not count them as a stack; the
OSV gate still scans their lockfiles.

**Branch and files (Q11, Q12).** The default branch is `summer`. `AGENTS.md` holds the rules,
`CLAUDE.md` holds only `@AGENTS.md`, plus `CONTEXT.md`, `docs/adr/` and
`docs/agents/{issue-tracker,triage-labels,ticket-ids}.md`.

**Lints and toolchains (Q13, Q14, Q15).** wipTracker's Rust lint set in every crate's
Cargo.toml; one strict lint config per stack; one toolchain pin file per stack, the only
source of the version.

**Audit (Q16).** A weekly workflow here checks every repository, publishes the report on
Pages, opens or updates one issue per drifting repository and goes red.

**Rollout (Q18, Q19).** gates first, pixpixpix as the pilot, then the most urgent findings,
the repositories without app code last; per repository a short grill, tickets in a `gates`
milestone, a long walk and a pull request the maintainer merges.

**Self-test (G8).** Every gate runs on a fixture twice, clean (must pass) and with a planted
finding (must fail).

**Single maintainer.** Scorecard's Code-Review, CII-Best-Practices and BranchProtection
findings are accepted in every repository with that reason; Renovate is not used.

## Consequences

- A shared workflow checks gates out at `job.workflow_sha`, so its scripts are those of the
  pinned commit.
- `GITHUB_TOKEN` cannot read secret-scanning alerts. The release gate needs the secret
  `GATES_ALERTS_TOKEN` (fine-grained, Secret scanning alerts: read) in every repository and
  fails without it. The audit needs `GATES_AUDIT_TOKEN` (read-only, plus Issues: read and
  write to open the drift issues). Since 1.3.0 the audit's check `secrets` asks for
  `GATES_ALERTS_TOKEN` in every repository, read by name through Secrets: read, so a missing
  secret is drift before the first release fails. Until 1.7.0 it asked every code repository for
  `SQ_TOKEN` too.
- A job that calls a reusable workflow cannot be allowed to fail, so the red fixtures run the
  composite actions as steps.
- Every repository's required checks change their names when its callers move to the shared
  workflows; the ruleset is updated in the same step.
