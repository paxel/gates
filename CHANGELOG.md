# Changelog

All notable changes to gates are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.5.0]

### Changed
- A release can be tagged on a pull request's branch: the release gate judges a tagged commit outside the default branch by its open pull request's findings on top of the default branch's, and fails without one. The caller's gate job in `release.yml` needs `pull-requests: read` ([gate-1059](https://github.com/paxel/gates/issues/84)).
- Such a release also needs every check the default branch's ruleset requires to have passed on the tagged commit; the caller's gate job needs `checks: read` too ([gate-1060](https://github.com/paxel/gates/issues/85)).
- The audit's ruleset check also requires the default branch to allow merge commits only, no squash or rebase ([gate-1061](https://github.com/paxel/gates/issues/86)).

### Internal
- Actions the shared workflows and templates pin: actions/setup-go v7.0.0 → v7.1.0, astral-sh/setup-uv v10.3.3 → v10.4.0, google/osv-scanner-action v2.7.0 → v2.7.1, taiki-e/install-action v2.90.2 → v2.90.11, dart-lang/setup-dart v1.8.1 → v1.8.2, ossf/scorecard-action v2.5.0 → v2.6.0, github/codeql-action v4.39.3 → v4.39.5 ([gate-1058](https://github.com/paxel/gates/issues/78)).
- gates' own workflows: SonarSource/sonarqube-scan-action v8.4.1 → v8.5.1, anchore/sbom-action v0.24.3 → v0.24.4 ([gate-1058](https://github.com/paxel/gates/issues/78)).
- ruff 0.17.3 → 0.17.6, coverage 7.17.3 → 7.17.5 ([gate-1058](https://github.com/paxel/gates/issues/78)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
