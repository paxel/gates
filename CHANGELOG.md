# Changelog

All notable changes to gates are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.7.0]

### Changed
- The CI template's sonar job reads `SONAR_TOKEN` when `SQ_TOKEN` is empty, so a Dependabot pull request whose secret has that name is scanned ([gate-1070](https://github.com/paxel/gates/issues/104)).
- A red SonarQube Cloud quality gate fails the sonar job, and a release needs a passed quality gate for the tagged commit ([gate-1069](https://github.com/paxel/gates/issues/103)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
