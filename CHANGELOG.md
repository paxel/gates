# Changelog

All notable changes to gates are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.9.0]

### Fixed
- The release gate exits 2 with a readable error, not a traceback, when SonarQube Cloud's quality gate answer is malformed ([gate-1073](https://github.com/paxel/gates/issues/113)).
- The sonar job's error no longer blames a red quality gate when the scan could not read the verdict ([gate-1073](https://github.com/paxel/gates/issues/113)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
