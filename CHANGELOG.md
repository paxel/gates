# Changelog

All notable changes to gates are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.6.1]

### Fixed
- The weekly Security template grants its gate job `pull-requests: read` and `checks: read`, which the release gate asks for since 1.5.0; a copy of the template without them fails before its first step ([gate-1067](https://github.com/paxel/gates/issues/97)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
