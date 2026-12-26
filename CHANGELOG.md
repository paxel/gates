# Changelog

All notable changes to gates are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.8.0]

### Changed
- The sonar job stores no SonarQube Cloud token: it gets one for 30 minutes through its GitHub identity. The caller's sonar job in `ci.yml` needs `id-token: write` and passes no `sonar-token` any more; without both changes the workflow fails before its first step ([gate-1072](https://github.com/paxel/gates/issues/107)).
- The audit no longer asks for the secret `SQ_TOKEN` ([gate-1072](https://github.com/paxel/gates/issues/107)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
