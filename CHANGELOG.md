# Changelog

All notable changes to gates are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.6.0]

### Changed
- The templates run the tests, CodeQL and SonarQube Cloud on pull requests and no longer on pushes: CI runs on the default branch once per merge so SonarQube Cloud's figures stay current, CodeQL analyses it weekly and on demand, and the content CI runs on pull requests only ([gate-1065](https://github.com/paxel/gates/issues/94)).
- Scorecard runs weekly and on demand only; the audit requires every repository's copy to match ([gate-1065](https://github.com/paxel/gates/issues/94)).

---

Historical changes have been moved to [OLDER_CHANGES.md](OLDER_CHANGES.md).
