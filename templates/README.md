# Templates

What a repository copies to meet the standard. Replace `GATES_SHA # GATES_VERSION` with the
commit and the tag of the latest gates release; Dependabot moves both from then on. The audit
compares `scorecard.yml` byte for byte and checks the rest for the calls and files the standard
names.

| Template                            | Goes to                               | Edit                                                  |
|-------------------------------------|---------------------------------------|-------------------------------------------------------|
| `workflows/ci.yml`                  | `.github/workflows/ci.yml`            | keep the jobs of the repo's stacks, delete the rest   |
| `workflows/security.yml`            | `.github/workflows/security.yml`      | nothing                                               |
| `workflows/codeql.yml`              | `.github/workflows/codeql.yml`        | the languages                                         |
| `workflows/fuzz.yml`                | `.github/workflows/fuzz.yml`          | the stack and the targets                             |
| `workflows/release.yml`             | `.github/workflows/release.yml`       | the build jobs; `pub-version`/`pub-dev` for Dart only |
| `workflows/scorecard.yml`           | `.github/workflows/scorecard.yml`     | nothing; it must stay identical                       |
| `workflows/content-ci.yml`          | `.github/workflows/ci.yml`            | for a repo without app code: kind and paths           |
| `dependabot.yml`                    | `.github/dependabot.yml`              | keep the repo's ecosystems                            |
| `code-scanning-ignores.toml`        | `code-scanning-ignores.toml`          | add accepted findings with reason and date            |
| `osv-scanner.toml`                  | `osv-scanner.toml`                    | add accepted advisories and licence exceptions        |
| `coverage-floors.toml`              | `coverage-floors.toml`                | one part per measured package, floors from a first run |
| `badges.md`                         | top of `README.md`                    | the repo's name, Rust or not, distribution badges     |

A Dart package publishes its first version by hand (`dart pub publish`); then, on the
package's admin page on pub.dev, "Automated publishing" is enabled for the repository with the
tag pattern `v{{version}}`, and the release's `pub-dev` job publishes every later version. The
tag of the version published by hand skips the publish: `pub-version` finds it on pub.dev.

A release is tagged on the pull request's branch once its checks are green, and the pull
request is merged after the release went through. The release gate judges the tagged commit by
that open pull request's findings and the default branch's, and requires every check the
default branch's ruleset requires to have passed on it; a tag off the default branch with no
open pull request at its head fails. A tag on the default branch works as before. Where the
repository has a SonarQube Cloud project, the tagged commit also needs an analysis with a passed
quality gate, on the default branch or on its pull request. Nothing waits for that analysis: tag
a commit on the default branch only after its CI run has finished, or run the release again
once it has.

The secret every repository sets: `GATES_ALERTS_TOKEN` (fine-grained, Secret scanning alerts:
read). The sonar job needs none: it grants `id-token: write`, and SonarQube Cloud gives it a token
for 30 minutes. For that the organization enables secretless analysis for GitHub Actions, and the
project is bound to its repository.
