"""Judges the SonarQube Cloud quality gate of the commit being released.

    python3 sonar_quality_gate.py --sha <tagged commit> --branch summer

Run in the repository's root: reads sonar.projectKey from sonar-project.properties there, then
looks the commit up among the default branch's analyses (by revision) and among the
pull-request analyses (by head commit), so a release tagged on a pull request's branch is
judged by that pull request's analysis. On the branch only the commit's newest analysis counts,
so a rerun that turns the gate green replaces a red one; every verdict found must have passed.
The script runs no scan and takes no path from its arguments.

A public project is read without a token; a private one needs SONAR_TOKEN in the environment.

Exit 0: the commit was analysed and every quality gate passed. Exit 1: the commit has no
analysis, or a quality gate did not pass. Exit 2: the properties name no project, or SonarQube
Cloud cannot be read; a gate that could not read must not pass.
"""

from __future__ import annotations

import argparse
import pathlib
import sys
import urllib.error
from collections.abc import Sequence
from typing import Any

from sonar_fetch import PROPERTIES, Get, fetch, project_key, search

PASSED = "OK"


def as_object(value: object, what: str) -> dict[str, Any]:
    """The value as a JSON object; nothing else can be read."""
    if not isinstance(value, dict):
        raise ValueError(f"{what}: not a JSON object")
    return value


def branch_verdicts(get: Get, project: str, branch: str, sha: str) -> list[tuple[str, str]]:
    """The quality gate of the branch's newest analysis of the commit (listed newest first)."""
    analyses = search(get, "api/project_analyses/search", {"project": project, "branch": branch}, "analyses")
    for item in analyses:
        analysis = as_object(item, "api/project_analyses/search: an analysis")
        if analysis.get("revision") != sha:
            continue
        key = analysis.get("key")
        if not isinstance(key, str) or not key:
            raise ValueError("api/project_analyses/search: an analysis without a key")
        data = get("api/qualitygates/project_status", {"analysisId": key})
        project_status = as_object(
            data.get("projectStatus"), "api/qualitygates/project_status: projectStatus"
        )
        status = project_status.get("status")
        if not isinstance(status, str):
            raise ValueError("api/qualitygates/project_status: no status in the answer")
        return [(f"{branch}, analysis of {analysis.get('date')}", status)]
    return []


def pull_request_verdicts(get: Get, project: str, sha: str) -> list[tuple[str, str]]:
    """The quality gate of every pull request whose analysed head is the commit."""
    data = get("api/project_pull_requests/list", {"project": project})
    pulls = data.get("pullRequests")
    if not isinstance(pulls, list):
        raise ValueError("api/project_pull_requests/list: no pullRequests in the answer")
    found = []
    for item in pulls:
        pull = as_object(item, "api/project_pull_requests/list: a pull request")
        commit = as_object(pull.get("commit") or {}, "api/project_pull_requests/list: commit")
        if commit.get("sha") != sha:
            continue
        pull_status = as_object(pull.get("status") or {}, "api/project_pull_requests/list: status")
        status = pull_status.get("qualityGateStatus")
        if not isinstance(status, str):
            raise ValueError("api/project_pull_requests/list: a pull request without a quality gate status")
        found.append((f"pull request {pull.get('key')}", status))
    return found


def main(argv: Sequence[str], get: Get = fetch, properties: pathlib.Path = PROPERTIES) -> int:
    parser = argparse.ArgumentParser(prog="sonar_quality_gate.py")
    parser.add_argument("--sha", required=True)
    parser.add_argument("--branch", required=True)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2
    try:
        project = project_key(properties.read_text(encoding="utf-8"))
        verdicts = branch_verdicts(get, project, args.branch, args.sha)
        verdicts += pull_request_verdicts(get, project, args.sha)
    except (OSError, ValueError, urllib.error.URLError) as error:
        print(f"::error::sonar: cannot read the quality gate: {error}", file=sys.stderr)
        return 2
    if not verdicts:
        print(
            f"::error::SonarQube Cloud has no analysis of {args.sha} in {project}: "
            "a commit that was not analysed cannot be released; while its CI run is still going, "
            "run the release again once that run has finished",
            file=sys.stderr,
        )
        return 1
    red = [f"{where}: {status}" for where, status in verdicts if status != PASSED]
    if red:
        print(
            f"::error::SonarQube Cloud's quality gate did not pass for {args.sha}: " + "; ".join(red),
            file=sys.stderr,
        )
        return 1
    for where, _ in verdicts:
        print(f"quality gate passed for {args.sha} ({where})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
