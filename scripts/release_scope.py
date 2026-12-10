"""Decides what the release gate judges for the tagged commit.

    python3 release_scope.py --repo paxel/x --sha <tagged commit> --branch summer >> "$GITHUB_OUTPUT"

A commit in the default branch's history is judged by the default branch's findings, as a
release cut from it always was. Any other commit must be the head of exactly one open pull
request; its findings are judged on top of the default branch's, so the release can be tagged
on the pull request's branch and merged after it went through. Such a commit must also have
passed every check the default branch's ruleset requires, the guarantee a merge gives.

Prints `pull-request=<n>`, or `pull-request=` for a commit of the default branch. Reads the
GitHub API with GH_TOKEN. Exit 1: no open pull request, or more than one, has the commit as
its head, or a required check is missing, still running or red on it. Exit 2: GitHub cannot
be read; a gate that could not read must not pass.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from typing import Any

Get = Callable[[str], Any]
# Conclusions a required check passes with, as the branch's ruleset counts them.
PASSED = {"success", "neutral", "skipped"}
PAGE = 100


class Refused(Exception):
    """The commit cannot be released: the message says why."""


def fetch(path: str) -> Any:
    host = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    request = urllib.request.Request(f"{host}/{path}")  # noqa: S310 - the runner's API host
    request.add_header("Accept", "application/vnd.github+json")
    token = os.environ.get("GH_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - the runner's API host
        return json.loads(response.read().decode("utf-8"))


def quote(part: str) -> str:
    return urllib.parse.quote(part, safe="")


def on_branch(get: Get, repo: str, sha: str, branch: str) -> bool:
    """Whether the commit is in the branch's history."""
    data = get(f"repos/{repo}/compare/{quote(branch)}...{quote(sha)}")
    status = data.get("status") if isinstance(data, dict) else None
    if not isinstance(status, str):
        raise ValueError("compare: no status in the answer")
    return status in ("identical", "behind")


def pull_request(get: Get, repo: str, sha: str) -> int:
    """The one open pull request whose head is the commit."""
    data = get(f"repos/{repo}/commits/{quote(sha)}/pulls?per_page=100")
    if not isinstance(data, list):
        raise ValueError("pulls: not a list")
    found = sorted(
        int(p["number"])
        for p in data
        if isinstance(p, dict) and p.get("state") == "open" and (p.get("head") or {}).get("sha") == sha
    )
    if not found:
        raise Refused(f"{sha} is not in the default branch and no open pull request has it as its head")
    if len(found) > 1:
        raise Refused(
            f"{sha} is the head of more than one open pull request: " + ", ".join(f"#{n}" for n in found)
        )
    return found[0]


def required(get: Get, repo: str, branch: str) -> list[str]:
    """The checks the branch's rules require before a merge."""
    rules = get(f"repos/{repo}/rules/branches/{quote(branch)}?per_page={PAGE}")
    if not isinstance(rules, list):
        raise ValueError("rules: not a list")
    names = sorted(
        {
            str(check["context"])
            for rule in rules
            if isinstance(rule, dict) and rule.get("type") == "required_status_checks"
            for check in (rule.get("parameters") or {}).get("required_status_checks") or []
        }
    )
    if not names:
        raise Refused(f"{branch} requires no checks, so a commit off it cannot show it would pass them")
    return names


def check_runs(get: Get, repo: str, sha: str) -> list[dict[str, Any]]:
    """Every check run of the commit, page by page."""
    found: list[dict[str, Any]] = []
    page = 1
    while True:
        data = get(f"repos/{repo}/commits/{quote(sha)}/check-runs?per_page={PAGE}&page={page}")
        batch = data.get("check_runs") if isinstance(data, dict) else None
        total = data.get("total_count") if isinstance(data, dict) else None
        if not isinstance(batch, list) or not isinstance(total, int):
            raise ValueError("check-runs: no check_runs or no total_count in the answer")
        found += [run for run in batch if isinstance(run, dict)]
        if len(found) >= total or not batch:
            return found
        page += 1


def unmet(names: list[str], runs: list[dict[str, Any]]) -> list[str]:
    """The required checks whose latest run on the commit did not pass, with what it did."""
    latest: dict[str, dict[str, Any]] = {}
    for run in runs:
        name = run.get("name")
        if isinstance(name, str) and (
            name not in latest or int(run.get("id", 0)) > int(latest[name].get("id", 0))
        ):
            latest[name] = run
    problems = []
    for name in names:
        last = latest.get(name)
        if last is None:
            problems.append(f"{name}: missing")
        elif last.get("status") != "completed":
            problems.append(f"{name}: {last.get('status')}")
        elif last.get("conclusion") not in PASSED:
            problems.append(f"{name}: {last.get('conclusion')}")
    return problems


def main(argv: Sequence[str], get: Get = fetch) -> int:
    parser = argparse.ArgumentParser(prog="release_scope.py")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--branch", required=True)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2
    try:
        if on_branch(get, args.repo, args.sha, args.branch):
            print("pull-request=")
            print(f"{args.sha} is in {args.branch}: judged by its findings", file=sys.stderr)
            return 0
        number = pull_request(get, args.repo, args.sha)
        problems = unmet(required(get, args.repo, args.branch), check_runs(get, args.repo, args.sha))
        if problems:
            raise Refused(f"{args.sha} has not passed what {args.branch} requires: " + "; ".join(problems))
    except Refused as refused:
        print(f"::error::{refused}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as error:
        print(f"::error::release scope: GitHub cannot be read: {error}", file=sys.stderr)
        return 2
    print(f"pull-request={number}")
    print(f"{args.sha} is the head of #{number}: judged by its findings and {args.branch}'s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
