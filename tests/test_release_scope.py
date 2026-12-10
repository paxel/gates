import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from typing import Any

from release_scope import main

SHA = "a" * 40


class GitHub:
    """Answers like the GitHub API from a fixed table, and remembers what was asked."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.asked: list[str] = []

    def __call__(self, path: str) -> Any:
        self.asked.append(path)
        answer = self.answers[path.split("?")[0]]
        if isinstance(answer, Exception):
            raise answer
        return answer


def compare(status: str) -> dict[str, Any]:
    return {f"repos/paxel/x/compare/summer...{SHA}": {"status": status}}


def pulls(*entries: tuple[int, str, str]) -> dict[str, Any]:
    return {
        f"repos/paxel/x/commits/{SHA}/pulls": [
            {"number": n, "state": state, "head": {"sha": head}} for n, state, head in entries
        ]
    }


class ReleaseScopeTest(unittest.TestCase):
    def run_main(self, github: GitHub) -> tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--repo", "paxel/x", "--sha", SHA, "--branch", "summer"], github)
        return code, out.getvalue(), err.getvalue()

    def test_a_commit_of_the_default_branch_is_judged_by_it_alone(self) -> None:
        for status in ("identical", "behind"):
            code, out, _ = self.run_main(GitHub(compare(status)))
            self.assertEqual((code, out), (0, "pull-request=\n"), status)

    def test_a_commit_off_the_default_branch_names_its_open_pull_request(self) -> None:
        github = GitHub(compare("ahead") | pulls((7, "closed", SHA), (8, "open", SHA), (9, "open", "b" * 40)))
        code, out, _ = self.run_main(github)
        self.assertEqual((code, out), (0, "pull-request=8\n"))

    def test_a_commit_off_the_default_branch_without_an_open_pull_request_fails(self) -> None:
        code, out, err = self.run_main(GitHub(compare("diverged") | pulls((7, "closed", SHA))))
        self.assertEqual((code, out), (1, ""))
        self.assertIn("no open pull request", err)

    def test_a_commit_heading_two_open_pull_requests_fails(self) -> None:
        code, _, err = self.run_main(GitHub(compare("ahead") | pulls((8, "open", SHA), (3, "open", SHA))))
        self.assertEqual(code, 1)
        self.assertIn("#3, #8", err)

    def test_github_that_cannot_be_read_fails_the_gate(self) -> None:
        broken: dict[str, Any] = {f"repos/paxel/x/compare/summer...{SHA}": urllib.error.URLError("down")}
        answers: dict[str, Any]
        for answers in (
            broken,
            {f"repos/paxel/x/compare/summer...{SHA}": {}},
            compare("ahead") | {f"repos/paxel/x/commits/{SHA}/pulls": {"message": "Not Found"}},
        ):
            self.assertEqual(self.run_main(GitHub(answers))[0], 2)

    def test_missing_arguments_fail_the_gate(self) -> None:
        with redirect_stderr(StringIO()):
            self.assertEqual(main(["--repo", "paxel/x"], GitHub({})), 2)


if __name__ == "__main__":
    unittest.main()
