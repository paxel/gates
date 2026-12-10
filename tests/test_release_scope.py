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


def rules(*names: str) -> dict[str, Any]:
    checks = [{"context": n} for n in names]
    return {
        "repos/paxel/x/rules/branches/summer": [
            {"type": "deletion"},
            {"type": "required_status_checks", "parameters": {"required_status_checks": checks}},
        ]
    }


def runs(*entries: tuple[int, str, str, str | None]) -> dict[str, Any]:
    found = [{"id": i, "name": n, "status": s, "conclusion": c} for i, n, s, c in entries]
    return {f"repos/paxel/x/commits/{SHA}/check-runs": {"total_count": len(found), "check_runs": found}}


GREEN = rules("ci", "lint") | runs((1, "ci", "completed", "success"), (2, "lint", "completed", "skipped"))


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
        github = GitHub(
            compare("ahead") | pulls((7, "closed", SHA), (8, "open", SHA), (9, "open", "b" * 40)) | GREEN
        )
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

    def test_a_required_check_that_is_missing_running_or_red_fails(self) -> None:
        github = GitHub(
            compare("ahead")
            | pulls((8, "open", SHA))
            | rules("ci", "lint", "fuzz", "sonar")
            | runs(
                (1, "ci", "completed", "success"),
                (5, "ci", "completed", "failure"),
                (2, "lint", "in_progress", None),
                (3, "sonar", "completed", "success"),
                (4, "other", "completed", "failure"),
            )
        )
        code, out, err = self.run_main(github)
        self.assertEqual((code, out), (1, ""))
        self.assertIn("ci: failure; fuzz: missing; lint: in_progress", err)
        self.assertNotIn("sonar", err.split("requires:")[1])

    def test_a_default_branch_without_required_checks_fails_a_tag_off_it(self) -> None:
        code, _, err = self.run_main(GitHub(compare("ahead") | pulls((8, "open", SHA)) | rules() | runs()))
        self.assertEqual(code, 1)
        self.assertIn("requires no checks", err)

    def test_check_runs_are_read_page_by_page(self) -> None:
        class Paged(GitHub):
            def __call__(self, path: str) -> Any:
                if "/check-runs" in path:
                    self.asked.append(path)
                    page = int(path.rsplit("page=", 1)[1])
                    run = {
                        "id": page,
                        "name": ["ci", "lint"][page - 1],
                        "status": "completed",
                        "conclusion": "success",
                    }
                    return {"total_count": 2, "check_runs": [run]}
                return super().__call__(path)

        github = Paged(compare("ahead") | pulls((8, "open", SHA)) | rules("ci", "lint"))
        self.assertEqual(self.run_main(github)[:2], (0, "pull-request=8\n"))
        self.assertEqual(sum("/check-runs" in a for a in github.asked), 2)

    def test_github_that_cannot_be_read_fails_the_gate(self) -> None:
        broken: dict[str, Any] = {f"repos/paxel/x/compare/summer...{SHA}": urllib.error.URLError("down")}
        answers: dict[str, Any]
        for answers in (
            broken,
            {f"repos/paxel/x/compare/summer...{SHA}": {}},
            compare("ahead") | {f"repos/paxel/x/commits/{SHA}/pulls": {"message": "Not Found"}},
            compare("ahead") | pulls((8, "open", SHA)) | {"repos/paxel/x/rules/branches/summer": {}},
            compare("ahead")
            | pulls((8, "open", SHA))
            | rules("ci")
            | {f"repos/paxel/x/commits/{SHA}/check-runs": {"check_runs": []}},
        ):
            self.assertEqual(self.run_main(GitHub(answers))[0], 2)

    def test_missing_arguments_fail_the_gate(self) -> None:
        with redirect_stderr(StringIO()):
            self.assertEqual(main(["--repo", "paxel/x"], GitHub({})), 2)


if __name__ == "__main__":
    unittest.main()
