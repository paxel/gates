import pathlib
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr
from io import StringIO
from typing import Any

import sonar_fetch
from sonar_quality_gate import main

SHA = "cd892bb73ff5bde52d38a29d879625fae2c8865b"
OTHER = "3e20ebcbf3d4c8d9f1aa8fcbdb91e0c1ccc9654e"


class Cloud:
    """Answers like SonarQube Cloud and remembers what was asked."""

    def __init__(
        self,
        analyses: list[dict[str, Any]] | None = None,
        pulls: list[dict[str, Any]] | None = None,
        gates: dict[str, str] | None = None,
    ) -> None:
        self.analyses = analyses or []
        self.pulls = pulls or []
        self.gates = gates or {}
        self.asked: list[tuple[str, dict[str, str]]] = []

    def __call__(self, path: str, params: dict[str, str]) -> dict[str, Any]:
        self.asked.append((path, params))
        if path == "api/project_analyses/search":
            size, page = int(params["ps"]), int(params["p"])
            return {
                "paging": {"total": len(self.analyses)},
                "analyses": self.analyses[(page - 1) * size : page * size],
            }
        if path == "api/project_pull_requests/list":
            return {"pullRequests": self.pulls}
        if path == "api/qualitygates/project_status":
            return {"projectStatus": {"status": self.gates[params["analysisId"]]}}
        raise AssertionError(path)


def analysis(key: str, revision: str) -> dict[str, Any]:
    return {"key": key, "date": "2026-12-22T08:32:45+0000", "revision": revision}


def pull(key: str, sha: str, status: str) -> dict[str, Any]:
    return {"key": key, "commit": {"sha": sha}, "status": {"qualityGateStatus": status}}


class SonarQualityGateTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.properties = pathlib.Path(tmp.name) / "sonar-project.properties"
        self.properties.write_text("sonar.organization=paxel\nsonar.projectKey=paxel_x\n")

    def run_main(self, get: sonar_fetch.Get, *argv: str) -> tuple[int, str]:
        err = StringIO()
        with redirect_stderr(err):
            code = main(list(argv) or ["--sha", SHA, "--branch", "summer"], get, self.properties)
        return code, err.getvalue()

    def test_a_green_analysis_of_the_commit_on_the_branch_passes(self) -> None:
        cloud = Cloud([analysis("a1", OTHER), analysis("a2", SHA)], gates={"a2": "OK"})
        code, err = self.run_main(cloud)
        self.assertEqual(code, 0)
        self.assertIn("quality gate passed", err)
        path, params = cloud.asked[0]
        self.assertEqual(path, "api/project_analyses/search")
        self.assertEqual((params["project"], params["branch"]), ("paxel_x", "summer"))
        # Only the commit's own analysis is asked for its quality gate.
        asked = [p["analysisId"] for path, p in cloud.asked if path == "api/qualitygates/project_status"]
        self.assertEqual(asked, ["a2"])

    def test_a_red_analysis_of_the_commit_on_the_branch_fails(self) -> None:
        code, err = self.run_main(Cloud([analysis("a2", SHA)], gates={"a2": "ERROR"}))
        self.assertEqual(code, 1)
        self.assertIn("did not pass", err)
        self.assertIn("summer", err)

    def test_a_green_pull_request_whose_head_is_the_commit_passes(self) -> None:
        cloud = Cloud([analysis("a1", OTHER)], [pull("16", SHA, "OK"), pull("7", OTHER, "ERROR")])
        self.assertEqual(self.run_main(cloud)[0], 0)

    def test_a_red_pull_request_whose_head_is_the_commit_fails(self) -> None:
        code, err = self.run_main(Cloud(pulls=[pull("16", SHA, "ERROR")]))
        self.assertEqual(code, 1)
        self.assertIn("pull request 16: ERROR", err)

    def test_one_red_analysis_among_green_ones_fails(self) -> None:
        cloud = Cloud([analysis("a2", SHA)], [pull("16", SHA, "ERROR")], {"a2": "OK"})
        self.assertEqual(self.run_main(cloud)[0], 1)

    def test_only_the_newest_analysis_of_the_commit_counts(self) -> None:
        # SonarQube Cloud lists the newest analysis first: a green rerun replaces a red run.
        both = [analysis("new", SHA), analysis("old", SHA)]
        self.assertEqual(self.run_main(Cloud(both, gates={"new": "OK", "old": "ERROR"}))[0], 0)
        code, err = self.run_main(Cloud(both, gates={"new": "ERROR", "old": "OK"}))
        self.assertEqual(code, 1)
        self.assertIn("ERROR", err)

    def test_a_commit_without_an_analysis_fails(self) -> None:
        cloud = Cloud([analysis("a1", OTHER)], [pull("7", OTHER, "OK")], {"a1": "OK"})
        code, err = self.run_main(cloud)
        self.assertEqual(code, 1)
        self.assertIn("no analysis", err)

    def test_a_status_other_than_ok_does_not_pass(self) -> None:
        self.assertEqual(self.run_main(Cloud(pulls=[pull("16", SHA, "NONE")]))[0], 1)

    def test_an_answer_that_cannot_be_read_is_exit_2(self) -> None:
        def down(path: str, params: dict[str, str]) -> dict[str, Any]:
            raise urllib.error.URLError("down")

        self.assertEqual(self.run_main(down)[0], 2)
        self.assertEqual(self.run_main(lambda path, params: {})[0], 2)
        no_status = Cloud(pulls=[{"key": "16", "commit": {"sha": SHA}, "status": {}}])
        self.assertEqual(self.run_main(no_status)[0], 2)
        no_key = Cloud([{"revision": SHA}])
        self.assertEqual(self.run_main(no_key)[0], 2)

    def test_an_answer_of_the_wrong_shape_is_exit_2(self) -> None:
        self.assertEqual(self.run_main(Cloud(["a2"]))[0], 2)  # type: ignore[list-item]
        self.assertEqual(self.run_main(Cloud(pulls=["16"]))[0], 2)  # type: ignore[list-item]
        self.assertEqual(self.run_main(Cloud(pulls=[{"key": "16", "commit": SHA}]))[0], 2)
        text_status = {"key": "16", "commit": {"sha": SHA}, "status": "OK"}
        self.assertEqual(self.run_main(Cloud(pulls=[text_status]))[0], 2)

        def text_project_status(path: str, params: dict[str, str]) -> dict[str, Any]:
            if path == "api/qualitygates/project_status":
                return {"projectStatus": "OK"}
            return Cloud([analysis("a2", SHA)])(path, params)

        self.assertEqual(self.run_main(text_project_status)[0], 2)

    def test_a_missing_project_key_or_argument_is_exit_2(self) -> None:
        self.properties.write_text("sonar.organization=paxel\n")
        self.assertEqual(self.run_main(Cloud())[0], 2)
        self.assertEqual(self.run_main(Cloud(), "--branch", "summer")[0], 2)


if __name__ == "__main__":
    unittest.main()
