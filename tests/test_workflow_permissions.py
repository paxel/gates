import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GATE = "release-gate.yml"


def indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def grants(block: list[str], at: int) -> set[str]:
    """The `name: level` entries of the permissions block at indent `at` in block."""
    found: set[str] = set()
    for i, line in enumerate(block):
        if line.strip() == "permissions:" and indent(line) == at:
            for entry in block[i + 1 :]:
                if not entry.strip() or indent(entry) <= at:
                    break
                found.add(entry.strip())
    return found


def jobs(text: str) -> list[list[str]]:
    """The lines of each job of a workflow, its header first."""
    lines = text.splitlines()
    start = lines.index("jobs:") + 1
    out: list[list[str]] = []
    for line in lines[start:]:
        if line.strip() and indent(line) == 0:
            break
        if line.strip() and indent(line) == 2:
            out.append([line])
        elif out:
            out[-1].append(line)
    return out


def needed() -> set[str]:
    """Every permission a job of the shared release gate asks for."""
    gate = (ROOT / ".github/workflows" / GATE).read_text(encoding="utf-8")
    return set().union(*(grants(job, 4) for job in jobs(gate)))


def callers() -> list[tuple[Path, list[str]]]:
    files = sorted((ROOT / "templates/workflows").glob("*.yml"))
    files += sorted((ROOT / ".github/workflows").glob("*.yml"))
    return [
        (path, job)
        for path in files
        for job in jobs(path.read_text(encoding="utf-8"))
        if any("uses:" in line and GATE in line for line in job)
    ]


class GatePermissionsTest(unittest.TestCase):
    def test_the_gate_asks_for_something(self) -> None:
        self.assertIn("pull-requests: read", needed())

    def test_there_are_callers(self) -> None:
        names = {path.name for path, _ in callers()}
        self.assertTrue({"release.yml", "security.yml"} <= names, names)

    def test_every_caller_grants_what_the_gate_asks_for(self) -> None:
        want = needed()
        for path, job in callers():
            with self.subTest(path=str(path.relative_to(ROOT)), job=job[0].strip()):
                self.assertEqual(set(), want - grants(job, 4))


if __name__ == "__main__":
    unittest.main()
