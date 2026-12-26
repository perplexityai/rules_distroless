import unittest

import release_gate

COMMIT = "a" * 40


def run(**changes):
    return {"event": "push", "head_branch": "main", "head_sha": COMMIT,
            "head_repository": {"full_name": "org/repo"}, "run_number": 1, "run_attempt": 1,
            "status": "completed", "conclusion": "success",
            "html_url": "https://github.com/org/repo/actions/runs/1", **changes}


def passed(*runs):
    return release_gate.main_ci_passed(runs, "org/repo", COMMIT)


class ReleaseGateTest(unittest.TestCase):
    def test_success(self):
        self.assertTrue(passed(run()))

    def test_waits_without_a_run(self):
        self.assertFalse(passed())
        self.assertFalse(passed(run(status="in_progress", conclusion=None)))

    def test_ignores_other_runs(self):
        for changes in ({"event": "pull_request"}, {"head_branch": "feature"},
                        {"head_sha": "b" * 40}, {"head_repository": {"full_name": "fork/repo"}}):
            with self.subTest(changes):
                self.assertFalse(passed(run(**changes)))

    def test_rejects_other_conclusions(self):
        for conclusion in ("failure", "cancelled", "skipped", "timed_out"):
            with self.subTest(conclusion), self.assertRaises(ValueError):
                passed(run(conclusion=conclusion))

    def test_newest_run_wins(self):
        with self.assertRaises(ValueError):
            passed(run(), run(run_number=2, conclusion="failure"))
        self.assertTrue(passed(run(run_number=2), run(conclusion="failure")))

    def test_newest_attempt_wins(self):
        self.assertFalse(passed(run(run_attempt=2, status="in_progress", conclusion=None), run()))

    def test_tags(self):
        for tag in ("v2.0.0", "tool-v2.0.0", "tool-v2.0.0-alpha.3"):
            release_gate.check_tag(tag)
        for tag in ("", "main", "2.0.0", "v2.0", "other-v2.0.0", "v2.0.0 x", "v2.0.0\n"):
            with self.subTest(tag), self.assertRaises(ValueError):
                release_gate.check_tag(tag)


if __name__ == "__main__":
    unittest.main()
