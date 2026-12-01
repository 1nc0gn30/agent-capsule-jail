"""Unit tests for the capsule A/B run comparator.

100% Python Standard Library — Zero External Dependencies.
"""

from __future__ import annotations

import unittest

from agent_capsule_jail.comparisons import compare_runs


def _run(**kw):
    base = {
        "capsule_id": "cap-a",
        "command": "python3 -c 'print(1)'",
        "exit_code": 0,
        "stdout": "hello\nworld\n",
        "stderr": "",
        "duration_ms": 120.0,
        "cpu_time_user_s": 0.05,
        "cpu_time_sys_s": 0.01,
        "max_rss_kb": 12000,
        "status": "success",
        "fs_diff": {"created": [], "modified": [], "deleted": []},
    }
    base.update(kw)
    return base


class TestCompareRuns(unittest.TestCase):
    def test_identical_runs_show_no_differences(self):
        out = compare_runs(_run(), _run(capsule_id="cap-b"))
        self.assertTrue(out["same_exit_code"])
        self.assertTrue(out["same_status"])
        self.assertEqual(out["duration_delta_ms"], 0.0)
        self.assertEqual(out["cpu_delta_s"], 0.0)
        self.assertEqual(out["stdout_added"], 0)
        self.assertEqual(out["stdout_removed"], 0)
        self.assertEqual(out["baseline_id"], "cap-a")
        self.assertEqual(out["candidate_id"], "cap-b")

    def test_exit_and_status_divergence_flagged(self):
        out = compare_runs(_run(), _run(exit_code=2, status="error"))
        self.assertFalse(out["same_exit_code"])
        self.assertFalse(out["same_status"])
        self.assertEqual(out["exit_code"], [0, 2])

    def test_resource_deltas_with_sign(self):
        out = compare_runs(_run(duration_ms=100.0, max_rss_kb=10000),
                           _run(duration_ms=160.0, max_rss_kb=14000,
                                cpu_time_user_s=0.09, cpu_time_sys_s=0.03))
        self.assertAlmostEqual(out["duration_delta_ms"], 60.0)
        self.assertAlmostEqual(out["cpu_delta_s"], 0.06)
        self.assertEqual(out["rss_delta_kb"], 4000)

    def test_stdout_line_diff_counts_and_cap(self):
        a = _run(stdout="\n".join("line%d" % i for i in range(40)))
        b = _run(stdout="\n".join("changed%d" % i for i in range(40)))
        out = compare_runs(a, b)
        self.assertGreater(out["stdout_added"], 0)
        self.assertGreater(out["stdout_removed"], 0)
        self.assertLessEqual(len(out["stdout_diff"]), 12)

    def test_filesystem_set_differences(self):
        a = _run(fs_diff={"created": [{"path": "out/a.txt"}], "modified": [], "deleted": ["old.log"]})
        b = _run(fs_diff={"created": [{"path": "out/a.txt"}, {"path": "out/b.txt"}],
                          "modified": [{"path": "cfg.ini"}], "deleted": []})
        out = compare_runs(a, b)
        self.assertEqual(out["fs"]["only_in_candidate_created"], ["out/b.txt"])
        self.assertEqual(out["fs"]["only_in_baseline_deleted"], ["old.log"])
        self.assertEqual(out["fs"]["only_in_candidate_modified"], ["cfg.ini"])
        self.assertEqual(out["fs"]["only_in_baseline_created"], [])

    def test_missing_keys_degrade_gracefully(self):
        out = compare_runs({}, {"exit_code": 1})
        self.assertFalse(out["same_exit_code"])
        self.assertEqual(out["duration_delta_ms"], 0.0)
        self.assertEqual(out["stdout_diff"], [])

    def test_non_dict_inputs_do_not_raise(self):
        out = compare_runs(None, "garbage")
        self.assertEqual(out["rss_delta_kb"], 0.0)
        self.assertEqual(out["fs"]["only_in_candidate_created"], [])

    def test_garbage_numbers_clamp_to_zero(self):
        out = compare_runs(_run(duration_ms="fast"), _run(duration_ms="slow"))
        self.assertEqual(out["duration_delta_ms"], 0.0)


if __name__ == "__main__":
    unittest.main()
