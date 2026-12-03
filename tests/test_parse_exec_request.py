"""Direct unit tests for the security-critical request validator parse_exec_request.

Whiteboard Audit #005 (agent-capsule-jail NEEDS FIX) reported that the sandbox core
held up under live attacks but "the fails come from the code around it" — namely the
input-validation layer. That validator (parse_exec_request) had zero direct unit-test
coverage; it was only reached by round-tripping a full HTTP request through a live
server.

These tests exercise parse_exec_request in isolation so every validation and resource-
clamp branch is pinned, independent of the network stack.
"""
import math
import unittest

from agent_capsule_jail.capsule import LIMIT_BOUNDS
from agent_capsule_jail.server import RequestError, parse_exec_request


def _expect_error(body, needle=None):
    """Assert parse_exec_request rejects `body`, optionally matching `needle`."""
    with unittest.TestCase().assertRaises(RequestError) as ctx:
        parse_exec_request(body)
    if needle:
        assert needle.lower() in str(ctx.exception).lower(), str(ctx.exception)
    return ctx.exception


class TestParseExecRequestShape(unittest.TestCase):
    """Structural / type-shape validation."""

    def test_non_object_body_rejected(self):
        for bad in (None, 42, "echo hi", ["echo"], 3.14, True):
            _expect_error(bad, "JSON object")

    def test_empty_body_no_command_no_script(self):
        _expect_error({}, "command")

    def test_command_string_ok(self):
        cfg, command, script, clamped = parse_exec_request({"command": "echo hi"})
        self.assertEqual(command, "echo hi")
        self.assertIsNone(script)
        self.assertEqual(clamped, {})
        self.assertFalse(cfg.allow_network)
        self.assertFalse(cfg.commit)

    def test_command_list_ok(self):
        cfg, command, script, clamped = parse_exec_request({"command": ["git", "status"]})
        self.assertEqual(command, ["git", "status"])
        self.assertIsNone(script)
        self.assertEqual(clamped, {})

    def test_command_none_coerced_to_empty(self):
        _expect_error({"command": None}, "command")

    def test_command_wrong_types_rejected(self):
        for bad in (42, {"a": 1}, 3.14, True, [b"x"], ["ok", 7]):
            _expect_error({"command": bad}, "command")

    def test_script_type_validated(self):
        cfg, command, script, clamped = parse_exec_request({"script": "import os"})
        self.assertEqual(command, "")  # empty string default, no command
        self.assertEqual(script, "import os")
        _expect_error({"script": 123}, "script")

    def test_command_too_long_clamped_to_error(self):
        # 64 KiB cap must reject, not silently accept.
        _expect_error({"command": "x" * (64 * 1024 + 1)}, "command")


class TestParseExecRequestClamps(unittest.TestCase):
    """Resource-limit validation and clamping to LIMIT_BOUNDS."""

    def _collect(self, overrides):
        cfg, _, _, clamped = parse_exec_request({"command": "true", **overrides})
        return cfg, clamped

    def test_defaults_within_bounds(self):
        cfg, clamped = self._collect({})
        self.assertEqual(clamped, {})
        self.assertEqual(cfg.limits.timeout_sec, 30.0)
        self.assertEqual(cfg.limits.memory_mb, 512)
        self.assertEqual(cfg.limits.max_procs, 64)
        self.assertEqual(cfg.limits.max_file_size_mb, 50)

    def test_low_values_clamped_to_floor(self):
        cfg, clamped = self._collect({
            "timeout_sec": 0.001, "memory_mb": 1, "max_procs": 0, "max_file_size_mb": 0,
        })
        self.assertEqual(cfg.limits.timeout_sec, LIMIT_BOUNDS["timeout_sec"][0])
        self.assertEqual(cfg.limits.memory_mb, LIMIT_BOUNDS["memory_mb"][0])
        self.assertEqual(cfg.limits.max_procs, LIMIT_BOUNDS["max_procs"][0])
        self.assertEqual(cfg.limits.max_file_size_mb, LIMIT_BOUNDS["max_file_size_mb"][0])
        self.assertEqual(set(clamped), {"timeout_sec", "memory_mb", "max_procs", "max_file_size_mb"})

    def test_high_values_clamped_to_ceiling(self):
        cfg, clamped = self._collect({
            "timeout_sec": 999, "memory_mb": 99999, "max_procs": 99999, "max_file_size_mb": 99999,
        })
        self.assertEqual(cfg.limits.timeout_sec, LIMIT_BOUNDS["timeout_sec"][1])
        self.assertEqual(cfg.limits.memory_mb, LIMIT_BOUNDS["memory_mb"][1])
        self.assertEqual(cfg.limits.max_procs, LIMIT_BOUNDS["max_procs"][1])
        self.assertEqual(cfg.limits.max_file_size_mb, LIMIT_BOUNDS["max_file_size_mb"][1])
        self.assertEqual(len(clamped), 4)

    def test_none_means_default_NOT_clamped(self):
        cfg, clamped = self._collect({"timeout_sec": None, "memory_mb": None})
        self.assertEqual(clamped, {})
        self.assertEqual(cfg.limits.timeout_sec, 30.0)
        self.assertEqual(cfg.limits.memory_mb, 512)

    def test_non_finite_floats_rejected(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            _expect_error({"command": "true", "timeout_sec": bad}, "finite")
            _expect_error({"command": "true", "memory_mb": bad}, "finite")

    def test_bool_and_str_rejected_for_numeric(self):
        for key in ("timeout_sec", "memory_mb", "max_procs", "max_file_size_mb"):
            for bad in (True, "30", {}, []):
                _expect_error({"command": "true", key: bad}, "number")


class TestParseExecRequestEnvFiles(unittest.TestCase):
    """allowed_env, initial_files, booleans, destination_dir."""

    def test_allowed_env_validated(self):
        cfg, _, _, _ = parse_exec_request({"command": "env", "allowed_env": ["LANG", "TERM"]})
        self.assertEqual(cfg.allowed_env, ["LANG", "TERM"])
        cfg, _, _, _ = parse_exec_request({"command": "env", "allowed_env": None})
        self.assertEqual(cfg.allowed_env, [])
        _expect_error({"command": "env", "allowed_env": "LANG"}, "allowed_env")
        _expect_error({"command": "env", "allowed_env": ["LANG", 4]}, "allowed_env")

    def test_initial_files_validated(self):
        cfg, _, _, _ = parse_exec_request(
            {"script": "s", "initial_files": {"a.txt": "hello", "b/c.sh": "echo"}})
        self.assertEqual(cfg.initial_files, {"a.txt": "hello", "b/c.sh": "echo"})
        cfg, _, _, _ = parse_exec_request({"script": "s", "initial_files": None})
        self.assertEqual(cfg.initial_files, {})
        _expect_error({"script": "s", "initial_files": ["a"]}, "initial_files")
        _expect_error({"script": "s", "initial_files": {"a.txt": 42}}, "initial_files")

    def test_booleans_validated(self):
        cfg, _, _, _ = parse_exec_request({"command": "true", "commit": True, "allow_network": True})
        self.assertTrue(cfg.commit)
        self.assertTrue(cfg.allow_network)
        _expect_error({"command": "true", "commit": "yes"}, "commit")
        _expect_error({"command": "true", "allow_network": 1}, "allow_network")

    def test_destination_dir_validated(self):
        cfg, _, _, _ = parse_exec_request({"command": "true", "destination_dir": "/tmp/out"})
        self.assertEqual(cfg.destination_dir, "/tmp/out")
        cfg, _, _, _ = parse_exec_request({"command": "true", "destination_dir": None})
        self.assertIsNone(cfg.destination_dir)
        _expect_error({"command": "true", "destination_dir": 42}, "destination_dir")


if __name__ == "__main__":
    unittest.main()
