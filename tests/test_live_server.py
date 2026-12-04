"""Live HTTP integration tests: boot a real CapsuleServer and assert the
audit's security gates hold end-to-end (over a real socket, not mocks).

Covers the network-facing behaviours the audit flagged as "the fails come
from the code around the sandbox": DNS-rebinding Host guard, cross-origin
block, exec-token auth, malformed-body handling, static traversal, and a
genuine sandboxed run returning a real verdict.

100% Python Standard Library — Zero External Dependencies.
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import tempfile
import time
import unittest
from pathlib import Path

from agent_capsule_jail.server import CapsuleServer


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Resp:
    __slots__ = ("status", "headers", "body")

    def __init__(self, status: int, headers: dict, body: bytes):
        self.status = status
        self.headers = headers
        self.body = body

    def json(self) -> dict:
        return json.loads(self.body.decode("utf-8"))


class TestLiveServerSecurity(unittest.TestCase):
    """Boot one real server on a loopback port and exercise it over HTTP."""

    @classmethod
    def setUpClass(cls) -> None:
        # Deterministic exec token + isolated token file, so the server's own
        # token generation never reads the operator's real ~/.config token.
        cls._tmp = tempfile.TemporaryDirectory()
        tokfile = Path(cls._tmp.name) / "token"
        cls.token = "e2e-test-token-0123456789abcdef"
        tokfile.write_text(cls.token + "\n")
        cls._old_env = {
            k: os.environ.pop(k, None)
            for k in ("CAPSULE_TOKEN_FILE", "CAPSULE_TOKEN")
        }
        os.environ["CAPSULE_TOKEN_FILE"] = str(tokfile)
        os.environ["CAPSULE_TOKEN"] = cls.token

        port = _free_port()
        cls.server = CapsuleServer(host="127.0.0.1", port=port)
        cls.server.start(block=False)
        cls.host = f"127.0.0.1:{cls.server.port}"
        # Health wait.
        for _ in range(50):
            try:
                cls._request_raw("GET", "/health")
                break
            except OSError:
                time.sleep(0.05)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        cls._tmp.cleanup()
        for k, v in cls._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    @classmethod
    def _request_raw(cls, method, path, headers=None, body=None) -> _Resp:
        conn = http.client.HTTPConnection("127.0.0.1", cls.server.port, timeout=10)
        h = dict(headers or {})
        h.setdefault("Host", cls.host)
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        payload = resp.read()  # drain before reuse
        out = _Resp(resp.status, dict(resp.getheaders()), payload)
        conn.close()
        return out

    def _request(self, method, path, headers=None, body=None) -> _Resp:
        return self._request_raw(method, path, headers=headers, body=body)

    # ---- DNS-rebinding / Host guard -------------------------------------
    def test_foreign_host_rejected(self) -> None:
        resp = self._request("GET", "/health", headers={"Host": "evil.example:80"})
        self.assertEqual(resp.status, 403)

    def test_wrong_port_host_rejected(self) -> None:
        resp = self._request("GET", "/health",
                             headers={"Host": f"127.0.0.1:{self.server.port + 1}"})
        self.assertEqual(resp.status, 403)

    # ---- cross-origin guard ---------------------------------------------
    def test_cross_origin_rejected(self) -> None:
        resp = self._request("GET", "/health", headers={"Origin": "https://evil.example"})
        self.assertEqual(resp.status, 403)

    def test_suffix_trick_origin_rejected(self) -> None:
        resp = self._request(
            "GET", "/health",
            headers={"Origin": f"http://127.0.0.1:{self.server.port}.evil.example"})
        self.assertEqual(resp.status, 403)

    def test_local_origin_allowed(self) -> None:
        resp = self._request(
            "GET", "/health", headers={"Origin": f"http://127.0.0.1:{self.server.port}"})
        self.assertEqual(resp.status, 200)

    # ---- exec-token auth -------------------------------------------------
    def test_exec_rejects_bad_token(self) -> None:
        resp = self._request(
            "POST", "/api/exec",
            headers={"X-Capsule-Token": "wrong-token", "Content-Type": "application/json"},
            body=json.dumps({"command": ["echo", "x"]}))
        self.assertEqual(resp.status, 401)

    def test_exec_rejects_missing_token(self) -> None:
        resp = self._request(
            "POST", "/api/exec",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"command": ["echo", "x"]}))
        self.assertEqual(resp.status, 401)

    def test_exec_accepts_bearer_token(self) -> None:
        resp = self._request(
            "POST", "/api/exec",
            headers={"Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json"},
            body=json.dumps({"command": ["echo", "hi"]}))
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.json()["status"], "success")

    # ---- malformed / oversized input -------------------------------------
    def test_invalid_json_rejected(self) -> None:
        resp = self._request(
            "POST", "/api/exec",
            headers={"X-Capsule-Token": self.token, "Content-Type": "application/json"},
            body=b"{not json")
        self.assertEqual(resp.status, 400)

    def test_oversized_payload_rejected(self) -> None:
        # Server honors the Content-Length header and returns 413 before
        # reading the body; send the header only so the client never streams
        # the full 6 MB payload into a connection the server will close.
        resp = self._request(
            "POST", "/api/exec",
            headers={"X-Capsule-Token": self.token, "Content-Type": "application/json",
                     "Content-Length": str(6 * 1024 * 1024)})
        self.assertIn(resp.status, (413, 400))

    def test_no_command_rejected(self) -> None:
        resp = self._request(
            "POST", "/api/exec",
            headers={"X-Capsule-Token": self.token, "Content-Type": "application/json"},
            body=b"{}")
        self.assertEqual(resp.status, 400)

    # ---- static traversal -------------------------------------------------
    def test_traversal_404(self) -> None:
        for p in ("/../etc/passwd", "/..%2f..%2fetc/passwd", r"/..\\..\\etc\\passwd"):
            resp = self._request("GET", p)
            self.assertEqual(resp.status, 404, p)

    # ---- genuine sandboxed exec ------------------------------------------
    def test_real_sandboxed_run(self) -> None:
        body = json.dumps({"command": ["python3", "-c", "print('live e2e ok')"]})
        resp = self._request(
            "POST", "/api/exec",
            headers={"X-Capsule-Token": self.token, "Content-Type": "application/json"},
            body=body)
        self.assertEqual(resp.status, 200)
        data = resp.json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["exit_code"], 0)
        self.assertIn("live e2e ok", data.get("stdout", ""))


if __name__ == "__main__":
    unittest.main()
