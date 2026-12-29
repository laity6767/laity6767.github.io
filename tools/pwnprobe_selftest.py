import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pwnprobe  # noqa: E402

SCRIPT = str(HERE / "pwnprobe.py")


class OneShotServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.received = b""
        self.ready = threading.Event()

    def run(self):
        self.ready.set()
        conn, _ = self.sock.accept()
        try:
            conn.sendall(b"Wow!\nDo u know what's is it?\n")
            self.received = conn.recv(4096)
            time.sleep(0.02)
            conn.sendall(b"(null)\n")
            conn.close()
        finally:
            self.sock.close()


class ProbeFrameworkTests(unittest.TestCase):
    def test_classify_allows_multiple_observable_tags(self):
        obs = {
            "sent_len": 1,
            "environment_error": None,
            "eof": False,
            "tt_eof_ms": None,
            "alive_after_ms": {"100": True, "300": True, "600": True},
            "_raw_recv": b"(null)\nWow!\nDo u know what's is it?\n",
        }
        tags = pwnprobe.classify_observation(obs)
        self.assertNotIn("output_plain_null", tags)
        self.assertIn("output_contains_null", tags)
        self.assertIn("output_wow", tags)
        self.assertIn("output_question", tags)
        self.assertIn("alive_at_600ms", tags)
        self.assertNotIn("eof", tags)

    def test_classify_marker_and_unknown_cluster(self):
        obs = {
            "sent_len": 1,
            "environment_error": None,
            "eof": True,
            "tt_eof_ms": 55.0,
            "alive_after_ms": {"100": False, "300": False, "600": False},
            "_raw_recv": b"MARKER\nunexpected-tail",
        }
        tags = pwnprobe.classify_observation(obs, marker=b"MARKER\n")
        self.assertTrue(any(t.startswith("marker_seen:") for t in tags))
        self.assertTrue(any(t.startswith("unknown_cluster:") for t in tags))
        self.assertIn("eof_fast", tags)

    def test_doctor_and_probe_jsonl_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            env = os.environ.copy()
            env["PWNPROBE_LOG_DIR"] = td
            d = subprocess.run(
                [sys.executable, "-I", SCRIPT, "doctor"],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            doctor = json.loads(d.stdout)
            self.assertEqual(doctor["framework_version"], pwnprobe.FRAMEWORK_VERSION)
            self.assertEqual(doctor["code_sha256"], pwnprobe.code_sha256())

            server = OneShotServer()
            server.start()
            server.ready.wait(2)
            p = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    SCRIPT,
                    "probe",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(server.port),
                    "--no-tls",
                    "--payload-hex",
                    "41",
                    "--run-id",
                    "testrun",
                    "--hypothesis-id",
                    "H-test",
                    "--variant",
                    "control",
                    "--max-wait-ms",
                    "700",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            obs = json.loads(p.stdout)
            self.assertEqual(obs["framework_version"], pwnprobe.FRAMEWORK_VERSION)
            self.assertEqual(obs["code_sha256"], doctor["code_sha256"])
            self.assertEqual(obs["probe_id"], 1)
            self.assertEqual(obs["sent_len"], 1)
            self.assertEqual(obs["recv_hex"], b"(null)\n".hex())
            self.assertIsNone(obs["environment_error"])
            self.assertIn("output_plain_null", obs["observed_tags"])
            self.assertIn("eof", obs["observed_tags"])
            for art in obs["artifacts"].values():
                self.assertTrue(Path(art["path"]).exists())
                self.assertEqual(
                    hashlib.sha256(Path(art["path"]).read_bytes()).hexdigest(),
                    art["sha256"],
                )

            logs = Path(td)
            startup = [json.loads(x) for x in (logs / "startup.jsonl").read_text().splitlines()]
            self.assertTrue(any(r.get("run_id") == "testrun" and r["command"] == "probe" for r in startup))
            rows = [json.loads(x) for x in (logs / "observations.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["recv_hex"], obs["recv_hex"])

            # Resume same run_id: probe_id must advance.
            server2 = OneShotServer()
            server2.start()
            server2.ready.wait(2)
            p2 = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    SCRIPT,
                    "probe",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(server2.port),
                    "--no-tls",
                    "--payload-hex",
                    "42",
                    "--run-id",
                    "testrun",
                    "--hypothesis-id",
                    "H-test",
                    "--variant",
                    "control-2",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            obs2 = json.loads(p2.stdout)
            self.assertEqual(obs2["probe_id"], 2)

            h = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    SCRIPT,
                    "hypothesis",
                    "add",
                    "--id",
                    "H-test",
                    "--claim",
                    "local mock returns plain null output",
                    "--status",
                    "active",
                    "--evidence-strength",
                    "inferred",
                    "--budget-type",
                    "finite_candidates",
                    "--budget-remaining",
                    "10",
                    "--derived-from",
                    "1,2",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            hyp = json.loads(h.stdout)
            self.assertEqual(hyp["derived_from"], [1, 2])
            self.assertEqual(hyp["evidence_strength"], "inferred")
            latest = json.loads(
                subprocess.run(
                    [sys.executable, "-I", SCRIPT, "hypothesis", "list"],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=True,
                ).stdout
            )
            self.assertEqual(latest[0]["hypothesis_id"], "H-test")

            dec = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    SCRIPT,
                    "decision",
                    "--hypothesis-id",
                    "H-test",
                    "--action",
                    "continue",
                    "--reason",
                    "smoke test",
                    "--derived-from",
                    "1,2",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            self.assertEqual(json.loads(dec.stdout)["derived_from"], [1, 2])


if __name__ == "__main__":
    unittest.main(verbosity=2)
