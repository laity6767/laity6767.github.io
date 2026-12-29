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


class BatchServer(threading.Thread):
    def __init__(self, mode="null", reply_delay=0.0):
        super().__init__(daemon=True)
        self.mode = mode
        self.reply_delay = reply_delay
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.accept_count = 0
        self.active = 0
        self.peak_active = 0
        self.payloads = []

    def run(self):
        self.ready.set()
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.accept_count += 1
                self.active += 1
                self.peak_active = max(self.peak_active, self.active)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()
        try:
            self.sock.close()
        except OSError:
            pass

    def _handle(self, conn):
        try:
            conn.settimeout(3.0)
            if self.mode == "env_error":
                conn.sendall(b"RANGE KEEPER [ TARGET UNAVAILABLE ]\n")
                return
            conn.sendall(b"Wow!\nDo u know what's is it?\n")
            data = conn.recv(4096)
            with self.lock:
                self.payloads.append(data)
            if self.reply_delay:
                time.sleep(self.reply_delay)
            if self.mode == "marker":
                conn.sendall(b"MARKER\n")
            else:
                conn.sendall(b"(null)\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            with self.lock:
                self.active -= 1

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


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

    def test_batch_resume_limit_summary_and_baseline(self):
        with tempfile.TemporaryDirectory() as td:
            logs = Path(td) / "logs"
            env = os.environ.copy()
            env["PWNPROBE_LOG_DIR"] = str(logs)
            plan_path = Path(td) / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "defaults": {"hypothesis_id": "H-batch", "variant": "control", "repeats": 2},
                        "items": [
                            {"payload_hex": "41"},
                            {"payload_hex": "42", "variant": "alt", "repeats": 1},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            server = BatchServer()
            server.start()
            server.ready.wait(2)
            try:
                def run_batch(run_id, *extra):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            SCRIPT,
                            "batch",
                            "--host",
                            "127.0.0.1",
                            "--port",
                            str(server.port),
                            "--no-tls",
                            "--plan",
                            str(plan_path),
                            "--run-id",
                            run_id,
                            "--max-wait-ms",
                            "400",
                            "--timeout",
                            "2",
                            *extra,
                        ],
                        capture_output=True,
                        text=True,
                        env=env,
                        check=True,
                    )
                    return json.loads(proc.stdout)

                first = run_batch("batch-one")
                self.assertEqual(first["batch"]["planned_tasks"], 3)
                self.assertEqual(first["batch"]["executed"], 3)
                self.assertEqual(first["batch"]["unstarted"], 0)
                self.assertFalse(first["batch"]["aborted"])
                self.assertEqual(first["summary"]["observation_count"], 3)
                self.assertEqual(first["summary"]["variant_counts"], {"alt": 1, "control": 2})
                self.assertEqual(first["summary"]["observed_tag_counts"]["output_plain_null"], 3)
                self.assertEqual(server.accept_count, 3)
                shown = json.loads(
                    subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            SCRIPT,
                            "show",
                            "--run-id",
                            "batch-one",
                            "--tag",
                            "output_plain_null",
                            "--limit",
                            "2",
                        ],
                        capture_output=True,
                        text=True,
                        env=env,
                        check=True,
                    ).stdout
                )
                self.assertEqual(len(shown), 2)
                self.assertEqual([r["probe_id"] for r in shown], [1, 2])

                resumed = run_batch("batch-one", "--resume")
                self.assertEqual(resumed["batch"]["skipped_existing"], 3)
                self.assertEqual(resumed["batch"]["executed"], 0)
                self.assertEqual(resumed["batch"]["unstarted"], 0)
                self.assertEqual(server.accept_count, 3)

                second = run_batch("batch-two")
                self.assertEqual(second["batch"]["executed"], 3)
                rows = [
                    json.loads(line)
                    for line in (logs / "observations.jsonl").read_text(encoding="utf-8").splitlines()
                ]
                self.assertEqual(len(rows), 6)
                self.assertTrue(all(r.get("item_key") for r in rows))
                self.assertEqual([r["probe_id"] for r in rows], [1, 2, 3, 1, 2, 3])

                summary_path = Path(td) / "summary.json"
                summary_proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        SCRIPT,
                        "summary",
                        "--run-id",
                        "batch-two",
                        "--baseline-run-id",
                        "batch-one",
                        "--out",
                        str(summary_path),
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=True,
                )
                summary = json.loads(summary_proc.stdout)
                self.assertEqual(summary["observation_count"], 3)
                self.assertEqual(summary["tags_added_vs_baseline"], [])
                self.assertTrue(summary_path.exists())
                self.assertEqual(json.loads(summary_path.read_text(encoding="utf-8")), summary)

                batch_log = [
                    json.loads(line)
                    for line in (logs / "batch_runs.jsonl").read_text(encoding="utf-8").splitlines()
                ]
                self.assertEqual(len(batch_log), 3)
                self.assertTrue(all(r["framework_version"] == pwnprobe.FRAMEWORK_VERSION for r in batch_log))
            finally:
                server.close()

    def test_batch_concurrency_cap_and_environment_abort(self):
        with tempfile.TemporaryDirectory() as td:
            logs = Path(td) / "logs"
            env = os.environ.copy()
            env["PWNPROBE_LOG_DIR"] = str(logs)
            plan_path = Path(td) / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "defaults": {"hypothesis_id": "H-many", "variant": "v"},
                        "items": [{"payload_hex": f"{i:02x}"} for i in range(1, 7)],
                    }
                ),
                encoding="utf-8",
            )
            server = BatchServer(reply_delay=0.08)
            server.start()
            server.ready.wait(2)
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        SCRIPT,
                        "batch",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(server.port),
                        "--no-tls",
                        "--plan",
                        str(plan_path),
                        "--run-id",
                        "conc",
                        "--concurrency",
                        "2",
                        "--max-wait-ms",
                        "500",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=True,
                )
                out = json.loads(proc.stdout)
                self.assertEqual(out["batch"]["executed"], 6)
                self.assertEqual(server.accept_count, 6)
                self.assertEqual(server.peak_active, 2)
                resumed = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        SCRIPT,
                        "batch",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(server.port),
                        "--no-tls",
                        "--plan",
                        str(plan_path),
                        "--run-id",
                        "conc",
                        "--concurrency",
                        "2",
                        "--resume",
                        "--max-wait-ms",
                        "500",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=True,
                )
                self.assertEqual(json.loads(resumed.stdout)["batch"]["executed"], 0)
                self.assertEqual(server.accept_count, 6)
            finally:
                server.close()

            err_server = BatchServer(mode="env_error")
            err_server.start()
            err_server.ready.wait(2)
            try:
                err_proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        SCRIPT,
                        "batch",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(err_server.port),
                        "--no-tls",
                        "--plan",
                        str(plan_path),
                        "--run-id",
                        "breaker",
                        "--concurrency",
                        "1",
                        "--max-wait-ms",
                        "300",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=True,
                )
                out = json.loads(err_proc.stdout)
                self.assertEqual(out["batch"]["executed"], 1)
                self.assertEqual(out["batch"]["unstarted"], 5)
                self.assertTrue(out["batch"]["aborted"])
                self.assertIn("range_keeper", out["batch"]["abort_reason"])
                self.assertEqual(out["summary"]["environment_error_count"], 1)
                self.assertEqual(err_server.accept_count, 1)
                env_events = [
                    json.loads(line)
                    for line in (logs / "environment_events.jsonl").read_text(encoding="utf-8").splitlines()
                ]
                self.assertEqual(len(env_events), 1)
                self.assertEqual(env_events[0]["run_id"], "breaker")
            finally:
                err_server.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
