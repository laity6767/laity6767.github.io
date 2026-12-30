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
MCP_SERVER = str(HERE / "pwnprobe_mcp.py")


class MCPProcess:
    def __init__(self, env):
        self.proc = subprocess.Popen(
            [sys.executable, "-I", "-X", "utf8", MCP_SERVER],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
        )
        self.next_id = 1
        self.initialize()

    def request(self, method, params=None):
        rid = self.next_id
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise AssertionError(f"MCP server exited; stderr={err}")
        return json.loads(line)

    def initialize(self):
        res = self.request("initialize", {"protocolVersion": "2024-11-05"})
        return res["result"]

    def call(self, name, arguments):
        res = self.request("tools/call", {"name": name, "arguments": arguments})
        result = res["result"]
        text = result["content"][0]["text"]
        return result.get("isError"), text

    def close(self):
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=5)
        stderr = self.proc.stderr.read() if self.proc.stderr else ""
        if self.proc.stdout:
            self.proc.stdout.close()
        if self.proc.stderr:
            self.proc.stderr.close()
        return self.proc.returncode, stderr


class MultiTurnServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(2)
        self.port = self.sock.getsockname()[1]
        self.ready = threading.Event()
        self.received = []

    def run(self):
        self.ready.set()
        conn, _ = self.sock.accept()
        try:
            conn.settimeout(3.0)
            conn.sendall(b"Wow!\nDo u know what's is it?\n")
            first = conn.recv(4096)
            self.received.append(first)
            conn.sendall(b"stage1\n")
            second = conn.recv(4096)
            self.received.append(second)
            conn.sendall(b"stage2\n")
            conn.close()
        except OSError:
            try:
                conn.close()
            except OSError:
                pass
        finally:
            self.sock.close()


class MCPBridgeTests(unittest.TestCase):
    def test_stateful_session_task_and_critic(self):
        with tempfile.TemporaryDirectory() as td:
            logs = Path(td) / "logs"
            env = os.environ.copy()
            env["PWNPROBE_LOG_DIR"] = str(logs)
            server = MultiTurnServer()
            server.start()
            server.ready.wait(2)
            mcp = MCPProcess(env)
            try:
                listed = mcp.request("tools/list")["result"]["tools"]
                self.assertEqual(
                    {t["name"] for t in listed},
                    {"pwnprobe", "pwn_session", "pwn_task", "pwn_critic"},
                )
                err, txt = mcp.call("pwnprobe", {"action": "doctor"})
                self.assertFalse(err)
                self.assertEqual(json.loads(txt)["framework_version"], "0.2.0")

                err, txt = mcp.call(
                    "pwn_session",
                    {
                        "action": "connect",
                        "host": "127.0.0.1",
                        "port": server.port,
                        "no_tls": True,
                        "run_id": "sess-run",
                        "initial_wait_ms": 400,
                        "initial_idle_ms": 50,
                    },
                )
                self.assertFalse(err, txt)
                conn = json.loads(txt)
                self.assertTrue(conn["ok"])
                self.assertIn("Wow!", bytes.fromhex(conn["initial_banner_hex"]).decode())
                sid = conn["session_id"]

                err, txt = mcp.call(
                    "pwn_session",
                    {
                        "action": "send",
                        "session_id": sid,
                        "payload_hex": "4141",
                        "wait_ms": 500,
                        "idle_ms": 40,
                    },
                )
                self.assertFalse(err, txt)
                first = json.loads(txt)
                self.assertEqual(bytes.fromhex(first["recv_hex"]), b"stage1\n")
                self.assertFalse(first["eof"])

                err, txt = mcp.call(
                    "pwn_session",
                    {
                        "action": "send",
                        "session_id": sid,
                        "payload_hex": "4242",
                        "wait_ms": 500,
                        "idle_ms": 40,
                    },
                )
                self.assertFalse(err, txt)
                second = json.loads(txt)
                self.assertEqual(bytes.fromhex(second["recv_hex"]), b"stage2\n")
                self.assertTrue(second["eof"])
                self.assertTrue(second.get("session_closed"))
                self.assertEqual(server.received[:2], [b"AA", b"BB"])

                err, txt = mcp.call("pwn_session", {"action": "list"})
                self.assertFalse(err)
                self.assertEqual(json.loads(txt)["sessions"], [])

                events = [
                    json.loads(line)
                    for line in (logs / "session_events.jsonl").read_text(encoding="utf-8").splitlines()
                ]
                self.assertEqual(events[0]["action"], "connect")
                self.assertEqual([e["action"] for e in events[1:3]], ["send", "send"])
                self.assertTrue(all(e.get("framework_version") == "0.2.0" for e in events))
                for event in events:
                    for artifact in (event.get("artifacts") or {}).values():
                        self.assertTrue(Path(artifact["path"]).exists())
                        self.assertEqual(
                            hashlib.sha256(Path(artifact["path"]).read_bytes()).hexdigest(),
                            artifact["sha256"],
                        )

                err, txt = mcp.call(
                    "pwn_task",
                    {
                        "action": "begin",
                        "goal": "local stateful session validation",
                        "run_id": "sess-run",
                        "budget_s": 60,
                        "max_probes": 10,
                    },
                )
                self.assertFalse(err, txt)
                task = json.loads(txt)["task"]
                task_id = task["task_id"]
                err, txt = mcp.call("pwn_task", {"action": "status", "task_id": task_id})
                self.assertFalse(err, txt)
                status = json.loads(txt)
                self.assertEqual(status["task"]["status"], "active")
                self.assertGreaterEqual(status["metrics"]["session_event_count"], 3)
                err, txt = mcp.call(
                    "pwn_task",
                    {
                        "action": "update",
                        "task_id": task_id,
                        "phase": "verification",
                        "add_note": "two sends on the same connection succeeded",
                        "add_blocker": "none",
                    },
                )
                self.assertFalse(err, txt)
                self.assertEqual(json.loads(txt)["task"]["phase"], "verification")
                err, txt = mcp.call(
                    "pwn_task",
                    {"action": "finish", "task_id": task_id, "status": "completed", "outcome": "validated"},
                )
                self.assertFalse(err, txt)
                self.assertEqual(json.loads(txt)["task"]["status"], "completed")

                # Synthetic observations for the deterministic critic.
                run_id = "critic-run"
                obs_path = logs / "observations.jsonl"
                payload_dir = logs / "artifacts" / run_id
                payload_dir.mkdir(parents=True, exist_ok=True)
                rows = []
                for i in range(20):
                    payload = b"A" * 16 + bytes([i])
                    payload_file = payload_dir / f"payload_{i:02d}.bin"
                    payload_file.write_bytes(payload)
                    rows.append(
                        {
                            "record_type": "observation",
                            "run_id": run_id,
                            "probe_id": i + 1,
                            "observed_tags": ["no_post_send_output", "eof", "eof_fast"],
                            "environment_error": None,
                            "artifacts": {
                                "payload": {
                                    "path": str(payload_file),
                                    "len": len(payload),
                                    "sha256": hashlib.sha256(payload).hexdigest(),
                                }
                            },
                        }
                    )
                with obs_path.open("a", encoding="utf-8") as f:
                    for row in rows:
                        f.write(json.dumps(row) + "\n")
                err, txt = mcp.call("pwn_critic", {"action": "audit", "run_id": run_id})
                self.assertFalse(err, txt)
                report = json.loads(txt)
                codes = {x["code"] for x in report["findings"]}
                self.assertIn("uniform_filler_enumeration", codes)

                plan = Path(td) / "uniform-plan.json"
                plan.write_text(
                    json.dumps(
                        {
                            "items": [
                                {"payload_hex": ("41" * 16) + f"{i:02x}"}
                                for i in range(20)
                            ]
                        }
                    ),
                    encoding="utf-8",
                )
                err, txt = mcp.call("pwn_critic", {"action": "audit", "plan": str(plan)})
                self.assertFalse(err, txt)
                plan_report = json.loads(txt)
                self.assertIn(
                    "uniform_filler_enumeration",
                    {x["code"] for x in plan_report["findings"]},
                )
            finally:
                rc, stderr = mcp.close()
                self.assertEqual(rc, 0, stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
