import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from vr_harness.chat import ChatSession
from vr_harness.config import DEFAULT_CONFIG
from vr_harness.server import HarnessServer
from vr_harness.store import Store
from vr_harness.util import deep_merge

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable_sample"


def clean_env(data_dir: str) -> dict:
    env = dict(os.environ)
    env["VR_HARNESS_DATA_DIR"] = data_dir
    for key in ("OPENCODE_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        env.pop(key, None)
    return env


class SmokeTests(unittest.TestCase):
    def test_cli_run_and_local_chat(self):
        with tempfile.TemporaryDirectory() as td:
            env = clean_env(td)
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "run", str(SAMPLE), "--auto", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            run = json.loads(proc.stdout)
            self.assertEqual(run["status"], "completed")
            self.assertEqual(run["counts"]["pocs"], 2)
            self.assertEqual(run["counts"]["chains"], 1)

            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "clusters", run["id"]],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("[real]", proc.stdout)

            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "chat", "/runs"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn(run["id"], proc.stdout)

            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "chat", "/run examples/vulnerable_sample --auto"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("status: completed", proc.stdout)

    def test_api_sse_and_credentials(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = deep_merge(
                DEFAULT_CONFIG,
                {"data_dir": td, "checkpoints": False, "agent": {"enabled": False}},
            )
            server = HarnessServer(cfg, host="127.0.0.1", port=0, quiet=True)
            server.start_background()
            base = f"http://127.0.0.1:{server.port}"

            def call(method, path, body=None):
                data = json.dumps(body).encode() if body is not None else None
                headers = {"Content-Type": "application/json"} if body is not None else {}
                req = Request(base + path, data=data, headers=headers, method=method)
                try:
                    with urlopen(req, timeout=30) as resp:
                        raw = resp.read().decode()
                        return resp.status, json.loads(raw), raw
                except HTTPError as exc:
                    raw = exc.read().decode()
                    code = exc.code
                    exc.close()
                    return code, json.loads(raw), raw

            try:
                status, creds, raw = call(
                    "POST", "/api/credentials",
                    {"provider": "opencode", "secret": "sk-secret", "plan": "go"},
                )
                self.assertEqual(status, 201)
                self.assertNotIn("sk-secret", raw)

                status, run, _ = call(
                    "POST", "/api/runs",
                    {"target": str(SAMPLE), "auto": True, "agent_enabled": False},
                )
                self.assertEqual(status, 201)
                self.assertEqual(run["status"], "completed")
                run_id = run["id"]

                status, injected_run, _ = call(
                    "POST", "/api/runs",
                    {
                        "target": str(SAMPLE),
                        "from_stage": "chain",
                        "artefacts": [
                            {"kind": "cluster", "id": "c-001", "classification": "real"},
                            {"kind": "cluster", "id": "c-002", "classification": "real"},
                            {"kind": "poc", "cluster_id": "c-001", "status": "confirmed"},
                            {"kind": "poc", "cluster_id": "c-002", "status": "confirmed"},
                        ],
                    },
                )
                self.assertEqual(status, 201)
                self.assertGreaterEqual(injected_run["counts"]["chains"], 1)
                status, injected, _ = call(
                    "POST", f"/api/runs/{run_id}/clusters",
                    {"id": "c-900", "classification": "real", "fields": ["x"]},
                )
                self.assertEqual(status, 201)
                self.assertEqual(injected["cluster"]["id"], "c-900")
                status, fetched, _ = call("GET", f"/api/runs/{run_id}/artefacts/c-900")
                self.assertEqual(status, 200)
                self.assertEqual(fetched["artefact"]["kind"], "cluster")

                status, _, _ = call(
                    "POST", f"/api/runs/{run_id}/gates/control-flow-hijack",
                    {"status": "passed"},
                )
                self.assertEqual(status, 400)
                status, updated, _ = call(
                    "POST", f"/api/runs/{run_id}/gates/control-flow-hijack",
                    {"status": "passed", "evidence": "rip=0x41414141"},
                )
                self.assertEqual(status, 200)

                conn = HTTPConnection("127.0.0.1", server.port, timeout=10)
                conn.request("GET", f"/api/event?run={run_id}&since=0")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                seen = False
                while True:
                    line = resp.fp.readline().decode("utf-8", errors="replace")
                    if not line:
                        break
                    if line.strip() == "event: run.completed":
                        data_line = resp.fp.readline().decode("utf-8", errors="replace")
                        self.assertIn(run_id, data_line)
                        seen = True
                        break
                conn.close()
                self.assertTrue(seen)
            finally:
                server.shutdown()

    def test_chat_streaming_and_tool_call(self):
        requests = []

        class Mock(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n).decode())
                requests.append(body)
                msgs = body.get("messages", [])
                last_user = max(
                    (i for i, m in enumerate(msgs) if m.get("role") == "user"),
                    default=-1,
                )
                has_tool = any(m.get("role") == "tool" for m in msgs[last_user + 1 :])
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()

                def emit(obj):
                    self.wfile.write(("data: " + json.dumps(obj) + "\n\n").encode())
                    self.wfile.flush()

                if not has_tool and "tools" in body:
                    emit({"choices": [{"delta": {"content": "Checking. "}, "finish_reason": None}]})
                    emit({
                        "choices": [{
                            "delta": {
                                "tool_calls": [{
                                    "index": 0, "id": "call_1", "type": "function",
                                    "function": {"name": "list_runs", "arguments": "{}"},
                                }]
                            },
                            "finish_reason": None,
                        }]
                    })
                    emit({"choices": [{"delta": {}, "finish_reason": "tool_calls"}]})
                    self.wfile.write(b"data: [DONE]\n\n")
                    return
                emit({"choices": [{"delta": {"content": "All done."}, "finish_reason": None}]})
                emit({"choices": [{"delta": {}, "finish_reason": "stop"}]})
                self.wfile.write(b"data: [DONE]\n\n")

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Mock)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as td:
                cfg = {
                    "data_dir": td,
                    "provider": "opencode",
                    "model": "mock",
                    "base_url": f"http://127.0.0.1:{port}",
                    "api_key": "sk-mock",
                    "chat_path": "/openai/v1/chat/completions",
                }
                store = Store(td)
                out = io.StringIO()
                session = ChatSession(
                    cfg, store, auto_approve=True, output=out,
                    input_func=lambda: "y",
                )
                final = session.ask("list runs")
                self.assertEqual(final, "All done.")
                text = out.getvalue()
                self.assertIn("Checking.", text)
                self.assertIn("list_runs", text)
                self.assertIn("All done.", text)
                self.assertTrue(requests[0]["stream"])
                self.assertIn("tools", requests[0])
                kinds = [a["kind"] for a in store.list_audits()]
                self.assertIn("chat.tool", kinds)
                self.assertIn("chat.response", kinds)
                store.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
