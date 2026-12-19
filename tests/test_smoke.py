import io
import json
import os
import shutil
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
import vr_harness.chat as chat_mod
from vr_harness.credentials import CredentialStore
from vr_harness.graph import GraphDB
from vr_harness.harness import build_shim, ensure_stub_headers, run_build_integration
from vr_harness.lab import LabAdapter, scaffold_peer_harness
from vr_harness.pipeline import Pipeline
from vr_harness.server import HarnessServer
from vr_harness.store import Store
from vr_harness.trace import analyze_trace, probe_aslr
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

            # Chain verification, exploit state machine, payload configs, seeds.
            chk = Store(td)
            chains = [a["data"] for a in chk.list_artefacts(run["id"], kind="chain")]
            self.assertTrue(chains)
            self.assertTrue(chains[0].get("phase_verification"))
            self.assertEqual(chains[0].get("verification_status"), "verified")
            self.assertTrue(any(
                c.get("matched") for c in chains[0].get("effect_comparison") or []
            ))
            exploit_data = chk.get_artefact(run["id"], "exploit")["data"]
            self.assertIn("state_machine", exploit_data)
            self.assertTrue(exploit_data["state_machine"]["transitions"])
            self.assertTrue(exploit_data.get("payload_phase_configs"))
            self.assertTrue((chk.run_dir(run["id"]) / "exploit" / "exploit_state.json").is_file())
            pocs_early = [a["data"] for a in chk.list_artefacts(run["id"], kind="poc")]
            self.assertTrue(all(p.get("seed", {}).get("seed_path") for p in pocs_early))
            # PoC lifecycle CLI: seed, deterministic rerun/compare, matrix, minimize.
            for sub_args in (
                ["poc", "seed", run["id"], "--poc", "poc-c-001", "--json"],
                ["poc", "rerun", run["id"], "--poc", "poc-c-001", "--repeat", "2", "--json"],
                ["poc", "matrix", run["id"], "--poc", "poc-c-001", "--timeout", "60", "--json"],
                ["poc", "minimize", run["id"], "--poc", "poc-c-001", "--json"],
                ["poc", "compare", run["id"], "--poc", "poc-c-001", "--json"],
            ):
                proc = subprocess.run(
                    [sys.executable, "-m", "vr_harness", *sub_args],
                    cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            rerun_data = json.loads(subprocess.run(
                [sys.executable, "-m", "vr_harness", "poc", "rerun", run["id"],
                 "--poc", "poc-c-001", "--repeat", "2", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
            ).stdout)
            self.assertTrue(rerun_data["compare"]["deterministic"])
            matrix_data = json.loads(subprocess.run(
                [sys.executable, "-m", "vr_harness", "poc", "matrix", run["id"],
                 "--poc", "poc-c-001", "--timeout", "60", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
            ).stdout)
            self.assertEqual(matrix_data["lifecycle"]["timeout_matrix"], [60.0])
            minimized = chk.get_artefact(run["id"], "poc-c-001")["data"]
            self.assertTrue((minimized.get("lifecycle") or {}).get("minimization"))
            chk.close()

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

            # trace parsing + session list/export + cleanup + lab scaffold/status
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "trace", "--text",
                 "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
                 "WRITE of size 4 at 0x602000000010 thread T0", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["asan"]["kind"], "heap-buffer-overflow")

            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "session", "list", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertGreaterEqual(len(json.loads(proc.stdout)["sessions"]), 1)

            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "cleanup", "--binaries-only", "--dry-run", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["dry_run"])

            peer_dir = Path(td) / "peer"
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "lab", "scaffold", "-o", str(peer_dir),
                 "--kind", "rdp-client", "--port", "3389", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(len(json.loads(proc.stdout)["files"]), 6)
            self.assertTrue((peer_dir / "server.py").is_file())

            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "lab", "status", "--target", str(SAMPLE), "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["available"])

            # Harness build integration, stubs, preload shim, fuzz campaign CLI.
            cmake_proj = Path(td) / "cmake_proj"
            cmake_proj.mkdir()
            (cmake_proj / "CMakeLists.txt").write_text(
                "cmake_minimum_required(VERSION 3.10)\nproject(x C)\nadd_executable(x main.c)\n"
            )
            (cmake_proj / "main.c").write_text("int main(void){return 0;}\n")
            if shutil.which("cmake"):
                build_res = run_build_integration(cmake_proj, DEFAULT_CONFIG, timeout=60)
                self.assertTrue(build_res["all_succeeded"], build_res)
                self.assertTrue(build_res["compile_commands"])
            stub_dir = Path(td) / "stubs"
            stub_info = ensure_stub_headers(
                SAMPLE, stub_dir,
                {"poc": {"stub_headers": {"mock_dep.h": {"declarations": ["#define MOCK_DEP 1"]}},
                          "mock_includes": ["auto_dep.h"]}},
            )
            self.assertTrue((stub_dir / "mock_dep.h").is_file())
            self.assertTrue((stub_dir / "auto_dep.h").is_file())
            self.assertEqual(stub_info["generated"], 2)
            shim_info = build_shim(
                SAMPLE, Path(td) / "shims",
                {"poc": {"shims": [{"function": "read", "mode": "deny"}]}},
            )
            self.assertTrue(shim_info["built"], shim_info)
            self.assertTrue(Path(shim_info["so_path"]).is_file())
            fz_dir = Path(td) / "fuzz_target"
            fz_dir.mkdir()
            (fz_dir / "fz.c").write_text(
                "#include <string.h>\n"
                "void handle_input(const char *in, unsigned int len) {\n"
                "    char buf[8]; memcpy(buf, in, len);\n"
                "}\n"
                "int main(void){return 0;}\n"
            )
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "fuzz", str(fz_dir),
                 "--entry", "handle_input", "--max-seconds", "2", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=90,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            campaign = json.loads(proc.stdout)["campaign"]
            self.assertGreaterEqual(campaign["unique_crashes"], 1)
            crash = campaign["crashes"][0]
            self.assertTrue(Path(crash["minimized_path"]).is_file())
            self.assertLessEqual(crash["minimized_size"], crash["size"])

            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "report", run["id"], "--format", "sarif"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["version"], "2.1.0")

            adapter = LabAdapter(
                {"lab": {"backend": "local", "workdir": ".", "setup_command": "echo local-lab-ok"}},
                target=SAMPLE,
            )
            setup = adapter.setup()
            self.assertTrue(setup["success"])
            probe = probe_aslr("echo 0x11111111", samples=2)
            self.assertEqual(probe["samples"], 2)
            self.assertIn("0x11111111", probe["addresses_common"])
            parsed = analyze_trace(
                "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
                "WRITE of size 8 at 0x602000000010 thread T0\n"
                "    #0 0x401234 in handle_packet /x/vuln.c:34"
            )
            self.assertEqual(parsed["asan"]["kind"], "heap-buffer-overflow")
            self.assertEqual(parsed["asan"]["frames"][0]["function"], "handle_packet")
            self.assertEqual(parsed["heap_layout"]["summary"]["events"] > 0, True)
            sym_file = Path(td) / "symbols.txt"
            sym_file.write_text("00401136 T handle_packet\n")
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "trace", "--text", "leak 0x401150",
                 "--symbol-file", str(sym_file), "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                json.loads(proc.stdout)["symbolized"][0]["symbol"], "handle_packet"
            )

            # Additional analysis/target coverage regression checks.
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "rules", "packs", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            packs = json.loads(proc.stdout)["packs"]
            self.assertIn("memory-safety", packs)
            self.assertIn("cpp", packs)

            # C++ indexing + parsed-file cache reuse.
            cpp_dir = Path(td) / "cpp_target"
            cpp_dir.mkdir()
            (cpp_dir / "vuln.cpp").write_text(
                "#include <cstring>\n"
                "namespace app { void handle(const char *in, unsigned long n); }\n"
                "void app::handle(const char *in, unsigned long n) {\n"
                "    char *buf = (char *)malloc(8);\n"
                "    memcpy(buf, in, n);\n"
                "    free(buf);\n"
                "}\n"
            )
            cpp_cfg = deep_merge(
                DEFAULT_CONFIG,
                {"data_dir": str(Path(td) / "cpp_data"), "agent": {"enabled": False}},
            )
            gdb = GraphDB.build(cpp_dir, Path(td) / "cpp1.db", config=cpp_cfg)
            cpp_stats = gdb.stats()
            self.assertEqual(cpp_stats.get("languages", {}).get("cpp"), 1)
            self.assertTrue(any(f.get("qualname") == "app::handle" for f in gdb.functions()))
            gdb.close()
            gdb2 = GraphDB.build(cpp_dir, Path(td) / "cpp2.db", config=cpp_cfg)
            self.assertGreaterEqual(gdb2.stats().get("cache_hits", 0), 1)
            gdb2.close()

            # Offline JSON knowledge-pack + saved per-target vocab CLI.
            pack_file = Path(td) / "knowledge.json"
            pack_file.write_text(json.dumps({
                "id": "smoke-pack",
                "sources": ["custom_input"],
                "rules": [{
                    "id": "smoke-rule", "title": "smoke pattern",
                    "cwe": "CWE-999", "patterns": ["bad_call\\s*\\("],
                }],
            }))
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "rules", "import", str(pack_file), "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(len(json.loads(proc.stdout)["rules"]), 1)
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "vocab", "add-rule",
                 "--target", str(cpp_dir), "--id", "saved-rule",
                 "--title", "saved pattern", "--cwe", "CWE-1",
                 "--pattern", "danger\\s*\\(", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(Path(json.loads(proc.stdout)["path"]).is_file())

            # Optional binary target mode on a small compiled ELF.
            bin_src = Path(td) / "tiny.c"
            bin_out = Path(td) / "tiny"
            bin_src.write_text('#include <string.h>\nint helper(char *a, char *b){strcpy(a,b);return 0;}\nint main(){return 0;}\n')
            cc = subprocess.run(["gcc", "-g", "-O0", str(bin_src), "-o", str(bin_out)],
                                capture_output=True, text=True, timeout=30)
            if cc.returncode == 0:
                proc = subprocess.run(
                    [sys.executable, "-m", "vr_harness", "binary", "analyze", str(bin_out),
                     "--disasm", "--cfg", "--json"],
                    cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                bin_analysis = json.loads(proc.stdout)
                self.assertEqual(bin_analysis["summary"]["format"], "ELF")
                self.assertGreater(bin_analysis["summary"]["symbols"], 0)
                self.assertGreater(
                    len(bin_analysis["disassembly"]["cfg"]["blocks"]), 0
                )

            # Sanitizer matrix + UBSan structured trace/finding.
            ub_dir = Path(td) / "ub_target"
            ub_dir.mkdir()
            (ub_dir / "ub.c").write_text(
                "#include <string.h>\n"
                "int main(int argc, char **argv) {\n"
                "    char buf[8];\n"
                "    strcpy(buf, argv[0]);\n"
                "    int x = 2147483000 + argc * 1000;\n"
                "    return x;\n"
                "}\n"
            )
            ub_cfg = deep_merge(
                DEFAULT_CONFIG,
                {
                    "data_dir": str(Path(td) / "ub_data"),
                    "checkpoints": False,
                    "agent": {"enabled": False},
                    "analysis": {"max_slices": 2},
                    "poc": {"commands": {}, "sanitizer": "undefined"},
                },
            )
            ub_store = Store(str(Path(td) / "ub_data"))
            ub_run = Pipeline(ub_store, ub_cfg).start_run(ub_dir, auto=True)
            self.assertEqual(ub_run["status"], "completed")
            ub_pocs = [a["data"] for a in ub_store.list_artefacts(ub_run["id"], kind="poc")]
            ub_traces = [p for p in ub_pocs if p.get("sanitizer_trace")]
            self.assertTrue(ub_traces)
            self.assertIn("UBSan", ub_traces[0]["sanitizer_trace"].get("summary", ""))
            self.assertTrue(ub_traces[0].get("sanitizer_findings"))
            ub_store.close()

            # Platform observability/backup/sandbox/credentials/MCP/web checks.
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "metrics", "--format", "prometheus"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("vr_harness_runs_total", proc.stdout)
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "audit", "--verify", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["valid"])
            backup_path = Path(td) / "backup.db"
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "db", "backup", "-o", str(backup_path), "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(backup_path.is_file())
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "db", "check", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["integrity"]["ok"])
            proc = subprocess.run(
                [sys.executable, "-m", "vr_harness", "logs", "--limit", "5", "--json"],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("logs", json.loads(proc.stdout))

            from vr_harness.credentials import CredentialStore
            from vr_harness.mcp import collect_external_tools, execute_external_tool
            from vr_harness.sandbox import build_profile, run_sandboxed, verify_profile
            from vr_harness.store import Store as _Store

            enc_dir = Path(td) / "enc_creds"
            enc_store = CredentialStore(enc_dir, backend="encrypted", passphrase="pw")
            cred_view = enc_store.add("opencode", "sk-encrypted-secret123", model="m")
            raw_creds = (enc_dir / "credentials.json").read_text()
            self.assertNotIn("sk-encrypted-secret123", raw_creds)
            self.assertIn("enc:v1:", raw_creds)
            reloaded = CredentialStore(enc_dir, backend="encrypted", passphrase="pw")
            self.assertEqual(reloaded.get(cred_view["id"])["secret"], "sk-encrypted-secret123")
            key = "sandbox-key"
            prof = build_profile("echo", "echo .*", key=key)
            self.assertTrue(verify_profile(prof, key))
            self.assertFalse(verify_profile(prof, "wrong"))
            if shutil.which("bwrap"):
                sb = run_sandboxed(
                    "echo sandbox-ok",
                    {"sandbox": {"enabled": True, "backend": "bwrap", "timeout": 5,
                                 "write_paths": [str(Path(td))]}},
                    cwd=td,
                )
                self.assertTrue(sb.get("sandboxed"))
                self.assertTrue(sb.get("success"), sb)
                self.assertIn("sandbox-ok", sb.get("output_excerpt") or "")
            # Plugin + MCP stdio bridge.
            plug = Path(td) / "plug.py"
            plug.write_text("import sys,json; a=json.load(sys.stdin); print(json.dumps({'got': a.get('x')}))")
            mcp_srv = Path(td) / "mcp_srv.py"
            mcp_srv.write_text(
                "import sys,json\n"
                "for line in sys.stdin:\n"
                "    msg=json.loads(line); mid=msg.get('id'); m=msg.get('method')\n"
                "    if m=='initialize': print(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'capabilities':{}}}), flush=True)\n"
                "    elif m=='tools/list': print(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'tools':[{'name':'echo','description':'e','inputSchema':{'type':'object'}}]}}), flush=True)\n"
                "    elif m=='tools/call': print(json.dumps({'jsonrpc':'2.0','id':mid,'result':{'content':[{'type':'text','text':'mcp-ok'}]}}), flush=True)\n"
            )
            ext_cfg = {"plugins": [{"name": "echo", "command": sys.executable, "args": [str(plug)],
                                    "description": "p", "mutating": False,
                                    "schema": {"type": "object", "properties": {"x": {"type": "string"}}}}],
                       "mcp": {"enabled": True, "servers": {"srv": {"command": sys.executable, "args": [str(mcp_srv)]}}}}
            ext_tools = collect_external_tools(ext_cfg)
            self.assertIn("plugin_echo", ext_tools)
            self.assertIn("mcp_srv_echo", ext_tools)
            self.assertEqual(execute_external_tool(ext_tools["plugin_echo"], {"x": "y"})["result"]["got"], "y")
            self.assertIn("mcp-ok", json.dumps(execute_external_tool(ext_tools["mcp_srv_echo"], {})))
            # Web fetch/search tools (local private server explicitly allowed).
            from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
            class TinyWeb(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.0"
                def log_message(self, *a):
                    pass
                def do_GET(self):
                    html = (
                        '<a class="result__a" href="https://example.com/a">A</a>'
                        if self.path.startswith("/search")
                        else "<html><body><h1>Hello</h1><script>x()</script><p>World</p></body></html>"
                    )
                    b = html.encode()
                    self.send_response(200); self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            web_srv = ThreadingHTTPServer(("127.0.0.1", 0), TinyWeb)
            wport = web_srv.server_address[1]
            threading.Thread(target=web_srv.serve_forever, daemon=True).start()
            try:
                wcfg = deep_merge(DEFAULT_CONFIG, {
                    "data_dir": td, "provider": "opencode", "api_key": "sk-test",
                    "model": "mock",
                    "chat": {"web": {"enabled": True, "allow_private": True,
                                     "search_url": f"http://127.0.0.1:{wport}/search?q={{query}}"}},
                })
                wstore = _Store(td)
                wchat = ChatSession(wcfg, wstore, cwd=Path(td), auto_approve=True, output=io.StringIO())
                fetched = wchat._execute_tool("web_fetch", {"url": f"http://127.0.0.1:{wport}/page"})
                self.assertIn("Hello World", fetched.get("text", ""))
                found = wchat._execute_tool("web_search", {"query": "x"})
                self.assertEqual(found["results"][0]["url"], "https://example.com/a")
                wstore.close()
            finally:
                web_srv.shutdown(); web_srv.server_close()

    def test_api_sse_and_credentials(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = deep_merge(
                DEFAULT_CONFIG,
                {
                    "data_dir": td,
                    "checkpoints": True,
                    "agent": {"enabled": False},
                    "server": {"auth_token": "smoke-token"},
                },
            )
            server = HarnessServer(cfg, host="127.0.0.1", port=0, quiet=True)
            server.start_background()
            base = f"http://127.0.0.1:{server.port}"
            token = "smoke-token"

            def call(method, path, body=None, *, auth=True, headers=None):
                data = json.dumps(body).encode() if body is not None else None
                hdrs = {"Content-Type": "application/json"} if body is not None else {}
                if auth:
                    hdrs["Authorization"] = f"Bearer {token}"
                if headers:
                    hdrs.update(headers)
                req = Request(base + path, data=data, headers=hdrs, method=method)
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
                status, _, _ = call("GET", "/api/runs", auth=False)
                self.assertEqual(status, 401)
                status, health, _ = call("GET", "/api/health")
                self.assertEqual(status, 200)
                self.assertEqual(health["status"], "ok")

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
                status, cancelled, _ = call(
                    "POST", f"/api/runs/{injected_run['id']}/cancel", {"reason": "test stop"}
                )
                self.assertEqual(status, 200)
                self.assertEqual(cancelled["status"], "cancelled")

                status, injected, _ = call(
                    "POST", f"/api/runs/{run_id}/clusters",
                    {"id": "c-900", "classification": "real", "fields": ["x"]},
                )
                self.assertEqual(status, 201)
                self.assertEqual(injected["cluster"]["id"], "c-900")
                status, fetched, _ = call("GET", f"/api/runs/{run_id}/artefacts/c-900")
                self.assertEqual(status, 200)
                self.assertEqual(fetched["artefact"]["kind"], "cluster")
                status, deleted, _ = call("DELETE", f"/api/runs/{run_id}/artefacts/c-900")
                self.assertEqual(status, 200)
                self.assertTrue(deleted["removed"])
                status, _, _ = call("GET", f"/api/runs/{run_id}/artefacts/c-900")
                self.assertEqual(status, 404)

                status, rerun, _ = call(
                    "POST", f"/api/runs/{run_id}/stages/poc/rerun", {"auto": True}
                )
                self.assertEqual(status, 200)
                self.assertEqual(rerun["status"], "completed")
                self.assertEqual(rerun["counts"]["pocs"], 2)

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

                status, sessions_payload, _ = call("GET", "/api/chat/sessions")
                self.assertEqual(status, 200)
                self.assertIn("sessions", sessions_payload)

                conn = HTTPConnection("127.0.0.1", server.port, timeout=10)
                conn.request(
                    "GET", f"/api/event?run={run_id}&since=0",
                    headers={"Authorization": f"Bearer {token}"},
                )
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

                # Pagination, artifact patch, metrics, audit chain, health, async job queue.
                status, page, _ = call("GET", "/api/runs?limit=1")
                self.assertEqual(status, 200)
                self.assertGreaterEqual(page["total"], 1)
                self.assertEqual(len(page["runs"]), 1)
                status, patched, _ = call(
                    "PATCH", f"/api/runs/{run_id}/artefacts/exploit", {"notes": "patched-via-api"}
                )
                self.assertEqual(status, 200)
                self.assertTrue(patched["patched"])
                status, fetched_exploit, _ = call("GET", f"/api/runs/{run_id}/artefacts/exploit")
                self.assertEqual(fetched_exploit["artefact"]["data"].get("notes"), "patched-via-api")
                status, metrics, _ = call("GET", "/api/metrics")
                self.assertEqual(status, 200)
                self.assertGreaterEqual(metrics["runs"]["total"], 1)
                self.assertIn("pocs", metrics)
                req_prom = Request(base + "/api/metrics?format=prometheus",
                                   headers={"Authorization": f"Bearer {token}"})
                with urlopen(req_prom, timeout=30) as resp:
                    self.assertIn("vr_harness_runs_total", resp.read().decode())
                status, chain_res, _ = call("GET", "/api/audit/verify")
                self.assertEqual(status, 200)
                self.assertTrue(chain_res["valid"])
                status, health2, _ = call("GET", "/api/health")
                self.assertEqual(status, 200)
                self.assertTrue(health2["db"]["ok"])
                status, _, _ = call("POST", "/api/chat", {})
                self.assertEqual(status, 400)
                status, queued, _ = call(
                    "POST", "/api/runs",
                    {"target": str(SAMPLE), "auto": True, "async": True, "agent_enabled": False},
                )
                self.assertEqual(status, 202)
                job_id = queued["job_id"]
                job_state = None
                for _ in range(80):
                    status, job_payload, _ = call("GET", f"/api/jobs/{job_id}")
                    self.assertEqual(status, 200)
                    job_state = job_payload["job"]
                    if job_state["status"] in ("completed", "failed", "cancelled"):
                        break
                    import time as _time
                    _time.sleep(0.1)
                self.assertEqual(job_state["status"], "completed", job_state)
                status, async_run, _ = call("GET", f"/api/runs/{queued['run_id']}")
                self.assertEqual(status, 200)
                self.assertEqual(async_run["status"], "completed")
                self.assertEqual(async_run["counts"]["pocs"], 2)
                self.assertEqual(async_run["counts"]["chains"], 1)

                # OAuth device login endpoints over HTTP (mock provider).
                class OAuthMock(BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.0"
                    def log_message(self, *a):
                        pass
                    def do_POST(self):
                        n = int(self.headers.get("Content-Length") or 0)
                        self.rfile.read(n)
                        if self.path == "/device":
                            obj = {"device_code": "dev-1", "user_code": "ABCD-EFGH",
                                   "verification_uri": "https://example.test/device",
                                   "expires_in": 60, "interval": 1}
                        else:
                            obj = {"access_token": "oauth-token-supersecret",
                                   "token_type": "Bearer", "expires_in": 3600,
                                   "refresh_token": "refresh-secret"}
                        body_b = json.dumps(obj).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body_b)))
                        self.end_headers()
                        self.wfile.write(body_b)
                oauth_srv = ThreadingHTTPServer(("127.0.0.1", 0), OAuthMock)
                oauth_port = oauth_srv.server_address[1]
                threading.Thread(target=oauth_srv.serve_forever, daemon=True).start()
                try:
                    status, flow, _ = call("POST", "/api/oauth/device/start", {
                        "provider": "testoauth", "client_id": "cid",
                        "device_url": f"http://127.0.0.1:{oauth_port}/device",
                        "token_url": f"http://127.0.0.1:{oauth_port}/token",
                    })
                    self.assertEqual(status, 201)
                    self.assertEqual(flow["user_code"], "ABCD-EFGH")
                    status, polled, poll_raw = call(
                        "POST", "/api/oauth/device/poll", {"flow_id": flow["flow_id"]}
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(polled["status"], "authorized")
                    self.assertEqual(polled["credential"]["provider"], "testoauth")
                    self.assertNotIn("oauth-token-supersecret", poll_raw)
                    self.assertNotIn("refresh-secret", poll_raw)
                finally:
                    oauth_srv.shutdown()
                    oauth_srv.server_close()

                status, _, _ = call("DELETE", f"/api/runs/{run_id}")
                self.assertEqual(status, 200)
                status, _, _ = call("GET", f"/api/runs/{run_id}")
                self.assertEqual(status, 404)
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
                if not body.get("stream"):
                    if "tools" in body:
                        tool_msgs = [m for m in msgs if m.get("role") == "tool"]
                        sys_txt = " ".join(str(m.get("content") or "") for m in msgs if m.get("role") == "system")
                        if "PoC engineer" in sys_txt:
                            name = "get_pocs"
                        else:
                            name = "get_exploit"
                        if not tool_msgs:
                            msg = {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [{
                                    "id": "call_loop_1",
                                    "type": "function",
                                    "function": {"name": name, "arguments": "{}"},
                                }],
                            }
                            finish = "tool_calls"
                        else:
                            msg = {"role": "assistant", "content": f"{name} loop done"}
                            finish = "stop"
                    else:
                        prompt = " ".join(str(m.get("content") or "") for m in msgs if m.get("role") == "user")
                        if "Propose one focused investigation" in prompt:
                            resp = {"hypotheses": []}
                        elif "Identify target-specific taint" in prompt:
                            resp = {"sources": [], "sinks": [], "rules": []}
                        elif "Review the heuristic triage" in prompt:
                            resp = {"clusters": []}
                        else:
                            resp = {"ok": True}
                        msg = {"role": "assistant", "content": json.dumps(resp)}
                        finish = "stop"
                    payload = {"choices": [{"message": msg, "finish_reason": finish}]}
                    data = json.dumps(payload).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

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
                    emit({"choices": [{"delta": {"reasoning_content": "checking runs"}, "finish_reason": None}]})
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
                td_path = Path(td)
                cfg = {
                    "data_dir": td,
                    "provider": "opencode",
                    "model": "mock",
                    "base_url": f"http://127.0.0.1:{port}",
                    "api_key": "sk-mock",
                    "chat_path": "/v1/chat/completions",
                    "chat": {"persist": True, "show_reasoning": False},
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
                audits = store.list_audits()
                kinds = [a["kind"] for a in audits]
                self.assertIn("chat.tool", kinds)
                self.assertIn("chat.response", kinds)
                self.assertIn("chat.reasoning", kinds)
                reasoning_audit = next(a for a in audits if a["kind"] == "chat.reasoning")
                self.assertIn("checking runs", reasoning_audit["payload"].get("reasoning") or "")
                sid = session.chat_session_db_id
                self.assertTrue(sid)
                self.assertGreaterEqual(len(store.list_chat_messages(sid)), 4)
                trace = session.export_trace()
                self.assertTrue(any(t.get("name") == "list_runs" for t in trace["tool_trace"]))
                resumed = ChatSession(
                    cfg, store, auto_approve=True, output=io.StringIO(),
                    resume_session_id=sid,
                )
                self.assertGreaterEqual(len(resumed.messages), 4)

                # Workspace patch + workspace restriction.
                ws = td_path / "ws"
                ws.mkdir()
                (ws / "f.txt").write_text("one\ntwo\nthree\n")
                chat = ChatSession(cfg, store, cwd=ws, auto_approve=True, output=io.StringIO())
                res = chat._execute_tool(
                    "apply_patch",
                    {"patch": "--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n one\n-two\n+TWO\n three\n"},
                )
                self.assertNotIn("error", res)
                self.assertIn("TWO", (ws / "f.txt").read_text())
                denied = chat._execute_tool(
                    "write_file",
                    {"path": str(td_path / "outside.txt"), "content": "x"},
                )
                self.assertIn("error", denied)
                self.assertFalse((td_path / "outside.txt").exists())

                # Agent stage tool loops + compile_commands harness build flags.
                import shutil
                tgt = td_path / "sample"
                shutil.copytree(SAMPLE, tgt)
                (tgt / "extra").mkdir()
                (tgt / "extra" / "flag.h").write_text("#define EXTRA_FLAG 1\n")
                (tgt / "compile_commands.json").write_text(json.dumps([{
                    "directory": str(tgt),
                    "file": str(tgt / "vuln.c"),
                    "arguments": ["clang", "-std=gnu11", "-Iextra", "-DEXTRA_FLAG=1", "-c", "vuln.c"],
                }]))
                cred_store = CredentialStore(td)
                cred_view = cred_store.add(
                    "opencode", "sk-mock", model="mock",
                    base_url=f"http://127.0.0.1:{port}", chat_path="/v1/chat/completions",
                )
                pcfg = deep_merge(
                    DEFAULT_CONFIG,
                    json.loads((tgt / "harness.json").read_text()),
                )
                pcfg.update({
                    "data_dir": td,
                    "provider": "opencode",
                    "model": "mock",
                    "base_url": f"http://127.0.0.1:{port}",
                    "chat_path": "/v1/chat/completions",
                    "checkpoints": False,
                })
                pcfg["agent"].update({
                    "enabled": True,
                    "tool_loops": True,
                    "poc_tool_loops": True,
                    "exploit_tool_loops": True,
                    "max_tool_rounds": 3,
                })
                pcfg["poc"]["commands"] = {}
                run = Pipeline(store, pcfg).start_run(tgt, auto=True)
                self.assertEqual(run["status"], "completed")
                rid = run["id"]
                pocs = [a["data"] for a in store.list_artefacts(rid, kind="poc")]
                self.assertEqual(len(pocs), 2)
                self.assertTrue(all(p["status"] == "confirmed" for p in pocs))
                for p in pocs:
                    compile_info = (p.get("measurement") or {}).get("compile") or {}
                    self.assertEqual(compile_info.get("compile_flags_source"), "compile_commands")
                    self.assertIn("-DEXTRA_FLAG=1", compile_info.get("compile_flags") or [])
                run_audits = store.list_audits(rid)
                loop_kinds = [a["kind"] for a in run_audits]
                self.assertIn("agent.loop.tool", loop_kinds)
                self.assertIn("agent.stage_loop", loop_kinds)
                loop_stages = {a["stage"] for a in run_audits if a["kind"] == "agent.stage_loop"}
                self.assertTrue({"poc", "exploit"} <= loop_stages)
                exploit_art = store.get_artefact(rid, "exploit")["data"]
                self.assertTrue(exploit_art["payload_composition"][0].get("steps"))
                self.assertTrue(exploit_art.get("trace_analysis"))

                # Chat action tools: run_poc, rerun_stage, delete_artefact, cancel_run,
                # credential activation, model/provider switching, trace analysis.
                act = ChatSession(pcfg, store, cwd=tgt, auto_approve=True, output=io.StringIO())
                res = act._execute_tool("run_poc", {"run_id": rid, "poc_id": "poc-c-001"})
                self.assertEqual(res["pocs"][0]["status"], "confirmed")
                res = act._execute_tool(
                    "rerun_stage",
                    {"run_id": rid, "stage": "poc", "auto": True, "clear_downstream": True},
                )
                self.assertEqual(res["run"]["status"], "completed")
                res = act._execute_tool(
                    "delete_artefact", {"run_id": rid, "artefact_id": "chain-001"}
                )
                self.assertEqual(res["deleted"]["id"], "chain-001")
                res = act._execute_tool("activate_credential", {"credential_id": cred_view["id"]})
                self.assertEqual(res["credential"]["id"], cred_view["id"])
                res = act._execute_tool("set_model", {"model": "mock"})
                self.assertTrue(res["available"])
                res = act._execute_tool(
                    "analyze_trace",
                    {"text": "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
                             "WRITE of size 8 at 0x602000000010 thread T0"},
                )
                self.assertIn("ASan heap-buffer-overflow", res["trace"]["summary"])
                cp_cfg = dict(pcfg)
                cp_cfg["checkpoints"] = True
                cp_run = Pipeline(store, cp_cfg).start_run(tgt, auto=False)
                self.assertEqual(cp_run["status"], "awaiting_checkpoint")
                res = act._execute_tool("cancel_run", {"run_id": cp_run["id"], "reason": "smoke"})
                self.assertEqual(res["run"]["status"], "cancelled")
                self.assertTrue(any(
                    s["id"] == act.chat_session_db_id
                    for s in store.list_chat_sessions()
                ))
                # Bounded agent stage task: restricted tools, call/round/token budgets,
                # and human approval required for target-side actions.
                import vr_harness.agent as agent_mod

                class DummyLoopClient:
                    seen_tools = []

                    def __init__(self, resolved, session_id=None):
                        pass

                    def chat_stream(self, messages, tools=None, **kwargs):
                        DummyLoopClient.seen_tools = [
                            (x.get("function") or {}).get("name") for x in (tools or [])
                        ]
                        if not any(m.get("role") == "tool" for m in messages):
                            yield {"type": "tool_calls", "tool_calls": [
                                {"id": "a1", "type": "function", "function": {
                                    "name": "run_lab_command",
                                    "arguments": '{"command_name": "setup"}',
                                }},
                                {"id": "a2", "type": "function", "function": {
                                    "name": "get_exploit", "arguments": "{}",
                                }},
                            ]}
                        else:
                            yield {"type": "text_delta", "text": "loop finished"}
                            yield {"type": "done"}

                original_client = agent_mod.ProviderClient
                agent_mod.ProviderClient = DummyLoopClient
                try:
                    acfg = deep_merge(DEFAULT_CONFIG, {
                        "data_dir": td, "provider": "opencode", "api_key": "sk-test",
                        "model": "mock",
                        "agent": {
                            "enabled": True, "max_tool_rounds": 3,
                            "max_tool_calls": 1, "token_budget": 0,
                            "allowed_tools": ["run_lab_command", "get_exploit"],
                        },
                    })
                    agent = agent_mod.Agent(acfg, store, "run_agent_budget", stage="exploit")
                    executed = []
                    tools_schema = [
                        {"type": "function", "function": {"name": "run_lab_command"}},
                        {"type": "function", "function": {"name": "get_exploit"}},
                        {"type": "function", "function": {"name": "shell"}},
                    ]
                    loop_res = agent.run_tool_loop(
                        "exploit", "system", "prompt", tools=tools_schema,
                        handlers={
                            "run_lab_command": lambda **kw: executed.append(kw) or {"ok": True},
                            "get_exploit": lambda: {"ok": True},
                        },
                        approval_required={"run_lab_command"}, max_rounds=3,
                    )
                    self.assertEqual(executed, [])
                    self.assertEqual(loop_res["stopped"], "tool_call_limit")
                    self.assertEqual(loop_res["usage"]["tool_calls"], 1)
                    self.assertTrue(loop_res["approvals"])
                    self.assertFalse(loop_res["approvals"][0]["approved"])
                    self.assertNotIn("shell", DummyLoopClient.seen_tools)
                    self.assertEqual(
                        sorted(DummyLoopClient.seen_tools),
                        ["get_exploit", "run_lab_command"],
                    )
                    self.assertIn("approval_required", loop_res["tool_trace"][0]["result_preview"])
                finally:
                    agent_mod.ProviderClient = original_client

                # Subagents (read-only subset + audited), todo planner, REPL/shell sessions.
                class DummySubClient:
                    def __init__(self, resolved, session_id=None):
                        pass

                    def chat_stream(self, messages, tools=None, **kwargs):
                        if not any(m.get("role") == "tool" for m in messages):
                            yield {"type": "tool_calls", "tool_calls": [{
                                "id": "s1", "type": "function",
                                "function": {"name": "list_runs", "arguments": "{}"},
                            }]}
                        else:
                            yield {"type": "text_delta", "text": "subagent summary"}
                            yield {"type": "done"}

                original_chat_client = chat_mod.ProviderClient
                chat_mod.ProviderClient = DummySubClient
                try:
                    sub_session = ChatSession(
                        deep_merge(DEFAULT_CONFIG, {
                            "data_dir": td, "provider": "opencode", "api_key": "sk-test",
                            "model": "mock",
                        }),
                        store, cwd=td_path, auto_approve=True, output=io.StringIO(),
                    )
                    sub_res = sub_session._execute_tool("spawn_subagents", {"tasks": [{
                        "task": "inspect runs", "kind": "general",
                        "allowed_tools": ["list_runs"],
                    }]})
                    self.assertEqual(sub_res["count"], 1)
                    first = sub_res["results"][0]
                    self.assertEqual(first["status"], "completed")
                    self.assertEqual(first["final_text"], "subagent summary")
                    self.assertEqual(first["tool_trace"][0]["name"], "list_runs")
                    self.assertTrue(any(
                        a["kind"] == "chat.subagent"
                        and a["payload"].get("task") == "inspect runs"
                        for a in store.list_audits()
                    ))
                    todo_res = sub_session._execute_tool(
                        "todo_write", {"todos": ["step one", {"text": "step two", "status": "in_progress"}]}
                    )
                    self.assertEqual(todo_res["count"], 2)
                    sess_data = store.get_chat_session(sub_session.chat_session_db_id)
                    self.assertEqual(len(sess_data["metadata"]["todos"]), 2)
                    py_res = sub_session._execute_tool(
                        "python_repl", {"code": "x = 40\nprint('py', x + 2)"}
                    )
                    self.assertEqual(py_res["stdout"].strip(), "py 42")
                    self.assertIn("returncode", sub_session._execute_tool(
                        "shell_session", {"action": "send", "session_id": "s1", "command": "echo hi", "timeout": 5}
                    ))
                    sub_session._tool_shell_session("close", session_id="s1")
                    sub_session._tool_python_repl(action="close", session_id="default")
                finally:
                    chat_mod.ProviderClient = original_chat_client
                store.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
