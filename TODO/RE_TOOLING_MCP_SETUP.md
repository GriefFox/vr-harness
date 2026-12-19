# RE / fuzzing MCP & tooling setup notes

Working notes for installing and wiring external reverse-engineering tools into
`vr-harness`. Captured 2026-12-20 on the current machine.

## Current machine audit

| Item | Status |
| --- | --- |
| OS | Arch Linux (rolling), user `grief`, non-root, `sudo` available |
| Python | system `python3` 3.14.10; `/home/grief/.local/bin/python3.12` (3.12.15) also available |
| `uv` | installed at `/usr/bin/uv` |
| `gdb` | installed at `/usr/bin/gdb` |
| `java` / `jadx` | **not installed** |
| `node` / `npm` | **not installed** |
| IDA Pro | **not installed / not detected** (requires licensed IDA Pro; IDA Free unsupported) |
| angr / Triton venvs | not created yet |
| `procps` (`ps`) | present on Arch (required by REA on Linux) |

## Important harness limitation before wiring these in

Current `vr_harness/mcp.py`:

- speaks **stdio JSON-RPC only** (`initialize`, `tools/list`, `tools/call`);
- **spawns a fresh MCP server process for each tool call**;
- does not yet support streamable HTTP/SSE URL transports or custom auth headers;
- config has `mcp.servers.<name>` with `command`, `args`, `env`, `cwd`,
  `timeout`, `approval`, `allowed_tools`, `enabled`.

Consequences:

- **GDB MCP state is lost between calls** as long as every call spawns a new
  server (e.g. `gdb_start` then `gdb_set_breakpoint` would hit two servers).
- JADX `arrteann/jadx-mcp` listens on `http://127.0.0.1:8650/mcp` and
  **cannot connect** until HTTP transport + headers are added.
- Stateful REA / IDE-plugin MCPs generally expect persistent sessions.
- IDA official headless `ida-mcp` works better with spawn-per-call because its
  `idalib` workers persist as detached processes and are adopted, but it is
  still inefficient and lacks session continuity unless the bridge is upgraded.

### Pending harness work (do before/while installing)

- [ ] Add persistent stdio MCP sessions (start once per configured server,
      reuse stdio streams, close on shutdown/restart).
- [ ] Add MCP Streamable HTTP / SSE client transport with custom headers
      (e.g. `Authorization: Bearer ...` for `jadx-mcp.token`).
- [ ] Add MCP management CLI: `vr-harness mcp add|test|remove|list`,
      config import (`.mcp.json`/OpenCode format), discovery cache.
- [ ] Add per-tool allowlist/approval defaults, result caps, timeouts, env
      whitelist, and audit logging for external MCP/plugin calls.
- [ ] Never pass provider credentials/secrets into MCP server env.
- [ ] Run untrusted MCP servers inside configured `sandbox` policy when enabled.
- [ ] Add built-in RE/fuzzing plugin presets/wrappers (see bottom).
- [ ] Optionally expose `vr-harness` as an MCP server for external agents.

## 1. System prerequisites (Arch)

```bash
sudo pacman -S --needed base-devel cmake nodejs npm jdk-openjdk jadx
node --version     # REA needs Node 22.19+/24.11+/26+ (check release notes)
jadx --version     # needs Java 11+
gdb --version      # already installed
uv --version       # already installed
```

If Arch `nodejs` is older than REA needs, install Node 22/24 via `fnm`/`nvm`/
Volta instead of relying on the distro package.

---

## 2. IDA Pro MCP

Requires a **licensed IDA Pro** (not IDA Free).

### Preferred: official Hex-Rays IDA MCP (IDA 9.4+ with `idalib` + Python 3.11+)

References:
- <https://github.com/HexRaysSA/ida-mcp>
- <https://hex-rays.com/blog/hex-rays-ida-mcp-server>

```bash
# Install IDA MCP (GUI plugin + client integrations)
uvx ida-hcli mcp install

# Or install just the IDA GUI plugin
uvx ida-hcli plugin install ida-mcp@https://github.com/HexRaysSA/ida-mcp

# Test stdio server
uvx --exclude-newer=1s ida-mcp stdio --agent=vr-harness

# Optional streamable HTTP server
uvx ida-mcp http --host 127.0.0.1 --port 8737

# Inspect session log / dashboard
uvx ida-mcp dashboard --open
uvx ida-mcp logs
```

- With the GUI plugin installed, open a binary in IDA and agent tool calls can
  use the live GUI or ask for `gui=true`; without GUI it works headlessly via
  `idalib` workers.
- Requires IDA's `idalib` activated/licensed (see IDA `py-activate-idalib.py`).
- Restart IDA after plugin install.

### Fallback: community `ida-pro-mcp` (IDA 8.3–9.3)

Reference: <https://github.com/mrexodia/ida-pro-mcp>

```bash
git clone https://github.com/mrexodia/ida-pro-mcp.git ~/tools/ida-pro-mcp
cd ~/tools/ida-pro-mcp
uv sync
uv run ida-pro-mcp --install   # installs IDA plugin + MCP client configs
# Restart IDA fully; open binary; Edit -> Plugins -> MCP
```

Headless / idalib path:

```bash
# Activate idalib for your IDA installation (path depends on IDA version):
uv run "/path/to/ida-pro-9.3/idalib/python/py-activate-idalib.py"
uv run idalib-mcp --stdio
```

Notes:
- The repo now recommends the official Hex-Rays IDA MCP instead.
- GUI plugin transport can be HTTP/SSE (`uv run ida-pro-mcp --transport
  http://127.0.0.1:8744/sse`); prefer `idalib-mcp --stdio` for the current
  harness until HTTP MCP transport exists.

---

## 3. GDB MCP

`gdb` is already installed. Two practical options:

### Simple single-session: `yksanjo/gdb-mcp`

Reference: <https://github.com/yksanjo/gdb-mcp>

```bash
# PyPI/uv tool install
uv tool install gdb-mcp
# or isolated from source
git clone https://github.com/yksanjo/gdb-mcp.git ~/tools/gdb-mcp
cd ~/tools/gdb-mcp
uv sync
uv run gdb-mcp      # stdio MCP server; Ctrl-C to stop
```

Tools: `gdb_start`, `gdb_attach`, `gdb_run`, `gdb_continue`,
`gdb_interrupt`, `gdb_step`, `gdb_next`, `gdb_set_breakpoint`,
`gdb_delete_breakpoint`, `gdb_list_breakpoints`, `gdb_backtrace`,
`gdb_registers`, `gdb_read_memory`, `gdb_evaluate`, `gdb_disassemble`,
`gdb_locals`, `gdb_threads`, `gdb_quit`.

### More advanced multi-session: `arih04x/gdb-mcp`

Reference: <https://github.com/arih04x/gdb-mcp>

```bash
git clone https://github.com/arih04x/gdb-mcp.git ~/tools/gdb-mcp-advanced
cd ~/tools/gdb-mcp-advanced
uv sync --extra dev
uv run gdb-mcp doctor
uv run gdb-mcp
```

Features: multi-session GDB, load/attach/core dump, breakpoint lifecycle,
structured frames/registers/memory, watchpoints, crash report collection.

### Linux ptrace note

For `gdb_attach` to processes not started as children:

```bash
cat /proc/sys/kernel/yama/ptrace_scope
# 0 = permissive; temporary change:
sudo sysctl -w kernel.yama.ptrace_scope=0
```

Use only on machines/targets you are authorized to debug. Prefer running the
target under GDB (`gdb_start` + `gdb_run`) when ptrace is restricted.

---

## 4. JADX MCP

Requires Java 11+ and JADX 1.5.x+.

### Option A — stdio-compatible with current harness: `zinja-coder/jadx-ai-mcp`

References:
- <https://github.com/zinja-coder/jadx-ai-mcp>
- <https://github.com/zinja-coder/jadx-mcp-server>

```bash
# Install the JADX plugin
jadx plugins --install "github:zinja-coder:jadx-ai-mcp"

# Install the Python stdio server
uv tool install git+https://github.com/zinja-coder/jadx-mcp-server

# Start JADX GUI with an APK and enable/confirm the plugin server:
jadx-gui /path/to/app.apk
jadx_mcp_server --help
```

`jadx_mcp_server` speaks stdio and connects to the plugin inside `jadx-gui`
(`--jadx-host` / `--jadx-port` flags exist; defaults target the plugin port).
Requires JADX 1.5.1+.

### Option B — streamable HTTP: `arrteann/jadx-mcp`

Reference: <https://github.com/arrteann/jadx-mcp>

Requires a newer JADX `1.5.x` nightly/dev build with `jadx-core` PR #3062 APIs.

```bash
jadx plugins --install "github:arrteann:jadx-mcp"
jadx-gui /path/to/app.apk
# Embedded MCP server listens on http://127.0.0.1:8650/mcp
# (auto-falls back to 8651, 8652, ... if busy)
```

Client config form (needs HTTP MCP transport support in `vr-harness`):

```json
{
  "mcpServers": {
    "jadx-mcp": {
      "url": "http://127.0.0.1:8650/mcp",
      "headers": { "Authorization": "Bearer <optional-token>" }
    }
  }
}
```

Plugin preferences: `jadx-mcp.enabled`, `jadx-mcp.port`,
`jadx-mcp.auto-port-fallback`, `jadx-mcp.token`, `jadx-mcp.max-output-chars`.
24 tools cover decompilation, call graph/xrefs, symbols/strings/code search,
sink call sites, JNI methods, manifest/resources, attack surface, renaming.

**Use Option A now** with the current stdio-only harness; switch to Option B
after adding HTTP MCP transport/headers (recommended long-term: lighter and
token-authenticated).

---

## 5. angr (library, not an MCP server)

Use an isolated Python 3.12 venv (angr pins `z3-solver`, `pyvex`, `cle`,
`archinfo` etc.; avoid mixing with harness/system Python 3.14):

```bash
uv venv ~/.venvs/angr --python /home/grief/.local/bin/python3.12
uv pip install --python ~/.venvs/angr/bin/python angr
~/.venvs/angr/bin/python -c "import angr; print(angr.__version__)"
```

Verified with `uv pip install --dry-run` on Python 3.12.15: resolves a large
set including `z3-solver==5.5.0.0`.

Usage plan in `vr-harness`:
- Add a local **plugin** script (config `plugins`) that calls
  `~/.venvs/angr/bin/python` with bounded analysis:
  - CFG recovery / function summaries;
  - symbolic reachability from an entry/state to a target address/sink with
    step/state/time limits;
  - find-address / avoid-address models and evaluator constraints;
  - return structured JSON with evidence and solver limits.
- Do not run unbounded symbolic exploration from an agent without budgets.

References:
- <https://docs.angr.io/en/latest/getting-started/installing.html>
- <https://github.com/angr/angr>

---

## 6. Triton (library, not an MCP server)

Install the **reverse-engineering Triton library** (`triton-library`), NOT the
GPU compiler package `triton`:

```bash
uv venv ~/.venvs/triton --python /home/grief/.local/bin/python3.12
uv pip install --python ~/.venvs/triton/bin/python triton-library
~/.venvs/triton/bin/python -c "import triton; print(triton.__version__)"
```

Note: installing the GPU `triton` package instead will give the wrong module.
Verify the API (`from triton import TritonContext, ARCH, MODE, Instruction`)
after installation.

Verified with `uv pip install --dry-run` on Python 3.12.15:
`triton-library==1.0.0rc4` resolves.

Dependencies/optional features:
- required: Capstone (`libcapstone`)
- optional: Z3, Bitwuzla (SMT solvers), LLVM ≥12 (lifting), Boost, libpython.
- `pip install triton-library` usually gives prebuilt bindings; if no wheel,
  build from source:

```bash
git clone https://github.com/JonathanSalwan/Triton.git ~/tools/Triton
cd ~/tools/Triton
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DLLVM_INTERFACE=ON -DBITWUZLA_INTERFACE=ON
cmake --build build -j"$(nproc)"
sudo cmake --install build
```

References:
- <https://github.com/JonathanSalwan/Triton>
- <https://triton-library.github.io/documentation/doxygen/index.html>
- PyPI: <https://pypi.org/project/triton-library/>

Usage plan in `vr-harness`:
- Wrap as local plugin scripts invoking `~/.venvs/triton/bin/python`:
  bounded instruction emulation/symbolic execution, taint propagation,
  AST/model extraction, constraint solving, and payload-phase constraint checks.
- Keep symbolic/taint experiments bounded and approval-gated (executes target
  code paths/emulation).

---

## 7. REA (`morluto/rea`)

"Reverse Engineer Anything" MCP/CLI; supports native binaries (via
Ghidra/Hopper/IDA/Kuna providers), JavaScript/Electron, .NET, Android (via
JADX), firmware, websites, runtime/network captures.

References:
- <https://github.com/morluto/rea>
- <https://rea.tools/get-started/>
- <https://raw.githubusercontent.com/morluto/rea/main/docs/getting-started/installation.md>

Requirements: Node.js 22.19+ (or supported 24/26 releases), `procps` on Linux
(already present on Arch), and optionally Ghidra/IDA/JADX providers.

```bash
# Install globally
sudo pacman -S --needed nodejs npm    # if not already done; verify version
npm install --global rea-agents

# Or let npx install/setup
npx rea-agents@latest setup           # interactive agent selection/approval
npx rea-agents@latest doctor --json

# Verify CLI
rea --help
```

`rea setup` supports Claude Code/Codex/Cursor/OpenCode/VS Code/etc. For
`vr-harness` (not in its built-in agent list), use manual registration. The
managed launcher is its absolute Node runtime + entry script + `mcp`, e.g.:

```bash
# inspect the exact launcher command REA would register:
npx rea-agents setup --client opencode --skill=false --dry-run --json
# or run manually:
npx -y rea-agents@latest mcp
# likely `rea mcp` once globally installed — confirm with `rea --help`
```

Native analysis providers:
- **IDA**: set/verify provider via `rea doctor --provider ida --json`; follows
  REA's IDA provider docs (`docs/providers/ida-provider.md`).
- **Ghidra**: install Ghidra 12.x; REA can detect it or save its path.
- **JADX**: for Android, set `REA_JADX_MCP_JAR` to the
  `jadx-headless-mcp` jar (JADX provider also needs `jadx` + JDK).
- **Hopper** (macOS primarily).
- Verify readiness: `rea doctor --provider jadx --json`, etc.

Useful CLI checks:
```bash
rea doctor --json
rea doctor --provider ida --json
rea doctor --provider ghidra --json
rea doctor --provider jadx --json
npx -y rea-agents@latest inspect-artifact /abs/path/archive.zip --json
```

Safety/security notes:
- REA setup modifies agent configs (backs up first). Prefer manual MCP config
  for this harness.
- REA executes third-party providers/processes; restrict via `sandbox`/approval.
- Native binaries can be analyzed without upload, but review tool privacy/docs.

---

## 8. `vr-harness` MCP config (target shape)

Config lives in `harness.json`/`.vr-harness.json` or global config:

```json
{
  "mcp": {
    "enabled": true,
    "servers": {
      "ida": {
        "command": "uvx",
        "args": ["--exclude-newer=1s", "ida-mcp", "stdio", "--agent=vr-harness"],
        "approval": true,
        "timeout": 120
      },
      "gdb": {
        "command": "gdb-mcp",
        "args": [],
        "approval": true,
        "timeout": 120
      },
      "jadx": {
        "command": "jadx_mcp_server",
        "args": [],
        "approval": true,
        "timeout": 120
      },
      "rea": {
        "command": "rea",
        "args": ["mcp"],
        "approval": true,
        "timeout": 120
      }
    }
  }
}
```

- For HTTP-based servers (e.g. `arrteann/jadx-mcp`), add a `url`/`headers`
  schema to `vr_harness/mcp.py` and config, e.g.
  `{"url": "http://127.0.0.1:8650/mcp", "headers": {"Authorization": "Bearer ..."}}`.
- Prefer per-server `allowed_tools` allowlists until the bridge has persistent
  sessions and proper approval auditing.
- All tools default to `approval: true` (`mutating`) in current `mcp.py`; set
  per-tool restrictions instead of disabling approval for mutating RE tools.

## 9. Suggested install order

1. System deps (`nodejs`, `npm`, `jdk-openjdk`, `jadx`, `base-devel`, `cmake`).
2. `angr` and `triton-library` isolated Python 3.12 venvs (no MCP needed).
3. GDB MCP (`~/tools/gdb-mcp` or `uv tool install gdb-mcp`).
4. JADX plugin + `jadx_mcp_server` (Option A stdio first).
5. IDA Pro + official `uvx ida-hcli mcp install` (or community fallback).
6. REA via `npm install --global rea-agents` + manual config.
7. Upgrade `vr_harness/mcp.py` to persistent sessions + Streamable HTTP;
   wire configs above and test with `vr-harness mcp list`/`call`.

## 10. Quick validation checklist

```bash
node --version && npm --version
jadx --version
gdb --version
uvx --exclude-newer=1s ida-mcp --help
rea --help
~/tools/gdb-mcp/.venv/bin/python -c "import mcp" 2>/dev/null || true
~/.venvs/angr/bin/python -c "import angr; print(angr.__version__)"
~/.venvs/triton/bin/python -c "from triton import TritonContext, ARCH; print('triton ok')"
vr-harness mcp list
vr-harness mcp call --tool mcp_ida_... --arguments '{}'
```

## 11. Future additions / follow-ups

- **Persistent MCP sessions + streamable HTTP/SSE** in `mcp.py` (blocker for
  GDB, JADX HTTP, stateful REA/IDA GUI).
- **Native adapters** for simple tools where MCP servers are unstable:
  `checksec`, `ROPgadget`/`ropper`, `one_gadget`, `pwntools`, radare2/rizin
  headless, semgrep, AFL++ `afl-cmin`/`afl-tmin`.
- **Fuzzing MCP/plugin controller** for long-lived AFL++ campaigns, honggfuzz,
  Scapy/boofuzz protocol fuzzing, mitmproxy/tshark capture/replay; expose
  existing `vr_harness/fuzz.py` campaigns through a plugin/MCP interface.
- **Feed external tool results back into artefacts/findings**:
  - IDA/jadx/REA/angr/triton findings as `finding`/`artefact` records;
  - `binary analyze` optional decompiler/provider adapter;
  - checksec mitigation results attached to PoCs.
- **Coverage/QA**: mock stdio + HTTP MCP servers, persistent-session tests,
  approval/denial audits, secret-env isolation tests.
- **Docs**: add verified install snippets to `README.md` once installed/tested.
