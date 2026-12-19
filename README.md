# vr-harness

An agentic vulnerability research harness based on *From AI Agents to RCE —
Building a Vulnerability Research Workflow* (`from-ai-agents-to-rce-building-a-vulnerability-research-workflow.html`).

It runs a staged pipeline:

```
graph -> recon -> slicing -> analysis -> triage -> poc -> chain -> exploit
```

The deterministic core (code graph, static taint, pattern lenses, triage) is
reproducible; the optional LLM agent layer adds hypotheses, target vocabulary,
and triage review and is fully audited. A researcher sits between stages via
checkpoints and can inject findings or enter at a later stage.

The harness accepts **OpenCode-style LLM provider subscriptions/credentials**
(API key or subscription/OAuth token, OpenCode Console pay-as-you-go or Go
plan, OpenAI/Anthropic-compatible endpoints) and exposes an HTTP API plus an
SSE event stream (`/api/event`) modelled on OpenCode.

## Quick start

No third-party Python dependencies are required. Python 3.11+ and `gcc` (for
the sample PoC stage).

```bash
# 1. Run the small smoke test suite
python3 -m unittest discover -s tests -v

# 2. Run the synthetic vulnerable sample end to end (no LLM needed)
python3 -m vr_harness run examples/vulnerable_sample --auto

# 3. Inspect the results
python3 -m vr_harness list
python3 -m vr_harness show <run_id>
python3 -m vr_harness findings <run_id> -v
python3 -m vr_harness clusters <run_id>
python3 -m vr_harness pocs <run_id> -v
python3 -m vr_harness chains <run_id>
python3 -m vr_harness exploit <run_id>
```

## Interactive CLI chat — Workbench TUI (default) + inline mode

On a terminal, `vr-harness chat` launches the full-screen **Workbench TUI**:

```bash
python3 -m vr_harness chat                  # Workbench TUI (default on a TTY)
python3 -m vr_harness chat --yolo           # auto-approve mutating tool calls
python3 -m vr_harness chat --inline         # inline Rich + prompt_toolkit field-notes chat
python3 -m vr_harness chat --kiosk          # legacy kiosk Textual TUI
python3 -m vr_harness chat --classic        # plain line-based REPL
python3 -m vr_harness chat "/run examples/vulnerable_sample --auto"
python3 -m vr_harness chat "why are there 3 clusters in the latest run?"
```

Workbench TUI features:
- **Top bar** with brand, provider/model, active run id + status, approval
  mode, and current theme.
- **Chat column**: streaming Markdown copilot cards with border accents, user
  messages, tool cards (`⚒ name ... 0.42s ✓` with `↳ summary`), evidence cards
  for cluster/finding tool results (classification badge, fields, store/sink
  lines, taint flow tree, PoC status), inline confirm bar for mutating tools.
- **Slash suggestions** popup above the input; `Tab` completes the first
  match. `/graph <fn>`, `/read <path>`, `/tools`, `/tab [name]`, `/theme`
  commands work in addition to the regular harness commands.
- **Sidebar tabs** (hidden below 100 columns, toggle with `F2`):
  - **Run** — stage checklist, artefact counts, checkpoint hints
  - **Clusters** — classifications, fields/functions, rationale
  - **Runs** — recent runs, `F3` cycles the active run
  - **Tools** — every LLM tool + description and command cheatsheet
- **Help modal** (`F1`) with commands, tools, shortcuts, themes; tool JSON
  details toggled with `F4`; themes (`workbench`, `workbench-light`,
  `workbench-amber`, `workbench-mono`, plus built-ins) switch with `F6` or
  `/theme [name]` and persist per place.
- High-contrast colors with terminal-safe bright foregrounds; works over SSH
  at 80+ columns (sidebar hides, chat stays readable). Keybindings:
  `F1` help · `F2` sidebar · `F3` next run · `F4` tool JSON · `F5` next tab ·
  `F6` theme · `PgUp/PgDn`, `Shift+↑/↓`, `Ctrl+Home/End` scroll · `Ctrl+L`
  clear · `Ctrl+Q` quit.

## Inline "Forensic Field Notes" mode (`--inline`)

`vr-harness chat --inline` keeps normal terminal scrollback and uses the
Rich + prompt_toolkit field-notes look:

Forensic Field Notes features:
- **Palette / themes**: warm charcoal/paper ink with amber evidence + teal
  signal accents (`fieldnotes` default), plus `paper` (light), `amber` (CRT),
  `ice`. Switch with `/theme [name]` or config `ui.theme`; choice is saved in
  `<data_dir>/inline-theme.json`. Body text uses the terminal's default
  foreground (readable on light and dark terminals).
- **SSH / narrow-terminal clean layout**: when SSH is detected, the terminal
  is non-truecolor, or width is < 100 columns, chat automatically switches to a
  borderless plain layout: no boxed banner/cards, no bottom toolbar, line-based
  clusters/findings/pocs/exploit output that wraps cleanly at 80 columns,
  compact stage rail (`graph● recon● slicing● …`), high-contrast standard ANSI
  colours (`cyan/yellow/green/red`, `dim`, terminal-default foreground), and
  the prompt_toolkit CPR warning is suppressed.
  - `/theme mono` gives a pure monochrome/contrast mode (always plain layout).
  - Override layout with `ui.layout` (`auto|plain|cards`) or
    `VR_HARNESS_LAYOUT=plain|cards`; override colours with
    `VR_HARNESS_COLOR=ansi|truecolor`.
- **Banner + pipeline rail**: provider/model/cwd/approval/credential panel,
  newest run summary and a connected stage rail
  (`● GRAPH ━━ ● RECON ━━ ◌ SLICING ── ○ ANALYSIS …`) with artefact counts.
- **Prompt**: `❯` with persistent history (`<data_dir>/chat_history`), slash
  completion, history auto-suggest and a bottom status toolbar (provider ·
  model · approvals · latest run rail · state).
- **Copilot cards**: streaming assistant Markdown in rounded `copilot` cards
  with syntax-highlighted code (Rich `Live`).
- **Evidence cards**: `get_clusters` / `get_findings` tool results render cards
  with classification badge, fields, store/sink locations, taint `flow` trees,
  PoC status and rationale.
- **Timing tool rows**: `⚒ tool  args  0.42s ✓` with `↳ summary` lines;
  `--tool-details` adds JSON syntax panels.
- Mutating tools ask `Allow <tool>? [y/n]` unless `--yolo`.
- Themed tables/panels for `/runs`, `/show`, `/findings`, `/clusters`, `/pocs`,
  `/chains`, `/exploit`, `/events`, `/credentials`, `/help`, with `/run` and
  `/resume` showing the pipeline rail.
- `--classic` forces the plain text REPL; `--tui` / `--kiosk` launches the
  optional full-screen Textual kiosk TUI.

Requires `rich>=13` and `prompt_toolkit>=3` (listed in `pyproject.toml`; the
Textual kiosk needs `textual>=8`). Install with `pip install -e .` or
`uv pip install -e .`; if dependencies are missing, chat falls back to classic.

The chat keeps a conversation with the configured LLM provider and streams
tokens as they arrive (OpenAI chat-completions SSE or Anthropic Messages SSE),
or uses a one-shot JSON tool protocol with `provider: opencode-server` (local
OpenCode login, no API key). The assistant can call harness tools in real time:

- runs: `list_runs`, `start_run`, `get_run`, `resume_run`, `rerun_stage`, `cancel_run`, `run_poc`
- results: `get_findings`, `get_clusters`, `get_pocs`, `get_chains`, `get_exploit`, `get_artefacts`
- researcher actions: `inject_finding`, `inject_artefact`, `update_gate`, `add_intervention`, `delete_artefact`
- code/graph: `graph_stats`, `graph_reachable`, `graph_symbol`, `graph_callers`, `graph_callees`, `read_file`, `analyze_trace`
- workspace: `list_dir`, `glob`, `grep`, `write_file`, `edit_file`, `apply_patch` (writes/edits/patches are approval-gated and restricted to the chat workspace unless `chat.allow_outside_workspace` is enabled)
- chat/session: `list_chat_sessions`, `set_model`, `set_provider`, `activate_credential`
- other: `list_events`, `list_credentials`, `shell`

Mutating tools show an approval preview (command/cwd/files) and can be
auto-approved with `--yolo`. Every chat turn, reasoning block and tool call is
recorded in the audit trail (`chat.request`, `chat.turn`, `chat.tool`,
`chat.reasoning`, `chat.response`) and persisted in SQLite
(`chat_sessions` / `chat_messages`) when `chat.persist` is enabled.
`vr-harness chat --resume <session-id|prefix>` resumes a conversation (also
`/session <id|new>`, `/sessions`, `/export [file]`, `vr-harness session
list|show|export|delete`, and `GET /api/chat/sessions`). Provider-exposed
reasoning/thinking blocks (OpenAI `reasoning_content`/`reasoning`, Anthropic
`thinking` blocks, local OpenCode JSON `reasoning` fields) are always stored in
the session/audit export and shown inline when `chat.show_reasoning` is true;
hidden chain-of-thought is never requested or invented.

Local slash commands work even without an LLM credential:

```
/run <target> [--auto] [--from-stage STAGE] [--max-slices N] [--hypothesis TEXT]
/resume [run_id] [--approve|--reject] [--note TEXT] [--auto]
/runs, /show [run_id], /findings, /clusters, /pocs, /chains, /exploit, /events
/recon [run_id], /slices [run_id], /artefacts [run_id] [--kind K] [--stage S]
/audit [run_id] [--stage S], /credentials, /model [name], /provider [name]
/sessions, /session [id|new], /export [path], /target [dir], /yolo, /clear, /help, /exit
```

The `apply_patch` assistant tool accepts standard `---`/`+++`/`@@` unified
diffs inside the workspace. `--resume SESSION_ID` (alias `--session`),
`--new-session` and `--list-sessions` manage persisted conversations from the
CLI.

Prefix a line with `!` to run a shell command directly (`!gcc ...`, `!ls`).
Useful chat flags: `--model`, `--provider`, `--no-tools`, `--no-stream`,
`--max-rounds N`, `--tool-details`, `--classic`, `--tui`/`--kiosk`. For
one-shot mode, quote arguments to slash commands so the chat parser receives
them as one prompt string.

### Optional kiosk Textual TUI (`--tui`)

The earlier full-screen Textual UI is still available with `--tui` / `--kiosk`:
built-in themes with the cyan `navi` accent (default `tokyo-night`, `/theme
[nord|gruvbox|...]`, saved per place in `<data_dir>/ui-theme.json`), bordered
side panels (Clock, Session, Pipeline, Runs, Clusters), streaming Markdown
log, tool cards, approval bar, `F2` panels, `F3` next run, `F4` tool details,
`Ctrl+Q` quit.

Install the `vr-harness` console script if desired:

```bash
pip install -e .
vr-harness --help
```

All commands accept `--config PATH`; by default data lives in
`~/.local/share/vr-harness` (override with `VR_HARNESS_DATA_DIR` or
`config.data_dir`).

### Interactive checkpoints

Without `--auto`, the pipeline pauses after each stage (when
`checkpoints: true`, the default):

```bash
python3 -m vr_harness run examples/vulnerable_sample
# -> status: awaiting_checkpoint, run id printed

python3 -m vr_harness show <run_id> --json          # inspect artefacts
vr-harness report <run_id> --format md -o report.md
vr-harness report <run_id> --format sarif -o report.sarif
vr-harness export <run_id> -o run-bundle.zip [--with-graph]
vr-harness rerun <run_id> poc --auto                # rerun a stage (clears downstream)
vr-harness cancel <run_id> --reason "stop"
vr-harness delete <run_id>                          # delete run + directory
vr-harness cleanup --max-age-days 30 --max-runs 50  # retention + PoC binary cleanup
vr-harness session list                             # persisted chat sessions
vr-harness trace -f asan.log --binary ./target      # parse ASan/GDB/leaks
vr-harness lab scaffold -o ./peer-lab --kind rdp-client --port 3389
vr-harness rules packs                              # built-in CWE/CVE pattern packs
vr-harness rules import pack.sarif                  # offline JSON/SARIF knowledge pack
vr-harness vocab show --target examples/vulnerable_sample
vr-harness graph changed --target ./repo --base HEAD~1
vr-harness run ./repo --auto --changed-only --git-base HEAD~1 --weight parser=2.0
vr-harness binary analyze ./program --disasm --cfg  # ELF/PE binary mode
vr-harness fuzz ./target --entry handle_input --max-seconds 10  # libFuzzer/AFL++ campaign
vr-harness build ./target --detect-only             # CMake/Meson/Ninja/bear/Make detection
vr-harness build ./target --stubs                   # build + generate dependency stub headers
vr-harness poc rerun <run_id> --poc poc-c-001 --repeat 3 --matrix
vr-harness poc minimize <run_id> --poc poc-c-001   # minimize reproducer/variant descriptor
vr-harness trace -f fuzz.log --symbol-file symbols.txt
vr-harness metrics --format prometheus             # aggregated metrics
vr-harness models --json                           # cached model capabilities
vr-harness db backup -o ~/vr-backup.db             # SQLite backup (also restore/check/migrate/recover)
vr-harness audit --verify                          # verify tamper-evident audit chain
vr-harness logs --limit 50                         # structured JSONL logs
vr-harness sandbox check -- echo hi                # sandbox plan/preview (bwrap/nsjail/container)
vr-harness sandbox approve --name echo --pattern 'echo .*' --key $VR_HARNESS_SANDBOX_KEY
vr-harness mcp list                                # optional MCP/plugin tools
python3 -m vr_harness clusters <run_id>             # etc.
python3 -m vr_harness resume <run_id> --approve     # next stage, pauses again
python3 -m vr_harness resume <run_id> --approve --auto   # finish all remaining
python3 -m vr_harness resume <run_id> --reject --note "why"
```

Inject a researcher finding before triage (at the checkpoint after `analysis`):

```bash
python3 -m vr_harness finding add <run_id> --json-data '{
  "title": "researcher observed length field",
  "function": "store_routing_token",
  "file": "vuln.c",
  "line": 21,
  "kind": "field_source",
  "field_name": "routing_token_len",
  "evidence": "s->routing_token_len = len;"
}'
```

Enter at a later stage with your own findings (e.g. go straight to triage):

```bash
python3 -m vr_harness run <target> --from-stage triage --auto \
  --finding-file finding_source.json --finding-file finding_sink.json

# Or enter at any later stage with injected artefacts (no findings required):
python3 -m vr_harness run <target> --from-stage chain --auto --no-agent \
  --artefact-file clusters_and_pocs.json

# Inject one artefact into an existing run (JSON from file, stdin, or --json-data):
python3 -m vr_harness artefact add <run_id> cluster --json-data \
  '{"id":"c-001","classification":"real","fields":["buf"],"functions":["f"]}'
```

## OpenCode-style provider subscriptions

### OpenCode Console (API key or Go subscription)

```bash
# Pay-as-you-go (default base: https://opencode.ai/inference)
python3 -m vr_harness credentials add opencode \
  --api-key oc_sk_... --kind subscription --model <model>

# Go subscription (base: https://opencode.ai/inference/go)
python3 -m vr_harness credentials add opencode \
  --api-key oc_sk_... --kind subscription --plan go --model <model> --label "Go"

# Or store only an env reference (never writes the secret to disk)
export OPENCODE_API_KEY=oc_sk_...
python3 -m vr_harness credentials add opencode --secret-env OPENCODE_API_KEY --plan go --model <model>
```

`OPENCODE_API_KEY` set in the environment is also picked up automatically
without adding a credential.

Check connectivity:

```bash
python3 -m vr_harness agent ping
```

How requests are routed (matching OpenCode Console docs):

| Provider/plan | Base URL | OpenAI-style path | Anthropic-style path |
| --- | --- | --- | --- |
| `opencode` paygo | `https://opencode.ai/inference` | `/openai/v1/chat/completions` | `/anthropic/v1/messages` |
| `opencode` Go | `https://opencode.ai/inference/go` | `/openai/v1/chat/completions` | `/anthropic/v1/messages` |
| `openai` | `https://api.openai.com/v1` | `/chat/completions` | — |
| `anthropic` | `https://api.anthropic.com` | — | `/v1/messages` |
| custom | `--base-url` | override `--chat-path`/`--messages-path` | override |

Every request sends a stable `x-opencode-session: ses_...` per run so Console
prompt cache routing is consistent. API keys use `Authorization: Bearer ...`;
Anthropic-style requests use `x-api-key` + `anthropic-version`.

Credentials are stored in `<data_dir>/credentials.json` with mode `0600`.
Secrets (and refresh tokens) are never returned by the CLI or HTTP API;
listings show only `secret_source`, `has_secret`, and `has_refresh_token`.
Multiple credentials per provider are supported with active-credential
switching:

```bash
python3 -m vr_harness credentials list
python3 -m vr_harness credentials activate <credential_id>
python3 -m vr_harness credentials remove <credential_id>
python3 -m vr_harness credentials add openai --api-key sk-... --base-url https://api.openai.com/v1 --model gpt-...
python3 -m vr_harness credentials add anthropic --api-key sk-ant-... --model claude-...
```

### Interactive OAuth / subscription login

`vr-harness credentials login` supports three interactive flows:

```bash
# 1. OpenCode local account/subscription login (wraps `opencode auth login`,
#    prints `opencode auth list`, and records a metadata credential)
python3 -m vr_harness credentials login opencode-server
python3 -m vr_harness credentials login opencode-server --opencode-target opencode

# 2. OAuth 2.0 device authorization grant (RFC 8628): prints URL + user code
python3 -m vr_harness credentials login my-provider --method device \
  --client-id <id> --device-url https://provider/device \
  --token-url https://provider/token --scope "api read"

# 3. Browser authorization code + PKCE with a local loopback callback
python3 -m vr_harness credentials login my-provider --method browser \
  --client-id <id> --authorize-url https://provider/authorize \
  --token-url https://provider/token --scope "api read"
# Use --no-browser to only print the URL; --redirect-host/--redirect-port to tune loopback.
```

Endpoints can instead be configured per provider so the flags can be omitted:

```json
{
  "oauth": {
    "providers": {
      "my-provider": {
        "client_id": "...",
        "device_authorization_endpoint": "https://provider/device",
        "authorization_endpoint": "https://provider/authorize",
        "token_endpoint": "https://provider/token",
        "scope": "api read"
      }
    }
  }
}
```

Successful login stores an `oauth`/`subscription` credential (with
`token_type`, `scope`, expiry metadata, and refresh token kept server-side in
the 0600 store) and makes it active; `credentials list --json` never prints
the access/refresh tokens. When a stored token has `expires_in`/`expires_at`
and a refresh token plus `token_endpoint`/`client_id` metadata, the harness
automatically refreshes it before use and persists the rotated tokens.

### Using your OpenCode login/subscription without API keys

OpenCode's own browser/OAuth login (`/connect` or `opencode auth login`) is not
exposed as a plain API key. Instead of a Console API key, the harness can use
the **local running OpenCode service and its saved login** (OpenCode Go / Go
Plus / Go Teams, ChatGPT/Codex, Claude, etc.) through the official one-shot
endpoint `/api/experimental/generate/text`:

```bash
# 1. Sign in to OpenCode once (already done if `opencode auth list` shows an account)
opencode auth login          # or /connect inside the OpenCode TUI (select OpenCode -> sign in)
#    or interactively through the harness: `vr-harness credentials login opencode-server`

# 2. Use the local OpenCode login instead of an API key
python3 -m vr_harness agent ping --provider opencode-server --model opencode-go/deepseek-v4.1-flash
python3 -m vr_harness chat --provider opencode-server --model opencode-go/deepseek-v4.1-flash

# Or put it in ~/.config/vr-harness/config.json / harness.json:
# { "provider": "opencode-server", "model": "opencode-go/deepseek-v4.1-flash" }
```

- No API key is needed or stored by `vr-harness`; `opencode-server` calls
  `opencode api post /api/experimental/generate/text` and reuses whatever
  account is signed in to the local OpenCode server (`opencode auth list`).
- With `model` omitted, the harness picks an OpenCode Go model from the local
  model list (preferring `opencode-go/deepseek-v4.1-flash` — DeepSeek V4.1
  Flash 1214), falling back to the OpenCode default model. Use `provider/model`
  form (and optional `#variant`, e.g. `opencode-go/deepseek-v4.1-flash#high`)
  to select a specific model; list
  models with `opencode api get /api/model`.
- Aliases accepted: `opencode-local`, `opencode-account`, `opencode-go-account`.
- The local OpenCode service must be reachable (the `opencode` CLI is on PATH;
  `opencode service status` / `opencode auth list` to check). If the selected
  model is a pay-as-you-go OpenCode API model with an empty balance while you
  have Go, the error hint will tell you to pick an `opencode-go/...` model.
- **Trade-off**: `/api/experimental/generate/text` is one-shot (not SSE
  streaming), so assistant replies appear when complete instead of
  token-by-token, and tool calling uses a JSON tool protocol over the prompt.
  The API-key providers still get native streaming and native function calling.

### Configuration

Config merges defaults <- `~/.config/vr-harness/config.json` <- `harness.json`
(or `.vr-harness.json`) in the target directory <- `--config PATH`. `{env:NAME}`
references are resolved. See `config.example.json`.

```json
{
  "provider": "opencode",
  "model": null,
  "plan": null,
  "data_dir": "~/.local/share/vr-harness",
  "checkpoints": true,
  "ui": { "theme": "workbench", "layout": "auto" },
  "chat": {
    "allow_outside_workspace": false, "workspace_roots": [],
    "show_reasoning": false, "persist": true,
    "max_tool_output_chars": 16000, "max_shell_timeout": 300,
    "web": {
      "enabled": false, "allow_private": false, "allowed_domains": [],
      "search_url": "https://html.duckduckgo.com/html/?q={query}", "timeout": 15
    }
  },
  "resilience": {
    "max_retries": 2, "backoff_seconds": 0.5, "max_backoff_seconds": 8.0,
    "max_retry_after": 30.0, "retry_statuses": [408,425,429,500,502,503,504],
    "respect_retry_after": true
  },
  "fallbacks": [],
  "pricing": {},
  "model_capabilities": {},
  "credentials": { "backend": "file" },
  "subagents": { "max_rounds": 4, "max_tool_calls": 8, "token_budget": 6000, "max_workers": 3 },
  "mcp": { "enabled": false, "servers": {} },
  "plugins": [],
  "sandbox": {
    "enabled": false, "backend": "auto", "network": false, "timeout": 60,
    "memory_mb": null, "cpus": null, "cpu_seconds": null, "pids_limit": null,
    "write_paths": [], "read_only_paths": [], "require_approved_profile": false,
    "approved_profiles": [], "profile_key_env": "VR_HARNESS_SANDBOX_KEY"
  },
  "server": {
    "auth_token": null, "auth_env": "VR_HARNESS_API_TOKEN",
    "csrf_token": null, "cors_origins": [], "run_timeout": 0,
    "job_workers": 2, "chat_stream": false
  },
  "retention": { "max_runs": 0, "max_age_days": 0, "keep_poc_binaries": false },
  "graph": {
    "parser": "auto",
    "compile_commands": null,
    "auto_compile_commands": true,
    "include_dirs": [],
    "defines": [],
    "clang_backend": "auto",
    "clang_args": [],
    "clang_timeout": 60,
    "jobs": 0,
    "cache_parsed": true,
    "cache_compile_commands": true,
    "changed_only": false,
    "git_base": null
  },
  "recon": { "weights": {}, "component_weights": {}, "entry_weights": {} },
  "agent": {
    "enabled": true, "timeout": 60, "max_tokens": 1500, "temperature": 0.2,
    "tool_loops": true, "poc_tool_loops": true, "chain_tool_loops": true,
    "exploit_tool_loops": true,
    "max_tool_rounds": 5, "max_tool_calls": 12, "token_budget": 0,
    "budget_seconds": 120, "max_output_chars": 12000,
    "allowed_tools": null,
    "target_actions_require_approval": true,
    "auto_approve_target_actions": false,
    "approved_target_actions": []
  },
  "analysis": {
    "max_slices": 50,
    "sources": [],
    "sinks": [],
    "rules": [
      {
        "id": "custom-rule",
        "title": "custom pattern",
        "cwe": "CWE-120",
        "patterns": ["regex"]
      }
    ],
    "packs": ["memory-safety", "injection", "crypto-secrets", "path-traversal", "tls-network", "cpp"],
    "knowledge_packs": [],
    "load_saved_vocab": true,
    "persist_agent_vocab": true,
    "save_vocab_in_target": false,
    "target_vocab": { "sources": [], "sinks": [], "rules": [] }
  },
  "poc": {
    "commands": { "function_or_field_or_cluster_id": "shell command with {run_dir} {target}" },
    "default_command": null,
    "auto_harness": true,
    "use_compile_commands": true,
    "harness_compile_flags": [],
    "build_command": null,
    "harness_length": 4096,
    "harness_variants": [0, 1, 2],
    "cflags": ["-g", "-O0", "-fsanitize=address", "-fno-omit-frame-pointer"],
    "sanitizer": null,
    "sanitizer_matrix": [],
    "asan_preset": null,
    "asan_options": {},
    "ubsan_options": {},
    "msan_options": {},
    "tsan_options": {},
    "env": {},
    "compile_timeout": 30,
    "timeout": 60,
    "build_system": null,
    "stub_headers": {},
    "stub_declarations": {},
    "mock_includes": [],
    "auto_stub_headers": false,
    "shims": [],
    "syscall_shim": null,
    "lifecycle": { "timeouts": [], "minimize_seconds": 4 },
    "success_regex": "AddressSanitizer"
  },
  "fuzz": {
    "enabled": false, "engine": "auto", "max_seconds": 10, "max_len": 4096,
    "max_entries": 4, "minimize": true, "minimize_seconds": 5,
    "seeds": [], "cflags": [], "include_dirs": []
  },
  "chain": { "verify": true, "verify_timeout": 60, "verify_command": null },
  "lab": {
    "backend": "local",
    "host": null, "user": null, "port": null, "key": null,
    "container": null, "image": null, "network": null, "workdir": ".",
    "setup_command": null, "build_command": null, "deploy_command": null,
    "snapshot_command": null, "restore_command": null, "teardown_command": null
  },
  "exploit": {
    "analyze_traces": true,
    "payload_steps": true,
    "verify_phases": true,
    "verify_command": null,
    "experiments": [],
    "aslr_probe": { "enabled": false, "samples": 3, "command": null },
    "lab": {
      "enabled": true,
      "adapter": false,
      "scaffold_peer": null,
      "setup_command": null,
      "compose_command": null,
      "exec_command": null,
      "timeout": 60
    }
  }
}
```

Live lab backends (`lab.backend`): `local`, `ssh`/`vm` (SSH command runner),
or `docker`/`podman` (existing container or ephemeral image with optional
`network` policy and target mount). `vr-harness lab scaffold -o DIR --kind
hostile-server|rdp-client|network-peer` writes a stdlib peer listener with
scripted responses/capture log, a client wrapper, `run_peer.sh`, and a
`lab.json` template; `exploit.lab.scaffold_peer` can also generate one per run
and substitute `{peer_dir}`, `{peer_port}`, `{peer_bind}`, `{peer_client}` into
setup/compose/exec templates. Set `exploit.lab.adapter: true` to execute lab
hooks through the configured adapter; shell/lab actions in chat remain
approval-gated.

Harness/dependency helpers: `poc.stub_headers` (`{header: {"includes":[],
"types":[],"declarations":[],"defines":[]}}` or raw text), `poc.mock_includes`
and `poc.auto_stub_headers` generate mock C headers (auto-detection probes the
compiler and skips standard headers); generated stubs are placed under
`<run_dir>/pocs/stubs` and added to harness compile flags. `poc.shims` /
`poc.syscall_shim` build an `LD_PRELOAD` interposition library (`deny`,
`return`, `forward`/`log` modes for common libc/socket functions) that is
preloaded for synthesized PoC runs. `vr-harness build DIR` detects and can run
CMake, Meson, Ninja, bear/Make or plain Make builds (config:
`poc.build_system` as a command list or `{configure, build}`) and reports the
generated `compile_commands.json`; peer/server scaffolds from `vr-harness lab
scaffold` cover the hostile-server/RDP-redirection lab pattern.

Bounded fuzzing (`fuzz.enabled`, default off; or `vr-harness fuzz TARGET`):
generates per-entry libFuzzer (`-fsanitize=fuzzer,address`) and AFL++ harnesses
under `<run_dir>/fuzz/entries/`, seeds a small corpus, runs a bounded campaign
(`fuzz.max_seconds`, `fuzz.max_len`, timeout-bounded), deduplicates crashes by
sanitizer signature/top frame, minimizes reproducers (`libFuzzer
-minimize_crash` with bounded delta-debugging fallback), stores
corpus/crash/minimized artifacts, and ingests unique crashes as `fuzz-*` PoC
artefacts plus dynamic sanitizer findings linked to matching clusters. The
`poc` stage summary reports `fuzz_crashes`/`seeds`.

PoC lifecycle: each PoC stores a deterministic per-cluster seed/input record
under `<run_dir>/pocs/seeds/<cluster>/`; baseline reruns append a bounded
`run_history` and `lifecycle.last_compare` (`deterministic`, normalized output
hash, sanitizer signature, diffs). CLI: `vr-harness poc rerun <run_id> ... 
[--repeat N] [--matrix]` (timeout/exit-code matrix), `poc minimize` (file
minimization for fuzz/reproducer PoCs, matched-variant descriptor for auto
harnesses), `poc matrix`, `poc seed`, `poc compare`. `poc.lifecycle.timeouts`
configures matrix timeouts. `vr-harness cleanup` removes compiled PoC binaries
and honours retention settings.

Chain/exploit validation: `chain.verify` (default true) executes ordered chain
phases in one bounded shell session (`<run_dir>/exploit/verify/<chain>/verify.sh`),
records per-phase return codes/output/traces, and compares measured effects
against predicted leak/write/corrupt effects (`effect_comparison`,
`verification_status`); `chain.verify_command` can override a phase command
with `{poc_command}`/`{phase}`/`{cluster_id}`/`{poc_id}`/`{target}`/`{run_dir}`.
The exploit stage parses leaks/pointers/heap-layout regions (with optional
symbol files), builds structured `payload_phase_configs`
(`<run_dir>/exploit/payload_configs.json`), auto-updates gates from explicit
`[vr-gate] <gate_id>=passed|failed <evidence>` lab output markers and
conservative trace evidence, runs opt-in bounded ASLR/heap-grooming
experiments (`exploit.experiments`), and persists a machine-readable gate
`state_machine`/`exploit_state.json` (transitions, current state, chain states).
Architecture-specific shellcode/ROP generation is intentionally not performed
automatically.

When the agent is unavailable (no credential, disabled, or provider error),
each agent stage records an `agent.skipped`/`agent.error` audit entry and falls
back to deterministic behaviour. The sample target disables the agent in its
`harness.json`.

## Pipeline stages

| Stage | Deterministic implementation |
| --- | --- |
| `graph` | Indexes C **and C++** files (`.c/.h/.cpp/.cc/.cxx/.hpp/.hh/.hxx`) into SQLite: functions (signatures, params, bodies, qualified names, template flags, language, line ranges), types/classes/struct fields, direct/method calls, function-pointer assignments, callback/parameter/array/field propagation and synthetic resolved call edges. Uses the **Clang AST** frontend by default: libclang (`clang.cindex`) when available for fast opaque AST traversal, otherwise `clang -Xclang -ast-dump=json -fsyntax-only` (`graph.clang_backend`: `auto`/`libclang`/`cli`), falling back to the lexical parser when a file fails. `compile_commands.json` is loaded from `graph.compile_commands` (path/list) and standard locations (`compile_commands.json`, `build/`, `out/`, `cmake-build-*/`, ...); for bare trees `graph.auto_compile_commands` (default `true`) synthesizes C/C++ entries from discovered include roots (`include`, `inc`, `includes`, plus `graph.include_dirs`), `graph.defines`, lightweight stubs rendered from CMake `*.h.in`/`*.hpp.in` templates, and unique in-tree header resolution for missing includes. Functions/types hidden by preprocessor guards in Clang ASTs are merged from a lexical pass so nothing is dropped. Parsed files and generated compile commands are cached by content hash/mtime under `<data_dir>/graph_cache` and `<data_dir>/compile_cache` (`graph.cache_parsed` / `graph.cache_compile_commands`); `graph stats` reports `cache_hits`/`cache_misses`, `languages`, `compile_commands` metadata, and `lexical_functions_merged`. `graph changed --target DIR [--base REF]` and `run --changed-only [--git-base REF]` restrict analysis to git-changed files/functions (working-tree/untracked supported). `graph.parser` can be `auto`, `clang`, or `lexical`; `graph.clang_args` / `graph.clang_timeout` / `graph.jobs` tune it. `graph stats` also reports `parsers`; `graph compile-commands --target DIR [-o compile_commands.json]` generates/merges a reusable compile database. Other queries: `graph reachable <fn> --files`, `graph symbol`, `graph callers/callees`. |
| `recon` | Detects entry points via non-static roots, exported/API symbols (`dllexport`/visibility/`*_EXPORT`/`WINAPI`/`VKAPI` etc.), expanded process/network/protocol/callback handler names, plus caller context, protocol hints (`rdp`, `tls`, `http`, `channel`, ...) and network-input reachability hints. Computes reachable working sets, component exposure ranking, threat model/attack surface, barrier map, researcher-weighted slices (`--weight KEY=VALUE` / `recon.weights` / `run` options `weights`, supporting `{weight,note}` feedback), and ordered slices (`s-001...`). |
| `slicing` | Selects bounded slices (top `analysis.max_slices`, optional slice filter, changed-only filtering), attaches researcher/agent hypotheses. |
| `analysis` | Per slice: fixed-point **interprocedural taint** with multi-line call argument parsing, branch/path condition guards and constant-feasibility checks, alias/points-to propagation, struct/nested-field and array-index sensitivity, callback/function-pointer call targets, and heap/object lifetime tracking (use-after-free/double-free + interprocedural parameter-free propagation); field source/sink split findings, unsafe API lens, fixed-buffer copy lens, format-string lens, integer-overflow allocation lens, built-in CWE/CVE pattern packs, JSON/SARIF knowledge-pack rules, and per-target saved vocabularies/rules. Optional agent vocabulary pass adds target-specific sources/sinks/rules, re-runs taint, and persists learned vocab for reproducibility. |
| `triage` | Clusters findings sharing fields, functions or locations; classifies clusters as `real`, `latent`, `mixed`, or `noise` with rationale; optional agent review. |
| `poc` | For each `real` cluster, auto-synthesizes a callable C **or C++** harness under `<run_dir>/pocs/` (includes the target source, renames target `main`, constructs typed arguments/structs/objects, initializes cluster fields/pointers, and dispatches candidate functions via `argv[1]`; C++ uses `.cpp`/`g++`/`clang++` and class object invocation). Configured `poc.commands[<function|field|entry|cluster>]` / `poc.default_command` still take precedence; otherwise (`poc.auto_harness`, default `true`) the harness is compiled with the configured sanitizer matrix (`poc.sanitizer`: `address`/`undefined`/`memory`/`thread`/`none`, or `poc.sanitizer_matrix` for multi-sanitizer runs) plus reuse of the graph's `compile_commands.json`/compile metadata flags (`-I`, `-D`, stub headers, `-std`/target flags), optional `poc.build_command`, `poc.cflags`, `poc.harness_compile_flags`, `poc.harness_compile_command` / `poc.harness_sources` / `poc.harness_include_dirs` for complex builds; cross-TU undefined references retry with `-Wl,--unresolved-symbols=ignore-all`. Sanitizer options presets (`poc.asan_preset`: `default`/`abort`/`leak`/`poison`/`strict`, `asan_options`/`ubsan_options`/`msan_options`/`tsan_options`, `poc.env`) are applied to the run environment. It runs across candidate functions and `poc.harness_variants`, confirms on `success_regex`, parses sanitizer stack traces into structured `sanitizer_trace`/`sanitizer_findings` evidence, stores per-cluster seeds and rerun history, optionally runs bounded fuzzing and ingests crashes (`fuzz.enabled`), and when the agent is enabled runs a bounded audited tool loop (restricted tool subset, round/time/tool-call/token budgets, approval required for `run_poc`) that can inspect/edit harnesses in the run `pocs/` directory and recompile/re-run. Uncompilable harnesses remain `planned` with compiler error recorded; non-matching runs are `rejected`/`error`. |
| `chain` | Combines only dynamically validated (`confirmed`) clusters into payload-oriented composition plans: classifies primitives/roles (leak, write, corruption, source), orders leak→write phases, attaches linked finding evidence, PoC harnesses/measurements, and a `payload_plan` with per-phase actions/payload hints/checks. Verifies phases in one bounded shell session, compares predicted vs measured effects, supports an optional approval-gated chain agent loop (`verify_chain`/`record_chain_note`, no arbitrary target commands), and persists verification/effect comparison artefacts + JSON. |
| `exploit` | Builds a gated workflow checklist (`lab-setup`, `primitive-measured`, `control-flow-hijack`, `info-leak`, `payload-composed`, `target-executed`), embeds `payload_composition` from chain phases with measurable `steps`/`leak_to_write` plans, parses ASan/GDB/leak traces into `trace_analysis`, optionally runs bounded ASLR probes, and supports live-lab automation via `exploit.lab` hooks/templates (`{target}`, `{run_dir}`, `{run_id}`, `{chain_id}`, `{cluster_ids}`, `{poc_ids}`, `{strategy}`, peer values) plus live adapters (`exploit.lab.adapter`) and peer scaffolds. Parses leaks/pointer chains/heap layout, generates structured payload phase configs, runs opt-in bounded ASLR/heap-grooming experiments, auto-updates gates from explicit lab output markers/trace evidence, and persists a machine-readable gate `state_machine` (`exploit_state.json`). When the agent is enabled, a bounded audited tool loop (restricted tool subset/budgets, `run_lab_command` approval-gated) can inspect gates/traces, run configured lab templates, and update gates; gates can only be marked passed/failed with non-empty measured evidence. |

### Agent layer

With a credential configured and `agent.enabled: true`, the agent is called at:

1. `slicing` — proposes one hypothesis per top slice.
2. `analysis` — proposes target-specific taint sources/sinks/rules (validated
   against identifiers in the codebase) that trigger a second taint pass.
3. `triage` — reviews heuristic cluster classifications.
4. `poc` — bounded tool loop (round/time/tool-call/token budgets):
   `get_pocs`, `get_clusters`, `get_findings`, `get_artefacts`, `read_file`,
   `edit_file` / `write_file` (restricted to the run's `pocs/` directory),
   `run_poc` (approval-gated target-side action), `analyze_trace`.
5. `chain` — bounded composition loop: `get_chains`, `get_pocs`,
   `get_clusters`, `get_artefacts`, `analyze_trace`, `verify_chain`
   (approval-gated single-session phase run), `record_chain_note`.
6. `exploit` — bounded gate-checked tool loop: `get_exploit`, `get_chains`,
   `get_pocs`, `get_artefacts`, `read_file`, `analyze_trace`,
   `run_lab_command` (configured setup/compose/exec templates only,
   approval-gated), `update_gate` (requires measured evidence),
   `add_intervention`.

Every request/response/error/skip, loop turn and tool result is stored in the
`audits` table (prompts, model, provider, base URL, credential id, session id,
usage, latency, error, reasoning where exposed) and emitted as
`audit.recorded` events. Disable loops with `agent.tool_loops`,
`agent.poc_tool_loops`, `agent.chain_tool_loops` or
`agent.exploit_tool_loops`; tune `agent.max_tool_rounds`,
`agent.max_tool_calls`, `agent.token_budget` (estimated token budget) and
`agent.budget_seconds`. `agent.allowed_tools` (list or per-stage map) restricts
each loop's tool subset. Target-side stage actions (`run_poc`, `verify_chain`,
`run_lab_command`) are denied by default and require human approval via a
pipeline `approval_handler`, `agent.approved_target_actions`, or explicit
`agent.auto_approve_target_actions`; approval decisions are audited. When a
Pipeline is constructed with `approval_handler=callable(stage, tool, args)`,
returning `True`/`{"approved": true}` grants the action.

### Chat tools, subagents, safety & provider resilience

- **Chat tools**: background jobs (`run_start`, `run_status`, `run_kill`;
  persisted in SQLite `jobs`), persistent shell sessions (`shell_session`),
  persistent Python scratchpad (`python_repl`), `apply_patch`, `run_poc` /
  `rerun_stage` / `cancel_run`, credential/model/provider switching, and
  optional `web_search` / `web_fetch` (`chat.web.enabled`; domain allowlist,
  private/loopback IP blocked unless `allow_private`).
- **Subagents & planning**: `spawn_subagents` runs bounded parallel read-only
  sub-investigations (`slice_analyst`/`poc_builder`/`exploit_experiment`/
  `general`) with own contexts, tool subsets, round/tool-call/token/time
  budgets and `chat.subagent` audit rows; `todo_write` + `/todos` persist a
  research task plan in chat session metadata.
- **Chat UX**: `/artefacts`, `/artefact`, `/diff`, `/audit`, `/recon`,
  `/slices`, `/tools`, `/timeline`, `/jobs`, `/job`, `/todos`, `/sessions`,
  `/session`, `/export`, `/model`, `/provider`; workbench Timeline sidebar
  tab and detailed approval previews (command/cwd/env/sandbox/timeout,
  affected files/diff stats, run arguments) with `approval_request` events.
- **Safe execution**: tool output is wrapped as
  `<untrusted_tool_output tool="...">...</untrusted_tool_output>` and the
  system prompt treats it strictly as data against prompt injection; mutating
  file tools are restricted to configured workspace roots
  (`chat.workspace_roots`); tool outputs/timeouts are capped
  (`chat.max_tool_output_chars`, `chat.max_shell_timeout`); mutating/external
  tools require approval and are audited.
- **Provider resilience**: transient HTTP 408/425/429/5xx, network and timeout
  errors are retried with exponential backoff and `Retry-After` handling
  (`resilience.*`); chat/agent loops fail over through `fallbacks` entries;
  usage is normalized with optional pricing cost accounting (`pricing`,
  `usage.recorded` audits); model capabilities are discovered/cached
  (`vr-harness models`, `/api/models`); `opencode-server` can optionally use a
  local HTTP streaming endpoint via `local_server_url`/`local_chat_path`,
  otherwise the CLI one-shot JSON tool-call protocol is used.
- **MCP/plugin bridge**: `mcp.servers` (stdio JSON-RPC `initialize`/
  `tools/list`/`tools/call`) and local `plugins` are exposed as dynamic chat
  tools with the same approval/audit/untrusted-output controls (`vr-harness
  mcp list|call`).
- **Credentials hardening**: `credentials.backend` / `VR_HARNESS_CREDENTIAL_STORE`
  supports `file`, `encrypted` (openssl AES-256-CBC/PBKDF2 `enc:v1:` values
  with 0600 key file or `VR_HARNESS_CREDENTIAL_PASSPHRASE`) and `keyring`
  (Python `keyring` or libsecret `secret-tool`). OAuth refresh-without-expiry
  is configurable (`oauth.refresh_without_expiry`, `refresh_interval_seconds`);
  HTTP device login: `POST /api/oauth/device/start` + `/api/oauth/device/poll`
  and `GET /api/oauth/providers`.
- **Sandboxing** (`sandbox.*`, `vr-harness sandbox check|run|approve|list`):
  optional bubblewrap/nsjail/docker/podman execution for chat shell, local lab
  adapter, exploit lab templates and PoC execution with network disable,
  memory/CPU/time/pids/nofile limits, writable-path allowlists and HMAC-signed
  approved command profiles (disabled by default).

## HTTP API + event stream

```bash
python3 -m vr_harness serve --host 127.0.0.1 --port 8765
```

Local service only by default; credentials are never returned in responses.
Additional endpoints: `GET /api/metrics` (`?format=prometheus`),
`GET /api/models`, `GET /api/jobs` / `GET /api/jobs/{id}`, `POST /api/jobs`,
`POST /api/jobs/{id}/cancel`, `POST /api/runs` with `async: true` (202 + job
id), `POST /api/chat` (`{message, stream?, session_id?, cwd?, provider?,
model?, auto_approve?}`; `stream: true` emits SSE), `PATCH
/api/runs/{id}/artefacts/{aid}` (merge or `replace: true`), `GET
/api/audit/verify`, `GET /api/oauth/providers`, `POST
/api/oauth/device/start`, `POST /api/oauth/device/poll`. List endpoints
support `limit`/`offset` pagination; optional CSRF token (`server.csrf_token` +
`X-CSRF-Token`) and CORS origin allowlist. Background jobs persist in SQLite
and run on worker threads (`server.job_workers`); startup recovers interrupted
runs/jobs and graceful shutdown cancels work and waits for workers/SSE streams.
Structured logs go to `<data_dir>/logs/harness.jsonl` (`vr-harness logs`);
metrics cover stage durations/statuses, tokens, tool calls, PoC outcomes,
clusters, gates, jobs and audit errors; audit rows form a SHA-256 hash chain
(`vr-harness audit --verify`, `/api/audit/verify`). Database maintenance:
`vr-harness db backup|restore|check|migrate|recover`.
Optional auth: set `server.auth_token`, `VR_HARNESS_API_TOKEN`, or
`vr-harness serve --auth-token ...`; clients send
`Authorization: Bearer <token>`, `X-API-Key`, or `?token=`. Optional
`server.cors_origins` enables CORS; `server.run_timeout` bounds runs
(seconds, cancellation is checked between stages and inside PoC loops).

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/info` | Service info, stages, data dir, auth_required |
| GET | `/api/health` | Health, run count, latest event seq |
| GET | `/api/event?since=<seq>&run=<id>&types=a,b` | SSE event subscription with replay + live tail + keepalives |
| GET | `/api/runs?limit=&offset=` | List runs (paginated) |
| POST | `/api/runs` | Start run `{target, auto?, from_stage?, hypotheses?, slice_ids?, max_slices?, findings?, artefacts?, agent_enabled?}` (`artefacts` injected before advancing) |
| GET | `/api/runs/{id}` | Run detail + artefacts grouped by kind |
| DELETE | `/api/runs/{id}` | Delete run, DB rows and run directory |
| POST | `/api/runs/{id}/cancel` | Cancel run `{reason?}` |
| POST | `/api/runs/{id}/rerun` or `/api/runs/{id}/stages/{stage}/rerun` | Rerun a stage `{stage?, auto?, clear_downstream?, keep_artefacts?}` |
| POST | `/api/runs/{id}/checkpoint` | `{action:"approve"|"reject", note?, auto?}` |
| GET | `/api/runs/{id}/artefacts?kind=&stage=` | List artefacts |
| GET | `/api/runs/{id}/artefacts/{artefact_id}` | Fetch one artefact |
| DELETE | `/api/runs/{id}/artefacts/{artefact_id}` | Delete an artefact |
| GET | `/api/runs/{id}/report?format=md|json|sarif` | Download generated report |
| GET | `/api/runs/{id}/export?with_graph=0|1` | Download portable run bundle (.zip) |
| POST | `/api/runs/{id}/artefacts` | Inject/upsert an artefact `{kind, stage?, artefact_id?, data?}` (or `{artefacts:[...]}` batch) |
| POST | `/api/runs/{id}/clusters` / `pocs` / `chains` / `slices` / `recon` / `exploit` | Per-artefact convenience injection (body is the artefact, or `{data, stage?, artefact_id?}`) |
| GET | `/api/runs/{id}/findings` / `clusters` / `pocs` / `chains` / `exploit` / `audit` | Stage outputs |
| POST | `/api/runs/{id}/findings` | Inject a researcher finding (or `{findings:[...]}` batch) |
| POST | `/api/runs/{id}/gates/{gate_id}` | `{status, evidence}` (evidence required for passed/failed) |
| POST | `/api/runs/{id}/interventions` | `{note}` researcher intervention record |
| GET/POST/DELETE | `/api/credentials`... | List/add/remove/activate provider subscriptions |
| GET | `/api/chat/sessions` / `/api/chat/sessions/{id}` | List persisted chat sessions / messages |
| GET/DELETE | `/api/chat/sessions/{id}/export` / `/api/chat/sessions/{id}` | Export/delete chat session trace |
| GET | `/api/audit?run=&stage=` | Audit trail |

Example SSE subscription:

```bash
curl -N "http://127.0.0.1:8765/api/event?since=0"
curl -N "http://127.0.0.1:8765/api/event?run=<run_id>&types=stage.started,checkpoint.requested,run.completed"
```

Events have a monotonically increasing `seq`, an event `type` (`run.created`,
`stage.started`, `stage.finished`, `stage.failed`, `checkpoint.requested`,
`checkpoint.resolved`, `finding.created`, `cluster.created`, `poc.created`,
`chain.created`, `exploit.updated`, `audit.recorded`, `credential.updated`,
`run.completed`, `run.failed`, ...), and JSON payload. SSE frames include
`id: <seq>`, `event: <type>`, `data: <json>`.

Example start a run:

```bash
curl -X POST http://127.0.0.1:8765/api/runs \
  -H 'Content-Type: application/json' \
  -d '{"target":"examples/vulnerable_sample","auto":true}'
```

Example entering directly at `chain`/`exploit` with injected artefacts (no
findings or graph stage required), or injecting a cluster/poc into an existing
run:

```bash
curl -X POST http://127.0.0.1:8765/api/runs \
  -H 'Content-Type: application/json' \
  -d '{"target":"examples/vulnerable_sample","from_stage":"chain",
       "artefacts":[
         {"kind":"cluster","id":"c-001","classification":"real","fields":["buf"]},
         {"kind":"cluster","id":"c-002","classification":"real","fields":["len"]},
         {"kind":"poc","cluster_id":"c-001","status":"confirmed"},
         {"kind":"poc","cluster_id":"c-002","status":"confirmed"}
       ]}'

curl -X POST http://127.0.0.1:8765/api/runs/<run_id>/clusters \
  -H 'Content-Type: application/json' \
  -d '{"id":"c-001","classification":"real","finding_ids":[],"functions":["f"],"fields":["buf"]}'
curl -X POST http://127.0.0.1:8765/api/runs/<run_id>/artefacts \
  -H 'Content-Type: application/json' \
  -d '{"kind":"slices","data":{"selected":[{"id":"s-001","entry":"f"}]}}'
```

## Layout

```
vr_harness/
  cli.py            CLI entrypoint
  chat.py           Interactive streaming chat session + harness tool calling
  workbench.py      Default Workbench Textual TUI (tabs, tools, themes, help, evidence)
  inline.py         Inline Rich + prompt_toolkit field-notes chat (--inline)
  tui.py            Legacy kiosk-style Textual TUI (--kiosk)
  tui_theme.py      Theme registration + per-place theme persistence
  config.py         Config loading/merging
  credentials.py    Provider subscription/credential store + resolution
  oauth.py          Interactive OAuth device-code + browser PKCE loopback flows
  provider.py       OpenAI/Anthropic-compatible HTTP client
  agent.py          Audited agent wrapper + JSON parsing
  store.py          SQLite runs/events/artefacts/audits
  graph.py          C/C++ indexer, SQLite graph, parse cache, queries
  clang_frontend.py Optional Clang AST frontend (libclang/CLI, C++ namespaces/classes/templates, compile_commands/stub cache, lexical fallback)
  gitdiff.py        Git changed-file/range context for changed-only analysis
  recon.py          Entry points, exports, network/protocol hints, weights, threat model, slices
  analysis/         Taint/dataflow/lifetime + lenses + vocabulary + pattern packs/knowledge import
  triage.py         Clustering + classification
  poc.py            C/C++ harness synthesis + compile_commands/build flags + sanitizer matrix + auto validation
  binary.py         Optional ELF/PE binary mode (symbols/imports/strings/disasm/CFG)
  poc.py            Also per-cluster seeds, deterministic rerun/compare, timeout matrix, minimization
  fuzz.py           libFuzzer/AFL++ harness generation, bounded campaigns, dedup/minimization, crash ingestion
  harness.py        Build-system integration, dependency stub headers, LD_PRELOAD/syscall shims
  sandbox.py        Optional bwrap/nsjail/container sandbox + signed approved command profiles
  jobs.py           Persistent background job queue for the HTTP server
  observability.py  Structured JSONL logs, aggregated/Prometheus metrics, audit chain helpers
  mcp.py            Optional MCP stdio JSON-RPC + local plugin tool bridge
  models.py         Model capability discovery + TTL cache
  usage.py          Token-usage estimation + optional pricing/cost accounting
  chain.py          Validated-cluster composition plans + single-session phase verification
  exploit.py        Gated exploit checklist, auto gate updates, state machine, payload configs, lab automation
  trace.py          ASan/MSan/TSan/UBSan/GDB/leak parsing, heap/pointer layouts, symbol files, ASLR experiments
  lab.py            Local/SSH/VM/container lab adapter + hostile peer scaffold
  sessions.py       Persisted chat session listing/export helpers
  maintenance.py    Run retention cleanup + PoC binary cleanup
  report.py         Markdown/JSON/SARIF reports + run bundle export
  pipeline.py       Stage orchestration, checkpoints, agent loops, cancellation, event emission
  server.py         HTTP API + SSE + auth/cancel/rerun/delete/chat-session routes
  util.py           Helpers
examples/vulnerable_sample/
tests/test_smoke.py   (3 smoke/integration tests covering critical paths)
TODO.md
```

## FreeRDP-scale validation

Measured on a shallow clone of FreeRDP (1,901 `.c`/`.h` files; with
auto-generated compile commands and clang AST parsing: **16,807 functions,
2,595 types, 53,505 call edges — 7,100 synthetic function-pointer edges**):

- **Graph indexing**: **~81 s** with auto-generated compile commands + libclang
  in a process pool (`graph.jobs=8`): 1,901 generated compile entries, 14
  rendered CMake header stubs, **1,453/1,901 files (76%) parsed with clang
  AST**, 448 lexical fallback, 779 preprocessor-hidden functions and 165 types
  merged from the lexical pass. Before auto compile-command synthesis only
  1/1,901 files got a clang AST. The lexical fast path (`parser: lexical` or
  `auto_compile_commands: false`) remains ~42 s.
- **Recon**: ~1.0 s for 1,902 entries / 1,902 compact ranked slices across
  1,485 components (SCC condensation + bitset reachability; slices hydrated on
  demand for selected slices).
- **Analysis**: ~19 s for 2 top slices (interprocedural taint uses a pre-parsed
  worklist dataflow).
- **Full pipeline** (`--auto --no-agent --max-slices 2`): completed in **~109 s**
  total — 3,808 findings → 263 clusters (115 real, 146 latent, 2 noise),
  115 synthesized planned PoC harnesses (compile failures recorded for
  multi-file FreeRDP targets without configured build flags), 0 chains. The run
  exercised every stage end-to-end on FreeRDP without errors.
- **Memory**: parent process stayed modest; clang AST workers add per-process
  memory during parsing (bounded by `graph.jobs`).

## Known limitations / next steps

- C/C++ indexing prefers the Clang AST frontend with lexical fallback. Bare
  source trees get heuristic compile commands (discovered include roots, optional
  `graph.include_dirs` / `graph.defines`, and stubs rendered from CMake
  `*.h.in`/`*.hpp.in` templates), which covers many files, but files needing
  external SDKs/generated project-specific headers still fall back to lexical;
  supply `compile_commands.json` (or `graph.compile_commands`) for best AST
  accuracy. C++ support covers namespaces, classes/methods, templates and
  C++ taint sources/sinks; C++ PoC harnesses use `.cpp`/C++ compilers and
  class-object invocation.
- Binary mode (`vr-harness binary ...`) is deliberately separate from the
  source pipeline and relies on binutils/gdb when available (`objdump`/
  `llvm-objdump`, `readelf`, `nm`, `strings`, `gdb`) with pure-Python fallbacks
  for format detection and printable strings; it does not lift binaries into
  the taint graph.
- UBSan is supported with GCC/Clang; MSan/TSan require the corresponding
  Clang runtime libraries. `poc.sanitizer_matrix` records each requested
  sanitizer run and its structured trace evidence. `--unresolved-symbols=
  ignore-all` cross-TU fallback can produce an executable that still fails at
  load time when required external symbols are actually missing.
- Git changed-only mode filters slice functions and findings to functions whose
  source ranges changed (working tree, untracked files, or `base..HEAD`), so
  full interprocedural context outside changed functions is intentionally
  reduced for speed.
- Auto-synthesized PoC harnesses `#include` the cluster function's source file
  and compile standalone with ASan, reusing graph `compile_commands.json` /
  metadata flags (include dirs, defines, stubs, `-std`/target flags) and
  falling back to ignoring unresolved cross-TU symbols. For complex projects
  still supply `poc.build_command`, `poc.harness_compile_command`,
  `poc.harness_sources`, `poc.harness_include_dirs` or a configured
  `poc.commands` entry; otherwise the harness is written as a starting point
  and recorded as `planned` with the compiler error.
- Taint is interprocedural across the call graph with field source/sink linking,
  intentionally recall-oriented; call argument parsing is line-based, so
  multi-line calls are only partially propagated.
- Large slices can contain thousands of functions; use `analysis.max_slices`
  and `/slice`/`--slice` filters or narrower targets to bound analysis time.
- `chain`/`exploit` compose validated primitives with structured leak→write
  payload steps, verify phases in one bounded shell session (not a single
  compiled process), parse leaks/pointer layouts/symbolize addresses (local
  tools or `--symbol-file`), and persist an exploit state machine. They support
  opt-in lab adapters/peer scaffolds and bounded ASLR/heap-grooming experiments,
  but do not generate architecture-specific shellcode/ROP payloads
  automatically; gates require measured evidence. Fuzzing is bounded and only
  runs when `fuzz.enabled`/`vr-harness fuzz` is requested; crash finding quality
  depends on the available compiler/sanitizer runtime (libFuzzer via clang, AFL++
  when installed). Build integration runs configured/detected commands only and
  does not install SDKs; generated dep stubs/shims are minimal helpers, not full
  implementations of external dependencies.
- Live lab adapters execute configured commands on local, SSH/VM, or
  docker/podman backends; they do not provision VMs or full network topologies
  automatically. The generated hostile-server/peer scaffold is a lab starting
  point, not an RDP protocol implementation.
- Web/MCP/plugin tools are opt-in and their output is untrusted data; local
  plugins and MCP servers execute local commands with the user's permissions
  (approval-gated in chat). Sandboxing is opt-in and depends on installed
  backends (`bwrap`, `nsjail`, `docker`/`podman`); container images/SDKs are
  not provisioned automatically, and approved profiles require a configured
  HMAC key. Encrypted credential storage requires the `openssl` CLI; keyring
  storage requires Python `keyring` or libsecret `secret-tool`.
- Chat persistence stores full message dicts, tool traces and provider-exposed
  reasoning in SQLite (`chat_sessions`/`chat_messages`) plus audit events;
  hidden model chain-of-thought is never available or displayed.
- OAuth tokens with expiry metadata are refreshed automatically using the
  stored refresh token + token endpoint/client ID; providers that do not return
  `expires_in` or do not support refresh tokens require re-running
  `credentials login` when the access token expires. API-key credentials still
  take tokens/API keys or env references.
- `opencode-server` `/api/experimental/generate/text` is one-shot (no SSE), so
  chat replies appear when complete; tool calling uses the JSON tool protocol
  and reasoning/tool-call feedback is parsed when the local response includes
  it. API-key providers use streaming SSE and native tool calls (`--no-stream`
  uses the non-streaming response path).
