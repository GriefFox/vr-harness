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

- runs: `list_runs`, `start_run`, `get_run`, `resume_run`
- results: `get_findings`, `get_clusters`, `get_pocs`, `get_chains`, `get_exploit`
- researcher actions: `inject_finding`, `update_gate`, `add_intervention`
- code: `graph_stats`, `graph_reachable`, `read_file`
- other: `list_events`, `list_credentials`, `shell`

Every chat turn and tool call is recorded in the audit trail (`chat.request`,
`chat.turn`, `chat.tool`, `chat.response`).

Local slash commands work even without an LLM credential:

```
/run <target> [--auto] [--from-stage STAGE] [--max-slices N] [--hypothesis TEXT]
/resume [run_id] [--approve|--reject] [--note TEXT] [--auto]
/runs, /show [run_id], /findings, /clusters, /pocs, /chains, /exploit, /events
/credentials, /model [name], /provider [name], /target [dir], /yolo, /clear, /help, /exit
```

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
the access/refresh tokens.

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
  "graph": {
    "parser": "auto",
    "compile_commands": null,
    "auto_compile_commands": true,
    "include_dirs": [],
    "defines": [],
    "clang_backend": "auto",
    "clang_args": [],
    "clang_timeout": 60,
    "jobs": 0
  },
  "agent": { "enabled": true, "timeout": 60, "max_tokens": 1500, "temperature": 0.2 },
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
    "target_vocab": { "sources": [], "sinks": [], "rules": [] }
  },
  "poc": {
    "commands": { "function_or_field_or_cluster_id": "shell command with {run_dir} {target}" },
    "default_command": null,
    "auto_harness": true,
    "harness_length": 4096,
    "harness_variants": [0, 1, 2],
    "cflags": ["-g", "-O0", "-fsanitize=address", "-fno-omit-frame-pointer"],
    "compile_timeout": 30,
    "timeout": 60,
    "success_regex": "AddressSanitizer"
  },
  "exploit": {
    "lab": {
      "enabled": true,
      "setup_command": null,
      "compose_command": null,
      "exec_command": null,
      "timeout": 60
    }
  }
}
```

When the agent is unavailable (no credential, disabled, or provider error),
each agent stage records an `agent.skipped`/`agent.error` audit entry and falls
back to deterministic behaviour. The sample target disables the agent in its
`harness.json`.

## Pipeline stages

| Stage | Deterministic implementation |
| --- | --- |
| `graph` | Indexes C files into SQLite: functions (signatures, params, bodies, line ranges), types/struct fields, direct calls, function-pointer assignments and synthetic resolved call edges. Uses the **Clang AST** frontend by default: libclang (`clang.cindex`) when available for fast opaque AST traversal, otherwise `clang -Xclang -ast-dump=json -fsyntax-only` (`graph.clang_backend`: `auto`/`libclang`/`cli`), falling back to the lexical parser when a file fails. `compile_commands.json` is loaded from `graph.compile_commands` (path/list) and standard locations (`compile_commands.json`, `build/`, `out/`, `cmake-build-*/`, ...); for bare trees `graph.auto_compile_commands` (default `true`) synthesizes entries from discovered include roots (`include`, `inc`, `includes`, plus `graph.include_dirs`), `graph.defines`, lightweight stubs rendered from CMake `*.h.in` templates, and unique in-tree header resolution for missing includes. Functions/types hidden by preprocessor guards in Clang ASTs are merged from a lexical pass so nothing is dropped. `graph.parser` can be `auto` (default), `clang`, or `lexical`; `graph.clang_args` / `graph.clang_timeout` / `graph.jobs` (parallel workers, default `min(8, CPUs)`; `0`=auto, `1`=sequential) tune it. In `auto` mode without explicit compile commands a 12-file probe disables clang for the rest of the tree when files still fail (avoids wasted work). `graph stats` reports `parsers`, `compile_commands` metadata, and `lexical_functions_merged`. Run `graph compile-commands --target DIR [-o compile_commands.json]` to generate/merge a reusable compile database (stdout without `-o`). Other queries: `graph reachable <fn> --files`, `graph symbol`, `graph callers/callees`. |
| `recon` | Detects entry points (non-static roots + handler/recv/parse/read name patterns), computes reachable working sets, component exposure ranking, threat model, barrier map, ordered slices (`s-001...`). |
| `slicing` | Selects bounded slices (top `analysis.max_slices`, optional slice filter), attaches researcher/agent hypotheses. |
| `analysis` | Per slice: fixed-point **interprocedural taint** across calls (entry params → caller arguments → callee params → returns → fields, with `taint_path` evidence), field source/sink split findings, unsafe API lens, fixed-buffer copy lens, format-string lens, integer-overflow allocation lens, configurable pattern/CVE rules. Optional agent vocabulary pass adds target-specific sources/sinks/rules and re-runs taint. |
| `triage` | Clusters findings sharing fields, functions or locations; classifies clusters as `real`, `latent`, `mixed`, or `noise` with rationale; optional agent review. |
| `poc` | For each `real` cluster, auto-synthesizes a callable C harness under `<run_dir>/pocs/` (includes the target source, renames target `main`, constructs typed arguments/structs, initializes cluster fields/pointers, and dispatches candidate functions via `argv[1]`). Configured `poc.commands[<function|field|entry|cluster>]` / `poc.default_command` still take precedence; otherwise (`poc.auto_harness`, default `true`) the harness is compiled with ASan (`poc.cflags`, `poc.cc`, or `poc.harness_compile_command` / `poc.harness_sources` / `poc.harness_include_dirs` for complex builds), executed across candidate functions and `poc.harness_variants`, and confirmed on `success_regex` match (e.g. ASan). Uncompilable harnesses remain `planned` with the compiler error recorded; non-matching runs are `rejected`/`error`. |
| `chain` | Combines only dynamically validated (`confirmed`) clusters into payload-oriented composition plans: classifies primitives/roles (leak, write, corruption, source), orders leak→write phases, attaches linked finding evidence, PoC harnesses/measurements, and a `payload_plan` with per-phase actions/payload hints/checks. |
| `exploit` | Builds a gated workflow checklist (`lab-setup`, `primitive-measured`, `control-flow-hijack`, `info-leak`, `payload-composed`, `target-executed`), embeds `payload_composition` from chain phases, and supports optional live-lab automation via `exploit.lab.setup_command` / `compose_command` / `exec_command` (templates `{target}`, `{run_dir}`, `{run_id}`, `{chain_id}`, `{cluster_ids}`, `{poc_ids}`, `{strategy}`); successful lab commands record measured evidence and can pass `payload-composed`/`target-executed`. Gates can only be marked passed/failed with non-empty measured evidence. |

### Agent layer

With a credential configured and `agent.enabled: true`, the agent is called at:

1. `slicing` — proposes one hypothesis per top slice.
2. `analysis` — proposes target-specific taint sources/sinks/rules (validated
   against identifiers in the codebase) that trigger a second taint pass.
3. `triage` — reviews heuristic cluster classifications.

Every request/response/error/skip is stored in the `audits` table (prompts,
model, provider, base URL, credential id, session id, usage, latency, error)
and emitted as `audit.recorded` events.

## HTTP API + event stream

```bash
python3 -m vr_harness serve --host 127.0.0.1 --port 8765
```

Local service only by default; credentials are never returned in responses.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/info` | Service info, stages, data dir |
| GET | `/api/event?since=<seq>&run=<id>&types=a,b` | SSE event subscription with replay + live tail + keepalives |
| GET | `/api/runs` | List runs |
| POST | `/api/runs` | Start run `{target, auto?, from_stage?, hypotheses?, slice_ids?, max_slices?, findings?, artefacts?, agent_enabled?}` (`artefacts` injected before advancing) |
| GET | `/api/runs/{id}` | Run detail + artefacts grouped by kind |
| POST | `/api/runs/{id}/checkpoint` | `{action:"approve"|"reject", note?, auto?}` |
| GET | `/api/runs/{id}/artefacts?kind=&stage=` | List artefacts |
| GET | `/api/runs/{id}/artefacts/{artefact_id}` | Fetch one artefact |
| POST | `/api/runs/{id}/artefacts` | Inject/upsert an artefact `{kind, stage?, artefact_id?, data?}` (or `{artefacts:[...]}` batch) |
| POST | `/api/runs/{id}/clusters` / `pocs` / `chains` / `slices` / `recon` / `exploit` | Per-artefact convenience injection (body is the artefact, or `{data, stage?, artefact_id?}`) |
| GET | `/api/runs/{id}/findings` / `clusters` / `pocs` / `chains` / `exploit` / `audit` | Stage outputs |
| POST | `/api/runs/{id}/findings` | Inject a researcher finding (or `{findings:[...]}` batch) |
| POST | `/api/runs/{id}/gates/{gate_id}` | `{status, evidence}` (evidence required for passed/failed) |
| POST | `/api/runs/{id}/interventions` | `{note}` researcher intervention record |
| GET/POST/DELETE | `/api/credentials`... | List/add/remove/activate provider subscriptions |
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
  graph.py          C indexer, SQLite graph, queries
  clang_frontend.py Optional Clang AST frontend (libclang/CLI, compile_commands auto-generation, lexical fallback)
  recon.py          Entry points, exposure, threat model, slices
  analysis/         Taint + lenses + vocabulary
  triage.py         Clustering + classification
  poc.py            Harness skeleton + configured command runner
  chain.py          Validated-cluster composition plans
  exploit.py        Gated exploit checklist + interventions
  pipeline.py       Stage orchestration, checkpoints, event emission
  server.py         HTTP API + SSE
  util.py           Helpers
examples/vulnerable_sample/
tests/test_smoke.py   (3 smoke/integration tests)
TODO.md
```

## FreeRDP-scale validation

Measured on a shallow clone of FreeRDP (1,901 `.c`/`.h` files, 16,442
functions, 2,356 types, 45,433 call edges — 5,532 synthetic function-pointer
edges):

- **Graph indexing**: lexical fallback path measured ~42 s in `auto` mode on
  this machine (1,901 files, 1,901 generated compile-command entries + 14
  rendered header stubs). Before auto compile-command synthesis only 1/1,901
  files got a clang AST; with it, a 64-file FreeRDP sample parsed **53/64
  (83%)** via libclang. Attempting clang ASTs for most files trades longer
  indexing time for compiler-accurate functions/types/calls; set
  `graph.auto_compile_commands: false` or `graph.parser: lexical` for the fast
  lexical path. `graph.jobs` controls parallel workers (default up to 8).
- **Recon**: ~0.7 s for 1,849 entries / 1,849 compact ranked slices across 1,485
  components (previously per-entry BFS was minutes at this scale; now SCC
  condensation + bitset reachability). Slice function/file lists are hydrated
  on demand only for selected slices (~0.4 s for 10 large slices).
- **Analysis**: ~9.6 s for one full top slice (4,443 functions, 446 files),
  producing 1,956 candidate findings / 263 clusters; interprocedural taint uses
  a pre-parsed worklist dataflow instead of repeated whole-slice passes.
- **Full pipeline** (`--auto`, 2 top slices, agent disabled, no PoC commands):
  completed in **~65 s** total — 3,816 findings → 264 clusters (117 real,
  144 latent, 3 noise), 117 planned PoC skeletons, 0 chains. The run exercised
  every stage end-to-end on FreeRDP without errors.
- **Memory**: ~200 MB RSS during indexing/recon on the full tree.

## Known limitations / next steps

- C indexing prefers the Clang AST frontend with lexical fallback. Bare source
  trees get heuristic compile commands (discovered include roots, optional
  `graph.include_dirs` / `graph.defines`, and stubs rendered from CMake
  `*.h.in` templates), which covers many files, but files needing external
  SDKs/generated project-specific headers still fall back to lexical; supply
  `compile_commands.json` (or `graph.compile_commands`) for best AST accuracy.
- Auto-synthesized PoC harnesses `#include` the cluster function's source file
  and compile standalone with ASan, which works best for single-file/self-contained
  targets like the sample. For multi-file targets or projects with external
  dependencies, supply `poc.harness_compile_command` / `poc.harness_sources` /
  `poc.harness_include_dirs` or a configured `poc.commands` entry; otherwise the
  harness is still written as a starting point and recorded as `planned`.
- Taint is interprocedural across the call graph with field source/sink linking,
  intentionally recall-oriented; call argument parsing is line-based, so
  multi-line calls are only partially propagated.
- Large slices can contain thousands of functions; use `analysis.max_slices`
  and `/slice`/`--slice` filters or narrower targets to bound analysis time.
- `chain`/`exploit` compose validated primitives and support opt-in lab
  setup/compose/exec commands, but do not generate architecture-specific
  shellcode/ROP payloads automatically.
- OAuth login flows store tokens and refresh tokens, but automatic token
  refresh on expiry is not implemented yet (re-run `credentials login` if a
  token expires). API-key credentials still take tokens/API keys or env
  references.
- Chat history is in-memory for the session (individual turns/tool calls are
  persisted in the audit log); `chat` expects a provider that supports streaming
  SSE and tool calling (`--no-stream` uses the non-streaming response path).
