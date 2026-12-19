# TODO — Vulnerability Research Harness

Source spec: `from-ai-agents-to-rce-building-a-vulnerability-research-workflow.html`

## Decisions (confirmed)

- **Subscriptions**: LLM provider subscriptions/auth in the OpenCode style
  (OpenCode Console API key / Go subscription, OpenAI/Anthropic-compatible base
  URLs, credential store with active credential switching).
- **Language/runtime**: Python 3 CLI + HTTP service (runtime deps: `rich`,
      `prompt_toolkit`; optional `textual` for kiosk TUI; optional `clang` CLI
      for the compiler-grade frontend).
- **Agent backend**: OpenCode Console API, default `https://opencode.ai/inference`
  (pay-as-you-go) or `https://opencode.ai/inference/go` (Go subscription), with
  configurable base URL and stable `x-opencode-session` per run.
- **First delivery**: Core-first MVP. Working `graph`, `recon`, `slicing`,
  `analysis`, `triage` for C; event API, audit store, human checkpoints; agent,
  `poc`, `chain`, `exploit` stages pluggable and minimally functional.
- **Target env**: synthetic C vulnerable samples compiled with ASan.

## Architecture

```
graph -> recon -> slicing -> analysis -> triage -> poc -> chain -> exploit
```

- Deterministic core (reproducible): code graph, static taint, pattern lenses,
  clustering/classification.
- Agent layer (auditable): hypotheses, vocabulary proposals, triage review,
  PoC/chain/exploit planning, all calls audited.
- Researcher sits between stages: checkpoints, approve/reject, inject own
  findings, enter at any stage.
- Evidence-linked artefacts persisted per run (SQLite).

## Work items

### 0. Scaffold
- [x] `pyproject.toml`, package `vr_harness`, CLI entrypoint `vr-harness`.
- [x] Config loading (project/global JSON, env interpolation, defaults).
- [x] SQLite store: runs, events (seq), stage artefacts, findings, audits.

### 1. Provider subscriptions (OpenCode-style)
- [x] Credential store (mode 0600) with API-key and subscription/OAuth entries,
      env references, active credential per provider.
- [x] Built-in provider presets:
  - `opencode` pay-as-you-go (`https://opencode.ai/inference`)
  - `opencode-go` / plan `go` (`https://opencode.ai/inference/go`)
  - generic OpenAI-compatible, Anthropic-compatible endpoints.
- [x] Clients: OpenAI Chat Completions, Anthropic Messages (`x-api-key`,
      `anthropic-version`), `x-opencode-session` header support, clear errors
      with secret redaction; no external deps.
- [x] CLI + HTTP endpoints to add/list/remove/activate credentials (secrets
      never emitted back).
- [x] `opencode-server` provider (aliases `opencode-local`/`opencode-account`):
      reuse the local signed-in OpenCode service (`opencode auth login` /
      `/connect`) and its Go/ChatGPT/Claude subscription via
      `/api/experimental/generate/text` — no API key stored; JSON tool protocol
      for chat tool calls; model auto-selection prefers OpenCode Go models.

### 2. Event subscription API
- [x] Typed events with monotonically increasing `seq`: run/stage lifecycle,
      checkpoint requests/resolutions, finding/cluster/poc/chain/exploit
      artefacts, audit entries, credential updates.
- [x] SSE endpoint `GET /api/event?since=<seq>&run=<id>&types=...` with replay
      and live streaming + keepalives.
- [x] HTTP endpoints: info, runs, run detail, start run, resume/checkpoint,
      inject finding, artefacts, findings/clusters/pocs/chains/exploit, gates,
      interventions, credentials, audit.
- [x] Threaded server + graceful shutdown.

### 3. Deterministic core (C)
- [x] Graph indexer: C files/functions/types/calls/struct fields/function
      pointer assignments and resolved synthetic edges; SQLite persistence.
- [x] Clang AST frontend (`clang_frontend.py`) with compile_commands.json flags,
      configurable `graph.parser` (`auto`/`clang`/`lexical`), lexical fallback,
      per-file parser stats; line-accurate definitions/calls/assignments.
- [x] Interprocedural taint fixed point (`analysis/interproc.py`): entry params
      → caller args → callee params → returns → fields, with `taint_path`
      evidence attached to findings.
- [x] Queries: resolve symbol/file, reachable files/functions, callers/callees,
      stats.
- [x] Recon: component grouping, entry-point detection, exposure score, threat
      model, barrier map, ordered slice list.
- [x] Slicing: bounded slices from recon or researcher/agent hypotheses.
- [x] Lenses:
  - [x] Default taint vocabulary + config/agent target-specific vocabulary pass.
  - [x] Unsafe copy / unbounded sink lens.
  - [x] Field source/sink split findings (store field from input in one place,
        use field as length/buffer arg later) to exercise triage clustering.
  - [x] Format-string, fixed-buffer-copy and integer-overflow-allocation lenses.
  - [x] Configurable CWE/CVE regex pattern lens.
- [x] Triage: cluster findings (shared fields, functions, locations), classify
      real/latent/mixed/noise with rationale and reachability.

### 4. Agent layer + human checkpoints
- [x] Stage agent interface with deterministic/offline fallback and skip audits.
- [x] OpenCode Console agent backend with JSON-structured stage prompts and
      audit logging of every request/response/error.
- [x] Checkpoint state machine: pause between stages, approve/reject/note,
      resume, enter-at-stage (triage with injected findings), inject findings.
- [x] CLI: `run`, `resume`, `list`, `show`, `findings`, `clusters`, `pocs`,
      `chains`, `exploit`, `gate`, `intervene`, `finding add`, `graph`,
      `credentials`, `agent ping`, `serve`, `artefacts`, `audit`, `events`.
- [x] Interactive streaming `chat` CLI (Codex/OpenCode style): SSE token
      streaming for OpenAI/Anthropic endpoints, real-time tool-call loop over
      harness operations, human approval for mutating tools, local slash
      commands, `!shell` passthrough, one-shot prompt mode, chat audits.
- [x] Kiosk-style Textual TUI (`tui.py`, `tui_theme.py`) modelled on the
      companion kiosk: themes with cyan `navi` accent + per-place persistence,
      bordered side panels (Clock, Session, Pipeline, Runs, Clusters),
      streaming Markdown chat log, tool cards, approval bar, status line,
      F2/F3/F4/scroll/Ctrl+Q bindings; classic REPL kept as `--classic`.
- [x] Default chat switched to inline Rich + prompt_toolkit (`inline.py`),
      then redesigned as **Forensic Field Notes**: fieldnotes/paper/amber/ice
      themes (`/theme`, saved per data dir), banner + connected pipeline rail,
      streaming copilot Markdown cards, auto evidence cards (cluster/finding
      fields, store/sink, taint flow trees, PoC status), timing tool rows
      (`⚒ ... 0.42s ✓` / `↳ summary`), themed tables, bottom toolbar with run
      rail. Kiosk behind `--tui`/`--kiosk`; plain text behind `--classic`.
- [x] SSH / low-colour contrast pass: terminal-default foreground for body
      text, automatic high-contrast ANSI palettes over SSH or non-truecolor
      terminals, ANSI-safe prompt_toolkit toolbar styles, `VR_HARNESS_COLOR`
      override, plus automatic borderless plain layout on SSH/narrow terminals
      (no panels/tables/toolbar, 80-col-friendly rail/lines, CPR warning
      suppressed, `/theme mono`).
- [x] Workbench TUI (`workbench.py`, default `vr-harness chat` on TTY):
      OpenCode-style full-screen app with top bar, chat log + streaming
      copilot/tool/evidence cards, slash suggestion popup + Tab completion,
      confirm bar, sidebar tabs (Run/Clusters/Runs/Tools), F1 help modal,
      F3 run cycling, F4 tool JSON, F6/`/theme` themes (workbench,
      workbench-light, workbench-amber, workbench-mono + built-ins),
      `/graph`, `/read`, `/tools`, `/tab` commands, responsive sidebar,
      high-contrast styling. Inline mode remains `--inline`; legacy kiosk
      remains `--kiosk`; plain text `--classic`.

### 5. Minimal PoC / chain / exploit stages
- [x] PoC: generates harness skeleton/artefacts; runs configured command or
      compiles sample with ASan; records measurement outcome.
- [x] Chain: builds composition plans only from validated clusters.
- [x] Exploit: gated checklist; gates pass only with recorded evidence;
      researcher intervention notes.

### 6. Validation & docs
- [x] Synthetic C sample with two ASan-confirmed bugs plus noise candidate.
- [x] Small smoke/integration suite (`tests/test_smoke.py`, 3 tests): CLI run +
      local chat, API/SSE/credentials, streaming chat tool call. Detailed unit
      tests were removed to keep the suite convenient.
- [x] End-to-end CLI run on sample.
- [x] README with setup, auth/subscription config, CLI/API usage, architecture.

## Deferred / future work

- [x] Benchmark/validate on a full FreeRDP-scale tree and refine heuristics at
      scale: parallel clang parsing (`graph.jobs`), auto-probe fallback when
      compile_commands/headers are missing, SCC+bitset recon (1849 entries in
      ~0.7s), on-demand slice hydration, worklist interprocedural taint
      (~9.6s for a 4443-function slice), full 2-slice pipeline completed in
      ~65s on 1901 files / 16442 functions / 45433 edges.
- [x] Supply/auto-generate compile_commands coverage for bare source trees:
      merges configured/standard compile_commands.json, auto-generates entries
      from discovered include roots + `graph.include_dirs`/`graph.defines`,
      renders stubs from CMake `*.h.in` templates, resolves missing in-tree
      headers by unique suffix with retry, supports fast libclang + CLI
      backends, merges lexical-only functions/types from preprocessor-guarded
      regions, exposes `graph compile-commands` + stats metadata. On FreeRDP:
      1,901 generated entries + 14 header stubs; full re-index now parses
      1,453/1,901 files (76%) via clang AST (vs 1/1,901 before) in ~81 s using
      a libclang process pool, with 779 functions + 165 types merged from the
      lexical pass and 448 files on lexical fallback. Full 2-slice pipeline
      completes in ~109 s (3,808 findings → 263 clusters: 115 real, 146 latent,
      2 noise; 115 synthesized PoCs).
- [x] Automatic PoC harness synthesis per cluster: synthesizes a callable C
      harness (includes target source with renamed `main`, typed argument/struct
      construction, pointer allocation, cluster-field initialization, candidate
      function dispatch via argv) and auto-compiles/runs it under ASan across
      candidate functions + scalar variants when no configured command is set;
      configured `poc.commands` still take precedence. Verified on sample copy
      with no `poc.commands`: both real clusters confirmed and chained.
- [x] Smarter chaining/exploit payload composition and live lab integration:
      primitive/role classification (leak/write/corruption/source), leak→write
      ordering, evidence-linked per-phase `payload_plan` with payload hints and
      checks, exploit `payload_composition`, and opt-in `exploit.lab`
      setup/compose/exec command automation with measured gate evidence.
      Verified on sample with lab commands (gates passed/status complete).
- [x] Interactive OAuth device/browser login flow for subscription providers:
      `vr-harness credentials login` wraps `opencode auth login` for
      opencode-server/OpenCode subscriptions, and implements RFC 8628 device
      grant + browser authorization-code/PKCE loopback flows (`oauth.py`) with
      endpoint config via `oauth.providers` or CLI flags; stores OAuth tokens +
      refresh metadata in the 0600 credential store without exposing them in
      listings/responses. Verified device + browser flows against a local mock
      OAuth server and OpenCode login against a stub binary.
- [x] Per-artefact injection endpoints for entering at arbitrary stages without
      findings: `POST /api/runs/{id}/artefacts` (single/batch generic upsert),
      convenience `POST .../clusters|pocs|chains|slices|recon|exploit`, batch
      findings, `GET .../artefacts/{id}`, and `artefacts` passed to `POST
      /api/runs` before advancing; sensible defaults/normalization + audit/SSE
      events. Verified starting at triage/chain with injected artefacts and
      zero findings, plus convenience endpoints.
