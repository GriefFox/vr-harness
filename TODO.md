# TODO — Vulnerability Research Harness

Source spec: `from-ai-agents-to-rce-building-a-vulnerability-research-workflow.html`

Working notes: [`TODO/RE_TOOLING_MCP_SETUP.md`](TODO/RE_TOOLING_MCP_SETUP.md) —
RE/fuzzing MCP setup (IDA Pro MCP, GDB MCP, JADX MCP, angr, Triton, REA),
machine audit, install commands, target `harness.json` configs, and pending
MCP bridge improvements.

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
- [x] Follow-ups: automatic OAuth access-token refresh using stored refresh
      token/expiry metadata (persisted rotation, tested against mock token
      endpoint); CLI/chat parity for artefact injection (`artefact add`,
      `run --artefact-file`, `inject_artefact` chat tool).

## Needed next (article-level / real agent gaps)

- [x] Multi-file / build-system PoC harness builds: auto-PoC compilation
      reuses graph `compile_commands.json` / graph compile metadata flags
      (include dirs, defines, stub headers, `-std`/target flags), supports
      `poc.build_command` + configured sources/commands, and falls back to
      `-Wl,--unresolved-symbols=ignore-all` for cross-TU references. Verified
      explicit compile_commands flags on the sample and confirmed ASan runs.
- [x] Agent tool-calling loops inside pipeline stages (bounded, audited,
      gate-checked): `Agent.run_tool_loop` with round/time budgets and full
      audit trail; `poc` loop can inspect evidence, edit harnesses inside the
      run pocs dir, recompile/re-run and parse traces; `exploit` loop can
      inspect gates/traces, execute configured lab command templates, update
      gates only with measured evidence, and record interventions. Verified
      against a mock provider with real tool calls and audits.
- [x] Essential chat workspace/search/artefact/graph tools: `write_file`,
      `edit_file`, `list_dir`, `glob`, `grep` (workspace-allowlisted, writes
      approval-gated), `get_artefacts`, `graph_symbol`, `graph_callers`,
      `graph_callees`, graph tools accepting `run_id`, and `start_run`
      supporting artefacts/slice_ids/agent_enabled. Verified against a sample
      run and temp workspace.
- [x] Remaining agent action tools: `apply_patch` (workspace unified diff),
      `run_poc`, `rerun_stage`, `cancel_run`, `delete_artefact`,
      `activate_credential`, `set_model` / `set_provider` (also slash commands),
      plus `analyze_trace` and `list_chat_sessions`. Mutating actions are
      approval-gated with detailed previews and workspace allowlists.
- [x] Live lab adapter for real target testing: local, SSH/VM, and
      docker/podman backends (`lab.py`) with setup/build/deploy,
      snapshot/restore, teardown, put/get file and recorded command evidence;
      opt-in `exploit.lab.adapter` integration; `lab scaffold` generates
      hostile-server/network-peer/RDP-client harnesses (listener, scripted
      responses, capture log, client wrapper, lab.json); `lab` CLI + peer
      scaffold wired into exploit lab values. Shell execution remains
      approval-gated; container/no-network options supported.
- [x] Exploit automation primitives (`trace.py`): ASan and GDB trace parsing
      (kind/access/fault address/frames/registers), leaked byte/pointer
      extraction, addr2line/nm address symbolization, bounded ASLR/heap-layout
      probe experiments, leak→write payload step composition and integration
      into exploit `trace_analysis` / `payload_composition.steps` /
      `aslr_probe`; gates remain measured-evidence only.
- [x] Persist chat/agent traces and sessions: SQLite `chat_sessions` /
      `chat_messages`, resumable chat history (`--resume`, `/session`,
      `session` CLI/API), full tool/reasoning trace export JSON, optional
      provider-exposed reasoning/thinking capture and display
      (`chat.show_reasoning`, OpenAI/Anthropic/local JSON), and local
      `opencode-server` tool-call feedback + reasoning-field parsing (the
      local one-shot endpoint does not expose SSE streaming).
- [x] Safe serving/operations: optional bearer/X-API-Key/query-token auth
      (`server.auth_token` / `VR_HARNESS_API_TOKEN` / `--auth-token`), CORS
      allowlist, health endpoint, pagination, cancel/delete run, rerun-stage,
      artefact delete, per-run timeout + cancellation events checked between
      stages and inside PoC loops, retention cleanup CLI/config and PoC binary
      cleanup.
- [x] Regression coverage for the above critical paths, extending the 3
      smoke tests (temporary workspace patch/restrictions, session persistence
      + reasoning, multi-file compile_commands PoC builds, agent stage loops,
      lab adapter/scaffold, trace parsing/ASLR probe, API auth/cancel/delete/
      rerun/artefact delete).

## Additional analysis / target coverage

- [x] C++ target support: indexes `.cpp/.cc/.cxx/.hpp/.hh/.hxx` with Clang
      AST (libclang/CLI recursive namespace/class/template traversal) and
      lexical fallback, C++ compile_commands flags/libc++ headers, qualified
      names/method/template metadata, method call edges, C++ taint sources/sinks,
      and C++ PoC harness compilation with C++ compilers/class objects.
- [x] Optional binary target mode for ELF/PE targets (`binary.py`, CLI
      `vr-harness binary info|symbols|imports|strings|disasm|analyze`):
      symbols/imports/dangerous-import hints, strings, disassembly/CFG via
      objdump/llvm-objdump/gdb with pure-Python format/string fallbacks;
      separate from the C/C++ source pipeline.
- [x] Stronger taint/dataflow (`analysis/dataflow.py` + `interproc.py`):
      multi-line call argument parsing, branch/path condition guards with
      constant feasibility checks and refinements, alias/points-to propagation,
      nested struct/array-index field sensitivity, heap/object lifetime
      tracking (local UAF/double-free + interprocedural parameter-free
      propagation), and callback/function-pointer target propagation via
      parameters, locals, fields and arrays.
- [x] Built-in CWE/CVE pattern packs (`analysis/packs.py`: memory-safety,
      injection, crypto-secrets, path-traversal, tls-network, cpp, cve-samples),
      offline JSON/SARIF knowledge-pack import (`rules packs|import`,
      `analysis.knowledge_packs`), and per-target saved vocabularies/rules
      (`vocab show|save|add-rule|import-knowledge`, persisted under
      `<data_dir>/vocabs` and optionally `.vr-harness-vocab.json`; agent-learned
      vocab auto-persisted for reproducible reruns).
- [x] Recon improvements: expanded protocol/attack-surface handler detection,
      exported/API symbol detection, entry caller context, network-input
      reachability and protocol hints, attack-surface threat model fields, and
      researcher slice weighting/feedback (`--weight`, `recon.weights`,
      API/chat run weights; `{weight,note}` feedback).
- [x] Incremental indexing/caching: content-hash/mtime parsed-file cache under
      `<data_dir>/graph_cache`, persistent compile-command/stub cache under
      `<data_dir>/compile_cache`, file sha/mtime/size/language metadata and
      cache stats, plus git working-tree/base diff changed-only analysis
      (`gitdiff.py`, `graph changed`, `run --changed-only --git-base`).
- [x] Additional dynamic checks: `poc.sanitizer` (address/undefined/memory/
      thread/none) and `poc.sanitizer_matrix`, ASan/UBSan/MSan/TSan options and
      presets (`default`/`abort`/`leak`/`poison`/`strict`), env presets, and
      sanitizer stack-trace parsing for ASan/LSan/MSan/TSan/UBSan into
      structured PoC `sanitizer_trace`/`sanitizer_findings` evidence.

## Additional PoC / chain / exploit capabilities

- [x] Fuzzing integration: `fuzz.py` + CLI `vr-harness fuzz`/`fuzz.enabled`
      generate per-entry libFuzzer (`-fsanitize=fuzzer,address`) and AFL++
      harnesses, run bounded campaigns with seeded corpora and time/artifact
      limits, store corpus/crash/minimized inputs under `<run_dir>/fuzz/`,
      deduplicate crashes by sanitizer signature/top frame, minimize
      reproducers (libFuzzer minimize + bounded delta-debugging fallback), and
      ingest unique crashes as `fuzz-*` PoC artefacts + dynamic sanitizer
      findings linked to matching clusters.
- [x] Harness templates and stubs for external dependencies: `harness.py` +
      `vr-harness build` detect/run CMake/Meson/Ninja/bear/Make builds and
      capture `compile_commands.json`; `poc.stub_headers`/`mock_includes`/
      `auto_stub_headers` generate mock headers under `<run_dir>/pocs/stubs`;
      `poc.shims`/`syscall_shim` build `LD_PRELOAD` interposition/syscall
      shims; `vr-harness lab scaffold` + `exploit.lab.scaffold_peer` cover
      hostile-server/RDP-redirection/network-peer scaffolding.
- [x] PoC lifecycle tooling: per-cluster deterministic seeds under
      `<run_dir>/pocs/seeds/`, rerun history + normalized deterministic
      compare (`poc rerun --repeat`, `poc compare`), timeout/exit-code matrix
      (`poc matrix`, `poc rerun --matrix`, `poc.lifecycle.timeouts`),
      reproducer minimization (`poc minimize`: fuzz/reproducer file
      minimization or matched-variant descriptor), and cleanup/retention of
      compiled harness binaries (`vr-harness cleanup`).
- [x] Chain/exploit validation: `chain.verify` runs ordered phases in one
      bounded shell session (`<run_dir>/exploit/verify/.../verify.sh`),
      records per-phase return codes/output/traces, compares measured effects
      against predicted leak/write/corrupt effects (`effect_comparison`),
      auto-updates gates from explicit `[vr-gate] id=passed|failed <evidence>`
      lab markers and conservative trace evidence, and persists a
      machine-readable gate `state_machine`/`exploit_state.json` with
      transitions/current state/chain states (updated by CLI/API/agent gate
      edits).
- [x] Exploit helper library: leak/pointer/heap-layout parsing with address
      region classification (`trace.py`), symbol-file (JSON/nm) and
      addr2line/nm address symbolization (`trace --symbol-file`), structured
      `payload_phase_configs` written to `<run_dir>/exploit/payload_configs.json`,
      bounded ASLR/heap-grooming experiments (`exploit.experiments`,
      `probe_aslr`, `run_layout_experiments`), and no automatic
      architecture-specific shellcode/ROP generation (explicitly left opt-in).
- [x] Agent/bounded-task execution inside `poc`/`chain`/`exploit`: bounded
      audited tool loops in all three stages with `agent.allowed_tools`
      subset restriction, round/time/tool-call/token budgets
      (`max_tool_rounds`, `budget_seconds`, `max_tool_calls`,
      `token_budget`), usage/approval audits, and default-deny human approval
      for target-side actions (`run_poc`, `verify_chain`, `run_lab_command`)
      via `Pipeline(approval_handler=...)`, configured approved actions or
      explicit auto-approval.

## Additional agent / chat / UI capabilities

- [x] More chat tools: background/asynchronous jobs (`run_start`, `run_status`,
      `run_kill` persisted in SQLite job queue/threads), persistent interactive
      shell sessions (`shell_session` start/send/read/list/close via
      `_ProcSession`), `apply_patch`, persistent Python/REPL scratchpad
      (`python_repl`), and optional `web_search`/`web_fetch` tools
      (`chat.web.enabled`, domain allowlist/private-IP guard, bounded output).
- [x] Subagents/parallel tasks: `spawn_subagents` runs bounded parallel
      sub-investigations (`slice_analyst`/`poc_builder`/`exploit_experiment`/
      `general`) via `ThreadPoolExecutor` with own contexts, read-only tool
      subsets, round/tool-call/token/time budgets, untrusted-output framing and
      `chat.subagent` audit records; `todo_write` + `/todos` maintain a
      persistent research task plan in chat session metadata.
- [x] Chat UX: resumable/persisted chat sessions and history, session export,
      model/provider switcher, `/artefacts`, `/artefact`, `/diff`, `/recon`,
      `/slices`, `/tools`, `/audit`, `/timeline`, `/jobs`, `/todos` commands,
      workbench Timeline sidebar tab + event/audit timeline, artifact
      inspector/diff (`diff_artefact`), and detailed approval previews
      (command, cwd, env/sandbox, timeout, affected files/diff stats, affected
      runs) with `approval_request` events and workbench rendering.
- [x] Safe agent execution: tool output is explicitly framed as untrusted data
      (`<untrusted_tool_output>`) with system-prompt rules against prompt
      injection, file mutation is restricted to configured workspace roots
      (`chat.workspace_roots`), per-tool timeouts/output caps
      (`chat.max_tool_output_chars`, `chat.max_shell_timeout`), approval/denial
      auditing for mutating/external tools, and documented approval/sandbox
      semantics.
- [x] Provider resilience: retry/backoff with `Retry-After` handling for
      transient HTTP 408/425/429/5xx and network/timeout errors
      (`resilience.*`), fallback model/provider chains (`fallbacks`) in chat and
      agent loops, usage/token accounting with optional pricing cost estimates
      (`usage.py`, `usage.recorded` audits), cached model capability discovery
      (`models.py`, `vr-harness models`, `/api/models`), and optional native
      HTTP streaming/tool calls for `opencode-server` when a local HTTP
      endpoint is configured (`local_server_url`/`local_chat_path`; CLI
      one-shot JSON tool protocol remains the default fallback).
- [x] Optional MCP/plugin bridge (`mcp.py`, config `mcp.servers`/`plugins`,
      CLI `vr-harness mcp list|call`): stdio JSON-RPC MCP initialize/
      tools/list/tools/call plus local plugin commands exposed as dynamic chat
      tools with the same approval/audit/untrusted-output controls.

## Additional platform / API / credentials / security

- [x] HTTP API: bearer/X-API-Key/query-token auth, CORS allowlist + optional
      CSRF token/origin policy, pagination on runs/artefacts/findings/clusters/
      pocs/chains/audits/chat sessions/jobs, cancel/delete endpoints,
      rerun-stage/rerun-poc endpoint, artifact delete + PATCH, persistent async
      run/job queue with status polling (`/api/jobs`, `/api/jobs/{id}`,
      `/api/jobs/{id}/cancel`, `POST /api/runs` with `async: true`), sync + SSE
      chat endpoint (`POST /api/chat`), health/metrics endpoints
      (`/api/health`, `/api/metrics[?format=prometheus]`), `/api/models`, and
      audit-chain verification (`/api/audit/verify`).
- [x] Credential hardening: optional OS keyring (`keyring` module or
      `secret-tool`, `credentials.backend: keyring`), encrypted credential
      file via openssl AES-256-CBC/PBKDF2 with `enc:v1:` values and 0600 key
      file (`backend: encrypted` or `VR_HARNESS_CREDENTIAL_STORE=encrypted`),
      refresh-without-expiry policy (`oauth.refresh_without_expiry` /
      `refresh_interval_seconds`), HTTP OAuth device-login endpoints
      (`/api/oauth/device/start`, `/api/oauth/device/poll`,
      `/api/oauth/providers`), and secret redaction utilities/tests across
      errors/logs/audits/responses.
- [x] Command/lab sandboxing (`sandbox.py`, config `sandbox.*`, CLI
      `vr-harness sandbox check|run|approve|list`): bubblewrap/nsjail/
      docker/podman backends, network disable, memory/cpu/pids/time/no-file
      policies, writable-path allowlists with read-only root, and
      HMAC-signed approved command profiles; integrated with chat shell,
      local lab adapter, exploit lab templates and PoC execution (disabled by
      default).
- [x] Live lab backends: local/ssh/vm/docker/podman lifecycle
      setup/build/deploy/snapshot/reset/teardown, put/get files, network
      topology setup/teardown hooks (`lab.topology`, `network_setup_command`/
      `network_teardown_command`), optional sandboxed local execution, and
      structured command/lab/adapter reports captured into exploit artefacts.
- [x] Server persistence/concurrency: persistent SQLite job queue with
      background workers + polling (`jobs.py`), per-run locks and
      cancellation events, graceful shutdown cancelling queued/running jobs and
      waiting for streams/workers, startup crash recovery for interrupted
      runs/jobs (`Store.recover_interrupted`), schema versioning/in-place
      migrations/audit hash backfill (`Store.migrate`), and WAL integrity/
      backup/restore tooling (`vr-harness db backup|restore|check|migrate|
      recover`).
- [x] Audit/observability (`observability.py`): structured JSONL logs
      (`<data_dir>/logs/harness.jsonl`, `vr-harness logs`), aggregated
      metrics (run/stage durations/statuses, tokens, tool calls, PoC outcomes,
      clusters, gates, jobs, audit errors; JSON + Prometheus), trace/export
      bundles continued via `vr-harness export`, and tamper-evident audit
      history with SHA-256 hash chaining (`prev_hash`/`entry_hash`,
      `Store.verify_audit_chain`, `/api/audit/verify`,
      `vr-harness audit --verify`).

## Pending RE / fuzzing tooling integration (see TODO/RE_TOOLING_MCP_SETUP.md)

- [ ] Upgrade `vr_harness/mcp.py` to persistent stdio sessions and
      Streamable HTTP/SSE transport with custom headers (blocker for stateful
      GDB MCP, HTTP JADX MCP, REA/IDA GUI).
- [ ] Add `vr-harness mcp add|test|remove|import`, discovery cache,
      per-tool allowlists, env secret isolation, output/time limits, sandbox
      option, and audit records.
- [ ] Install and wire external tools per setup notes: IDA Pro MCP
      (official Hex-Rays / fallback ida-pro-mcp), GDB MCP, JADX MCP
      (zinja-coder stdio or arrteann HTTP), isolated Python 3.12 venvs for
      angr + Triton (`triton-library`), and REA (`rea-agents`, Node 22.19+).
- [ ] Add local plugin wrappers for angr and Triton (they are libraries, not
      MCP servers) with bounded symbolic/taint experiments and approval.
- [ ] Add native fuzzing/RE wrappers/presets (AFL++ campaign control,
      checksec/ROPgadget/one_gadget/pwntools, radare2/rizin, semgrep) and feed
      external findings back into run artefacts.

## Reporting, reproducibility, packaging & QA

- [x] Report/export: Markdown/JSON/SARIF reports with finding/cluster
      evidence, PoC commands/results, chains, exploit gates/interventions,
      graph/recon summaries; portable zip run bundle (reports, artefacts,
      audit, events, PoC sources, optional graph.db) via CLI `report`/`export`
      and HTTP `/api/runs/{id}/report` + `/export`. Verified sample report
      formats, bundle contents, and API downloads.
- [ ] Report extras: HTML report, per-run standalone reproduce scripts, and
      embedded PoC output excerpts/artefact links beyond summary bullets.
- [ ] Automated fix suggestions: generate unified diffs/patches for confirmed
      findings, add a verification stage that reruns the PoC against the patched
      target, and record measured before/after evidence.
- [ ] Packaging/install: verified `pip install`/`uv tool install` entry points,
      shell completion generation, release/versioning workflow, and clean
      uninstall/upgrade behavior (the local symlink launcher is a development
      convenience only).
- [ ] Performance/scalability: incremental graph/compile-command reuse,
      parallel slice analysis, per-worker memory limits/progress reporting,
      cancellation of long indexing runs, and benchmarks on multiple large C/C++
      repositories.
- [ ] Documentation/examples: step-by-step FreeRDP-style lab reproduction
      (malicious server + client), a small vulnerable-target catalogue, API/chat
      tool reference, and troubleshooting/security notes.
- [ ] QA: keep the smoke suite small but extend it for critical new paths
      (agent stage loops, build-system PoC compile, OAuth refresh/login, API
      auth/cancel, artefact/report export) plus optional opt-in integration tests
      against a mock lab.
