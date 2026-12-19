from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import STAGES, __version__
from .agent import Agent
from .chat import ChatSession, run_repl_with_prompt
from .config import load_config, resolve_data_dir
from .credentials import (
    PROVIDER_ALIASES,
    PROVIDER_PRESETS,
    CredentialError,
    CredentialStore,
    provider_ready,
    resolve_provider,
)
from .graph import GraphDB
from .pipeline import Pipeline, PipelineError, run_detail
from .provider import ProviderClient, ProviderError
from .server import HarnessServer
from .store import Store
from .util import json_dumps, read_json


def _store_for(config: dict[str, Any]) -> Store:
    return Store(resolve_data_dir(config))


def _print_json(obj: Any) -> None:
    print(json_dumps(obj))


# ---------------------------------------------------------------- run output
def _print_run(run: dict[str, Any], store: Store | None = None, *, verbose: bool = True) -> None:
    print(f"run: {run['id']}")
    print(f"target: {run['target']}")
    print(f"status: {run['status']}")
    if run.get("current_stage"):
        print(f"current_stage: {run['current_stage']}")
    if verbose:
        for stage in run.get("stages", []):
            line = f"  [{stage['status']}] {stage['name']}"
            if stage.get("error"):
                line += f" error={stage['error']}"
            elif stage.get("summary"):
                summary = json.dumps(stage["summary"], default=str)
                if len(summary) > 220:
                    summary = summary[:217] + "..."
                line += f" {summary}"
            print(line)
    if store is not None:
        counts = {
            "findings": len(store.list_artefacts(run["id"], kind="finding")),
            "clusters": len(store.list_artefacts(run["id"], kind="cluster")),
            "pocs": len(store.list_artefacts(run["id"], kind="poc")),
            "chains": len(store.list_artefacts(run["id"], kind="chain")),
        }
        print("artefacts: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    if run["status"] == "awaiting_checkpoint":
        print(
            f"\nPaused at checkpoint after '{run['current_stage']}'. "
            f"Inspect artefacts, inject findings if needed, then approve:\n"
            f"  vr-harness resume {run['id']} --approve\n"
            f"  vr-harness resume {run['id']} --reject --note 'reason'\n"
            f"  vr-harness show {run['id']} --json"
        )
    elif run["status"] == "completed":
        print("\nRun completed. Inspect with `vr-harness show <run_id> --json`.")


# ---------------------------------------------------------------- commands
def cmd_run(args: argparse.Namespace) -> int:
    target = Path(args.target).expanduser()
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2
    target = target.resolve()
    config = load_config(args.config, target_dir=target)
    store = _store_for(config)
    pipeline = Pipeline(store, config)
    hypotheses: dict[str, str] | None = None
    if args.hypotheses:
        try:
            parsed = json.loads(args.hypotheses)
        except json.JSONDecodeError as exc:
            print(f"error: --hypotheses must be valid JSON: {exc}", file=sys.stderr)
            return 2
        if not isinstance(parsed, dict):
            print("error: --hypotheses must be a JSON object", file=sys.stderr)
            return 2
        hypotheses = {str(k): str(v) for k, v in parsed.items()}
    if args.hypothesis:
        hypotheses = dict(hypotheses or {})
        hypotheses["__top__"] = args.hypothesis
    findings = []
    for path in args.finding_file or []:
        try:
            data = read_json(path)
        except Exception as exc:
            print(f"error: could not read finding file {path}: {exc}", file=sys.stderr)
            return 2
        if isinstance(data, list):
            findings.extend(data)
        else:
            findings.append(data)
    try:
        run = pipeline.start_run(
            target,
            from_stage=args.from_stage,
            hypotheses=hypotheses,
            slice_ids=args.slice or None,
            max_slices=args.max_slices,
            findings=findings or None,
            auto=bool(args.auto),
            agent_enabled=(False if args.no_agent else None),
        )
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(run_detail(store, run["id"]))
    else:
        _print_run(run, store)
    return 0 if run["status"] in ("completed", "awaiting_checkpoint") else 1


def cmd_resume(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    run = store.get_run(args.run_id)
    if not run:
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    pipeline = Pipeline(store, run.get("config") or config)
    try:
        result = pipeline.resume_run(
            args.run_id,
            action="reject" if args.reject else "approve",
            note=args.note or "",
            auto=bool(args.auto),
        )
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(run_detail(store, result["id"]))
    else:
        _print_run(result, store)
    return 0 if result["status"] in ("completed", "awaiting_checkpoint", "rejected") else 1


def cmd_list(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    runs = store.list_runs()
    for r in runs:
        print(
            f"{r['id']}  {r['status']:<18} stage={r.get('current_stage') or '-':<8} "
            f"target={r['target']}"
        )
    if not runs:
        print("(no runs)")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    run = store.get_run(args.run_id)
    if not run:
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    if args.json:
        _print_json(run_detail(store, run["id"]))
        return 0
    _print_run(run, store)
    notes = run.get("notes")
    if notes:
        print(f"notes: {notes}")
    return 0


def _run_exists(store: Store, run_id: str) -> bool:
    return store.get_run(run_id) is not None


def cmd_findings(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    if not _run_exists(store, args.run_id):
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    findings = [a["data"] for a in store.list_artefacts(args.run_id, kind="finding")]
    if args.json:
        _print_json({"findings": findings})
        return 0
    for f in findings:
        parts = [
            f["id"],
            f"[{f.get('classification') or f.get('kind')}]",
            f"{f['file']}:{f['line']}",
            f["title"],
        ]
        if f.get("function"):
            parts.append(f"fn={f['function']}")
        if f.get("field_name"):
            parts.append(f"field={f['field_name']}")
        if f.get("cwe"):
            parts.append(f.get("cwe"))
        print("  ".join(parts))
        if args.verbose and f.get("evidence"):
            print(f"    evidence: {f['evidence']}")
    if not findings:
        print("(no findings)")
    return 0


def cmd_clusters(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    if not _run_exists(store, args.run_id):
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    clusters = [a["data"] for a in store.list_artefacts(args.run_id, kind="cluster")]
    if args.json:
        _print_json({"clusters": clusters})
        return 0
    for c in clusters:
        print(
            f"{c['id']}  [{c.get('classification')}]  score={c.get('score')}  "
            f"findings={','.join(c.get('finding_ids') or [])}"
        )
        print(f"    fields={c.get('fields')} functions={c.get('functions')}")
        print(f"    rationale: {c.get('rationale')}")
        if c.get("reviewed_by") == "agent":
            print(f"    agent_reviewed: heuristic={c.get('heuristic_classification')}")
    if not clusters:
        print("(no clusters)")
    return 0


def cmd_pocs(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    if not _run_exists(store, args.run_id):
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    pocs = [a["data"] for a in store.list_artefacts(args.run_id, kind="poc")]
    if args.json:
        _print_json({"pocs": pocs})
        return 0
    for p in pocs:
        print(
            f"{p['id']}  cluster={p['cluster_id']}  status={p['status']}  "
            f"validated={p.get('validated')}  rc={p.get('returncode')}"
        )
        if p.get("command"):
            print(f"    command: {p['command']}")
        if p.get("harness_path"):
            print(f"    harness: {p['harness_path']}")
        if p.get("output_excerpt") and args.verbose:
            excerpt = p["output_excerpt"].strip().splitlines()
            print("    output: " + " | ".join(excerpt[-5:]))
    if not pocs:
        print("(no pocs)")
    return 0


def cmd_chains(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    if not _run_exists(store, args.run_id):
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    chains = [a["data"] for a in store.list_artefacts(args.run_id, kind="chain")]
    if args.json:
        _print_json({"chains": chains})
        return 0
    for c in chains:
        print(f"{c['id']}  clusters={c['cluster_ids']}  status={c.get('status')}")
        for p in c.get("primitives", []):
            print(f"    {p['cluster_id']}: {p['primitive']} - {p['description']}")
    if not chains:
        print("(no chains: need >= 2 dynamically validated clusters)")
    return 0


def cmd_exploit(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    art = store.get_artefact(args.run_id, "exploit")
    if not art:
        print(f"error: no exploit artefact for run {args.run_id}", file=sys.stderr)
        return 2
    if args.json:
        _print_json(art["data"])
        return 0
    exploit = art["data"]
    print(f"exploit status: {exploit.get('status')}")
    for g in exploit.get("gates", []):
        mark = {"passed": "✔", "failed": "✘", "pending": "…"}.get(g["status"], "-")
        print(f"  {mark} {g['id']}: {g['status']}")
        if g.get("evidence"):
            print(f"      evidence: {g['evidence']}")
    for note in exploit.get("interventions", []):
        print(f"  -- intervention by {note.get('actor')}: {note.get('note')}")
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    run = store.get_run(args.run_id)
    if not run:
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    pipeline = Pipeline(store, run.get("config") or config)
    try:
        exploit = pipeline.update_gate(
            args.run_id,
            args.gate_id,
            args.status,
            args.evidence,
            actor=args.actor or "researcher",
        )
    except (PipelineError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"gate {args.gate_id} -> {args.status}")
    if args.json:
        _print_json(exploit)
    return 0


def cmd_intervene(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    run = store.get_run(args.run_id)
    if not run:
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    pipeline = Pipeline(store, run.get("config") or config)
    try:
        exploit = pipeline.add_intervention(
            args.run_id, args.note, actor=args.actor or "researcher"
        )
    except (PipelineError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print("intervention recorded")
    if args.json:
        _print_json(exploit)
    return 0


def cmd_finding_add(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    run = store.get_run(args.run_id)
    if not run:
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    if args.file:
        data = read_json(args.file)
    elif args.json_data:
        data = json.loads(args.json_data)
    else:
        data = json.load(sys.stdin)
    if not isinstance(data, dict):
        print("error: finding must be a JSON object", file=sys.stderr)
        return 2
    pipeline = Pipeline(store, run.get("config") or config)
    try:
        finding = pipeline.inject_finding(args.run_id, data)
    except (PipelineError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"injected finding {finding['id']}: {finding['title']}")
    if args.verbose:
        _print_json(finding)
    return 0


def cmd_credentials(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = CredentialStore(resolve_data_dir(config))
    sub = args.cred_command
    if sub == "add":
        secret = args.api_key or args.token
        view = store.add(
            args.provider,
            secret,
            kind=args.kind,
            label=args.label,
            base_url=args.base_url,
            plan=args.plan,
            style=args.style,
            model=args.model,
            secret_env=args.secret_env,
            chat_path=args.chat_path,
            messages_path=args.messages_path,
            max_tokens_field=args.max_tokens_field,
        )
        print("credential added:")
        _print_json(view)
        return 0
    if sub == "login":
        import os
        import shutil
        import subprocess

        from .oauth import (
            OAuthError,
            authorization_code_flow,
            device_authorization_flow,
            oauth_metadata,
        )

        raw_provider = str(args.provider or "opencode-server").strip()
        canonical = PROVIDER_ALIASES.get(raw_provider, raw_provider)
        meta = oauth_metadata(config, canonical) or oauth_metadata(config, raw_provider)
        method = args.method
        device_url = args.device_url or meta.get("device_authorization_endpoint")
        authorize_url = args.authorize_url or meta.get("authorization_endpoint")
        token_url = args.token_url or meta.get("token_endpoint")
        client_id = args.client_id or meta.get("client_id") or os.environ.get("VR_HARNESS_OAUTH_CLIENT_ID")
        scope = args.scope or meta.get("scope")
        if method == "auto":
            if canonical == "opencode-server" and not device_url and not authorize_url:
                method = "opencode"
            elif device_url:
                method = "device"
            elif authorize_url:
                method = "browser"
            elif canonical in ("opencode", "opencode-go") and not token_url:
                method = "opencode"
            else:
                print(
                    "error: no OAuth endpoints configured for this provider; pass "
                    "--client-id/--device-url/--token-url or --authorize-url, or add "
                    "oauth.providers.<provider> to config",
                    file=sys.stderr,
                )
                return 2
        if method == "opencode":
            opencode_bin = args.opencode_bin or str(config.get("opencode_bin") or "opencode")
            if not shutil.which(opencode_bin) and not Path(opencode_bin).exists():
                print(f"error: opencode binary not found: {opencode_bin}", file=sys.stderr)
                return 2
            cmd = [opencode_bin, "auth", "login"]
            if args.opencode_target:
                cmd.append(args.opencode_target)
            if args.opencode_method:
                cmd.extend(["--method", args.opencode_method])
            for answer in args.answer or []:
                cmd.extend(["--answer", answer])
            rc = subprocess.run(cmd).returncode
            if rc != 0:
                print(f"error: `{' '.join(cmd)}` exited with {rc}", file=sys.stderr)
                return rc or 1
            listed = subprocess.run(
                [opencode_bin, "auth", "list"], capture_output=True, text=True
            )
            if listed.stdout.strip():
                print(listed.stdout.strip())
            view = store.add(
                "opencode-server",
                None,
                kind="subscription",
                label=args.label or "OpenCode local login",
                base_url=args.base_url,
                plan=args.plan or "account",
                style=args.style,
                model=args.model,
                extra={
                    "login_method": "opencode-cli",
                    "opencode_bin": opencode_bin,
                    "opencode_auth": (listed.stdout or "").strip()[:1000],
                },
            )
            if args.json:
                _print_json({"credential": view})
            else:
                print(f"credential added: {view['id']} provider=opencode-server")
            return 0
        try:
            if method == "device":
                if not device_url or not token_url:
                    print("error: device flow requires --device-url and --token-url", file=sys.stderr)
                    return 2
                token = device_authorization_flow(
                    client_id=str(client_id or ""),
                    device_authorization_endpoint=str(device_url),
                    token_endpoint=str(token_url),
                    scope=str(scope) if scope else None,
                    open_browser=not args.no_browser,
                    timeout=float(args.timeout),
                )
            else:
                if not authorize_url or not token_url:
                    print("error: browser flow requires --authorize-url and --token-url", file=sys.stderr)
                    return 2
                extra_params = meta.get("extra_authorize_params")
                token = authorization_code_flow(
                    client_id=str(client_id or ""),
                    authorization_endpoint=str(authorize_url),
                    token_endpoint=str(token_url),
                    scope=str(scope) if scope else None,
                    open_browser=not args.no_browser,
                    timeout=float(args.timeout),
                    redirect_host=args.redirect_host or meta.get("redirect_host") or "127.0.0.1",
                    redirect_port=int(args.redirect_port or meta.get("redirect_port") or 0),
                    extra_authorize_params=extra_params if isinstance(extra_params, dict) else None,
                )
        except OAuthError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        extra: dict[str, Any] = {
            "token_type": token.get("token_type"),
            "scope": token.get("scope") or scope,
            "expires_in": token.get("expires_in"),
            "id_token": token.get("id_token"),
            "oauth": {
                "flow": token.get("_oauth_flow"),
                "token_endpoint": token_url,
                "client_id": client_id,
            },
        }
        if token.get("refresh_token"):
            extra["refresh_token"] = token["refresh_token"]
        view = store.add(
            canonical,
            str(token["access_token"]),
            kind="oauth",
            label=args.label or f"{raw_provider} oauth",
            base_url=args.base_url,
            plan=args.plan,
            style=args.style,
            model=args.model,
            extra=extra,
        )
        if args.json:
            _print_json({"credential": view})
        else:
            print(f"credential added: {view['id']} provider={view['provider']} kind=oauth")
        return 0
    if sub == "list":
        creds = store.list()
        if args.json:
            _print_json({"credentials": creds})
            return 0
        if not creds:
            print("(no credentials)")
            return 0
        for c in creds:
            mark = "*" if c.get("active") else " "
            print(
                f"{mark} {c['id']}  provider={c['provider']}  kind={c['kind']}  "
                f"plan={c.get('plan') or '-'}  model={c.get('model') or '-'}  "
                f"base_url={c.get('base_url') or '-'}  secret={c.get('secret_source')}"
            )
        return 0
    if sub == "remove":
        if not store.remove(args.credential_id):
            print(f"error: credential not found: {args.credential_id}", file=sys.stderr)
            return 2
        print(f"removed {args.credential_id}")
        return 0
    if sub == "activate":
        view = store.activate(args.credential_id)
        print(f"activated {view['id']} for provider {view['provider']}")
        return 0
    if sub == "providers":
        _print_json({"providers": PROVIDER_PRESETS})
        return 0
    return 2


def cmd_agent_ping(args: argparse.Namespace) -> int:
    config = load_config(args.config, target_dir=args.target)
    if args.model:
        config["model"] = args.model
    if args.provider:
        config["provider"] = args.provider
    store_dir = resolve_data_dir(config)
    cred_store = CredentialStore(store_dir)
    try:
        resolved = resolve_provider(config, cred_store)
    except CredentialError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    info = {k: v for k, v in resolved.items() if k != "secret"}
    info["secret_present"] = bool(resolved.get("secret"))
    print("resolved provider:")
    _print_json(info)
    if not provider_ready(resolved):
        print(
            "error: no credential; run `vr-harness credentials add opencode --api-key ...`, "
            "set OPENCODE_API_KEY, or use `--provider opencode-server` after `opencode auth login`",
            file=sys.stderr,
        )
        return 2
    agent = Agent(config, Store(store_dir), enabled=True)
    result = agent.complete_json(
        "ping",
        "You are a connectivity check. Answer with strict JSON only.",
        args.prompt or 'Reply with {"ok": true}.',
        purpose="ping",
    )
    if result is None:
        print("agent call failed or returned non-JSON; see audit log", file=sys.stderr)
        return 1
    _print_json(result)
    return 0


def _graph_for_args(args: argparse.Namespace) -> tuple[GraphDB, Path | None]:
    if getattr(args, "db", None):
        db_path = Path(args.db).expanduser()
        if not db_path.exists():
            raise FileNotFoundError(f"graph db not found: {db_path}")
        return GraphDB(db_path), None
    if not getattr(args, "target", None):
        raise ValueError("either --target DIR or --db FILE is required")
    target = Path(args.target).expanduser().resolve()
    if not target.is_dir():
        raise FileNotFoundError(f"target directory not found: {target}")
    config = load_config(getattr(args, "config", None))
    data_dir = resolve_data_dir(config)
    cache = data_dir / "graph_cache"
    cache.mkdir(parents=True, exist_ok=True)
    import hashlib

    digest = hashlib.sha1(str(target).encode("utf-8")).hexdigest()[:12]
    db_path = cache / f"{target.name}-{digest}.db"
    if db_path.exists():
        db_path.unlink()
    graph = GraphDB.build(target, db_path, config=config)
    return graph, db_path


def cmd_graph(args: argparse.Namespace) -> int:
    sub = args.graph_command
    if sub == "compile-commands":
        target = Path(args.target).expanduser().resolve()
        if not target.is_dir():
            print(f"error: target directory not found: {target}", file=sys.stderr)
            return 2
        try:
            config = load_config(args.config)
            from .clang_frontend import prepare_compile_commands

            info = prepare_compile_commands(target, config=config)
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        entries = info["entries"]
        meta = info["meta"]
        if args.output:
            out = Path(args.output).expanduser()
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
            if args.json:
                _print_json({**meta, "output": str(out), "entries": len(entries)})
            else:
                print(
                    f"wrote {len(entries)} entries to {out} "
                    f"(origin={meta.get('origin')}, explicit={meta.get('explicit_entries')}, "
                    f"generated={meta.get('generated_entries')}, stubs={meta.get('stub_headers')})"
                )
            return 0
        print(json.dumps(entries, indent=2))
        return 0
    try:
        graph, _ = _graph_for_args(args)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        if sub == "stats":
            _print_json(graph.stats())
            return 0
        if sub == "symbol":
            _print_json(graph.resolve(args.query))
            return 0
        if sub == "reachable":
            res = graph.reachable(args.function)
            if args.json:
                _print_json(
                    {
                        "entry": res["entry"],
                        "files": res["files"],
                        "functions": [
                            {
                                "name": f["name"],
                                "file": f["file"],
                                "line": f["start_line"],
                            }
                            for f in res["functions"]
                        ],
                    }
                )
                return 0
            if not res["functions"]:
                print(f"no function matching '{args.function}'", file=sys.stderr)
                return 1
            if args.files:
                for f in res["files"]:
                    print(f)
            else:
                for fn in res["functions"]:
                    print(f"{fn['name']}\t{fn['file']}:{fn['start_line']}")
            return 0
        if sub == "callers":
            matches = graph.functions(name=args.function)
            if not matches:
                print(f"no function named '{args.function}'", file=sys.stderr)
                return 1
            for m in matches:
                for c in graph.callers(m["id"]):
                    print(f"{c['name']}\t{c['file']}:{c['start_line']}")
            return 0
        if sub == "callees":
            matches = graph.functions(name=args.function)
            if not matches:
                print(f"no function named '{args.function}'", file=sys.stderr)
                return 1
            for m in matches:
                for c in graph.callees(m["id"]):
                    print(f"{c['name']}\t{c['file']}:{c['start_line']}")
            return 0
    finally:
        graph.close()
    return 2


def cmd_chat(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    session = ChatSession(
        config,
        store,
        config_path=args.config,
        model=args.model,
        provider=args.provider,
        auto_approve=bool(args.yolo),
        tools_enabled=not args.no_tools,
        stream=not args.no_stream,
        max_tool_rounds=args.max_rounds,
    )
    if args.prompt:
        text = " ".join(args.prompt).strip()
        if args.classic:
            if text.startswith("/") or text.startswith("!"):
                session.process_line(text)
            else:
                session.ask(text)
            return 0
        try:
            from .inline import run_inline_once
        except ImportError:
            if text.startswith("/") or text.startswith("!"):
                session.process_line(text)
            else:
                session.ask(text)
            return 0
        return run_inline_once(session, text, show_tool_details=bool(args.tool_details))

    if args.classic:
        return run_repl_with_prompt(session)

    if args.kiosk:
        try:
            from .tui import run_tui
        except ImportError as exc:
            print(
                f"error: Textual is not installed ({exc}); install with `pip install -e .` or `uv pip install textual`",
                file=sys.stderr,
            )
            return 2
        return run_tui(session)

    if args.inline:
        try:
            from .inline import run_inline
        except ImportError as exc:
            print(
                f"note: Rich/prompt_toolkit not available ({exc}); falling back to classic chat.",
                file=sys.stderr,
            )
        else:
            return run_inline(session, show_tool_details=bool(args.tool_details))
        return run_repl_with_prompt(session)

    on_tty = bool(sys.stdout.isatty() and sys.stdin.isatty())
    if args.tui or on_tty:
        try:
            from .workbench import run_workbench
        except ImportError as exc:
            if args.tui:
                print(
                    f"error: Textual is not installed ({exc}); install with `pip install -e .` or `uv pip install textual`",
                    file=sys.stderr,
                )
                return 2
            print(
                f"note: Textual not available ({exc}); falling back to classic chat.",
                file=sys.stderr,
            )
        else:
            return run_workbench(session)
    return run_repl_with_prompt(session)


def cmd_serve(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    server = HarnessServer(
        config,
        config_path=args.config,
        host=args.host,
        port=args.port,
        quiet=args.quiet,
    )
    print(f"vr-harness server listening on http://{server.host}:{server.port}")
    print(f"event stream: http://{server.host}:{server.port}/api/event")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        server.shutdown()
    return 0


def cmd_artefacts(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    if not _run_exists(store, args.run_id):
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    arts = store.list_artefacts(args.run_id, kind=args.kind, stage=args.stage)
    if args.json:
        _print_json({"artefacts": arts})
        return 0
    for a in arts:
        print(f"{a['id']}\tkind={a['kind']}\tstage={a['stage']}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    audits = store.list_audits(args.run_id, stage=args.stage)
    if args.json:
        _print_json({"audits": audits})
        return 0
    for a in audits:
        payload = json.dumps(a["payload"], default=str)
        if len(payload) > 200:
            payload = payload[:197] + "..."
        print(f"{a['id']}\t{a['stage'] or '-'}\t{a['kind']}\t{payload}")
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    types = [t.strip() for t in args.types.split(",") if t.strip()] if args.types else None
    try:
        for ev in store.iter_events(
            since=args.since, run_id=args.run_id, types=types, heartbeat=1.0
        ):
            if ev is None:
                if args.once:
                    break
                continue
            print(json.dumps(ev, default=str))
            if args.once:
                break
    except KeyboardInterrupt:
        pass
    return 0


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vr-harness",
        description=(
            "Agentic vulnerability research harness: graph -> recon -> slicing -> "
            "analysis -> triage -> poc -> chain -> exploit"
        ),
    )
    parser.add_argument("--version", action="version", version=f"vr-harness {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # run
    p = sub.add_parser("run", help="start a new run on a target directory")
    p.add_argument("target", help="target source tree (C files)")
    p.add_argument("--config", help="explicit config JSON path")
    p.add_argument("--auto", action="store_true", help="do not pause at checkpoints")
    p.add_argument("--from-stage", choices=STAGES, default="graph")
    p.add_argument("--hypotheses", help="JSON object mapping slice id/entry to hypothesis")
    p.add_argument("--hypothesis", help="hypothesis for the top-ranked slice")
    p.add_argument("--slice", action="append", help="restrict to slice id (repeatable)")
    p.add_argument("--max-slices", type=int, default=None)
    p.add_argument(
        "--finding-file",
        action="append",
        help="JSON file with a finding (or list of findings) to inject",
    )
    p.add_argument("--no-agent", action="store_true", help="disable LLM agent calls")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_run)

    # resume
    p = sub.add_parser("resume", help="approve/reject a checkpoint and continue")
    p.add_argument("run_id")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--approve", action="store_true", default=True)
    g.add_argument("--reject", action="store_true")
    p.add_argument("--note", default="")
    p.add_argument("--auto", action="store_true", help="run all remaining stages without pausing")
    p.add_argument("--config", help="config path (for data_dir)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_resume)

    # list
    p = sub.add_parser("list", help="list runs")
    p.add_argument("--config")
    p.set_defaults(func=cmd_list)

    # show
    p = sub.add_parser("show", help="show run status/artefacts")
    p.add_argument("run_id")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_show)

    # findings
    p = sub.add_parser("findings", help="list findings for a run")
    p.add_argument("run_id")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.add_argument("--verbose", "-v", action="store_true")
    p.set_defaults(func=cmd_findings)

    p = sub.add_parser("clusters", help="list triaged clusters for a run")
    p.add_argument("run_id")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_clusters)

    p = sub.add_parser("pocs", help="list PoC results for a run")
    p.add_argument("run_id")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.add_argument("--verbose", "-v", action="store_true")
    p.set_defaults(func=cmd_pocs)

    p = sub.add_parser("chains", help="list chain plans for a run")
    p.add_argument("run_id")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_chains)

    p = sub.add_parser("exploit", help="show exploit gates for a run")
    p.add_argument("run_id")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_exploit)

    p = sub.add_parser("gate", help="update an exploit gate (requires evidence)")
    p.add_argument("run_id")
    p.add_argument("gate_id")
    p.add_argument("--status", choices=["pending", "passed", "failed"], required=True)
    p.add_argument("--evidence")
    p.add_argument("--actor", default="researcher")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_gate)

    p = sub.add_parser("intervene", help="record a researcher intervention")
    p.add_argument("run_id")
    p.add_argument("--note", required=True)
    p.add_argument("--actor", default="researcher")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_intervene)

    # finding add
    p = sub.add_parser("finding", help="researcher finding helpers")
    fsub = p.add_subparsers(dest="finding_command", required=True)
    fp = fsub.add_parser("add", help="inject a finding into a run")
    fp.add_argument("run_id")
    fp.add_argument("--file")
    fp.add_argument("--json-data")
    fp.add_argument("--config")
    fp.add_argument("--verbose", "-v", action="store_true")
    fp.set_defaults(func=cmd_finding_add)

    # credentials
    p = sub.add_parser("credentials", help="manage LLM provider subscriptions/credentials")
    csub = p.add_subparsers(dest="cred_command", required=True)
    cp = csub.add_parser("add", help="add a credential/subscription")
    cp.add_argument("provider", nargs="?", default="opencode")
    cp.add_argument("--api-key")
    cp.add_argument("--token")
    cp.add_argument("--secret-env", help="read secret from env var NAME (stores {env:NAME})")
    cp.add_argument("--kind", choices=["api_key", "subscription", "oauth"], default="api_key")
    cp.add_argument("--label")
    cp.add_argument("--base-url")
    cp.add_argument("--plan", choices=["paygo", "go"])
    cp.add_argument("--style", choices=["openai", "anthropic"])
    cp.add_argument("--model")
    cp.add_argument("--chat-path")
    cp.add_argument("--messages-path")
    cp.add_argument("--max-tokens-field")
    cp.add_argument("--config")
    cp.set_defaults(func=cmd_credentials)
    cp = csub.add_parser(
        "login",
        help="interactive subscription/OAuth login (OpenCode CLI, device-code, or browser PKCE)",
    )
    cp.add_argument("provider", nargs="?", default="opencode-server")
    cp.add_argument("--method", choices=["auto", "opencode", "device", "browser"], default="auto")
    cp.add_argument("--client-id")
    cp.add_argument("--device-url")
    cp.add_argument("--authorize-url")
    cp.add_argument("--token-url")
    cp.add_argument("--scope")
    cp.add_argument("--no-browser", action="store_true")
    cp.add_argument("--redirect-host")
    cp.add_argument("--redirect-port", type=int, default=0)
    cp.add_argument("--timeout", type=float, default=300.0)
    cp.add_argument("--opencode-bin")
    cp.add_argument("--opencode-target")
    cp.add_argument("--opencode-method")
    cp.add_argument("--answer", action="append", help="OpenCode login form answer key=value (repeatable)")
    cp.add_argument("--label")
    cp.add_argument("--base-url")
    cp.add_argument("--plan", choices=["paygo", "go"])
    cp.add_argument("--style", choices=["openai", "anthropic"])
    cp.add_argument("--model")
    cp.add_argument("--config")
    cp.add_argument("--json", action="store_true")
    cp.set_defaults(func=cmd_credentials)
    cp = csub.add_parser("list")
    cp.add_argument("--config")
    cp.add_argument("--json", action="store_true")
    cp.set_defaults(func=cmd_credentials)
    cp = csub.add_parser("remove")
    cp.add_argument("credential_id")
    cp.add_argument("--config")
    cp.set_defaults(func=cmd_credentials)
    cp = csub.add_parser("activate")
    cp.add_argument("credential_id")
    cp.add_argument("--config")
    cp.set_defaults(func=cmd_credentials)
    cp = csub.add_parser("providers")
    cp.add_argument("--config")
    cp.set_defaults(func=cmd_credentials)

    # agent ping
    p = sub.add_parser("agent", help="agent provider helpers")
    asub = p.add_subparsers(dest="agent_command", required=True)
    ap = asub.add_parser("ping", help="test the configured LLM subscription")
    ap.add_argument("--prompt")
    ap.add_argument("--config")
    ap.add_argument("--target", help="target dir (loads its harness.json)")
    ap.add_argument("--provider")
    ap.add_argument("--model")
    ap.set_defaults(func=cmd_agent_ping)

    # graph
    p = sub.add_parser("graph", help="query the deterministic code graph")
    gsub = p.add_subparsers(dest="graph_command", required=True)
    for name in ("stats", "symbol", "reachable", "callers", "callees"):
        gp = gsub.add_parser(name)
        gp.add_argument("--target", help="source tree to index")
        gp.add_argument("--db", help="existing graph sqlite db")
        gp.add_argument("--config")
        gp.add_argument("--json", action="store_true")
        if name == "symbol":
            gp.add_argument("query")
        elif name in ("reachable", "callers", "callees"):
            gp.add_argument("function")
        if name == "reachable":
            gp.add_argument("--files", action="store_true")
        gp.set_defaults(func=cmd_graph)
    gp = gsub.add_parser(
        "compile-commands",
        help="generate/merge compile_commands.json (heuristic include dirs + CMake header stubs)",
    )
    gp.add_argument("--target", required=True, help="source tree to scan")
    gp.add_argument("--config")
    gp.add_argument("--output", "-o", help="write compile_commands.json here (default: stdout)")
    gp.add_argument("--json", action="store_true", help="with --output, print generation metadata as JSON")
    gp.set_defaults(func=cmd_graph)

    # chat
    p = sub.add_parser(
        "chat",
        help="interactive streaming chat with harness tool calling (Codex/OpenCode style)",
        allow_abbrev=False,
    )
    p.add_argument(
        "prompt",
        nargs="*",
        help="optional one-shot prompt or /command; omit for interactive REPL",
    )
    p.add_argument("--config")
    p.add_argument("--model", help="override model for this chat")
    p.add_argument("--provider", help="override provider for this chat")
    p.add_argument(
        "--yolo",
        "--auto-approve",
        dest="yolo",
        action="store_true",
        help="auto-approve mutating tool calls (start_run, shell, gates, ...)",
    )
    p.add_argument("--no-tools", action="store_true", help="disable harness tool calling")
    p.add_argument("--no-stream", action="store_true", help="use non-streaming responses")
    p.add_argument("--max-rounds", type=int, default=12, help="max tool-call rounds per turn")
    p.add_argument("--classic", action="store_true", help="force plain line-based REPL")
    p.add_argument(
        "--tui",
        action="store_true",
        help="force the workbench TUI (default on a TTY)",
    )
    p.add_argument(
        "--inline",
        action="store_true",
        help="use the inline Rich + prompt_toolkit field-notes chat instead of the TUI",
    )
    p.add_argument(
        "--kiosk",
        action="store_true",
        help="use the legacy kiosk Textual TUI",
    )
    p.add_argument(
        "--tool-details",
        action="store_true",
        help="inline chat: print full JSON result under each tool call",
    )
    p.set_defaults(func=cmd_chat)

    # serve
    p = sub.add_parser("serve", help="run HTTP API + SSE event stream")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--config")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(func=cmd_serve)

    # artefacts
    p = sub.add_parser("artefacts", help="list run artefacts")
    p.add_argument("run_id")
    p.add_argument("--kind")
    p.add_argument("--stage")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_artefacts)

    # audit
    p = sub.add_parser("audit", help="show audit trail")
    p.add_argument("run_id", nargs="?")
    p.add_argument("--stage")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_audit)

    # events
    p = sub.add_parser("events", help="tail the event log")
    p.add_argument("--since", type=int, default=0)
    p.add_argument("--run", dest="run_id")
    p.add_argument("--types")
    p.add_argument("--once", action="store_true")
    p.add_argument("--config")
    p.set_defaults(func=cmd_events)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except CredentialError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (PipelineError, ProviderError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
