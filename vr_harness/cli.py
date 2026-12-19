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
    artefacts = []
    for path in getattr(args, "artefact_file", None) or []:
        try:
            data = read_json(path)
        except Exception as exc:
            print(f"error: could not read artefact file {path}: {exc}", file=sys.stderr)
            return 2
        if isinstance(data, list):
            artefacts.extend(data)
        elif isinstance(data, dict) and isinstance(data.get("artefacts"), list):
            artefacts.extend(data["artefacts"])
        else:
            artefacts.append(data)
    weights: dict[str, Any] = {}
    for item in getattr(args, "weight", None) or []:
        if "=" not in item:
            print(f"error: --weight must be KEY=VALUE (or KEY=JSON): {item}", file=sys.stderr)
            return 2
        key, raw_val = item.split("=", 1)
        try:
            val: Any = json.loads(raw_val)
        except json.JSONDecodeError:
            try:
                val = float(raw_val)
            except ValueError:
                val = raw_val
        weights[key.strip()] = val
    try:
        run = pipeline.start_run(
            target,
            from_stage=args.from_stage,
            hypotheses=hypotheses,
            slice_ids=args.slice or None,
            max_slices=args.max_slices,
            findings=findings or None,
            artefacts=artefacts or None,
            weights=weights or None,
            changed_only=bool(getattr(args, "changed_only", False)),
            git_base=getattr(args, "git_base", None),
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
    sm = exploit.get("state_machine") or {}
    if sm:
        print(f"state_machine: current={sm.get('current_state')} terminal={sm.get('terminal')} transitions={len(sm.get('transitions') or [])}")
    if exploit.get("leak_analysis"):
        print(f"leaks: {len(exploit['leak_analysis'])} parsed address/leak candidates")
    if exploit.get("payload_phase_configs"):
        print(f"payload_phase_configs: {len(exploit['payload_phase_configs'])} chain config(s)")
    if exploit.get("experiments"):
        print(f"experiments: {len(exploit['experiments'])} bounded layout experiment(s)")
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


def cmd_artefact_add(args: argparse.Namespace) -> int:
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
        print("error: artefact data must be a JSON object", file=sys.stderr)
        return 2
    pipeline = Pipeline(store, run.get("config") or config)
    try:
        art = pipeline.inject_artefact(
            args.run_id,
            args.kind,
            data,
            stage=args.stage,
            artefact_id=args.artefact_id,
        )
    except (PipelineError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json({"artefact": art})
    else:
        print(f"injected artefact {art['id']} kind={art['kind']} stage={art['stage']}")
    return 0


def cmd_credentials(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = CredentialStore(resolve_data_dir(config), config=config)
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
        import time as _time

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
        if token.get("expires_in") is not None:
            try:
                extra["expires_at"] = _time.time() + float(token["expires_in"])
            except (TypeError, ValueError):
                pass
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
    cred_store = CredentialStore(store_dir, config=config)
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
    if sub == "changed":
        from .gitdiff import git_changed_context

        if not args.target:
            print("error: --target is required for graph changed", file=sys.stderr)
            return 2
        ctx = git_changed_context(
            args.target,
            base=args.base,
            include_working=not args.no_working,
        )
        if args.json:
            _print_json(ctx)
        else:
            if ctx.get("error"):
                print(f"error: {ctx['error']}", file=sys.stderr)
                return 1
            print(ctx.get("summary") or "")
            for path, info in (ctx.get("files") or {}).items():
                ranges = ", ".join(f"{a}-{b}" for a, b in (info.get("ranges") or []))
                print(f"  [{info.get('status')}] {path} {ranges}")
        return 0 if not ctx.get("error") else 1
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


def cmd_rerun(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    run = store.get_run(args.run_id)
    if not run:
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    pipeline = Pipeline(store, run.get("config") or config)
    try:
        result = pipeline.rerun_stage(
            args.run_id,
            args.stage,
            auto=not args.no_auto,
            clear_downstream=not args.keep_downstream,
            keep_artefacts=bool(args.keep_artefacts),
        )
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(run_detail(store, result["id"]))
    else:
        _print_run(result, store)
    return 0 if result["status"] in ("completed", "awaiting_checkpoint", "cancelled") else 1


def cmd_cancel(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    run = store.get_run(args.run_id)
    if not run:
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    pipeline = Pipeline(store, run.get("config") or config)
    try:
        result = pipeline.cancel_run(args.run_id, reason=args.reason or "cancelled via CLI")
    except PipelineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(run_detail(store, result["id"]))
    else:
        print(f"run {result['id']} status={result['status']}")
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    if not store.get_run(args.run_id):
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    store.delete_run(args.run_id)
    if args.json:
        _print_json({"removed": True, "run_id": args.run_id})
    else:
        print(f"deleted run {args.run_id}")
    return 0


def cmd_cleanup(args: argparse.Namespace) -> int:
    from .maintenance import cleanup_runs

    config = load_config(args.config)
    store = _store_for(config)
    info = cleanup_runs(
        store,
        config,
        max_age_days=args.max_age_days,
        max_runs=args.max_runs,
        binaries_only=bool(args.binaries_only),
        dry_run=bool(args.dry_run),
    )
    if args.json:
        _print_json(info)
    else:
        print(
            f"runs={info['runs_total']} deleted={info['deleted_count']} "
            f"removed_binaries={info['removed_binaries_count']} freed_bytes={info['freed_bytes']}"
            + (" (dry-run)" if info["dry_run"] else "")
        )
        for rid in info["deleted_runs"]:
            print(f"  deleted run {rid}")
    return 0


def _lab_adapter_for(args: argparse.Namespace):
    from .lab import LabAdapter

    target = getattr(args, "target", None)
    config = load_config(getattr(args, "config", None), target_dir=target)
    if getattr(args, "backend", None):
        config.setdefault("lab", {})["backend"] = args.backend
    adapter = LabAdapter(config, run_dir=getattr(args, "run_dir", None), target=target)
    return adapter


def cmd_lab(args: argparse.Namespace) -> int:
    sub = args.lab_command
    if sub == "scaffold":
        from .lab import scaffold_peer_harness

        script = None
        if getattr(args, "script_file", None):
            script = read_json(args.script_file)
        info = scaffold_peer_harness(
            args.output,
            kind=args.kind,
            port=int(args.port),
            bind=args.bind,
            tls=bool(args.tls),
            tls_cert=args.tls_cert,
            tls_key=args.tls_key,
            script=script if isinstance(script, dict) else None,
            backend=getattr(args, "backend", None) or "local",
        )
        if args.json:
            _print_json(info)
        else:
            print(f"scaffolded {info['kind']} peer harness at {info['dir']}")
            for path in info["files"]:
                print(f"  {path}")
        return 0
    adapter = _lab_adapter_for(args)
    if sub == "status":
        info = adapter.status()
        if args.json:
            _print_json(info)
        else:
            print(json.dumps(info, indent=2, default=str))
        return 0
    if sub == "run":
        command = " ".join(args.command)
        result = adapter.run(
            command,
            timeout=args.timeout,
            purpose=args.purpose or "exec",
        )
        if args.json:
            _print_json(result)
        else:
            print(f"rc={result.get('returncode')} success={result.get('success')}")
            if result.get("output_excerpt"):
                print(result["output_excerpt"])
        return 0 if result.get("success") else 1
    if sub in ("snapshot", "reset"):
        result = (
            adapter.snapshot(args.name)
            if sub == "snapshot"
            else adapter.reset(args.name)
        )
        if args.json:
            _print_json(result)
        else:
            print(json.dumps(result, indent=2, default=str))
        return 0 if result.get("success") else 1
    if sub in ("build", "deploy"):
        result = adapter.build() if sub == "build" else adapter.deploy()
        if result is None:
            print(f"no lab.{sub}_command configured", file=sys.stderr)
            return 2
        if args.json:
            _print_json(result)
        else:
            print(json.dumps(result, indent=2, default=str))
        return 0 if result.get("success") else 1
    if sub == "setup":
        result = adapter.setup()
        if args.json:
            _print_json(result)
        else:
            print(json.dumps(result, indent=2, default=str))
        return 0 if (result is None or result.get("success")) else 1
    return 2


def cmd_fuzz(args: argparse.Namespace) -> int:
    from .fuzz import ingest_fuzz_crashes, run_fuzz_campaign

    target = Path(args.target).expanduser()
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2
    target = target.resolve()
    config = load_config(args.config, target_dir=target)
    data_dir = resolve_data_dir(config)
    run_dir = Path(args.run_dir).expanduser() if args.run_dir else (data_dir / "fuzz_runs" / target.name)
    run_dir.mkdir(parents=True, exist_ok=True)
    cfg = {**config, "graph": {**config.get("graph", {}), "parser": config.get("graph", {}).get("parser", "auto")}}
    graph = None
    try:
        db_path = run_dir / "fuzz_graph.db"
        graph = GraphDB.build(target, db_path, config=cfg)
        campaign = run_fuzz_campaign(
            target, cfg, run_dir=run_dir, graph=graph,
            entries=args.entry or None, engine=args.engine,
            max_seconds=args.max_seconds,
        )
    finally:
        if graph is not None:
            graph.close()
    ingested = None
    if args.ingest_run:
        store = _store_for(config)
        if not store.get_run(args.ingest_run):
            print(f"error: run not found: {args.ingest_run}", file=sys.stderr)
            return 2
        ingested = ingest_fuzz_crashes(store, args.ingest_run, campaign)
        store.close()
    if args.json:
        _print_json({"campaign": campaign, "ingested": ingested})
    else:
        print(
            f"fuzz engine={campaign.get('engine')} entries={len(campaign.get('entries') or [])} "
            f"unique_crashes={campaign.get('unique_crashes')} duplicates={campaign.get('duplicate_crashes')}"
        )
        for crash in campaign.get("crashes") or []:
            print(
                f"  {crash['id']} entry={crash['entry']} sig={crash['signature']} "
                f"size={crash['size']}->{crash['minimized_size']} path={crash['minimized_path']}"
            )
        for entry in campaign.get("entries") or []:
            if entry.get("error"):
                print(f"  entry {entry['entry']} error: {entry['error']}")
            elif not entry.get("crashes"):
                build = ((entry.get("engines") or {}).get(campaign.get("engine") or "") or {}).get("build") or {}
                if not build.get("success"):
                    print(f"  entry {entry['entry']} build failed: {(build.get('output_excerpt') or '')[-200:]}")
    return 0


def cmd_build(args: argparse.Namespace) -> int:
    from .harness import ensure_stub_headers, detect_build_system, run_build_integration

    target = Path(args.target).expanduser()
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2
    config = load_config(args.config, target_dir=target)
    if args.detect_only:
        info = detect_build_system(target)
        if getattr(args, "stubs", False):
            info["missing_includes"] = list(
                __import__("vr_harness.harness", fromlist=["discover_missing_includes"]).discover_missing_includes(target).keys()
            )
        if args.json:
            _print_json(info)
        else:
            print(f"build system: {info.get('system')} files={info.get('files_present')}")
            for cmd in info.get("recommended_commands") or []:
                print(f"  {cmd.get('step')}: {cmd.get('command')}")
        return 0
    result = run_build_integration(
        target, config,
        configure=not args.no_configure,
        build=not args.configure_only,
        timeout=args.timeout,
    )
    stubs = None
    if getattr(args, "stubs", False):
        stubs = ensure_stub_headers(
            target, Path(args.stub_dir or (Path(target) / ".vr-stubs")).expanduser(), config
        )
        result["stubs"] = stubs
    if args.json:
        _print_json(result)
    else:
        print(f"build system={result.get('system')} all_succeeded={result.get('all_succeeded')}")
        for step in result.get("steps") or []:
            print(f"  [{step['step']}] rc={step.get('returncode')} success={step.get('success')} {step.get('command')}")
        if result.get("compile_commands"):
            print(f"  compile_commands: {result['compile_commands']}")
        if stubs:
            print(f"  stubs generated: {stubs.get('generated')} at {stubs.get('dir')}")
    return 0 if result.get("all_succeeded") else 1


def cmd_poc(args: argparse.Namespace) -> int:
    from .poc import (
        compare_poc_snapshots,
        minimize_poc_reproducer,
        run_poc_matrix,
        store_cluster_seed,
    )

    config = load_config(args.config)
    store = _store_for(config)
    run_id = args.run_id
    run = store.get_run(run_id)
    if not run:
        print(f"error: run not found: {run_id}", file=sys.stderr)
        return 2
    run_config = dict(run.get("config") or config)
    pipeline = Pipeline(store, run_config)
    sub = args.poc_command
    if sub == "rerun":
        if not args.poc and not args.cluster:
            print("error: --poc or --cluster is required", file=sys.stderr)
            return 2
        results = []
        repeat = max(1, min(int(args.repeat or 1), 10))
        for _ in range(repeat):
            res = pipeline.rerun_poc(run_id, poc_id=args.poc, cluster_id=args.cluster)
            results.append(res)
        final = results[-1]["pocs"][0]
        comparison = None
        if len(results) >= 2:
            comparison = compare_poc_snapshots(results[-2]["pocs"][0], final)
        out = {"pocs": results[-1]["pocs"], "count": results[-1]["count"], "runs": repeat, "compare": comparison}
        if args.matrix:
            cluster = next(
                (a["data"] for a in store.list_artefacts(run_id, kind="cluster") if a["id"] == final.get("cluster_id")),
                {"id": final.get("cluster_id")},
            )
            updated = run_poc_matrix(
                final, cluster, target_root=run["target"], config=run_config, run_id=run_id,
                timeouts=args.timeout or None,
            )
            store.put_artefact(run_id, "poc", "poc", updated["id"], updated)
            out["matrix_poc"] = updated
        if args.json:
            _print_json(out)
        else:
            print(
                f"reran {final.get('id')} status={final.get('status')} "
                f"deterministic={final.get('deterministic')} runs={repeat}"
            )
            if comparison:
                print(f"  compare deterministic={comparison['deterministic']} diffs={sorted(comparison['diffs'].keys())}")
            if args.matrix:
                print(f"  matrix={updated['lifecycle'].get('matrix')}")
        return 0
    art = store.get_artefact(run_id, args.poc) if args.poc else None
    if not art:
        print("error: --poc <id> is required and must exist", file=sys.stderr)
        return 2
    poc = art["data"]
    cluster = next(
        (a["data"] for a in store.list_artefacts(run_id, kind="cluster") if a["id"] == poc.get("cluster_id")),
        {"id": poc.get("cluster_id")},
    )
    if sub == "minimize":
        updated = minimize_poc_reproducer(
            poc, cluster=cluster, target_root=run["target"], config=run_config
        )
        store.put_artefact(run_id, "poc", "poc", updated["id"], updated)
        out = {"poc": updated, "minimization": updated.get("minimized_reproducer")}
    elif sub == "matrix":
        updated = run_poc_matrix(
            poc, cluster, target_root=run["target"], config=run_config, run_id=run_id,
            timeouts=args.timeout or None,
        )
        store.put_artefact(run_id, "poc", "poc", updated["id"], updated)
        out = {"poc": updated, "lifecycle": updated.get("lifecycle")}
    elif sub == "compare":
        lifecycle = poc.get("lifecycle") or {}
        out = {"poc_id": poc.get("id"), "compare": lifecycle.get("last_compare"), "history": poc.get("run_history") or []}
    elif sub == "seed":
        seed = poc.get("seed") or store_cluster_seed(
            store.run_dir(run_id), cluster, poc, config=run_config
        )
        poc["seed"] = seed
        store.put_artefact(run_id, "poc", "poc", poc["id"], poc)
        out = {"poc_id": poc.get("id"), "seed": seed}
    else:
        return 2
    if args.json:
        _print_json(out)
    else:
        if sub == "minimize":
            m = out["minimization"] or {}
            print(f"minimized {poc['id']}: tool={m.get('tool')} path={m.get('minimized_path')} size={m.get('minimized_size')}")
        elif sub == "matrix":
            print(f"matrix {poc['id']}: {json.dumps(out['lifecycle'].get('matrix'), default=str)}")
        elif sub == "compare":
            cmp = out["compare"] or {}
            print(f"compare {poc['id']}: deterministic={cmp.get('deterministic')} diffs={sorted((cmp.get('diffs') or {}).keys())}")
        elif sub == "seed":
            print(f"seed {poc['id']}: {out['seed'].get('seed_path')} sha256={out['seed'].get('seed_sha256')}")
    return 0


def cmd_session(args: argparse.Namespace) -> int:
    from .sessions import export_chat_session, write_chat_session_export

    config = load_config(args.config)
    store = _store_for(config)
    sub = args.session_command
    if sub == "list":
        sessions = store.list_chat_sessions()
        if args.json:
            _print_json({"sessions": sessions})
        else:
            for s in sessions:
                print(
                    f"{s['id']}  provider={s.get('provider') or '-'} model={s.get('model') or '-'} "
                    f"updated={s.get('updated_at')}  {s.get('title') or '(untitled)'}"
                )
            if not sessions:
                print("(no chat sessions)")
        return 0
    if sub == "show":
        session = store.get_chat_session(args.session_id)
        if not session:
            print(f"error: chat session not found: {args.session_id}", file=sys.stderr)
            return 2
        data = export_chat_session(store, args.session_id)
        if args.json:
            _print_json(data)
        else:
            print(f"session {session['id']} title={session.get('title') or '-'}")
            print(f"provider={session.get('provider')} model={session.get('model')} cwd={session.get('cwd')}")
            for msg in data.get("messages") or []:
                content = msg.get("content")
                role = content.get("role") if isinstance(content, dict) else msg.get("role")
                print(f"  [{msg.get('seq')}] {role}: {json.dumps(content, default=str)[:240]}")
        return 0
    if sub == "export":
        try:
            out = args.output or f"{args.session_id}-trace.json"
            info = write_chat_session_export(store, args.session_id, out)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _print_json(info)
        else:
            print(f"exported session {info['session_id']} to {info['path']}")
        return 0
    if sub == "delete":
        if not store.delete_chat_session(args.session_id):
            print(f"error: chat session not found: {args.session_id}", file=sys.stderr)
            return 2
        print(f"deleted chat session {args.session_id}")
        return 0
    return 2


def cmd_trace(args: argparse.Namespace) -> int:
    from .trace import analyze_trace

    text = ""
    if getattr(args, "file", None):
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    elif getattr(args, "text", None):
        text = args.text
    else:
        text = sys.stdin.read()
    parsed = analyze_trace(text, binary=args.binary, symbol_file=getattr(args, "symbol_file", None))
    if args.json:
        _print_json(parsed)
    else:
        print(parsed.get("summary") or "no structured trace")
        for leak in (parsed.get("leaks") or [])[:30]:
            print(f"  leak {leak.get('kind')}: {leak.get('hex') or leak.get('text') or leak.get('bytes_hex')}")
        for sym in parsed.get("symbolized") or []:
            print(f"  symbol {sym.get('address')}: {sym.get('symbol')} {sym.get('file')}:{sym.get('line')}")
        heap = parsed.get("heap_layout") or {}
        if heap.get("summary", {}).get("events"):
            print(f"  heap_layout: events={heap['summary'].get('events')} pointers={heap['summary'].get('pointers')} regions={heap['summary'].get('regions')}")
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    from .analysis.packs import BUILTIN_PACKS, import_knowledge_pack, list_packs

    sub = args.rules_command
    if sub == "packs":
        packs = list_packs()
        if args.json:
            _print_json({"packs": packs})
        else:
            for name, pack in packs.items():
                print(f"{name}: {pack.get('description')} ({pack.get('rule_count')} rules)")
                for rule in pack.get("rules") or []:
                    cve = f" {rule.get('cve')}" if rule.get("cve") else ""
                    print(f"  {rule.get('id')} [{rule.get('cwe')}{cve}] {rule.get('title')}")
        return 0
    if sub == "import":
        try:
            pack = import_knowledge_pack(args.file)
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _print_json(pack)
        else:
            print(
                f"imported {pack.get('name')} ({pack.get('format')}): "
                f"{len(pack.get('rules') or [])} rules, {len(pack.get('cves') or [])} cves, "
                f"{len(pack.get('sources') or [])} sources, {len(pack.get('sinks') or [])} sinks, "
                f"{len(pack.get('skipped_rules') or [])} skipped"
            )
            for rule in pack.get("rules") or []:
                print(f"  {rule.get('id')} [{rule.get('cwe')}] {rule.get('title')}")
        return 0
    return 2


def cmd_vocab(args: argparse.Namespace) -> int:
    from .analysis.vocab import (
        _target_vocab_paths,
        build_vocab,
        load_saved_target_vocab,
        normalize_vocab,
        save_target_vocab,
    )

    config = load_config(args.config, target_dir=getattr(args, "target", None))
    sub = args.vocab_command
    if sub == "show":
        target = getattr(args, "target", None)
        saved = load_saved_target_vocab(target, config) if target else {}
        effective = build_vocab(config, target_dir=target) if target else normalize_vocab({})
        if args.json:
            _print_json(
                {
                    "target": str(Path(target).expanduser().resolve()) if target else None,
                    "paths": [str(p) for p in _target_vocab_paths(target, config)] if target else [],
                    "saved": saved,
                    "effective": effective,
                }
            )
        else:
            print(f"saved sources={len(saved.get('sources') or [])} sinks={len(saved.get('sinks') or [])} rules={len(saved.get('rules') or [])}")
            print(f"effective sources={len(effective.get('sources') or [])} sinks={len(effective.get('sinks') or [])} rules={len(effective.get('rules') or [])}")
            for rule in effective.get("rules") or []:
                print(f"  {rule.get('id')} [{rule.get('cwe')}] {rule.get('title')}")
        return 0
    if sub == "save":
        if not args.target or not args.file:
            print("error: --target and --file are required", file=sys.stderr)
            return 2
        data = read_json(args.file)
        if not isinstance(data, dict):
            print("error: vocab file must be a JSON object", file=sys.stderr)
            return 2
        saved = save_target_vocab(args.target, data, config)
        if args.json:
            _print_json(saved)
        else:
            print(f"saved vocab to {saved['path']} (sources={len(saved['vocab']['sources'])} sinks={len(saved['vocab']['sinks'])} rules={len(saved['vocab']['rules'])})")
        return 0
    if sub == "add-rule":
        if not args.target or not args.pattern:
            print("error: --target and --pattern are required", file=sys.stderr)
            return 2
        rule = {
            "id": args.id or args.title or "saved-rule",
            "title": args.title or args.id or "saved rule",
            "cwe": args.cwe or "",
            "cve": args.cve or "",
            "patterns": list(args.pattern or []),
            "confidence": float(args.confidence or 0.4),
            "pack": args.pack or "target-vocab",
        }
        saved = save_target_vocab(args.target, {"rules": [rule]}, config)
        if args.json:
            _print_json(saved)
        else:
            print(f"saved rule {rule['id']} to {saved['path']}")
        return 0
    if sub == "import-knowledge":
        if not args.target or not args.file:
            print("error: --target and --file are required", file=sys.stderr)
            return 2
        from .analysis.packs import import_knowledge_pack, knowledge_pack_to_vocab

        pack = import_knowledge_pack(args.file)
        saved = save_target_vocab(args.target, knowledge_pack_to_vocab(pack), config)
        if args.json:
            _print_json({"pack": pack, "saved": saved})
        else:
            print(f"imported knowledge pack {pack.get('name')} and saved to {saved['path']}")
        return 0
    return 2


def cmd_binary(args: argparse.Namespace) -> int:
    from . import binary as bmod

    path = args.file
    try:
        if args.binary_command == "info":
            info = bmod.detect_binary(path)
            if args.json:
                _print_json(info)
            else:
                for key, value in info.items():
                    print(f"{key}: {value}")
            return 0
        if args.binary_command == "symbols":
            syms = bmod.extract_symbols(path, include_imports=not args.no_imports)
            if args.imports_only:
                syms = [s for s in syms if s.get("kind") == "import"]
            if args.json:
                _print_json({"symbols": syms, "count": len(syms)})
            else:
                for s in syms:
                    print(f"{s.get('address') or '-':>16}  {s.get('kind'):8}  {s.get('name')}")
            return 0
        if args.binary_command == "imports":
            imports = bmod.extract_imports(path)
            if args.json:
                _print_json({"imports": imports, "count": len(imports)})
            else:
                for s in imports:
                    print(s.get("name"))
            return 0
        if args.binary_command == "strings":
            strs = bmod.extract_strings(path, min_len=args.min_len, limit=args.limit)
            if args.json:
                _print_json({"strings": strs, "count": len(strs)})
            else:
                for item in strs:
                    if isinstance(item, dict):
                        off = item.get("offset")
                        print(f"{off:08x}  {item.get('string')}" if off is not None else item.get("string"))
                    else:
                        print(item)
            return 0
        if args.binary_command == "disasm":
            dis = bmod.disassemble(
                path,
                function=args.function,
                start=args.start,
                stop=args.stop,
                limit=args.limit,
                build_cfg=bool(args.cfg),
            )
            if args.json:
                _print_json(dis)
            else:
                for ins in dis.get("instructions") or []:
                    fn = ins.get("function")
                    print(f"{ins['address']}:  {ins['text']}" + (f"  ; {fn}" if fn else ""))
                    if len(dis.get("instructions") or []) >= args.limit:
                        break
                if args.cfg:
                    cfg = dis.get("cfg") or {}
                    print(f"\nCFG: {len(cfg.get('blocks') or [])} blocks, {len(cfg.get('edges') or [])} edges")
            return 0
        if args.binary_command == "analyze":
            analysis = bmod.analyze_binary(
                path,
                disasm=bool(args.disasm),
                function=args.function,
                build_cfg=bool(args.cfg),
                strings_limit=args.limit,
            )
            if args.output:
                out = Path(args.output).expanduser()
                out.write_text(json.dumps(analysis, indent=2, default=str) + "\n", encoding="utf-8")
                print(f"wrote binary analysis to {out}")
            elif args.json:
                _print_json(analysis)
            else:
                s = analysis.get("summary") or {}
                print(f"format={s.get('format')} arch={s.get('arch')} bits={s.get('bits')}")
                print(
                    f"symbols={s.get('symbols')} imports={s.get('imports')} "
                    f"strings={s.get('strings')} dangerous_imports={len(s.get('dangerous_imports') or [])}"
                )
                for item in (s.get("dangerous_imports") or [])[:20]:
                    print(f"  import: {item.get('name')} ({item.get('kind')})")
                for item in analysis.get("symbols") or []:
                    if item.get("kind") == "function":
                        print(f"  fn {item.get('address') or '-'} {item.get('name')}")
            return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


def cmd_chat(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    if getattr(args, "list_sessions", False):
        sessions = store.list_chat_sessions()
        for s in sessions:
            print(
                f"{s['id']}  provider={s.get('provider') or '-'} model={s.get('model') or '-'} "
                f"updated={s.get('updated_at')}  {s.get('title') or '(untitled)'}"
            )
        if not sessions:
            print("(no chat sessions)")
        return 0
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
        resume_session_id=getattr(args, "session_id", None),
        new_session=bool(getattr(args, "new_session", False)),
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
    if getattr(args, "auth_token", None):
        config.setdefault("server", {})["auth_token"] = args.auth_token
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


def cmd_metrics(args: argparse.Namespace) -> int:
    from .observability import collect_metrics, prometheus_metrics

    config = load_config(args.config)
    store = _store_for(config)
    metrics = collect_metrics(store)
    store.close()
    if getattr(args, "format", "json") == "prometheus":
        sys.stdout.write(prometheus_metrics(metrics))
    else:
        _print_json(metrics)
    return 0


def cmd_models(args: argparse.Namespace) -> int:
    from .models import discover_models

    config = load_config(args.config, target_dir=getattr(args, "target", None))
    cred_store = CredentialStore(resolve_data_dir(config), config=config)
    try:
        resolved = resolve_provider(config, cred_store)
    except CredentialError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    data = discover_models(
        resolve_data_dir(config), config, resolved, refresh=bool(args.refresh)
    )
    if args.json:
        _print_json(data)
    else:
        print(
            f"provider={data.get('provider')} model={data.get('model')} "
            f"source={data.get('source')} models={len(data.get('models') or [])}"
        )
        for m in data.get("models") or []:
            caps = m.get("capabilities") or {}
            print(
                f"  {m.get('id')}  provider={m.get('provider')}  "
                f"tools={caps.get('tools')} streaming={caps.get('streaming')} "
                f"reasoning={caps.get('reasoning')} context={m.get('context_window')}"
            )
    return 0


def cmd_db(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    data_dir = resolve_data_dir(config)
    store = Store(data_dir)
    sub = args.db_command
    if sub == "backup":
        out = args.output or str(data_dir / "backups" / "harness-backup.db")
        info = store.backup(out)
        store.close()
        if args.json:
            _print_json(info)
        else:
            print(f"backed up database to {info['path']} ({info['bytes']} bytes)")
        return 0
    if sub == "check":
        result = {
            "integrity": store.integrity_check(),
            "audit_chain": store.verify_audit_chain(),
        }
        store.close()
        if args.json:
            _print_json(result)
        else:
            print(f"db integrity: {result['integrity'].get('ok')} messages={result['integrity'].get('messages')}")
            print(f"schema_version: {result['integrity'].get('schema_version')}")
            chain = result["audit_chain"]
            print(f"audit_chain: valid={chain.get('valid')} checked={chain.get('checked')}")
        return 0 if result["integrity"].get("ok") and result["audit_chain"].get("valid") else 1
    if sub == "migrate":
        info = store.migrate()
        store.close()
        if args.json:
            _print_json(info)
        else:
            print(f"schema_version={info.get('schema_version')} applied={info.get('applied')}")
        return 0
    if sub == "recover":
        info = store.recover_interrupted()
        store.close()
        if args.json:
            _print_json(info)
        else:
            print(f"recovered runs={info['runs']} jobs={info['jobs']}")
        return 0
    if sub == "restore":
        if not args.file:
            print("error: db restore requires a backup file", file=sys.stderr)
            return 2
        src = Path(args.file).expanduser()
        if not src.is_file():
            print(f"error: backup not found: {src}", file=sys.stderr)
            return 2
        store.close()
        db_path = data_dir / "harness.db"
        for suffix in ("-wal", "-shm"):
            try:
                Path(str(db_path) + suffix).unlink(missing_ok=True)
            except OSError:
                pass
        db_path.parent.mkdir(parents=True, exist_ok=True)
        import shutil

        shutil.copy2(src, db_path)
        check_store = Store(data_dir)
        integ = check_store.integrity_check()
        check_store.close()
        if args.json:
            _print_json({"restored": True, "path": str(db_path), "integrity": integ})
        else:
            print(f"restored {src} -> {db_path} (integrity={integ.get('ok')})")
        return 0 if integ.get("ok") else 1
    return 2


def cmd_sandbox(args: argparse.Namespace) -> int:
    from .sandbox import (
        build_profile,
        build_sandbox_command,
        match_approved_profile,
        run_sandboxed,
        verify_profile,
    )

    config = load_config(args.config)
    sub = args.sandbox_command
    cmd_tokens = list(getattr(args, "command", None) or [])
    if cmd_tokens and cmd_tokens[0] == "--":
        cmd_tokens = cmd_tokens[1:]
    command_text = " ".join(cmd_tokens)
    if sub == "check":
        try:
            plan = build_sandbox_command(
                command_text, config,
                cwd=args.cwd or ".", target_root=args.target,
            )
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            _print_json(plan)
        else:
            print(
                f"enabled={plan['enabled']} backend={plan['backend']} "
                f"sandboxed={plan['sandboxed']} profile={plan.get('profile')}"
            )
            print(f"command: {plan['display']}")
        return 0
    if sub == "run":
        res = run_sandboxed(
            command_text, config,
            cwd=args.cwd or ".", target_root=args.target,
            timeout=args.timeout,
        )
        if args.json:
            _print_json(res)
        else:
            print(f"backend={res.get('backend')} sandboxed={res.get('sandboxed')} rc={res.get('returncode')}")
            if res.get("output_excerpt"):
                print(res["output_excerpt"])
        return 0 if res.get("success") else 1
    if sub == "approve":
        key = args.key or __import__("os").environ.get("VR_HARNESS_SANDBOX_KEY")
        if not key:
            print("error: provide --key or set VR_HARNESS_SANDBOX_KEY", file=sys.stderr)
            return 2
        profile = build_profile(
            args.name or "profile",
            args.pattern or args.name or ".*",
            key=key,
            argv_prefix=args.argv_prefix or [],
            allow_network=bool(args.allow_network),
            max_seconds=args.max_seconds,
            note=args.note or "",
        )
        if args.write_config:
            cfg_path = Path(args.write_config).expanduser()
            existing = read_json(cfg_path) if cfg_path.is_file() else {}
            if not isinstance(existing, dict):
                existing = {}
            sandbox_cfg = existing.setdefault("sandbox", {})
            profiles = [p for p in (sandbox_cfg.get("approved_profiles") or []) if p.get("name") != profile["name"]]
            profiles.append(profile)
            sandbox_cfg["approved_profiles"] = profiles
            sandbox_cfg.setdefault("require_approved_profile", True)
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        if args.json:
            _print_json(profile)
        else:
            print(f"signed profile {profile['name']}: {profile['signature']}")
        return 0
    if sub == "list":
        profiles = (config.get("sandbox") or {}).get("approved_profiles") or []
        key = (config.get("sandbox") or {}).get("profile_key") or __import__("os").environ.get((config.get("sandbox") or {}).get("profile_key_env") or "VR_HARNESS_SANDBOX_KEY")
        rows = [{**p, "valid": verify_profile(p, key)} for p in profiles if isinstance(p, dict)]
        if args.json:
            _print_json({"profiles": rows})
        else:
            for p in rows:
                print(f"{p.get('name')} valid={p.get('valid')} pattern={p.get('pattern')!r} allow_network={p.get('allow_network')}")
            if not rows:
                print("(no approved profiles)")
        return 0
    return 2


def cmd_mcp(args: argparse.Namespace) -> int:
    from .mcp import collect_external_tools, execute_external_tool

    config = load_config(args.config)
    sub = args.mcp_command
    if sub == "list":
        tools = collect_external_tools(config)
        if args.json:
            _print_json({"tools": [
                {
                    "name": name,
                    "source": t.get("source"),
                    "server": t.get("server"),
                    "mutating": t.get("mutating"),
                    "description": t["schema"]["function"].get("description"),
                }
                for name, t in tools.items()
            ]})
        else:
            for name, t in tools.items():
                print(f"{name}  source={t.get('source')} approval={t.get('mutating')}  {t['schema']['function'].get('description')}")
            if not tools:
                print("(no MCP servers or plugins configured)")
        return 0
    if sub == "call":
        if not args.tool:
            print("error: --tool is required", file=sys.stderr)
            return 2
        tools = collect_external_tools(config)
        if args.tool not in tools:
            print(f"error: tool not found: {args.tool}", file=sys.stderr)
            return 2
        arguments = json.loads(args.arguments) if args.arguments else {}
        res = execute_external_tool(tools[args.tool], arguments)
        if args.json:
            _print_json(res)
        else:
            print(json.dumps(res, indent=2, default=str)[:8000])
        return 0
    return 2


def cmd_logs(args: argparse.Namespace) -> int:
    from .observability import read_logs

    config = load_config(args.config)
    rows = read_logs(resolve_data_dir(config), limit=args.limit)
    if args.json:
        _print_json({"logs": rows})
    else:
        for rec in rows:
            print(
                f"{rec.get('ts')} {rec.get('level')} {rec.get('component')} "
                f"{rec.get('event')} {json.dumps(rec, default=str)[:200]}"
            )
        if not rows:
            print("(no structured logs)")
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


def cmd_report(args: argparse.Namespace) -> int:
    from .report import render_report

    config = load_config(args.config)
    store = _store_for(config)
    if not _run_exists(store, args.run_id):
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    try:
        text = render_report(store, args.run_id, args.format)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.output:
        out = Path(args.output).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"wrote {args.format} report to {out}")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    from .report import export_bundle

    config = load_config(args.config)
    store = _store_for(config)
    if not _run_exists(store, args.run_id):
        print(f"error: run not found: {args.run_id}", file=sys.stderr)
        return 2
    output = args.output or f"{args.run_id}-bundle.zip"
    info = export_bundle(store, args.run_id, output, include_graph=bool(args.with_graph))
    if args.json:
        _print_json(info)
    else:
        print(f"exported {info['entries']} entries to {info['path']} ({info['bytes']} bytes)")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    store = _store_for(config)
    if getattr(args, "verify", False):
        result = store.verify_audit_chain()
        if args.json:
            _print_json(result)
        else:
            print(
                f"audit chain valid={result.get('valid')} checked={result.get('checked')} "
                + (f"broken_at={result.get('broken_at')}" if not result.get("valid") else f"head={result.get('head')}")
            )
        return 0 if result.get("valid") else 1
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
    p.add_argument(
        "--artefact-file",
        action="append",
        help="JSON file with an artefact or list of artefacts ({kind,stage?,artefact_id?,data?}) to inject",
    )
    p.add_argument("--no-agent", action="store_true", help="disable LLM agent calls")
    p.add_argument("--changed-only", action="store_true", help="analyze only functions changed in git")
    p.add_argument("--git-base", help="git base revision for --changed-only")
    p.add_argument("--weight", action="append", help="researcher slice weight/feedback KEY=VALUE (repeatable)")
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

    p = sub.add_parser("rerun", help="re-run a pipeline stage for a run")
    p.add_argument("run_id")
    p.add_argument("stage", choices=STAGES)
    p.add_argument("--no-auto", action="store_true", help="pause at the next checkpoint")
    p.add_argument("--keep-downstream", action="store_true", help="leave downstream stages/artefacts intact")
    p.add_argument("--keep-artefacts", action="store_true", help="do not clear downstream artefacts")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_rerun)

    p = sub.add_parser("cancel", help="cancel a run")
    p.add_argument("run_id")
    p.add_argument("--reason", default="")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_cancel)

    p = sub.add_parser("delete", help="delete a run, its artefacts/audits/events and run directory")
    p.add_argument("run_id")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_delete)

    p = sub.add_parser("cleanup", help="apply retention policy and remove compiled PoC binaries")
    p.add_argument("--max-age-days", type=int, default=None)
    p.add_argument("--max-runs", type=int, default=None)
    p.add_argument("--binaries-only", action="store_true", help="only clean PoC binaries, keep all runs")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_cleanup)

    p = sub.add_parser("lab", help="live lab adapter and hostile peer harness scaffolding")
    lsub = p.add_subparsers(dest="lab_command", required=True)
    for lname in ("status", "setup", "build", "deploy"):
        lp = lsub.add_parser(lname)
        lp.add_argument("--target")
        lp.add_argument("--run-dir")
        lp.add_argument("--config")
        lp.add_argument("--json", action="store_true")
        lp.set_defaults(func=cmd_lab)
    lp = lsub.add_parser("run", help="run a command on the configured lab backend")
    lp.add_argument("command", nargs=argparse.REMAINDER)
    lp.add_argument("--target")
    lp.add_argument("--run-dir")
    lp.add_argument("--timeout", type=float, default=None)
    lp.add_argument("--purpose", default="exec")
    lp.add_argument("--backend")
    lp.add_argument("--config")
    lp.add_argument("--json", action="store_true")
    lp.set_defaults(func=cmd_lab)
    for lname in ("snapshot", "reset"):
        lp = lsub.add_parser(lname)
        lp.add_argument("name", nargs="?", default="snapshot")
        lp.add_argument("--target")
        lp.add_argument("--run-dir")
        lp.add_argument("--backend")
        lp.add_argument("--config")
        lp.add_argument("--json", action="store_true")
        lp.set_defaults(func=cmd_lab)
    lp = lsub.add_parser("scaffold", help="generate a hostile-server/network-peer harness scaffold")
    lp.add_argument("--output", "-o", required=True)
    lp.add_argument("--kind", choices=["hostile-server", "rdp-client", "network-peer"], default="hostile-server")
    lp.add_argument("--port", type=int, default=3389)
    lp.add_argument("--bind", default="127.0.0.1")
    lp.add_argument("--tls", action="store_true")
    lp.add_argument("--tls-cert")
    lp.add_argument("--tls-key")
    lp.add_argument("--script-file", help="JSON script mapping mode -> list of actions")
    lp.add_argument("--backend", default="local")
    lp.add_argument("--config")
    lp.add_argument("--json", action="store_true")
    lp.set_defaults(func=cmd_lab)

    p = sub.add_parser("fuzz", help="generate libFuzzer/AFL++ harnesses and run a bounded fuzz campaign")
    p.add_argument("target", help="target source directory")
    p.add_argument("--engine", choices=["auto", "libfuzzer", "afl"], default=None)
    p.add_argument("--entry", action="append", help="restrict to function/qualname (repeatable)")
    p.add_argument("--max-seconds", type=int, default=None)
    p.add_argument("--run-dir", help="campaign output directory (default under data_dir/fuzz_runs)")
    p.add_argument("--ingest-run", help="ingest crash PoC evidence into this run id")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_fuzz)

    p = sub.add_parser("build", help="detect/run CMake/Meson/Ninja/bear/Make build integration + stubs")
    p.add_argument("target", help="target source directory")
    p.add_argument("--detect-only", action="store_true", help="only detect build system/commands")
    p.add_argument("--configure-only", action="store_true", help="run configure step only")
    p.add_argument("--no-configure", action="store_true")
    p.add_argument("--stubs", action="store_true", help="also generate dependency stub headers")
    p.add_argument("--stub-dir", help="stub header output directory")
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("poc", help="PoC lifecycle: rerun/compare, timeout matrix, reproducer minimization, seeds")
    psub = p.add_subparsers(dest="poc_command", required=True)
    for pname in ("rerun", "minimize", "matrix", "compare", "seed"):
        pp = psub.add_parser(pname)
        pp.add_argument("run_id")
        pp.add_argument("--poc", help="PoC artefact id (e.g. poc-c-001)")
        pp.add_argument("--cluster", help="cluster id (rerun only)")
        pp.add_argument("--config")
        pp.add_argument("--json", action="store_true")
        if pname == "rerun":
            pp.add_argument("--repeat", type=int, default=1, help="repeat rerun for deterministic comparison")
            pp.add_argument("--matrix", action="store_true", help="also run timeout/exit-code matrix")
        if pname in ("rerun", "matrix"):
            pp.add_argument("--timeout", type=float, action="append", help="matrix timeout value (repeatable)")
        pp.set_defaults(func=cmd_poc)

    p = sub.add_parser("session", help="manage persisted chat sessions")
    ssub = p.add_subparsers(dest="session_command", required=True)
    sp = ssub.add_parser("list")
    sp.add_argument("--config")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_session)
    sp = ssub.add_parser("show")
    sp.add_argument("session_id")
    sp.add_argument("--config")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_session)
    sp = ssub.add_parser("export")
    sp.add_argument("session_id")
    sp.add_argument("--output", "-o", default=None)
    sp.add_argument("--config")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_session)
    # default export path when omitted
    sp = ssub.add_parser("delete")
    sp.add_argument("session_id")
    sp.add_argument("--config")
    sp.set_defaults(func=cmd_session)

    p = sub.add_parser("trace", help="parse ASan/GDB/leak output into structured evidence")
    p.add_argument("--file", "-f")
    p.add_argument("--text")
    p.add_argument("--binary")
    p.add_argument("--symbol-file", help="JSON/nm-style symbol table for address symbolization")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_trace)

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
    gp = gsub.add_parser("changed", help="list changed files/line ranges from git for incremental analysis")
    gp.add_argument("--target", required=True)
    gp.add_argument("--base", help="git base revision (include base..HEAD commits)")
    gp.add_argument("--no-working", action="store_true", help="exclude working-tree diff/untracked files")
    gp.add_argument("--config")
    gp.add_argument("--json", action="store_true")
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

    # rules / knowledge packs
    p = sub.add_parser("rules", help="built-in CWE/CVE pattern packs and offline knowledge pack import")
    rsub = p.add_subparsers(dest="rules_command", required=True)
    rp = rsub.add_parser("packs", help="list built-in pattern packs/rules")
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_rules)
    rp = rsub.add_parser("import", help="import and summarize a JSON/SARIF knowledge pack")
    rp.add_argument("file")
    rp.add_argument("--json", action="store_true")
    rp.set_defaults(func=cmd_rules)

    # per-target saved vocabularies/rules
    p = sub.add_parser("vocab", help="manage per-target saved vocabularies/rules")
    vsub = p.add_subparsers(dest="vocab_command", required=True)
    vp = vsub.add_parser("show", help="show saved and effective vocab for a target")
    vp.add_argument("--target", required=True)
    vp.add_argument("--config")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(func=cmd_vocab)
    vp = vsub.add_parser("save", help="save/merge a vocab JSON into the target's saved vocab")
    vp.add_argument("--target", required=True)
    vp.add_argument("--file", required=True)
    vp.add_argument("--config")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(func=cmd_vocab)
    vp = vsub.add_parser("add-rule", help="add a saved regex rule for a target")
    vp.add_argument("--target", required=True)
    vp.add_argument("--id")
    vp.add_argument("--title")
    vp.add_argument("--cwe")
    vp.add_argument("--cve")
    vp.add_argument("--pattern", action="append", required=True)
    vp.add_argument("--confidence", type=float, default=0.4)
    vp.add_argument("--pack")
    vp.add_argument("--config")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(func=cmd_vocab)
    vp = vsub.add_parser("import-knowledge", help="import a JSON/SARIF knowledge pack into saved target vocab")
    vp.add_argument("--target", required=True)
    vp.add_argument("--file", required=True)
    vp.add_argument("--config")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(func=cmd_vocab)

    # optional binary target mode
    p = sub.add_parser("binary", help="optional ELF/PE binary analysis mode (separate from C source pipeline)")
    bsub = p.add_subparsers(dest="binary_command", required=True)
    bp = bsub.add_parser("info")
    bp.add_argument("file")
    bp.add_argument("--json", action="store_true")
    bp.set_defaults(func=cmd_binary)
    bp = bsub.add_parser("symbols")
    bp.add_argument("file")
    bp.add_argument("--no-imports", action="store_true")
    bp.add_argument("--imports-only", action="store_true")
    bp.add_argument("--json", action="store_true")
    bp.set_defaults(func=cmd_binary)
    bp = bsub.add_parser("imports")
    bp.add_argument("file")
    bp.add_argument("--json", action="store_true")
    bp.set_defaults(func=cmd_binary)
    bp = bsub.add_parser("strings")
    bp.add_argument("file")
    bp.add_argument("--min-len", type=int, default=4)
    bp.add_argument("--limit", type=int, default=500)
    bp.add_argument("--json", action="store_true")
    bp.set_defaults(func=cmd_binary)
    bp = bsub.add_parser("disasm")
    bp.add_argument("file")
    bp.add_argument("--function")
    bp.add_argument("--start")
    bp.add_argument("--stop")
    bp.add_argument("--limit", type=int, default=500)
    bp.add_argument("--cfg", action="store_true")
    bp.add_argument("--json", action="store_true")
    bp.set_defaults(func=cmd_binary)
    bp = bsub.add_parser("analyze")
    bp.add_argument("file")
    bp.add_argument("--disasm", action="store_true")
    bp.add_argument("--function")
    bp.add_argument("--cfg", action="store_true")
    bp.add_argument("--limit", type=int, default=500)
    bp.add_argument("--output", "-o")
    bp.add_argument("--json", action="store_true")
    bp.set_defaults(func=cmd_binary)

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
    p.add_argument("--resume", "--session", dest="session_id", help="resume/switch to a persisted chat session id (or unique prefix)")
    p.add_argument("--new-session", action="store_true", help="start a new chat session even if sessions exist")
    p.add_argument("--list-sessions", action="store_true", help="list persisted chat sessions and exit")
    p.set_defaults(func=cmd_chat)

    # serve
    p = sub.add_parser("serve", help="run HTTP API + SSE event stream")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--auth-token", help="require bearer token auth for /api routes")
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

    p = sub.add_parser("artefact", help="inject/upsert a single run artefact")
    asub = p.add_subparsers(dest="artefact_command", required=True)
    ap = asub.add_parser("add", help="inject an artefact from JSON file/stdin/--json-data")
    ap.add_argument("run_id")
    ap.add_argument("kind", help="cluster, poc, chain, slices, recon, exploit, finding, ...")
    ap.add_argument("--stage")
    ap.add_argument("--id", dest="artefact_id")
    ap.add_argument("--file")
    ap.add_argument("--json-data")
    ap.add_argument("--config")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=cmd_artefact_add)

    p = sub.add_parser("report", help="generate a run report (markdown, JSON, or SARIF)")
    p.add_argument("run_id")
    p.add_argument("--format", choices=["md", "markdown", "json", "sarif"], default="md")
    p.add_argument("--output", "-o", help="write report to file (default: stdout)")
    p.add_argument("--config")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("export", help="export a portable run bundle (.zip)")
    p.add_argument("run_id")
    p.add_argument("--output", "-o", help="output zip path (default: <run_id>-bundle.zip)")
    p.add_argument("--with-graph", action="store_true", help="include graph.db in bundle")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_export)

    # audit
    p = sub.add_parser("audit", help="show audit trail or verify tamper-evident chain")
    p.add_argument("run_id", nargs="?")
    p.add_argument("--stage")
    p.add_argument("--verify", action="store_true", help="recompute and verify the audit hash chain")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("metrics", help="show aggregated metrics (JSON or Prometheus)")
    p.add_argument("--format", choices=["json", "prometheus"], default="json")
    p.add_argument("--config")
    p.set_defaults(func=cmd_metrics)

    p = sub.add_parser("models", help="list discovered model capabilities (cached)")
    p.add_argument("--target")
    p.add_argument("--refresh", action="store_true")
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_models)

    p = sub.add_parser("db", help="database backup/restore/check/migrate/recover")
    dsub = p.add_subparsers(dest="db_command", required=True)
    dp = dsub.add_parser("backup")
    dp.add_argument("--output", "-o")
    dp.add_argument("--config")
    dp.add_argument("--json", action="store_true")
    dp.set_defaults(func=cmd_db)
    dp = dsub.add_parser("restore")
    dp.add_argument("--file", required=True)
    dp.add_argument("--config")
    dp.add_argument("--json", action="store_true")
    dp.set_defaults(func=cmd_db)
    for dname in ("check", "migrate", "recover"):
        dp = dsub.add_parser(dname)
        dp.add_argument("--config")
        dp.add_argument("--json", action="store_true")
        dp.set_defaults(func=cmd_db)

    p = sub.add_parser("sandbox", help="command/lab sandboxing and signed approved command profiles")
    ssub = p.add_subparsers(dest="sandbox_command", required=True)
    sp = ssub.add_parser("check")
    sp.add_argument("command", nargs=argparse.REMAINDER)
    sp.add_argument("--cwd")
    sp.add_argument("--target")
    sp.add_argument("--config")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_sandbox)
    sp = ssub.add_parser("run")
    sp.add_argument("command", nargs=argparse.REMAINDER)
    sp.add_argument("--cwd")
    sp.add_argument("--target")
    sp.add_argument("--timeout", type=float, default=None)
    sp.add_argument("--config")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_sandbox)
    sp = ssub.add_parser("approve")
    sp.add_argument("--name", required=True)
    sp.add_argument("--pattern")
    sp.add_argument("--key")
    sp.add_argument("--argv-prefix", action="append")
    sp.add_argument("--allow-network", action="store_true")
    sp.add_argument("--max-seconds", type=float)
    sp.add_argument("--note", default="")
    sp.add_argument("--write-config", help="merge signed profile into this config JSON")
    sp.add_argument("--config")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_sandbox)
    sp = ssub.add_parser("list")
    sp.add_argument("--config")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_sandbox)

    p = sub.add_parser("mcp", help="optional MCP/plugin bridge tools")
    msub = p.add_subparsers(dest="mcp_command", required=True)
    mp = msub.add_parser("list")
    mp.add_argument("--config")
    mp.add_argument("--json", action="store_true")
    mp.set_defaults(func=cmd_mcp)
    mp = msub.add_parser("call")
    mp.add_argument("--tool", required=True)
    mp.add_argument("--arguments", default="{}")
    mp.add_argument("--config")
    mp.add_argument("--json", action="store_true")
    mp.set_defaults(func=cmd_mcp)

    p = sub.add_parser("logs", help="show structured JSONL harness logs")
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--config")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_logs)

    return parser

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
