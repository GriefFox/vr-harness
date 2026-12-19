"""Kiosk-style Textual TUI for `vr-harness chat`.

Same visual language as the companion kiosk: full-screen Textual app, built-in
themes with a cyan accent, bordered side panels, streaming chat log, status line
and input box.
"""
from __future__ import annotations

import json
import os
import queue
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from rich.console import Group
from rich.markdown import Markdown
from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.widgets import Digits, Input, Static

from . import tui_theme as theme
from .chat import ChatSession
from .config import resolve_data_dir

ROLES = {
    "user": ("You", "success"),
    "assistant": ("Assistant", "navi"),
    "notice": ("Notice", "warning"),
    "error": ("Error", "error"),
    "local": ("Local", "accent"),
}

SIDE_MIN_WIDTH = 110
SIDE_NARROW, SIDE_WIDE = 46, 72


def _client_name() -> str:
    if os.environ.get("SSH_CONNECTION"):
        where = "ssh"
    elif vt := os.environ.get("XDG_VTNR"):
        where = f"tty{vt}"
    else:
        where = "local"
    return f"ui:{where}"


def _short(text: str, width: int) -> str:
    text = str(text)
    if len(text) <= width:
        return text
    return text[: max(0, width - 1)].rstrip() + "…"


def short_run_id(run_id: str) -> str:
    m = re.match(r"run_\d{8}T(\d{2})(\d{2})(\d{2})Z[^_]*_([0-9a-f]+)$", run_id or "")
    if m:
        return f"{m.group(1)}:{m.group(2)}:{m.group(3)} {m.group(4)}"
    return (run_id or "")[-12:]


def compact_args(args: dict[str, Any], limit: int = 80) -> str:
    try:
        text = json.dumps(args, default=str)
    except Exception:
        text = str(args)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def keep_breaks(md: str) -> str:
    out, fence = [], False
    for line in md.split("\n"):
        if line.lstrip().startswith(("```", "~~~")):
            fence = not fence
            out.append(line)
        else:
            out.append(line if fence or not line.strip() else line.rstrip() + "  ")
    return "\n".join(out)


class MessageView(Static):
    def __init__(self, role: str, body: str = "", ts: str | None = None):
        super().__init__(classes=role)
        self.msg_role = role
        self.body = body
        self.ts = datetime.fromisoformat(ts) if ts else datetime.now().astimezone()
        self.refresh_text()

    def refresh_text(self) -> None:
        self.update(self.rich_body())

    def rich_body(self) -> Group | Text:
        p = self.app.palette
        name, colour = ROLES.get(self.msg_role, (self.msg_role, None))
        head = Text()
        head.append(name, style=f"bold {getattr(p, colour)}" if colour else "bold")
        head.append(f"  {self.ts:%H:%M}", style="dim")
        if self.msg_role == "assistant" and self.body:
            return Group(
                head,
                Markdown(
                    keep_breaks(self.body),
                    code_theme="monokai" if p.dark else "friendly",
                    hyperlinks=True,
                ),
            )
        head.append("\n")
        head.append(self.body or "…")
        return head

    def append(self, chunk: str) -> None:
        self.body += chunk
        self.refresh_text()

    def finish(self, body: str) -> None:
        self.body = body
        self.refresh_text()


class ToolView(Static):
    def __init__(self, name: str, args: dict[str, Any]):
        super().__init__(classes="tool running")
        self.tool_name = name
        self.args = args
        self.status = "running"
        self.summary = ""
        self.details = ""
        self.error = False
        self.denied = False
        self.refresh_text()

    def refresh_text(self) -> None:
        p = self.app.palette
        head = Text()
        head.append("Tool", style="bold")
        head.append(f"  {self.tool_name}", style=f"bold {p.accent}")
        head.append(f"  {compact_args(self.args)}", style="dim")
        if self.status == "running":
            head.append("  … running", style=f"italic {p.warning}")
        elif self.denied:
            head.append("  denied", style=f"bold {p.error}")
        elif self.error:
            head.append("  error", style=f"bold {p.error}")
        else:
            head.append("  ok", style=f"bold {p.success}")
        head.append("\n")
        if self.summary:
            head.append("→ " + self.summary, style=p.error if (self.error or self.denied) else "")
        if self.details and getattr(self.app, "show_tool_details", False):
            head.append("\n" + self.details, style=p.muted)
        self.update(head)

    def finish(self, summary: str, result: Any, error: bool, denied: bool) -> None:
        self.status = "done"
        self.summary = summary
        self.error = error
        self.denied = denied
        try:
            self.details = json.dumps(result, default=str, indent=2)[:3000]
        except Exception:
            self.details = str(result)[:3000]
        self.remove_class("running")
        self.add_class("denied" if denied else ("error" if error else "ok"))
        self.refresh_text()


class ChatInput(Input):
    async def _on_key(self, event: events.Key) -> None:
        app = self.app
        if getattr(app, "pending_confirm", None):
            if event.key == "y":
                app.resolve_confirm(True)
                event.stop()
                event.prevent_default()
                return
            if event.key in ("n", "escape", "enter"):
                app.resolve_confirm(False)
                event.stop()
                event.prevent_default()
                return
        await super()._on_key(event)


class TuiWriter:
    def __init__(self, post):
        self._post = post

    def write(self, text: str) -> None:
        if text:
            self._post(text)

    def flush(self) -> None:
        pass


# --------------------------------------------------------------- side panels
class ClockPanel(Vertical):
    def compose(self) -> ComposeResult:
        yield Digits(id="clock-time")
        yield Static(id="clock-date")

    def on_mount(self) -> None:
        self.set_interval(1, self._tick)
        self._tick()

    def _tick(self) -> None:
        now = datetime.now()
        try:
            self.query_one("#clock-time", Digits).update(f"{now:%H:%M}")
            self.query_one("#clock-date", Static).update(f"{now:%A, %d %B}")
        except Exception:
            pass


class SessionPanel(Static):
    def redraw(self) -> None:
        p = self.app.palette
        s: ChatSession = self.app.session
        prov = s.resolved or {}
        t = Text(no_wrap=True, overflow="ellipsis")
        t.append("provider ", style="bold")
        t.append(str(prov.get("provider") or s.config.get("provider") or "-"), style=p.navi)
        if prov.get("plan"):
            t.append(f" ({prov.get('plan')})", style="dim")
        t.append("\n")
        t.append("model    ", style="bold")
        t.append(str(prov.get("model") or s.config.get("model") or "-"), style=p.navi)
        t.append("\n")
        t.append("cwd      ", style="bold")
        cwd = str(s.cwd)
        home = str(Path.home())
        if cwd.startswith(home):
            cwd = "~" + cwd[len(home) :]
        t.append(_short(cwd, max(16, self.content_size.width - 11)), style=p.muted)
        t.append("\n")
        t.append("approval ", style="bold")
        t.append("auto" if s.auto_approve else "ask", style=p.warning if s.auto_approve else p.success)
        t.append("  theme ", style="bold")
        t.append(str(self.app.theme), style=p.navi)
        t.append("\n")
        t.append("cred     ", style="bold")
        t.append(str(prov.get("credential_id") or "none"), style=p.muted)
        self.update(t)


class RunPanel(Static):
    def redraw(self) -> None:
        p = self.app.palette
        rid = self.app.current_run_id()
        store = self.app.session.store
        run = store.get_run(rid) if rid else None
        if not run:
            self.update(Text("No runs yet.\nAsk the assistant to run a target,\nor use /run <target> --auto", style="dim"))
            return
        t = Text(no_wrap=True, overflow="ellipsis")
        t.append(_short(run["id"], max(20, self.content_size.width - 2)), style=f"bold {p.navi}")
        t.append("\n")
        status_colour = {
            "completed": p.success,
            "awaiting_checkpoint": p.warning,
            "failed": p.error,
            "rejected": p.error,
            "running": p.warning,
        }.get(run.get("status", ""), p.muted)
        t.append("● ", style=status_colour)
        t.append(str(run.get("status")), style=f"bold {status_colour}")
        t.append("  ")
        t.append(_short(Path(run["target"]).name, max(10, self.content_size.width - 26)), style=p.muted)
        t.append("\n")
        mark = {
            "done": ("●", p.success),
            "awaiting_checkpoint": ("◆", p.warning),
            "running": ("◌", p.warning),
            "failed": ("✕", p.error),
            "rejected": ("✕", p.error),
            "pending": ("○", p.muted),
            "skipped": ("–", p.muted),
        }
        for stage in run.get("stages", []):
            sym, colour = mark.get(stage.get("status", "pending"), ("○", p.muted))
            t.append(f" {sym} ", style=f"bold {colour}")
            t.append(f"{stage['name']:<8}", style="bold" if stage["status"] in ("running", "awaiting_checkpoint") else "")
            t.append(f" {stage['status']}\n", style=colour)
        counts = {
            "findings": len(store.list_artefacts(rid, kind="finding")),
            "clusters": len(store.list_artefacts(rid, kind="cluster")),
            "pocs": len(store.list_artefacts(rid, kind="poc")),
            "chains": len(store.list_artefacts(rid, kind="chain")),
        }
        t.append(
            f" findings {counts['findings']} · clusters {counts['clusters']} · pocs {counts['pocs']} · chains {counts['chains']}",
            style=p.muted,
        )
        if run.get("status") == "awaiting_checkpoint":
            t.append(f"\n ◆ paused after {run.get('current_stage')}; use /resume --approve --auto", style=p.warning)
        self.update(t)


class RunsPanel(Static):
    def redraw(self) -> None:
        p = self.app.palette
        store = self.app.session.store
        runs = store.list_runs()
        t = Text(no_wrap=True, overflow="ellipsis")
        if not runs:
            t.append("No runs yet.", style="dim")
            self.update(t)
            return
        active = self.app.current_run_id()
        max_rows = max(4, self.content_size.height)
        for r in runs[:max_rows]:
            marker = "▸ " if r["id"] == active else "  "
            colour = {
                "completed": p.success,
                "awaiting_checkpoint": p.warning,
                "failed": p.error,
                "rejected": p.error,
                "running": p.warning,
            }.get(r.get("status", ""), p.muted)
            t.append(marker, style=f"bold {p.navi}" if r["id"] == active else p.muted)
            t.append("● ", style=colour)
            t.append(short_run_id(r["id"]), style="bold" if r["id"] == active else "")
            t.append(f" {r.get('status')}", style=colour)
            t.append(f"\n   {_short(Path(r['target']).name, max(12, self.content_size.width - 6))}\n", style="dim")
        self.update(t)


class ClustersPanel(Static):
    def redraw(self) -> None:
        p = self.app.palette
        rid = self.app.current_run_id()
        store = self.app.session.store
        if not rid or not store.get_run(rid):
            self.update(Text("No clusters yet.", style="dim"))
            return
        clusters = [a["data"] for a in store.list_artefacts(rid, kind="cluster")]
        t = Text(no_wrap=True, overflow="ellipsis")
        if not clusters:
            t.append("No clusters yet.", style="dim")
            self.update(t)
            return
        counts: dict[str, int] = {}
        colour_map = {"real": p.success, "mixed": p.warning, "latent": p.navi, "noise": p.muted}
        for c in clusters:
            cls = c.get("classification", "?")
            counts[cls] = counts.get(cls, 0) + 1
        t.append(
            " ".join(f"{k} {v}" for k, v in sorted(counts.items())),
            style=p.muted,
        )
        t.append("\n")
        max_rows = max(4, self.content_size.height - 1)
        for c in clusters[:max_rows]:
            cls = c.get("classification", "?")
            colour = colour_map.get(cls, p.muted)
            t.append("● ", style=colour)
            t.append(f"{c['id']} ", style="bold")
            t.append(f"{cls:<6}", style=f"bold {colour}")
            fields = c.get("fields") or []
            label = ", ".join(fields) if fields else ", ".join(c.get("functions") or [])[:24]
            t.append(f" {label}\n", style=p.muted)
        self.update(t)


# ------------------------------------------------------------------- app
class VrHarnessApp(App):
    TITLE = "vr-harness"
    CSS = """
    Screen { layout: horizontal; }
    #chat { width: 1fr; height: 100%; }
    #log { height: 1fr; padding: 1 2 0 2; scrollbar-size-vertical: 1; }
    MessageView, ToolView { margin: 0 0 1 0; padding: 0 1; border-left: outer $primary-darken-2; }
    MessageView.user { border-left: outer $success; }
    MessageView.assistant { border-left: outer $navi; }
    MessageView.notice { border-left: outer $warning; color: $text-muted; }
    MessageView.error { border-left: outer $error; color: $error; }
    MessageView.local { border-left: outer $accent; color: $text-muted; }
    ToolView { border-left: outer $accent; }
    ToolView.running { border-left: outer $warning; }
    ToolView.ok { border-left: outer $success; }
    ToolView.error, ToolView.denied { border-left: outer $error; }
    #status { height: 1; padding: 0 2; background: $panel; color: $text-muted; }
    #confirm { height: 1; padding: 0 2; background: $warning; color: $background; display: none; }
    #confirm.visible { display: block; }
    #input { margin: 0 1 1 1; }

    #side { width: 46; padding: 0 1 0 0; overflow-y: auto; scrollbar-size-vertical: 1; }
    #side > * { border: round $primary-darken-1; border-title-color: $accent; padding: 0 1; }
    #clock { height: auto; content-align: center middle; padding: 0 0; }
    #clock-time { width: 100%; text-align: center; }
    #clock-date { width: 100%; text-align: center; color: $text-muted; }
    #session { height: auto; }
    #run { height: auto; }
    #runs { height: 1fr; }
    #clusters { height: auto; }
    """
    BINDINGS = [
        ("ctrl+q", "quit", "Quit"),
        ("f2", "toggle_side", "Panels"),
        Binding("f3", "next_run", "Next run", priority=True),
        Binding("f4", "toggle_details", "Tool details", priority=True),
        Binding("pageup", "chat_scroll('page_up')", "Page up", priority=True),
        Binding("pagedown", "chat_scroll('page_down')", "Page down", priority=True),
        Binding("shift+up", "chat_scroll('up')", "Line up", priority=True),
        Binding("shift+down", "chat_scroll('down')", "Line down", priority=True),
        Binding("ctrl+home", "chat_scroll('home')", "First message", priority=True),
        Binding("ctrl+end", "chat_scroll('end')", "Last message", priority=True),
    ]

    def __init__(self, session: ChatSession):
        super().__init__()
        self.session = session
        self.data_dir = resolve_data_dir(session.config)
        self.place = _client_name().removeprefix("ui:")
        self.started = False
        theme.register(self)
        configured = (session.config.get("ui") or {}).get("theme", theme.DEFAULT)
        self.theme = theme.choose(self, self.data_dir, self.place, configured)
        self.palette = theme.palette(self)
        self.events_q: queue.Queue = queue.Queue()
        self.active_assistant: MessageView | None = None
        self.active_local: MessageView | None = None
        self.tool_views: list[ToolView] = []
        self.pending_confirm: dict[str, Any] | None = None
        self.busy = False
        self.show_tool_details = False
        self.pinned = True
        self.unseen = False
        self.side_forced: bool | None = None
        self.selected_run_id: str | None = None
        session.event_sink = lambda kind, payload: self.events_q.put((kind, payload))
        session.confirm_func = self._confirm_from_worker
        session.output = TuiWriter(lambda text: self.events_q.put(("local_delta", {"text": text})))

    def get_theme_variable_defaults(self) -> dict[str, str]:
        return {"navi": theme.NAVI[theme.DEFAULT]}

    def compose(self) -> ComposeResult:
        placeholder = (
            "Message or /command…   (F2 panels · F3 next run · F4 tool details · Ctrl+Q quit)"
            if self.session.client is not None
            else "No LLM credential — local /commands and !shell work   (Ctrl+Q quit)"
        )
        with Vertical(id="chat"):
            yield VerticalScroll(id="log")
            yield Static(id="confirm")
            yield Static(id="status")
            yield ChatInput(placeholder=placeholder, id="input")
        with Vertical(id="side"):
            yield ClockPanel(id="clock")
            yield SessionPanel(id="session")
            yield RunPanel(id="run")
            yield RunsPanel(id="runs")
            yield ClustersPanel(id="clusters")

    def on_mount(self) -> None:
        self.started = True
        self.query_one("#clock").border_title = "Clock"
        self.query_one("#session").border_title = "Session"
        self.query_one("#run").border_title = "Pipeline"
        self.query_one("#runs").border_title = "Runs"
        self.query_one("#clusters").border_title = "Clusters"
        samples = ", ".join(["tokyo-night", "nord", "catppuccin-mocha", "gruvbox", "dracula"])
        self._mount_message(
            MessageView(
                "notice",
                "vr-harness kiosk ready.\n"
                "Ask me to run a target or inspect runs, or use local commands: "
                "/run, /runs, /show, /resume, /findings, /clusters, /exploit, /theme, /help.\n"
                "Prefix ! to run a shell command. Type /theme <name> to switch look "
                f"(e.g. {samples}).",
            )
        )
        if self.session.client is None:
            self._mount_message(MessageView("error", self.session.provider_error or "no LLM credential"))
        self.query_one("#input", ChatInput).focus()
        self._apply_side()
        self.set_interval(0.03, self._drain_events)
        self.set_interval(1.0, self._refresh_side)
        self._refresh_side()
        self._update_status()

    # --- theme ---------------------------------------------------------
    def watch_theme(self, name: str) -> None:
        self.palette = theme.palette(self)
        if not self.started:
            return
        theme.save(self.data_dir, self.place, name)
        for view in self.query(MessageView):
            view.refresh_text()
        for view in self.query(ToolView):
            view.refresh_text()
        self._refresh_side()
        self._update_status()

    def set_theme(self, arg: str) -> None:
        names = sorted(self.available_themes)
        if not arg:
            self.notify(
                f"Theme: {self.theme}. Others: {', '.join(n for n in names if n != self.theme)}. "
                "Pick one with /theme <name>.",
                timeout=12,
            )
        elif arg in names:
            self.theme = arg
        else:
            close = [n for n in names if arg in n]
            self.notify(
                f"No theme {arg!r}." + (f" Did you mean: {', '.join(close)}?" if close else " /theme lists them."),
                severity="error",
            )

    # --- layout / scrolling -------------------------------------------
    def on_resize(self, event: events.Resize) -> None:
        self._apply_side()

    def action_toggle_side(self) -> None:
        side = self.query_one("#side")
        self.side_forced = not side.display
        self._apply_side()

    def _apply_side(self) -> None:
        auto = self.size.width >= SIDE_MIN_WIDTH
        side = self.query_one("#side")
        side.display = auto if self.side_forced is None else self.side_forced
        side.styles.width = SIDE_WIDE if self.size.width >= SIDE_WIDE + 110 else SIDE_NARROW

    def action_next_run(self) -> None:
        runs = self.session.store.list_runs()
        if not runs:
            return
        ids = [r["id"] for r in runs]
        current = self.current_run_id()
        try:
            idx = (ids.index(current) + 1) % len(ids) if current in ids else 0
        except Exception:
            idx = 0
        self.selected_run_id = ids[idx]
        self._refresh_side()
        self._update_status()

    def action_toggle_details(self) -> None:
        self.show_tool_details = not self.show_tool_details
        for view in self.tool_views:
            view.refresh_text()
        self.notify(f"Tool details: {'on' if self.show_tool_details else 'off'}")

    def _log_at_bottom(self) -> bool:
        log = self.query_one("#log", VerticalScroll)
        return log.scroll_y >= log.max_scroll_y - 1

    def action_chat_scroll(self, how: str) -> None:
        log = self.query_one("#log", VerticalScroll)
        match how:
            case "page_up":
                log.scroll_page_up(animate=False)
            case "page_down":
                log.scroll_page_down(animate=False)
            case "up":
                log.scroll_up(animate=False)
            case "down":
                log.scroll_down(animate=False)
            case "home":
                log.scroll_home(animate=False)
            case "end":
                log.scroll_end(animate=False)
        self.call_after_refresh(self._update_pinned)

    def _update_pinned(self) -> None:
        self.pinned = self._log_at_bottom()
        if self.pinned and self.unseen:
            self.unseen = False
            self._update_status()

    def on_mouse_scroll_down(self, event: events.MouseScrollDown) -> None:
        self.call_after_refresh(self._update_pinned)

    def on_mouse_scroll_up(self, event: events.MouseScrollUp) -> None:
        self.call_after_refresh(self._update_pinned)

    def _maybe_scroll(self) -> None:
        if self.pinned:
            log = self.query_one("#log", VerticalScroll)
            log.call_after_refresh(log.scroll_end, animate=False)
        elif not self.unseen:
            self.unseen = True
            self._update_status()

    # --- worker plumbing ----------------------------------------------
    def _confirm_from_worker(self, name: str, args: dict[str, Any]) -> bool:
        holder = {"value": False}
        ev = threading.Event()
        self.events_q.put(
            ("confirm_request", {"name": name, "arguments": args, "event": ev, "holder": holder})
        )
        ev.wait(timeout=600)
        return bool(holder["value"])

    def resolve_confirm(self, value: bool) -> None:
        pending = self.pending_confirm
        if not pending:
            return
        self.pending_confirm = None
        try:
            bar = self.query_one("#confirm", Static)
            bar.remove_class("visible")
            bar.update("")
        except Exception:
            pass
        pending["holder"]["value"] = value
        pending["event"].set()
        self._update_status()

    def _worker(self, line: str) -> None:
        text = line.strip()
        try:
            if text.startswith("/") or text.startswith("!"):
                self.events_q.put(("local_start", {}))
                try:
                    self.session.process_line(text)
                finally:
                    self.events_q.put(("local_end", {}))
            else:
                self.session.ask(text)
        except Exception as exc:
            self.events_q.put(("error", {"text": f"{type(exc).__name__}: {exc}"}))
        finally:
            self.events_q.put(("done", {}))

    def _mount_message(self, view: MessageView | ToolView) -> None:
        log = self.query_one("#log", VerticalScroll)
        log.mount(view)

    def _drain_events(self) -> None:
        handled = 0
        while handled < 500:
            try:
                kind, payload = self.events_q.get_nowait()
            except queue.Empty:
                break
            handled += 1
            try:
                self._handle_ui_event(kind, payload)
            except Exception:
                pass

    def _handle_ui_event(self, kind: str, payload: dict[str, Any]) -> None:
        if kind == "assistant_start":
            view = MessageView("assistant")
            self.active_assistant = view
            self._mount_message(view)
            self._maybe_scroll()
        elif kind == "assistant_delta":
            if self.active_assistant is None:
                self.active_assistant = MessageView("assistant")
                self._mount_message(self.active_assistant)
            self.active_assistant.append(payload.get("text", ""))
            if self.pinned:
                log = self.query_one("#log", VerticalScroll)
                log.call_after_refresh(log.scroll_end, animate=False)
        elif kind == "assistant_end":
            if self.active_assistant is not None:
                text = payload.get("text")
                if text is not None:
                    self.active_assistant.finish(text)
            self.active_assistant = None
            self._maybe_scroll()
        elif kind == "tool_start":
            view = ToolView(payload.get("name", "?"), payload.get("arguments") or {})
            self.tool_views.append(view)
            self._mount_message(view)
            self._maybe_scroll()
        elif kind == "tool_result":
            name = payload.get("name", "?")
            view = next(
                (v for v in reversed(self.tool_views) if v.tool_name == name and v.status == "running"),
                None,
            )
            if view is None:
                view = ToolView(name, payload.get("arguments") or {})
                self.tool_views.append(view)
                self._mount_message(view)
            view.finish(
                payload.get("summary", ""),
                payload.get("result"),
                bool(payload.get("error")),
                bool(payload.get("denied")),
            )
            result = payload.get("result")
            if isinstance(result, dict) and isinstance(result.get("run"), dict):
                rid = result["run"].get("id")
                if rid:
                    self.selected_run_id = rid
            self._refresh_side()
            self._maybe_scroll()
        elif kind in ("notice", "error"):
            self._mount_message(MessageView(kind, payload.get("text", "")))
            self._maybe_scroll()
        elif kind == "local_start":
            view = MessageView("local")
            self.active_local = view
            self._mount_message(view)
            self._maybe_scroll()
        elif kind == "local_delta":
            if self.active_local is None:
                self.active_local = MessageView("local")
                self._mount_message(self.active_local)
            self.active_local.append(payload.get("text", ""))
            if self.pinned:
                log = self.query_one("#log", VerticalScroll)
                log.call_after_refresh(log.scroll_end, animate=False)
        elif kind == "local_end":
            self.active_local = None
            self._refresh_side()
            self._maybe_scroll()
        elif kind == "confirm_request":
            self.pending_confirm = payload
            bar = self.query_one("#confirm", Static)
            bar.update(
                f"Allow {payload['name']}({compact_args(payload.get('arguments') or {}, 70)})?   [y] yes   [n/Enter] no"
            )
            bar.add_class("visible")
            self._update_status()
        elif kind == "done":
            self.busy = False
            self._refresh_side()
            self._update_status()
            try:
                self.query_one("#input", ChatInput).focus()
            except Exception:
                pass

    # --- input ---------------------------------------------------------
    async def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        if not text:
            return
        if self.pending_confirm:
            self.resolve_confirm(False)
            event.input.clear()
            return
        if self.busy:
            self.notify("Still working on the previous message…", severity="warning")
            return
        if text in ("/exit", "/quit"):
            self.exit()
            return
        if text == "/theme" or text.startswith("/theme "):
            self.set_theme(text.removeprefix("/theme").strip())
            event.input.clear()
            return
        if text == "/side":
            self.action_toggle_side()
            event.input.clear()
            return
        if text == "/clear":
            log = self.query_one("#log", VerticalScroll)
            log.remove_children()
            self.active_assistant = None
            self.active_local = None
            self.tool_views.clear()
            self.session.messages = [{"role": "system", "content": self.session.system_prompt}]
            self.notify("Conversation cleared")
            event.input.clear()
            return

        log = self.query_one("#log", VerticalScroll)
        log.mount(MessageView("user", text))
        self.pinned = True
        self.unseen = False
        log.call_after_refresh(log.scroll_end, animate=False)
        event.input.clear()
        self.busy = True
        self._update_status()
        self.run_worker(lambda: self._worker(text), thread=True, exclusive=True)

    # --- side panels / status -----------------------------------------
    def current_run_id(self) -> str | None:
        if self.selected_run_id and self.session.store.get_run(self.selected_run_id):
            return self.selected_run_id
        if self.session.last_run_id and self.session.store.get_run(self.session.last_run_id):
            return self.session.last_run_id
        runs = self.session.store.list_runs()
        return runs[0]["id"] if runs else None

    def _refresh_side(self) -> None:
        if not self.started:
            return
        for selector in ("#session", "#run", "#runs", "#clusters"):
            try:
                self.query_one(selector).redraw()
            except Exception:
                pass

    def _update_status(self) -> None:
        if not self.started:
            return
        p = self.palette
        s = self.session
        prov = s.resolved or {}
        status = Text(no_wrap=True, overflow="ellipsis")
        if s.client is None:
            status.append("○ no provider credential", style=p.error)
            status.append("  ·  local /commands and !shell work", style=p.muted)
        else:
            status.append("● ", style=p.success)
            status.append(f"{prov.get('provider')} · {prov.get('model')}", style=p.navi)
            if self.pending_confirm:
                state = "waiting for approval…"
                colour = p.warning
            elif self.busy:
                state = "thinking…"
                colour = p.warning
            else:
                state = "ready"
                colour = p.success
            status.append(f"  ·  {state}", style=colour)
            rid = self.current_run_id()
            if rid:
                status.append(f"  ·  run {short_run_id(rid)}", style=p.muted)
        if self.unseen:
            status.append("   ▼ new below (PgDn / Ctrl+End)", style=f"bold {p.warning}")
        try:
            self.query_one("#status", Static).update(status)
        except Exception:
            pass


def run_tui(session: ChatSession) -> int:
    app = VrHarnessApp(session)
    app.run()
    return 0
