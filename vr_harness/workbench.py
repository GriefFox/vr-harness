"""Workbench TUI — OpenCode-style full-screen interface with tabs, tools, and live evidence.

Default interactive chat UI. Designed for high contrast and reliable rendering
over SSH as well as local terminals.
"""
from __future__ import annotations

import json
import queue
import re
import shlex
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Group
from rich.markdown import Markdown
from rich.panel import Panel
from rich.syntax import Syntax
from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.color import Color
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.widgets import Button, Input, Static

from .chat import TOOL_SPECS, ChatSession
from .config import resolve_data_dir

WORKBENCH_THEMES: dict[str, dict[str, Any]] = {
    "workbench": dict(
        name="workbench",
        primary="#4cc9f0",
        secondary="#b794f4",
        accent="#4cc9f0",
        success="#69db7c",
        warning="#ffd43b",
        error="#ff6b6b",
        foreground="#f1f5f9",
        background="#0b0f14",
        surface="#111720",
        panel="#1a2330",
        dark=True,
        variables={"signal": "#4cc9f0", "evidence": "#ffd43b", "rule": "#334155"},
    ),
    "workbench-light": dict(
        name="workbench-light",
        primary="#0969da",
        secondary="#8250df",
        accent="#0969da",
        success="#1a7f37",
        warning="#9a6700",
        error="#cf222e",
        foreground="#1f2328",
        background="#f6f8fa",
        surface="#ffffff",
        panel="#eaeef2",
        dark=False,
        variables={"signal": "#0969da", "evidence": "#9a6700", "rule": "#8c959f"},
    ),
    "workbench-amber": dict(
        name="workbench-amber",
        primary="#ffb000",
        secondary="#ff8c42",
        accent="#ffb000",
        success="#9ece6a",
        warning="#ffd166",
        error="#ff5a5f",
        foreground="#ffe8b0",
        background="#0d0a05",
        surface="#15100a",
        panel="#21190e",
        dark=True,
        variables={"signal": "#ffb000", "evidence": "#ffd166", "rule": "#5c4a2a"},
    ),
    "workbench-mono": dict(
        name="workbench-mono",
        primary="#ffffff",
        secondary="#d0d0d0",
        accent="#ffffff",
        success="#ffffff",
        warning="#ffffff",
        error="#ffffff",
        foreground="#ffffff",
        background="#000000",
        surface="#0a0a0a",
        panel="#181818",
        dark=True,
        variables={"signal": "#ffffff", "evidence": "#ffffff", "rule": "#666666"},
    ),
}

THEME_ALIASES = {
    "fieldnotes": "workbench",
    "paper": "workbench-light",
    "amber": "workbench-amber",
    "mono": "workbench-mono",
    "ice": "workbench",
    "default": "workbench",
    "dark": "workbench",
    "light": "workbench-light",
}

SIDE_TABS = ["run", "clusters", "runs", "tools", "timeline"]

SLASH_COMMANDS = [
    ("/help", "open help"),
    ("/run", "run pipeline: /run <target> [--auto] [--from-stage STAGE]"),
    ("/resume", "approve/reject checkpoint: /resume [run_id] [--approve|--reject] [--auto]"),
    ("/runs", "list runs"),
    ("/show", "show run status: /show [run_id]"),
    ("/findings", "list findings"),
    ("/clusters", "list clusters"),
    ("/pocs", "list PoC results"),
    ("/chains", "list chain plans"),
    ("/exploit", "show exploit gates"),
    ("/events", "recent events"),
    ("/timeline", "merged event/audit timeline: /timeline [run_id]"),
    ("/artefact", "inspect artefact: /artefact <run_id> <id>"),
    ("/diff", "diff artefact: /diff <run_id> <id> [--against FILE]"),
    ("/tools", "open Tools tab / list LLM tools"),
    ("/jobs", "background run jobs"),
    ("/todos", "show/set research task plan"),
    ("/graph", "graph query: /graph <function> [--target DIR]"),
    ("/read", "read file: /read <path> [start_line end_line]"),
    ("/credentials", "list credentials"),
    ("/model", "show/switch model"),
    ("/provider", "show/switch provider"),
    ("/theme", "switch theme: /theme [name]"),
    ("/tab", "switch sidebar tab: /tab [run|clusters|runs|tools]"),
    ("/yolo", "toggle auto-approval"),
    ("/target", "show/set working directory"),
    ("/clear", "clear conversation"),
    ("/exit", "quit"),
]

SHORT_KEYS = {
    "ctrl+q": "quit",
    "f1": "help",
    "f2": "tabs",
    "f3": "next run",
    "f4": "tool details",
    "f5": "next tab",
    "f6": "theme",
    "ctrl+l": "clear",
}


def _keep_breaks(md: str) -> str:
    out, fence = [], False
    for line in md.split("\n"):
        if line.lstrip().startswith(("```", "~~~")):
            fence = not fence
            out.append(line)
        else:
            out.append(line if fence or not line.strip() else line.rstrip() + "  ")
    return "\n".join(out)


def _short(text: str, width: int) -> str:
    text = str(text)
    return text if len(text) <= width else text[: max(0, width - 1)].rstrip() + "…"


def short_run_id(run_id: str) -> str:
    m = re.match(r"run_\d{8}T(\d{2})(\d{2})(\d{2})Z[^_]*_([0-9a-f]+)$", run_id or "")
    if m:
        return f"{m.group(1)}:{m.group(2)}:{m.group(3)} {m.group(4)}"
    return (run_id or "")[-12:]


def _compact_args(args: dict[str, Any], limit: int = 70) -> str:
    try:
        text = json.dumps(args, default=str)
    except Exception:
        text = str(args)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


class QueueWriter:
    def __init__(self, post):
        self._post = post

    def write(self, text: str) -> None:
        if text:
            self._post(text)

    def flush(self) -> None:
        pass


# ---------------------------------------------------------------- widgets
class MessageView(Static):
    ROLES = {
        "user": ("you", "success"),
        "assistant": ("copilot", "signal"),
        "notice": ("note", "evidence"),
        "error": ("error", "error"),
        "local": ("local", "accent"),
    }

    def __init__(self, role: str, body: str = ""):
        super().__init__(classes=role)
        self.msg_role = role
        self.body = body
        self.ts = datetime.now().astimezone()
        self.refresh_text()

    def refresh_text(self) -> None:
        self.update(self.render_body())

    def render_body(self) -> Any:
        c = self.app.ui_colors
        name, colour_key = self.ROLES.get(self.msg_role, (self.msg_role, "accent"))
        head = Text()
        icon = "◆" if self.msg_role == "assistant" else ("✗" if self.msg_role == "error" else "●")
        head.append(f"{icon} ", style=f"bold {c[colour_key]}")
        head.append(name, style=f"bold {c[colour_key]}")
        head.append(f"  {self.ts:%H:%M}", style=c["muted"])
        if self.msg_role == "assistant" and self.body:
            return Group(
                head,
                Markdown(_keep_breaks(self.body), code_theme="monokai", hyperlinks=True),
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
        self.started = time.monotonic()
        self.elapsed = 0.0
        self.refresh_text()

    def refresh_text(self) -> None:
        c = self.app.ui_colors
        t = Text()
        t.append("⚒ ", style=f"bold {c['evidence']}")
        t.append(self.tool_name, style=f"bold {c['evidence']}")
        t.append(f"  {_compact_args(self.args, 60)}", style=c["muted"])
        if self.status == "running":
            t.append("  … running", style=f"italic {c['warning']}")
        else:
            t.append(f"  {self.elapsed:4.2f}s ", style=c["muted"])
            if self.denied:
                t.append("✗ denied", style=f"bold {c['error']}")
            elif self.error:
                t.append("✗ error", style=f"bold {c['error']}")
            else:
                t.append("✓", style=f"bold {c['success']}")
        if self.summary:
            t.append("\n  ↳ ", style=c["error"] if self.error else c["success"])
            t.append(self.summary, style=c["error"] if self.error else c["foreground"])
            if self.denied:
                t.append("  (denied)", style=c["error"])
        if self.details and getattr(self.app, "show_tool_details", False):
            t.append("\n" + self.details, style=c["muted"])
        self.update(t)

    def finish(self, summary: str, result: Any, error: bool, denied: bool) -> None:
        self.status = "done"
        self.elapsed = max(0.0, time.monotonic() - self.started)
        self.summary = summary
        self.error = error
        self.denied = denied
        try:
            self.details = json.dumps(result, indent=2, default=str)[:3000]
        except Exception:
            self.details = str(result)[:3000]
        self.remove_class("running")
        self.add_class("denied" if denied else ("error" if error else "ok"))
        self.refresh_text()


class EvidenceCard(Static):
    def __init__(
        self,
        title: str,
        lines: list[tuple[str, str, str]],
        classification: str,
    ):
        super().__init__(classes=f"evidence {classification}")
        self.card_title = title
        self.card_lines = lines
        self.classification = classification
        self.refresh_text()

    def refresh_text(self) -> None:
        c = self.app.ui_colors
        colour_key = {
            "real": "success",
            "mixed": "evidence",
            "latent": "accent",
            "noise": "muted",
        }.get(self.classification, "signal")
        t = Text()
        t.append("◆ " + self.card_title, style=f"bold {c[colour_key]}")
        for key, value, style_key in self.card_lines:
            t.append("\n  ")
            t.append(f"{key:<8}", style=f"bold {c['muted']}")
            t.append(value, style=c.get(style_key, c["foreground"]))
        self.update(t)


class WorkbenchInput(Input):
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
        if event.key == "tab" and getattr(app, "suggestion_matches", None):
            matches = app.suggestion_matches
            if matches and not str(self.value).strip().startswith("!"):
                first = matches[0]
                if " " not in str(self.value).strip():
                    self.value = first[0] + " "
                    self.cursor_position = len(self.value)
                    app._update_suggestions(self.value)
                    event.stop()
                    event.prevent_default()
                    return
        await super()._on_key(event)


class HelpScreen(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Close")]

    def compose(self) -> ComposeResult:
        with Vertical(id="help-dialog"):
            yield Static("vr-harness workbench · help", id="help-title")
            with VerticalScroll(id="help-scroll"):
                yield Static(id="help-body")
            yield Button("Close (Esc)", id="help-close", variant="primary", compact=True)

    def on_mount(self) -> None:
        self.query_one("#help-body", Static).update(self.app.build_help_text())

    def action_dismiss(self) -> None:
        self.dismiss()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "help-close":
            self.dismiss()


# ------------------------------------------------------------------- app
class WorkbenchApp(App):
    TITLE = "vr-harness workbench"
    CSS = """
    Screen { layout: vertical; background: $background; color: $foreground; }
    #topbar { height: 1; padding: 0 1; background: $primary; color: $background; text-style: bold; }
    #body { height: 1fr; layout: horizontal; }
    #main { width: 1fr; height: 1fr; }
    #log { height: 1fr; padding: 1 2 0 2; scrollbar-size-vertical: 1; }
    MessageView, ToolView, EvidenceCard {
        margin: 0 0 1 0; padding: 0 1; border-left: outer $primary-darken-2;
    }
    MessageView.user { border-left: outer $success; }
    MessageView.assistant { border-left: outer $primary; }
    MessageView.notice { border-left: outer $warning; color: $text-muted; }
    MessageView.error { border-left: outer $error; color: $error; }
    MessageView.local { border-left: outer $accent; color: $text-muted; }
    ToolView.running { border-left: outer $warning; }
    ToolView.ok { border-left: outer $success; }
    ToolView.error, ToolView.denied { border-left: outer $error; }
    EvidenceCard.real { border-left: outer $success; }
    EvidenceCard.mixed { border-left: outer $warning; }
    EvidenceCard.latent { border-left: outer $accent; }
    EvidenceCard.noise { border-left: outer $foreground-muted; }
    #suggestions { height: 1; padding: 0 2; background: $panel; color: $text-muted; display: none; }
    #suggestions.visible { display: block; }
    #confirm { height: 1; padding: 0 2; background: $warning; color: $background; text-style: bold; display: none; }
    #confirm.visible { display: block; }
    #status { height: 1; padding: 0 2; background: $surface; color: $text-muted; }
    #input { margin: 0 1; border: round $primary; background: $surface; }
    #input:focus { border: round $accent; }
    #side { width: 46; height: 1fr; border-left: solid $primary-darken-2; background: $surface; }
    #side-tabs { height: 1; background: $panel; }
    .side-tab {
        height: 1; width: 1fr; min-width: 5; padding: 0; border: none;
        background: $panel; color: $text-muted;
    }
    .side-tab.active { background: $primary; color: $background; text-style: bold; }
    #side-scroll { height: 1fr; padding: 1 1; scrollbar-size-vertical: 1; }
    #side-content { width: 100%; }
    HelpScreen { align: center middle; background: $background; }
    #help-dialog {
        width: 90%; max-width: 110; height: auto; max-height: 90%;
        border: round $primary; background: $surface; padding: 1 2;
    }
    #help-title { text-style: bold; color: $primary; margin-bottom: 1; }
    #help-scroll { height: auto; max-height: 60vh; }
    #help-body { height: auto; }
    #help-close { margin-top: 1; }
    """

    BINDINGS = [
        ("ctrl+q", "quit", "Quit"),
        ("f1", "help", "Help"),
        ("f2", "toggle_side", "Sidebar"),
        ("f3", "next_run", "Next run"),
        ("f4", "toggle_details", "Tool details"),
        ("f5", "next_tab", "Next tab"),
        ("f6", "next_theme", "Theme"),
        ("ctrl+l", "clear_log", "Clear"),
        Binding("pageup", "chat_scroll('page_up')", "Page up", priority=True),
        Binding("pagedown", "chat_scroll('page_down')", "Page down", priority=True),
        Binding("shift+up", "chat_scroll('up')", "Line up", priority=True),
        Binding("shift+down", "chat_scroll('down')", "Line down", priority=True),
        Binding("ctrl+home", "chat_scroll('home')", "First", priority=True),
        Binding("ctrl+end", "chat_scroll('end')", "Last", priority=True),
    ]

    def __init__(self, session: ChatSession):
        super().__init__()
        self.session = session
        self.data_dir = resolve_data_dir(session.config)
        self.place = self._client_name()
        self.started = False
        self.events_q: queue.Queue = queue.Queue()
        self.active_assistant: MessageView | None = None
        self.active_local: MessageView | None = None
        self.tool_views: list[ToolView] = []
        self.evidence_views: list[EvidenceCard] = []
        self.pending_confirm: dict[str, Any] | None = None
        self.busy = False
        self.show_tool_details = False
        self.pinned = True
        self.unseen = False
        self.side_forced: bool | None = None
        self.selected_run_id: str | None = None
        self.side_tab = "run"
        self.suggestion_matches: list[tuple[str, str]] = []
        self.ui_colors: dict[str, str] = {}
        self.palette = None  # legacy compatibility for helpers
        for name, kwargs in WORKBENCH_THEMES.items():
            try:
                self.register_theme(Theme(**kwargs))
            except Exception:
                pass
        self.theme = self._load_theme()
        self._refresh_colors()
        self._apply_css_vars()
        session.event_sink = lambda kind, payload: self.events_q.put((kind, payload))
        session.confirm_func = self._confirm_from_worker
        session.output = QueueWriter(lambda text: self.events_q.put(("local_delta", {"text": text})))

    @staticmethod
    def _client_name() -> str:
        import os

        if os.environ.get("SSH_CONNECTION"):
            return "ssh"
        if os.environ.get("XDG_VTNR"):
            return "tty1"
        return "local"

    def get_theme_variable_defaults(self) -> dict[str, str]:
        return {"signal": "#4cc9f0", "evidence": "#ffd43b", "rule": "#334155"}

    def _theme_file(self) -> Path:
        return self.data_dir / "workbench-theme.json"

    def _load_theme(self) -> str:
        configured = str((self.session.config.get("ui") or {}).get("theme") or "")
        configured = THEME_ALIASES.get(configured, configured)
        name = configured if configured in self.available_themes else "workbench"
        try:
            data = json.loads(self._theme_file().read_text())
            if isinstance(data, dict) and data.get("theme") in self.available_themes:
                name = data["theme"]
        except Exception:
            pass
        return name

    def _refresh_colors(self) -> None:
        t = self.current_theme
        try:
            v = self.get_css_variables()
        except Exception:
            v = {}
        signal = v.get("signal") or v.get("primary") or t.primary or "#4cc9f0"
        evidence = v.get("evidence") or t.warning or "#ffd43b"
        fg = v.get("foreground") or t.foreground or "#f1f5f9"
        bg = v.get("background") or t.background or "#0b0f14"
        try:
            muted = Color.parse(fg).blend(Color.parse(bg), 0.45).hex
        except Exception:
            muted = fg
        self.ui_colors = {
            "signal": signal,
            "primary": v.get("primary") or t.primary or signal,
            "accent": v.get("accent") or t.accent or signal,
            "evidence": evidence,
            "warning": v.get("warning") or t.warning or evidence,
            "success": v.get("success") or t.success or "#69db7c",
            "error": v.get("error") or t.error or "#ff6b6b",
            "foreground": fg,
            "muted": muted,
            "background": bg,
            "surface": v.get("surface") or t.surface or "#111720",
            "panel": v.get("panel") or t.panel or "#1a2330",
            "rule": v.get("rule") or "#334155",
        }

    def _apply_css_vars(self) -> None:
        try:
            self.styles.set_variables(**self.ui_colors)
        except Exception:
            pass

    def watch_theme(self, name: str) -> None:
        self._refresh_colors()
        self._apply_css_vars()
        if not getattr(self, "started", False):
            return
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            self._theme_file().write_text(json.dumps({"theme": name}, indent=2) + "\n")
        except OSError:
            pass
        for view in list(self.query(MessageView)) + list(self.query(ToolView)) + list(self.query(EvidenceCard)):
            try:
                view.refresh_text()
            except Exception:
                pass
        self._refresh_side_content()
        self._update_topbar()
        self._update_status()

    # --- compose / mount ------------------------------------------------
    def compose(self) -> ComposeResult:
        yield Static(id="topbar")
        with Horizontal(id="body"):
            with Vertical(id="main"):
                yield VerticalScroll(id="log")
                yield Static(id="suggestions")
                yield Static(id="confirm")
                yield Static(id="status")
                yield WorkbenchInput(
                    placeholder="Ask or type /command…   Tab completions · F1 help · F2 sidebar · Ctrl+Q quit",
                    id="input",
                )
            with Vertical(id="side"):
                with Horizontal(id="side-tabs"):
                    yield Button("Run", id="tab-run", classes="side-tab active", compact=True)
                    yield Button("Clusters", id="tab-clusters", classes="side-tab", compact=True)
                    yield Button("Runs", id="tab-runs", classes="side-tab", compact=True)
                    yield Button("Tools", id="tab-tools", classes="side-tab", compact=True)
                    yield Button("Timeline", id="tab-timeline", classes="side-tab", compact=True)
                with VerticalScroll(id="side-scroll"):
                    yield Static(id="side-content")
        self._side_buttons = {
            "run": "tab-run",
            "clusters": "tab-clusters",
            "runs": "tab-runs",
            "tools": "tab-tools",
            "timeline": "tab-timeline",
        }

    def on_mount(self) -> None:
        self.started = True
        self._apply_side()
        self._mount_message(
            MessageView(
                "notice",
                "Workbench ready.\n"
                "Ask the assistant to run/inspect a target, use /commands (Tab completes), "
                "or use the sidebar tabs: Run · Clusters · Runs · Tools.\n"
                "F1 help · F2 sidebar · F3 next run · F4 tool JSON · F5 next tab · F6 theme · Ctrl+Q quit.",
            )
        )
        if self.session.client is None:
            self._mount_message(MessageView("error", self.session.provider_error or "no LLM credential"))
        self.query_one("#input", WorkbenchInput).focus()
        self._refresh_side_content()
        self._update_topbar()
        self._update_status()
        self.set_interval(0.03, self._drain_events)
        self.set_interval(1.0, self._periodic_refresh)

    def _mount_message(self, view: Static) -> None:
        log = self.query_one("#log", VerticalScroll)
        log.mount(view)

    def _periodic_refresh(self) -> None:
        if not self.started:
            return
        if not self.busy:
            self._refresh_side_content()
            self._update_topbar()
            self._update_status()

    # --- layout / scrolling -------------------------------------------
    def on_resize(self, event: events.Resize) -> None:
        self._apply_side()

    def action_toggle_side(self) -> None:
        side = self.query_one("#side")
        self.side_forced = not side.display
        self._apply_side()

    def _apply_side(self) -> None:
        auto = self.size.width >= 100
        side = self.query_one("#side")
        side.display = auto if self.side_forced is None else self.side_forced
        side.styles.width = 56 if self.size.width >= 160 else 44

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
        if self.pinned and self.started:
            log = self.query_one("#log", VerticalScroll)
            log.call_after_refresh(log.scroll_end, animate=False)
        elif not self.unseen and self.started:
            self.unseen = True
            self._update_status()

    # --- actions --------------------------------------------------------
    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_clear_log(self) -> None:
        log = self.query_one("#log", VerticalScroll)
        log.remove_children()
        self.active_assistant = None
        self.active_local = None
        self.tool_views.clear()
        self.evidence_views.clear()
        self.session.messages = [{"role": "system", "content": self.session.system_prompt}]
        self.notify("Conversation cleared")

    def action_toggle_details(self) -> None:
        self.show_tool_details = not self.show_tool_details
        for view in self.tool_views:
            try:
                view.refresh_text()
            except Exception:
                pass
        self.notify(f"Tool JSON details: {'on' if self.show_tool_details else 'off'}")

    def action_next_tab(self) -> None:
        idx = SIDE_TABS.index(self.side_tab)
        self._set_side_tab(SIDE_TABS[(idx + 1) % len(SIDE_TABS)])

    def action_next_run(self) -> None:
        runs = self.session.store.list_runs()
        if not runs:
            return
        ids = [r["id"] for r in runs]
        current = self.current_run_id()
        idx = (ids.index(current) + 1) % len(ids) if current in ids else 0
        self.selected_run_id = ids[idx]
        self._refresh_side_content()
        self._update_topbar()
        self._update_status()

    def action_next_theme(self) -> None:
        names = [n for n in ["workbench", "workbench-light", "workbench-amber", "workbench-mono"] if n in self.available_themes]
        if not names:
            return
        try:
            idx = names.index(self.theme)
        except ValueError:
            idx = -1
        self.theme = names[(idx + 1) % len(names)]
        self.notify(f"Theme: {self.theme}")

    def _set_theme(self, arg: str) -> None:
        names = sorted(
            n for n in self.available_themes
            if n.startswith("workbench") or n in ("tokyo-night", "nord", "gruvbox", "catppuccin-mocha", "dracula")
        )
        if not arg:
            self.notify("Themes: " + ", ".join(names), timeout=12)
            return
        target = THEME_ALIASES.get(arg, arg)
        if target in self.available_themes:
            self.theme = target
            self.notify(f"Theme: {target}")
        else:
            close = [n for n in names if arg in n]
            hint = f" Did you mean: {', '.join(close)}?" if close else ""
            self.notify(f"No theme {arg!r}.{hint}", severity="error")

    def _set_side_tab(self, tab: str) -> None:
        if tab not in SIDE_TABS:
            return
        self.side_tab = tab
        for name, button_id in self._side_buttons.items():
            try:
                btn = self.query_one(f"#{button_id}", Button)
                btn.set_class(name == tab, "active")
            except Exception:
                pass
        self._refresh_side_content()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("tab-"):
            self._set_side_tab(bid[4:])

    # --- worker / confirm ----------------------------------------------
    def _confirm_from_worker(self, name: str, args: dict[str, Any]) -> bool:
        holder = {"value": False}
        ev = threading.Event()
        try:
            preview = self.session._approval_preview(name, args)
        except Exception:
            preview = []
        self.events_q.put(("confirm_request", {"name": name, "arguments": args, "preview": preview, "event": ev, "holder": holder}))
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
            if text.startswith("/graph") or text.startswith("/read"):
                self._worker_tool_slash(text)
            elif text.startswith("/") or text.startswith("!"):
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

    def _emit_local(self, text: str) -> None:
        self.events_q.put(("local_start", {}))
        self.events_q.put(("local_delta", {"text": text}))
        self.events_q.put(("local_end", {}))

    def _worker_tool_slash(self, text: str) -> None:
        try:
            tokens = shlex.split(text)
        except ValueError as exc:
            self._emit_local(f"error: {exc}\n")
            return
        if not tokens:
            return
        if tokens[0] == "/read":
            if len(tokens) < 2:
                self._emit_local("usage: /read <path> [start_line end_line]\n")
                return
            try:
                start = int(tokens[2]) if len(tokens) > 2 else 1
                end = int(tokens[3]) if len(tokens) > 3 else None
            except ValueError:
                self._emit_local("error: line numbers must be integers\n")
                return
            try:
                result = self.session._tool_read_file(tokens[1], start, end)
            except Exception as exc:
                self._emit_local(f"error: {exc}\n")
                return
            lines = result["content"].splitlines()
            out = []
            for i, line in enumerate(lines, start=result["start_line"]):
                out.append(f"{i:5d} │ {line}")
            self._emit_local(
                f"{result['path']} (lines {result['start_line']}-{result['end_line']} of {result['total_lines']})\n"
                + "\n".join(out)
                + "\n"
            )
            return
        if tokens[0] == "/graph":
            if len(tokens) < 2:
                self._emit_local("usage: /graph <function> [--target DIR]\n")
                return
            function = tokens[1]
            target = None
            i = 2
            while i < len(tokens):
                if tokens[i] == "--target" and i + 1 < len(tokens):
                    target = tokens[i + 1]
                    i += 2
                else:
                    i += 1
            if target is None:
                rid = self._current_run_id()
                run = self.session.store.get_run(rid) if rid else None
                target = run["target"] if run else str(self.session.cwd)
            try:
                result = self.session._tool_graph_reachable(function, target=target)
            except Exception as exc:
                self._emit_local(f"error: {exc}\n")
                return
            lines = [f"reachable from {result['entry']} in {target}:"]
            lines.append("  files: " + ", ".join(result["files"][:40]) + (" …" if len(result["files"]) > 40 else ""))
            for fn in result["functions"][:80]:
                lines.append(f"  {fn['name']}  {fn['file']}:{fn['line']}")
            if len(result["functions"]) > 80:
                lines.append(f"  … {len(result['functions']) - 80} more functions")
            self._emit_local("\n".join(lines) + "\n")

    # --- events ----------------------------------------------------------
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
        if kind == "reasoning_start":
            view = MessageView("notice", "reasoning: ")
            self._reasoning_view = view
            self._mount_message(view)
            self._maybe_scroll()
        elif kind == "reasoning_delta":
            if getattr(self, "_reasoning_view", None) is None:
                self._reasoning_view = MessageView("notice", "reasoning: ")
                self._mount_message(self._reasoning_view)
            self._reasoning_view.append(payload.get("text", ""))
            self._maybe_scroll()
        elif kind == "reasoning_end":
            self._reasoning_view = None
        elif kind == "assistant_start":
            view = MessageView("assistant")
            self.active_assistant = view
            self._mount_message(view)
            self._maybe_scroll()
        elif kind == "assistant_delta":
            if self.active_assistant is None:
                self.active_assistant = MessageView("assistant")
                self._mount_message(self.active_assistant)
            self.active_assistant.append(payload.get("text", ""))
            self._maybe_scroll()
        elif kind == "assistant_end":
            if self.active_assistant is not None and isinstance(payload.get("text"), str):
                self.active_assistant.finish(payload["text"])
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
            if isinstance(result, dict) and not payload.get("error"):
                run = result.get("run")
                if isinstance(run, dict) and run.get("id"):
                    self.selected_run_id = run["id"]
                if name == "get_clusters" and isinstance(result.get("run_id"), str):
                    self._mount_cluster_cards(result)
                elif name == "get_findings" and isinstance(result.get("findings"), list):
                    self._mount_finding_cards(result)
                elif name == "get_exploit":
                    self._set_side_tab("run")
            self._refresh_side_content()
            self._update_topbar()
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
            self._maybe_scroll()
        elif kind == "local_end":
            self.active_local = None
            self._refresh_side_content()
            self._update_topbar()
            self._maybe_scroll()
        elif kind == "approval_request" or kind == "confirm_request":
            if kind == "approval_request":
                preview = payload.get("preview") or []
                if preview:
                    text = "approval preview for " + str(payload.get("name")) + ": " + " ; ".join(
                        str(p).strip() for p in preview[:4]
                    )
                    self._mount_message(MessageView("notice", text[:400]))
                return
            self.pending_confirm = payload
            bar = self.query_one("#confirm", Static)
            preview = payload.get("preview") or []
            preview_txt = " · ".join(str(p).strip() for p in preview[:3])[:160]
            bar.update(
                f"Allow {payload['name']}({_compact_args(payload.get('arguments') or {}, 50)})? "
                + (f"[{preview_txt}] " if preview_txt else "")
                + " [y] yes   [n/Enter] no"
            )
            bar.add_class("visible")
            self._update_status()
        elif kind == "done":
            self.busy = False
            self._refresh_side_content()
            self._update_topbar()
            self._update_status()
            try:
                self.query_one("#input", WorkbenchInput).focus()
            except Exception:
                pass

    def _mount_cluster_cards(self, result: dict[str, Any]) -> None:
        run_id = result.get("run_id")
        clusters = result.get("clusters") or []
        if not run_id or not isinstance(clusters, list):
            return
        store = self.session.store
        findings_by_id = {
            a["data"]["id"]: a["data"] for a in store.list_artefacts(run_id, kind="finding")
        }
        pocs_by_cluster = {
            a["data"]["cluster_id"]: a["data"] for a in store.list_artefacts(run_id, kind="poc")
        }
        for cluster in clusters[:3]:
            card = self._cluster_card(cluster, findings_by_id, pocs_by_cluster.get(cluster.get("id")))
            self.evidence_views.append(card)
            self._mount_message(card)
        if len(clusters) > 3:
            self.notice_not_mounted(f"… {len(clusters) - 3} more clusters — see Clusters tab")

    def notice_not_mounted(self, text: str) -> None:
        self._mount_message(MessageView("notice", text))

    def _cluster_card(
        self,
        cluster: dict[str, Any],
        findings_by_id: dict[str, dict[str, Any]],
        poc: dict[str, Any] | None,
    ) -> EvidenceCard:
        cls = cluster.get("classification", "?")
        fields = cluster.get("fields") or []
        title = f"{cluster.get('id', '?')} · {cls} · score {cluster.get('score', '?')}"
        if fields:
            title += f" · {', '.join(fields)}"
        members = [findings_by_id[fid] for fid in cluster.get("finding_ids", []) if fid in findings_by_id]
        source = next((m for m in members if m.get("kind") == "field_source"), None)
        sink = next((m for m in members if m.get("kind") in ("field_sink", "tainted_sink")), None)
        lines: list[tuple[str, str, str]] = []
        if fields:
            lines.append(("field", ", ".join(fields), "signal"))
        if source:
            lines.append(("store", f"{source.get('file')}:{source.get('line')}  {source.get('evidence', '')}", "foreground"))
        if sink:
            lines.append(("sink", f"{sink.get('file')}:{sink.get('line')}  {sink.get('evidence', '')}", "foreground"))
        path = None
        for m in (sink, source):
            if m and (m.get("details") or {}).get("taint_path"):
                path = m["details"]["taint_path"]
                break
        if path:
            steps = [s.strip() for s in path.split(" -> ") if s.strip()]
            lines.append(("flow", steps[0], "accent"))
            for i, step in enumerate(steps[1:], start=1):
                lines.append(("", f"↳ {step}", "foreground"))
        if poc:
            st = str(poc.get("status"))
            icon = {"confirmed": "✓", "rejected": "✗", "error": "✗"}.get(st, "…")
            match = (poc.get("measurement") or {}).get("matched")
            lines.append(("poc", f"{icon} {st}" + (f"  {match}" if match else ""), "success" if st == "confirmed" else "evidence"))
        if cluster.get("rationale"):
            lines.append(("note", str(cluster["rationale"]), "muted"))
        return EvidenceCard(title, lines, cls)

    def _mount_finding_cards(self, result: dict[str, Any]) -> None:
        findings = result.get("findings") or []
        ordered = sorted(findings, key=lambda f: (0 if f.get("classification") == "real" else 1, f.get("id", "")))
        for f in ordered[:3]:
            cls = f.get("classification") or f.get("kind") or "finding"
            title = f"{f.get('id', '')} · {cls} · {f.get('file')}:{f.get('line')}"
            lines: list[tuple[str, str, str]] = [
                ("title", str(f.get("title", "")), "foreground"),
                ("where", f"{f.get('file')}:{f.get('line')}" + (f"  in {f.get('function')}" if f.get("function") else ""), "signal"),
            ]
            if f.get("evidence"):
                lines.append(("snippet", str(f.get("evidence")), "foreground"))
            path = (f.get("details") or {}).get("taint_path")
            if path:
                steps = [s.strip() for s in path.split(" -> ") if s.strip()]
                lines.append(("flow", steps[0], "accent"))
                for step in steps[1:]:
                    lines.append(("", f"↳ {step}", "foreground"))
            card = EvidenceCard(title, lines, str(cls))
            self.evidence_views.append(card)
            self._mount_message(card)
        if len(findings) > 3:
            self.notice_not_mounted(f"… {len(findings) - 3} more findings — see Clusters tab / /findings")

    # --- slash suggestions / input --------------------------------------
    def on_input_changed(self, event: Input.Changed) -> None:
        self._update_suggestions(event.value)

    def _update_suggestions(self, value: str) -> None:
        text = value.strip()
        suggestions = self.query_one("#suggestions", Static)
        if not text.startswith("/") or " " in text:
            self.suggestion_matches = []
            suggestions.remove_class("visible")
            suggestions.update("")
            return
        matches = [(cmd, desc) for cmd, desc in SLASH_COMMANDS if cmd.startswith(text)]
        self.suggestion_matches = matches
        if not matches:
            suggestions.remove_class("visible")
            suggestions.update("")
            return
        line = Text()
        for i, (cmd, desc) in enumerate(matches[:5]):
            if i:
                line.append("   ")
            line.append(cmd, style=f"bold {self.ui_colors['signal']}")
            line.append(f" — {desc}", style=self.ui_colors["muted"])
        if len(matches) > 1:
            line.append("   Tab ↹ complete", style=self.ui_colors["muted"])
        suggestions.update(line)
        suggestions.add_class("visible")

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        if not text:
            return
        if self.pending_confirm:
            self.resolve_confirm(False)
            event.input.clear()
            return
        if self.busy:
            self.notify("Still working on the previous request…", severity="warning")
            return
        if text in ("/exit", "/quit"):
            self.exit()
            return
        if text == "/help":
            self.action_help()
            event.input.clear()
            return
        if text == "/clear":
            self.action_clear_log()
            event.input.clear()
            return
        if text == "/side":
            self.action_toggle_side()
            event.input.clear()
            return
        if text == "/tools":
            self._set_side_tab("tools")
            event.input.clear()
            return
        if text == "/timeline":
            self._set_side_tab("timeline")
            event.input.clear()
            return
        if text == "/theme" or text.startswith("/theme "):
            self._set_theme(text.removeprefix("/theme").strip())
            event.input.clear()
            return
        if text.startswith("/tab"):
            parts = text.split()
            target = parts[1] if len(parts) > 1 else SIDE_TABS[(SIDE_TABS.index(self.side_tab) + 1) % len(SIDE_TABS)]
            self._set_side_tab(target)
            event.input.clear()
            return

        log = self.query_one("#log", VerticalScroll)
        log.mount(MessageView("user", text))
        self.pinned = True
        self.unseen = False
        log.call_after_refresh(log.scroll_end, animate=False)
        event.input.clear()
        self._update_suggestions("")
        self.busy = True
        self._update_status()
        self.run_worker(lambda: self._worker(text), thread=True, exclusive=True)

    # --- sidebar / topbar / status --------------------------------------
    def current_run_id(self) -> str | None:
        store = self.session.store
        if self.selected_run_id and store.get_run(self.selected_run_id):
            return self.selected_run_id
        if self.session.last_run_id and store.get_run(self.session.last_run_id):
            return self.session.last_run_id
        runs = store.list_runs()
        return runs[0]["id"] if runs else None

    def _current_run_id(self) -> str | None:
        return self.current_run_id()

    def _run_counts(self, rid: str) -> dict[str, int]:
        store = self.session.store
        return {
            "findings": len(store.list_artefacts(rid, kind="finding")),
            "clusters": len(store.list_artefacts(rid, kind="cluster")),
            "pocs": len(store.list_artefacts(rid, kind="poc")),
            "chains": len(store.list_artefacts(rid, kind="chain")),
        }

    def _refresh_side_content(self) -> None:
        if not self.started:
            return
        try:
            content = self.query_one("#side-content", Static)
        except Exception:
            return
        c = self.ui_colors
        store = self.session.store
        if self.side_tab == "tools":
            t = Text()
            groups = {
                "runs": ("RUNS", ["list_runs", "start_run", "get_run", "resume_run"]),
                "evidence": ("EVIDENCE", ["get_findings", "get_clusters", "get_pocs", "get_chains", "get_exploit"]),
                "actions": ("RESEARCHER", ["inject_finding", "update_gate", "add_intervention"]),
                "code": ("CODE / SHELL", ["graph_stats", "graph_reachable", "read_file", "shell"]),
                "other": ("OTHER", ["list_events", "list_credentials", "diff_artefact"]),
                "async": ("ASYNC / AGENTS", ["run_start", "run_status", "run_kill", "spawn_subagents", "todo_write", "shell_session", "python_repl"]),
                "web": ("WEB / MCP", ["web_search", "web_fetch"]),
            }
            for title, (label, names) in groups.items():
                t.append(label + "\n", style=f"bold {c['evidence']}")
                for name in names:
                    spec = TOOL_SPECS.get(name)
                    desc = (spec["schema"]["function"].get("description") or "") if spec else ""
                    t.append(f"  ⚒ {name}\n", style=f"bold {c['signal']}")
                    if desc:
                        t.append(f"    {_short(desc, 70)}\n", style=c["muted"])
                t.append("\n")
            t.append("COMMANDS\n", style=f"bold {c['evidence']}")
            for cmd, desc in SLASH_COMMANDS[:12]:
                t.append(f"  {cmd:<10}", style=c["signal"])
                t.append(f" {desc}\n", style=c["muted"])
            content.update(t)
            return
        if self.side_tab == "timeline":
            rid = self.current_run_id()
            t = Text()
            t.append("EVENT / AUDIT TIMELINE\n", style=f"bold {c['evidence']}")
            t.append(f"run: {short_run_id(rid) if rid else 'all runs'}\n\n", style=c["muted"])
            events = store.list_events(since=0, run_id=rid, limit=500)
            audits = store.list_audits(run_id=rid)
            rows: list[tuple[str, str, str]] = []
            for ev in events[-40:]:
                rows.append((str(ev.get("created_at") or ""), "event", f"#{ev.get('seq')} {ev.get('type')}"))
            for a in audits[-40:]:
                rows.append((str(a.get("created_at") or ""), "audit", f"#{a.get('id')} {a.get('kind')} [{a.get('stage') or '-'}]"))
            rows.sort(key=lambda x: (x[0], x[1]))
            for _, kind, label in rows[-30:]:
                col = c["signal"] if kind == "event" else c["evidence"]
                t.append(f"  {kind[:1].upper()} {_short(label, 46)}\n", style=col)
            if not rows:
                t.append("  (no events/audits yet)", style=c["muted"])
            t.append("\n/live timeline via /timeline\n", style=c["muted"])
            content.update(t)
            return
        rid = self.current_run_id()
        run = store.get_run(rid) if rid else None
        if self.side_tab == "run":
            if not run:
                content.update(Text("No runs yet.\n\n/run <target> --auto\nor ask the copilot.", style=c["muted"]))
                return
            t = Text()
            status = run.get("status", "")
            sc = {"completed": c["success"], "awaiting_checkpoint": c["evidence"], "failed": c["error"], "rejected": c["error"]}.get(status, c["muted"])
            t.append("RUN\n", style=f"bold {c['evidence']}")
            t.append(_short(str(run["id"]), 42) + "\n", style=c["signal"])
            t.append(f"status: {status}\n", style=f"bold {sc}")
            t.append(f"target: {_short(Path(run['target']).name, 34)}\n", style=c["muted"])
            t.append("\nSTAGES\n", style=f"bold {c['evidence']}")
            marks = {"done": ("●", c["success"]), "awaiting_checkpoint": ("◆", c["evidence"]), "running": ("◌", c["evidence"]), "failed": ("✕", c["error"]), "rejected": ("✕", c["error"]), "pending": ("○", c["muted"]), "skipped": ("–", c["muted"])}
            for st in run.get("stages", []):
                sym, col = marks.get(st.get("status", "pending"), ("○", c["muted"]))
                t.append(f"  {sym} {st['name']:<8} {st.get('status')}\n", style=col)
            counts = self._run_counts(rid)
            t.append("\nARTEFACTS\n", style=f"bold {c['evidence']}")
            t.append(f"  findings {counts['findings']} · clusters {counts['clusters']}\n", style=c["foreground"])
            t.append(f"  pocs {counts['pocs']} · chains {counts['chains']}\n", style=c["foreground"])
            if status == "awaiting_checkpoint":
                t.append(f"\n◆ checkpoint after {run.get('current_stage')}\n", style=f"bold {c['evidence']}")
                t.append(f"  /resume {short_run_id(rid)} --approve --auto\n", style=c["signal"])
                t.append(f"  /resume {short_run_id(rid)} --reject\n", style=c["muted"])
            t.append("\nF3 next run · F2 toggle side\n", style=c["muted"])
            content.update(t)
            return
        if self.side_tab == "clusters":
            if not rid:
                content.update(Text("No clusters yet.", style=c["muted"]))
                return
            clusters = [a["data"] for a in store.list_artefacts(rid, kind="cluster")]
            t = Text()
            t.append("CLUSTERS\n", style=f"bold {c['evidence']}")
            if not clusters:
                t.append("No clusters yet — run analysis + triage first.", style=c["muted"])
                content.update(t)
                return
            counts: dict[str, int] = {}
            for cl in clusters:
                cls = cl.get("classification", "?")
                counts[cls] = counts.get(cls, 0) + 1
            t.append(" · ".join(f"{k} {v}" for k, v in sorted(counts.items())) + "\n\n", style=c["muted"])
            for cl in clusters[:10]:
                cls = cl.get("classification", "?")
                col = {"real": c["success"], "mixed": c["evidence"], "latent": c["accent"], "noise": c["muted"]}.get(cls, c["foreground"])
                fields = cl.get("fields") or []
                label = ", ".join(fields) if fields else ", ".join(cl.get("functions") or [])
                t.append(f"● {cl['id']} ", style=f"bold {c['signal']}")
                t.append(f"{cls} ", style=f"bold {col}")
                t.append(f"score={cl.get('score')}\n", style=c["muted"])
                t.append(f"  {_short(label, 60)}\n", style=c["foreground"])
                if cl.get("rationale"):
                    t.append(f"  {_short(str(cl['rationale']), 70)}\n", style=c["muted"])
                t.append("\n")
            if len(clusters) > 10:
                t.append(f"… {len(clusters) - 10} more — /clusters\n", style=c["muted"])
            content.update(t)
            return
        if self.side_tab == "runs":
            runs = store.list_runs()
            t = Text()
            t.append("RUNS\n", style=f"bold {c['evidence']}")
            if not runs:
                t.append("No runs yet.", style=c["muted"])
            active = self.current_run_id()
            for r in runs[:12]:
                status = r.get("status", "")
                col = {"completed": c["success"], "awaiting_checkpoint": c["evidence"], "failed": c["error"], "rejected": c["error"]}.get(status, c["muted"])
                marker = "▸ " if r["id"] == active else "  "
                t.append(f"{marker}", style=f"bold {c['signal']}" if r["id"] == active else c["muted"])
                t.append(f"● {short_run_id(r['id'])} ", style=col)
                t.append(f"{status}\n", style=f"bold {col}" if r["id"] == active else col)
                t.append(f"   {_short(Path(r['target']).name, 50)}\n", style=c["muted"])
            t.append("\nF3 cycle active run\n", style=c["muted"])
            content.update(t)

    def _update_topbar(self) -> None:
        if not self.started:
            return
        c = self.ui_colors
        s = self.session
        prov = s.resolved or {}
        provider = str(prov.get("provider") or s.config.get("provider") or "-")
        model = str(prov.get("model") or s.config.get("model") or "auto")
        parts = [" vr-harness", f"{provider}/{model}"]
        rid = self.current_run_id()
        if rid:
            run = s.store.get_run(rid)
            if run:
                parts.append(f"run {short_run_id(rid)} {run.get('status')}")
        parts.append("auto" if s.auto_approve else "ask")
        parts.append(self.theme)
        text = "  ·  ".join(parts)
        try:
            self.query_one("#topbar", Static).update(_short(text, max(40, self.size.width - 2)))
        except Exception:
            pass

    def _update_status(self) -> None:
        if not self.started:
            return
        c = self.ui_colors
        s = self.session
        t = Text(no_wrap=True, overflow="ellipsis")
        if s.client is None:
            t.append("○ no provider credential", style=f"bold {c['error']}")
            t.append("  ·  local /commands work  ·  F1 help", style=c["muted"])
        else:
            t.append("● ", style=c["success"])
            if self.pending_confirm:
                state, col = "waiting for approval…", c["evidence"]
            elif self.busy:
                state, col = "thinking…", c["evidence"]
            else:
                state, col = "ready", c["success"]
            t.append(state, style=f"bold {col}")
            t.append("  ·  /run <target> --auto  ·  /tools  ·  /theme <name>", style=c["muted"])
        t.append("  ·  F1 help  F2 side  F3 run  F4 json  F5 tab  F6 theme  Ctrl+Q quit", style=c["muted"])
        if self.unseen:
            t.append("  ▼ new below", style=f"bold {c['evidence']}")
        try:
            self.query_one("#status", Static).update(t)
        except Exception:
            pass

    # --- help ------------------------------------------------------------
    def build_help_text(self) -> Text:
        c = self.ui_colors
        t = Text()
        t.append("COMMANDS\n", style=f"bold {c['evidence']}")
        for cmd, desc in SLASH_COMMANDS:
            t.append(f"  {cmd:<12}", style=f"bold {c['signal']}")
            t.append(f" {desc}\n", style=c["foreground"])
        t.append("\nSIDEBAR TABS\n", style=f"bold {c['evidence']}")
        t.append("  Run       pipeline stages, artefact counts, checkpoint hints\n", style=c["foreground"])
        t.append("  Clusters  triaged clusters with classification + rationale\n", style=c["foreground"])
        t.append("  Runs      recent runs (F3 cycles the active run)\n", style=c["foreground"])
        t.append("  Tools     LLM tools + descriptions\n", style=c["foreground"])
        t.append("\nTOOLS (callable by the copilot)\n", style=f"bold {c['evidence']}")
        for name, spec in TOOL_SPECS.items():
            desc = spec["schema"]["function"].get("description", "")
            t.append(f"  ⚒ {name:<18}", style=f"bold {c['signal']}")
            t.append(f" {desc}\n", style=c["muted"])
        t.append("\nSHORTCUTS\n", style=f"bold {c['evidence']}")
        for key, label in SHORT_KEYS.items():
            t.append(f"  {key:<10}", style=f"bold {c['signal']}")
            t.append(f" {label}\n", style=c["foreground"])
        t.append("  PgUp/PgDn, Shift+↑/↓, Ctrl+Home/End   scroll chat\n", style=c["foreground"])
        t.append("  Tab       complete slash command\n", style=c["foreground"])
        t.append("  !cmd      run shell command directly in chat\n", style=c["foreground"])
        t.append("\nTHEMES\n", style=f"bold {c['evidence']}")
        names = sorted(n for n in self.available_themes if n.startswith("workbench") or n in ("tokyo-night", "nord", "gruvbox", "catppuccin-mocha", "dracula"))
        t.append("  " + ", ".join(names) + "\n", style=c["foreground"])
        return t


def run_workbench(session: ChatSession) -> int:
    app = WorkbenchApp(session)
    app.run()
    return 0
