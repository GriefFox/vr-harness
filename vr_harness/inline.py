"""Inline "Forensic Field Notes" chat: Rich + prompt_toolkit, field-notes aesthetic."""
from __future__ import annotations

import html as html_mod
import json
import os
import re
import shlex
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.panel import Panel
from rich.prompt import Confirm
from rich.spinner import Spinner
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from .chat import ChatSession
from .config import resolve_data_dir

try:  # pragma: no cover - import guarded for minimal installs
    from prompt_toolkit import PromptSession
    from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
    from prompt_toolkit.completion import Completer, Completion
    from prompt_toolkit.formatted_text import HTML
    from prompt_toolkit.history import FileHistory
    from prompt_toolkit.styles import Style
except Exception:  # pragma: no cover
    PromptSession = None  # type: ignore[assignment]
    Completer = object  # type: ignore[assignment,misc]

THEMES: dict[str, dict[str, str]] = {
    "fieldnotes": {
        "label": "Field Notes",
        "accent": "#3dd6c6",
        "accent2": "#9ab8ff",
        "evidence": "#f5a524",
        "danger": "#ff6b6b",
        "success": "#7bd88f",
        "muted": "#8a8578",
        "text": "",  # terminal default foreground: readable on light and dark terminals
        "rule": "#5a5548",
        "bg": "#16130f",
        "toolbar_bg": "#1c1915",
        "toolbar_fg": "#d6cdb8",
    },
    "paper": {
        "label": "Paper",
        "accent": "#0e7c86",
        "accent2": "#3451b2",
        "evidence": "#b45309",
        "danger": "#b91c1c",
        "success": "#2f7d32",
        "muted": "#6b6457",
        "text": "",
        "rule": "#b8ad98",
        "bg": "#f5efe2",
        "toolbar_bg": "#ebe2cf",
        "toolbar_fg": "#3a3328",
    },
    "amber": {
        "label": "Amber CRT",
        "accent": "#ffb000",
        "accent2": "#ffd79a",
        "evidence": "#ff8c42",
        "danger": "#ff5a5f",
        "success": "#9ece6a",
        "muted": "#8b7355",
        "text": "",
        "rule": "#6b5a3e",
        "bg": "#14110b",
        "toolbar_bg": "#211b10",
        "toolbar_fg": "#ffd79a",
    },
    "ice": {
        "label": "Ice",
        "accent": "#7dcfff",
        "accent2": "#c6a0f6",
        "evidence": "#ffd166",
        "danger": "#ff6b8a",
        "success": "#8ce99a",
        "muted": "#8a93a6",
        "text": "",
        "rule": "#4a5568",
        "bg": "#11151d",
        "toolbar_bg": "#181e2a",
        "toolbar_fg": "#dbe7ff",
    },
    "mono": {
        "label": "Mono",
        "accent": "",
        "accent2": "",
        "evidence": "",
        "danger": "",
        "success": "",
        "muted": "dim",
        "text": "",
        "rule": "",
        "bg": "",
        "toolbar_bg": "",
        "toolbar_fg": "",
    },
}

# High-contrast ANSI palettes used over SSH or on non-truecolor terminals.
ANSI_THEMES: dict[str, dict[str, str]] = {
    "fieldnotes": {
        "accent": "cyan",
        "accent2": "magenta",
        "evidence": "yellow",
        "danger": "red",
        "success": "green",
        "muted": "dim",
        "text": "",
        "rule": "bright_black",
        "bg": "",
        "toolbar_bg": "bright_black",
        "toolbar_fg": "white",
    },
    "paper": {
        "accent": "blue",
        "accent2": "magenta",
        "evidence": "yellow",
        "danger": "red",
        "success": "green",
        "muted": "dim",
        "text": "",
        "rule": "bright_black",
        "bg": "",
        "toolbar_bg": "bright_black",
        "toolbar_fg": "white",
    },
    "amber": {
        "accent": "yellow",
        "accent2": "cyan",
        "evidence": "yellow",
        "danger": "red",
        "success": "green",
        "muted": "dim",
        "text": "",
        "rule": "bright_black",
        "bg": "",
        "toolbar_bg": "bright_black",
        "toolbar_fg": "white",
    },
    "ice": {
        "accent": "cyan",
        "accent2": "magenta",
        "evidence": "yellow",
        "danger": "red",
        "success": "green",
        "muted": "dim",
        "text": "",
        "rule": "bright_black",
        "bg": "",
        "toolbar_bg": "bright_black",
        "toolbar_fg": "white",
    },
    "mono": {
        "accent": "",
        "accent2": "",
        "evidence": "",
        "danger": "",
        "success": "",
        "muted": "dim",
        "text": "",
        "rule": "",
        "bg": "",
        "toolbar_bg": "",
        "toolbar_fg": "",
    },
}

PT_COLOR_MAP = {
    "black": "ansiblack",
    "red": "ansired",
    "green": "ansigreen",
    "yellow": "ansiyellow",
    "blue": "ansiblue",
    "magenta": "ansimagenta",
    "cyan": "ansicyan",
    "white": "ansiwhite",
    "bright_black": "ansibrightblack",
    "bright_red": "ansibrightred",
    "bright_green": "ansibrightgreen",
    "bright_yellow": "ansibrightyellow",
    "bright_blue": "ansibrightblue",
    "bright_magenta": "ansibrightmagenta",
    "bright_cyan": "ansibrightcyan",
    "dim": "ansigray",
    "default": "default",
    "": "default",
}

DEFAULT_THEME = "fieldnotes"

SLASH_COMMANDS = [
    ("/help", "show help"),
    ("/run", "run pipeline: /run <target> [--auto] [--from-stage STAGE]"),
    ("/resume", "approve/reject checkpoint: /resume [run_id] [--approve|--reject] [--auto]"),
    ("/runs", "list runs"),
    ("/show", "show run status: /show [run_id]"),
    ("/findings", "list findings"),
    ("/clusters", "list triaged clusters"),
    ("/pocs", "list PoC results"),
    ("/chains", "list chain plans"),
    ("/exploit", "show exploit gates"),
    ("/events", "recent events: /events [run_id] [--since N] [--limit N]"),
    ("/credentials", "list provider credentials"),
    ("/model", "show/switch model"),
    ("/provider", "show/switch provider"),
    ("/yolo", "toggle auto-approval of mutating tools"),
    ("/target", "show/set working directory"),
    ("/theme", "switch theme: /theme [fieldnotes|paper|amber|ice|mono]"),
    ("/clear", "clear conversation + screen"),
    ("/exit", "quit"),
]

STAGE_ORDER = ["graph", "recon", "slicing", "analysis", "triage", "poc", "chain", "exploit"]
CLASS_COLOR_KEY = {
    "real": "success",
    "mixed": "evidence",
    "latent": "accent2",
    "noise": "muted",
}


def _short(text: str, width: int) -> str:
    text = str(text)
    return text if len(text) <= width else text[: max(0, width - 1)].rstrip() + "…"


def _keep_breaks(md: str) -> str:
    out, fence = [], False
    for line in md.split("\n"):
        if line.lstrip().startswith(("```", "~~~")):
            fence = not fence
            out.append(line)
        else:
            out.append(line if fence or not line.strip() else line.rstrip() + "  ")
    return "\n".join(out)


def short_run_id(run_id: str) -> str:
    m = re.match(r"run_\d{8}T(\d{2})(\d{2})(\d{2})Z[^_]*_([0-9a-f]+)$", run_id or "")
    if m:
        return f"{m.group(1)}:{m.group(2)}:{m.group(3)} {m.group(4)}"
    return (run_id or "")[-12:]


class SlashCompleter(Completer):  # type: ignore[misc]
    def get_completions(self, document, complete_event):
        text = document.text_before_cursor
        if not text.startswith("/") or " " in text:
            return
        for cmd, desc in SLASH_COMMANDS:
            if cmd.startswith(text):
                yield Completion(cmd + " ", start_position=-len(text), display=cmd, display_meta=desc)


class InlineWriter:
    def __init__(self, write_cb: Callable[[str], None]):
        self._write = write_cb

    def write(self, text: str) -> None:
        if text:
            self._write(text)

    def flush(self) -> None:
        pass


class InlineChat:
    def __init__(
        self,
        session: ChatSession,
        *,
        console: Console | None = None,
        show_tool_details: bool = False,
        input_func: Callable[[], str] | None = None,
    ):
        self.session = session
        self.console = console or Console(highlight=False)
        self.show_tool_details = show_tool_details
        self.input_func = input_func
        self._data_dir = resolve_data_dir(session.config)
        self._ansi_mode = self._detect_ansi_mode()
        self.theme_name, self.p = self._load_theme()
        self._auto_plain = self._detect_plain_layout()
        self._plain = self._auto_plain or self.theme_name == "mono"
        self._assistant_body: list[str] = []
        self._assistant_live: Live | None = None
        self._assistant_ts = ""
        self._tool_live: Live | None = None
        self._tool_line_printed = False
        self._tool_started_at = 0.0
        self._current_tool_name: str | None = None
        self._current_tool_args: dict[str, Any] = {}
        self._prompt_session: Any = None
        session.event_sink = self._on_event
        session.confirm_func = self._confirm
        session.output = InlineWriter(self._local_write)

    # ---------------------------------------------------------------- theme
    def _theme_file(self) -> Path:
        return self._data_dir / "inline-theme.json"

    def _detect_ansi_mode(self) -> bool:
        override = os.environ.get("VR_HARNESS_COLOR", "").strip().lower()
        if override in ("truecolor", "24bit", "always"):
            return False
        if override in ("ansi", "16", "256", "never", "0"):
            return True
        if os.environ.get("NO_COLOR"):
            return True
        color_system = getattr(self.console, "color_system", None)
        # Truecolor SSH sessions keep the exact field-notes palette; only
        # terminals that cannot show it fall back to standard ANSI colours.
        return color_system != "truecolor"

    def _detect_plain_layout(self) -> bool:
        override = (
            os.environ.get("VR_HARNESS_LAYOUT")
            or (self.session.config.get("ui") or {}).get("layout")
            or ""
        )
        override = str(override).strip().lower()
        if override in ("plain", "minimal", "simple"):
            return True
        if override in ("cards", "pretty"):
            return False
        try:
            width = int(self.console.width)
        except Exception:
            width = 100
        # Keep the pretty cards over SSH; only extremely narrow terminals or
        # explicit config/env fall back to the borderless plain layout.
        return width < 70

    def _palette_for(self, name: str) -> dict[str, str]:
        pal = dict(THEMES[name])
        if self._ansi_mode:
            pal.update(ANSI_THEMES.get(name, ANSI_THEMES[DEFAULT_THEME]))
        return pal

    def _pt(self, colour: str) -> str:
        if not colour:
            return "default"
        if colour.startswith("#"):
            return colour
        return PT_COLOR_MAP.get(colour, colour)

    def _load_theme(self) -> tuple[str, dict[str, str]]:
        configured = str((self.session.config.get("ui") or {}).get("theme") or "")
        name = configured if configured in THEMES else DEFAULT_THEME
        try:
            data = json.loads(self._theme_file().read_text())
            if isinstance(data, dict) and data.get("theme") in THEMES:
                name = data["theme"]
        except Exception:
            pass
        return name, self._palette_for(name)

    def _set_theme(self, arg: str) -> None:
        names = list(THEMES)
        if not arg:
            self.console.print(
                Text.assemble(
                    ("theme: ", f"bold {self.p['muted']}"),
                    (f"{self.theme_name} ({self.p['label']})", f"bold {self.p['accent']}"),
                )
            )
            for name in names:
                pal = THEMES[name]
                mark = "●" if name == self.theme_name else "○"
                self.console.print(
                    Text.assemble(
                        (f"  {mark} ", pal["accent"]),
                        (f"{name:<11}", f"bold {pal['accent'] if name == self.theme_name else pal['text']}"),
                        (pal["label"], pal["muted"]),
                    )
                )
            self.console.print(Text("usage: /theme <name>   (also: VR_HARNESS_LAYOUT=plain|cards, VR_HARNESS_COLOR=ansi|truecolor)", style=self.p["muted"]))
            return
        if arg not in THEMES:
            close = [n for n in names if arg in n]
            hint = f" Did you mean: {', '.join(close)}?" if close else ""
            self.console.print(Text(f"No theme {arg!r}.{hint} Available: {', '.join(names)}", style=f"bold {self.p['danger']}"))
            return
        self.theme_name = arg
        self.p = self._palette_for(arg)
        self._plain = self._auto_plain or arg == "mono"
        try:
            self._data_dir.mkdir(parents=True, exist_ok=True)
            self._theme_file().write_text(json.dumps({"theme": arg}, indent=2) + "\n")
        except OSError:
            pass
        self._prompt_session = None
        self.console.print(
            Text.assemble(
                ("theme -> ", f"bold {self.p['muted']}"),
                (f"{arg} ({self.p['label']})", f"bold {self.p['accent']}"),
            )
        )
        self.console.print()

    # ------------------------------------------------------------- rendering
    def _style(self, key: str) -> str:
        return self.p.get(key, "")

    @staticmethod
    def _escape(text: str) -> str:
        return text.replace("[", "\\[")

    def _role_line(self, icon: str, label: str, colour_key: str, body: str = "") -> Text:
        p = self.p
        t = Text()
        t.append(f"{icon} ", style=f"bold {p[colour_key]}")
        t.append(label, style=f"bold {p[colour_key]}")
        if body:
            t.append("  ")
            t.append(body, style=p["text"])
        return t

    def _assistant_renderable(self) -> Any:
        p = self.p
        body = "".join(self._assistant_body)
        content: Any
        if not body:
            content = Text("thinking…", style=f"italic {p['muted']}")
        else:
            content = Markdown(
                _keep_breaks(body),
                code_theme="monokai",
                hyperlinks=True,
                inline_code_lexer="text",
            )
        title = Text()
        title.append("◆ ", style=f"bold {p['accent']}")
        title.append("copilot", style=f"bold {p['accent']}" if p["accent"] else "bold")
        if self._assistant_ts:
            title.append(f"  {self._assistant_ts}", style=p["muted"])
        if self._plain:
            return Group(title, content)
        return Panel(
            content,
            title=title,
            title_align="left",
            border_style=p["rule"],
            box=box.ROUNDED,
            padding=(0, 1),
            expand=True,
        )

    def _print_assistant_final(self, body: str) -> None:
        self._assistant_body = [body]
        self.console.print(self._assistant_renderable())
        self.console.print()

    def _stop_tool_live(self) -> None:
        if self._tool_live is not None:
            try:
                self._tool_live.stop()
            except Exception:
                pass
            self._tool_live = None

    def _local_write(self, text: str) -> None:
        try:
            self.console.print(
                text, end="", style=self.p["muted"], markup=False, highlight=False, soft_wrap=True
            )
        except Exception:
            pass

    def _tool_request_text(
        self, name: str, args: dict[str, Any], suffix: str = ""
    ) -> Text:
        p = self.p
        try:
            args_txt = json.dumps(args, default=str)
        except Exception:
            args_txt = str(args)
        args_txt = " ".join(args_txt.split())
        if len(args_txt) > 80:
            args_txt = args_txt[:79] + "…"
        t = Text()
        t.append("⚒ ", style=f"bold {p['evidence']}")
        t.append(name, style=f"bold {p['evidence']}")
        t.append(f"  {args_txt}", style=p["muted"])
        if suffix:
            t.append(f"  {suffix}", style=f"italic {p['evidence']}")
        return t

    def _pipeline_rail(self, run: dict[str, Any], *, show_counts: bool = True) -> Text:
        p = self.p
        stages = {s["name"]: s for s in run.get("stages", [])}
        marks = {
            "done": ("●", p["success"]),
            "awaiting_checkpoint": ("◆", p["evidence"]),
            "running": ("◌", p["evidence"]),
            "failed": ("✕", p["danger"]),
            "rejected": ("✕", p["danger"]),
            "pending": ("○", p["muted"]),
            "skipped": ("–", p["muted"]),
        }
        compact = self._plain or self._ansi_mode
        t = Text(no_wrap=not compact, overflow="fold" if compact else "ellipsis")
        prev_done = False
        for i, stage_name in enumerate(STAGE_ORDER):
            stage = stages.get(stage_name)
            status = stage.get("status", "pending") if stage else "pending"
            sym, colour = marks.get(status, ("○", p["muted"]))
            is_current = status in ("running", "awaiting_checkpoint")
            if compact:
                if i:
                    t.append(" ")
                t.append(stage_name, style=f"bold {colour}" if (is_current and colour) else (colour or ""))
                t.append(sym, style=f"bold {colour}" if colour else "bold")
                prev_done = status == "done"
                continue
            if i:
                connector = " ━━ " if (prev_done and status in ("done", "running", "awaiting_checkpoint")) else " ── "
                t.append(connector, style=p["success"] if prev_done else p["rule"])
            t.append(sym, style=f"bold {colour}" if colour else "bold")
            label = stage_name.upper()
            t.append(f" {label}", style=f"bold {colour}" if (is_current and colour) else (colour or ""))
            prev_done = status == "done"
        if show_counts:
            counts = run.get("counts") or {}
            if not counts:
                rid = run.get("id")
                if rid:
                    store = self.session.store
                    counts = {
                        "findings": len(store.list_artefacts(rid, kind="finding")),
                        "clusters": len(store.list_artefacts(rid, kind="cluster")),
                        "pocs": len(store.list_artefacts(rid, kind="poc")),
                        "chains": len(store.list_artefacts(rid, kind="chain")),
                    }
            if counts:
                if self._plain:
                    t.append("\n  ")
                else:
                    t.append("   ")
                t.append(
                    f"F {counts.get('findings', 0)} · C {counts.get('clusters', 0)} · "
                    f"P {counts.get('pocs', 0)} · X {counts.get('chains', 0)}",
                    style=p["muted"],
                )
        return t

    def _run_panel_title(self, brief: dict[str, Any], colour: str) -> Text:
        p = self.p
        title = Text()
        title.append("◆ ", style=f"bold {colour}")
        title.append(short_run_id(str(brief.get("id"))), style=f"bold {p['accent']}")
        title.append("  ")
        title.append(str(brief.get("status")), style=f"bold {colour}")
        target = Path(str(brief.get("target") or "")).name
        if target:
            title.append(f"  {target}", style=p["muted"])
        return title

    def _print_run_brief(self, brief: dict[str, Any]) -> None:
        p = self.p
        status = str(brief.get("status"))
        status_colour = {
            "completed": p["success"],
            "awaiting_checkpoint": p["evidence"],
            "failed": p["danger"],
            "rejected": p["danger"],
            "running": p["evidence"],
        }.get(status, p["text"])
        t = Text()
        t.append("run       ", style=f"bold {p['muted']}")
        t.append(str(brief.get("id")), style=f"bold {p['accent']}")
        t.append("\n")
        t.append("target    ", style=f"bold {p['muted']}")
        t.append(str(brief.get("target")), style=p["text"])
        t.append("\n")
        t.append("status: ", style=f"bold {p['muted']}")
        t.append(status, style=f"bold {status_colour}")
        if brief.get("current_stage"):
            t.append("   stage ", style=f"bold {p['muted']}")
            t.append(str(brief["current_stage"]), style=p["evidence"])
        t.append("\n")
        t.append(self._pipeline_rail(brief, show_counts=True))
        t.append("\n")
        marks = {
            "done": ("●", p["success"]),
            "awaiting_checkpoint": ("◆", p["evidence"]),
            "running": ("◌", p["evidence"]),
            "failed": ("✕", p["danger"]),
            "rejected": ("✕", p["danger"]),
            "pending": ("○", p["muted"]),
            "skipped": ("–", p["muted"]),
        }
        for stage in brief.get("stages", []):
            sym, col = marks.get(stage.get("status", "pending"), ("○", p["muted"]))
            t.append("  ")
            t.append(f"{sym} ", style=f"bold {col}")
            t.append(f"{stage['name']:<8}", style=f"bold {p['text']}" if stage.get("status") in ("running", "awaiting_checkpoint") else p["muted"])
            t.append(f" {stage.get('status'):<19}", style=col)
            if stage.get("error"):
                t.append(f"error={stage['error']}", style=p["danger"])
            elif stage.get("summary"):
                try:
                    summ = json.dumps(stage["summary"], default=str)
                except Exception:
                    summ = str(stage["summary"])
                t.append(_short(summ, 80), style=p["muted"])
            t.append("\n")
        if brief.get("status") == "awaiting_checkpoint":
            t.append(
                f"checkpoint  paused after {brief.get('current_stage')}: "
                f"/resume {brief['id']} --approve [--auto] or --reject\n",
                style=f"bold {p['evidence']}" if p["evidence"] else "bold",
            )
        if self._plain:
            self.console.print(t)
        else:
            self.console.print(
                Panel(
                    t,
                    title=self._run_panel_title(brief, status_colour),
                    title_align="left",
                    border_style=status_colour,
                    box=box.ROUNDED,
                    padding=(0, 1),
                    expand=False,
                )
            )
        self.console.print()

    def _print_run_update(self, brief: dict[str, Any]) -> None:
        p = self.p
        status = str(brief.get("status"))
        status_colour = {
            "completed": p["success"],
            "awaiting_checkpoint": p["evidence"],
            "failed": p["danger"],
            "rejected": p["danger"],
            "running": p["evidence"],
        }.get(status, p["text"])
        t = Text()
        t.append("run ", style=f"bold {p['muted']}")
        t.append(str(brief.get("id")), style=f"bold {p['accent']}")
        t.append(" · status: ", style=f"bold {p['muted']}")
        t.append(status, style=f"bold {status_colour}")
        if brief.get("current_stage"):
            t.append(" · stage ", style=f"bold {p['muted']}")
            t.append(str(brief["current_stage"]), style=p["evidence"])
        t.append("\n")
        t.append(self._pipeline_rail(brief, show_counts=True))
        if brief.get("status") == "awaiting_checkpoint":
            t.append(
                f"\ncheckpoint — /resume {brief['id']} --approve [--auto] or --reject",
                style=f"bold {p['evidence']}" if p["evidence"] else "bold",
            )
        if self._plain:
            self.console.print(t)
        else:
            self.console.print(
                Panel(
                    t,
                    title=self._run_panel_title(brief, status_colour),
                    title_align="left",
                    border_style=status_colour,
                    box=box.ROUNDED,
                    padding=(0, 1),
                    expand=False,
                )
            )
        self.console.print()

    def _key_label(self, label: str) -> Text:
        return Text(f"{label:<8}", style=f"bold {self.p['muted']}")

    def _flow_lines(self, path: str) -> list[Text]:
        p = self.p
        pref = "  " if self._plain else ""
        steps = [s.strip() for s in str(path).split(" -> ") if s.strip()]
        lines: list[Text] = []
        for i, step in enumerate(steps):
            line = Text()
            line.append(pref + ("flow    " if i == 0 else "        "), style=f"bold {p['muted']}")
            if i > 0:
                line.append("↳ ", style=p["accent"])
            line.append(step, style=p["accent2"] if i == 0 else p["text"])
            lines.append(line)
        return lines

    def _finding_card(self, finding: dict[str, Any], *, title_prefix: str = "") -> Any:
        p = self.p
        cls = finding.get("classification") or finding.get("kind") or finding.get("lens") or "finding"
        colour = p[CLASS_COLOR_KEY.get(cls, "accent")]
        pref = "  " if self._plain else ""
        body = Text()
        body.append(pref + "title   ", style=f"bold {p['muted']}")
        body.append(str(finding.get("title")), style=f"bold {p['text']}" if p["text"] else "bold")
        body.append("\n")
        loc = f"{finding.get('file')}:{finding.get('line')}"
        body.append(pref + "where   ", style=f"bold {p['muted']}")
        body.append(loc, style=p["accent"])
        if finding.get("function"):
            body.append("  in ", style=p["muted"])
            body.append(str(finding["function"]), style=p["text"])
        if finding.get("cwe"):
            body.append(f"  {finding['cwe']}", style=p["evidence"])
        if finding.get("field_name"):
            body.append("  field ", style=p["muted"])
            body.append(str(finding["field_name"]), style=f"bold {p['accent']}" if p["accent"] else "bold")
        body.append("\n")
        if finding.get("evidence"):
            body.append(pref + "snippet ", style=f"bold {p['muted']}")
            body.append(str(finding["evidence"]), style=p["text"])
            body.append("\n")
        path = (finding.get("details") or {}).get("taint_path")
        if path:
            for line in self._flow_lines(path):
                body.append(line)
                body.append("\n")
        if body.plain.endswith("\n"):
            body.right_crop(1)
        title = Text()
        title.append("◆ ", style=f"bold {p['accent']}" if p["accent"] else "bold")
        if title_prefix:
            title.append(title_prefix, style=f"bold {p['muted']}")
        title.append(f"{finding.get('id', '')} ", style=f"bold {p['accent']}" if p["accent"] else "bold")
        title.append(f"· {cls} ", style=f"bold {colour}" if colour else "bold")
        if finding.get("cwe"):
            title.append(f"· {finding['cwe']}", style=p["evidence"])
        if self._plain:
            combined = Text()
            combined.append(title)
            combined.append("\n")
            combined.append(body)
            return combined
        return Panel(
            body,
            title=title,
            title_align="left",
            border_style=colour,
            box=box.ROUNDED,
            padding=(0, 1),
            expand=False,
        )

    def _evidence_cards_for_cluster(
        self,
        cluster: dict[str, Any],
        findings_by_id: dict[str, dict[str, Any]],
        poc: dict[str, Any] | None,
    ) -> Any:
        p = self.p
        cls = cluster.get("classification", "?")
        colour = p[CLASS_COLOR_KEY.get(cls, "accent")]
        members = [
            findings_by_id[fid]
            for fid in cluster.get("finding_ids", [])
            if fid in findings_by_id
        ]
        source = next((m for m in members if m.get("kind") == "field_source"), None)
        sink = next(
            (m for m in members if m.get("kind") in ("field_sink", "tainted_sink")),
            None,
        )
        body = Text()
        pref = "  " if self._plain else ""
        fields = cluster.get("fields") or []
        if fields:
            body.append(pref + "field   ", style=f"bold {p['muted']}")
            body.append(", ".join(fields), style=f"bold {colour}" if colour else "bold")
            body.append("\n")
        if source:
            body.append(pref + "store   ", style=f"bold {p['muted']}")
            body.append(f"{source.get('file')}:{source.get('line')}  ", style=p["accent"])
            body.append(str(source.get("evidence", "")), style=p["text"])
            body.append("\n")
        if sink:
            body.append(pref + "sink    ", style=f"bold {p['muted']}")
            body.append(f"{sink.get('file')}:{sink.get('line')}  ", style=p["accent"])
            body.append(str(sink.get("evidence", "")), style=p["text"])
            body.append("\n")
        path = None
        for member in (sink, source):
            if member:
                cand = (member.get("details") or {}).get("taint_path")
                if cand:
                    path = cand
                    break
        if path:
            for line in self._flow_lines(path):
                body.append(line)
                body.append("\n")
        if poc:
            st = str(poc.get("status"))
            icon, col = {
                "confirmed": ("✓", p["success"]),
                "rejected": ("✗", p["evidence"]),
                "error": ("✗", p["danger"]),
            }.get(st, ("…", p["muted"]))
            body.append(pref + "poc     ", style=f"bold {p['muted']}")
            body.append(f"{icon} {st}", style=f"bold {col}" if col else "bold")
            m = poc.get("measurement") or {}
            if m.get("matched"):
                body.append(f"  {m.get('matched')}", style=p["muted"])
            body.append("\n")
        if cluster.get("rationale"):
            body.append(pref + "note    ", style=f"bold {p['muted']}")
            body.append(str(cluster["rationale"]), style=p["muted"])
            body.append("\n")
        if body.plain.endswith("\n"):
            body.right_crop(1)
        title = Text()
        title.append("◆ ", style=f"bold {p['accent']}" if p["accent"] else "bold")
        title.append(f"{cluster.get('id', '?')} ", style=f"bold {p['accent']}" if p["accent"] else "bold")
        title.append(f"· {cls} · score {cluster.get('score', '?')} ", style=f"bold {colour}" if colour else "bold")
        if fields:
            title.append(f"· {', '.join(fields)}", style=p["muted"])
        if self._plain:
            combined = Text()
            combined.append(title)
            combined.append("\n")
            combined.append(body)
            return combined
        return Panel(
            body,
            title=title,
            title_align="left",
            border_style=colour,
            box=box.ROUNDED,
            padding=(0, 1),
            expand=False,
        )

    def _print_cluster_cards_for_result(self, result: dict[str, Any]) -> None:
        run_id = result.get("run_id")
        clusters = result.get("clusters") or []
        if not run_id or not clusters:
            return
        store = self.session.store
        findings_by_id = {
            a["data"]["id"]: a["data"]
            for a in store.list_artefacts(run_id, kind="finding")
        }
        pocs_by_cluster = {
            a["data"]["cluster_id"]: a["data"]
            for a in store.list_artefacts(run_id, kind="poc")
        }
        for cluster in clusters[:4]:
            self.console.print(
                self._evidence_cards_for_cluster(
                    cluster, findings_by_id, pocs_by_cluster.get(cluster.get("id"))
                )
            )
            self.console.print()
        if len(clusters) > 4:
            self.console.print(
                Text(f"  … {len(clusters) - 4} more clusters (use /clusters {run_id})", style=p["muted"])
            )
            self.console.print()

    def _print_finding_cards_for_result(self, result: dict[str, Any]) -> None:
        findings = result.get("findings") or []
        if not findings:
            return
        ordered = sorted(
            findings,
            key=lambda f: (
                0 if f.get("classification") == "real" else 1,
                f.get("id", ""),
            ),
        )
        for finding in ordered[:3]:
            self.console.print(self._finding_card(finding))
            self.console.print()
        if len(findings) > 3:
            self.console.print(
                Text(f"  … {len(findings) - 3} more findings (use /findings)", style=p["muted"])
            )
            self.console.print()

    # --------------------------------------------------------- session hooks
    def _on_event(self, kind: str, payload: dict[str, Any]) -> None:
        p = self.p
        if kind == "reasoning_start":
            self._reasoning_body = []
        elif kind == "reasoning_delta":
            chunk = payload.get("text") or ""
            if chunk:
                self._reasoning_body = getattr(self, "_reasoning_body", []) + [chunk]
                self.console.print(
                    Text("◇ reasoning  " + chunk, style=f"italic {p['muted']}", overflow="fold")
                )
        elif kind == "reasoning_end":
            self._reasoning_body = []
        elif kind == "assistant_start":
            self._assistant_body = []
            self._assistant_live = None
            self._assistant_ts = datetime.now().strftime("%H:%M")
            if self.console.is_terminal:
                self._assistant_live = Live(
                    self._assistant_renderable(),
                    console=self.console,
                    refresh_per_second=12,
                    transient=False,
                    vertical_overflow="visible",
                )
                self._assistant_live.start()
        elif kind == "assistant_delta":
            chunk = payload.get("text") or ""
            if not chunk:
                return
            self._assistant_body.append(chunk)
            if self._assistant_live is not None:
                self._assistant_live.update(self._assistant_renderable())
        elif kind == "assistant_end":
            text = payload.get("text")
            if isinstance(text, str):
                self._assistant_body = [text]
            if self._assistant_live is not None:
                self._assistant_live.update(self._assistant_renderable())
                self._assistant_live.stop()
                self._assistant_live = None
                self.console.print()
            else:
                if self._assistant_body:
                    self._print_assistant_final("".join(self._assistant_body))
                self._assistant_body = []
        elif kind == "tool_start":
            name = payload.get("name") or "?"
            args = payload.get("arguments") or {}
            self._current_tool_name = name
            self._current_tool_args = args
            self._tool_line_printed = False
            self._tool_started_at = time.monotonic()
            self._stop_tool_live()
            renderable = Spinner(
                "dots",
                text=self._tool_request_text(name, args, "running…"),
                style=p["evidence"],
            )
            if self.console.is_terminal:
                self._tool_live = Live(
                    renderable,
                    console=self.console,
                    refresh_per_second=12,
                    transient=True,
                )
                self._tool_live.start()
        elif kind == "tool_result":
            name = payload.get("name") or "?"
            args = payload.get("arguments") or {}
            summary = payload.get("summary") or ""
            error = bool(payload.get("error"))
            denied = bool(payload.get("denied"))
            elapsed = max(0.0, time.monotonic() - self._tool_started_at)
            self._stop_tool_live()
            colour = p["danger"] if (error or denied) else p["success"]
            marker = "✗" if (error or denied) else "✓"
            if self._tool_line_printed:
                branch = Text()
                branch.append("  ↳ ", style=colour)
                branch.append(f"{elapsed:4.2f}s ", style=p["muted"])
                branch.append(f"{marker} ", style=f"bold {colour}")
                branch.append(summary, style=colour if error else p["text"])
                if denied:
                    branch.append("  (denied)", style=f"{p['danger']} dim")
                self.console.print(branch)
            else:
                line = self._tool_request_text(name, args)
                line.append(f"  {elapsed:4.2f}s ", style=p["muted"])
                line.append(f"{marker}", style=f"bold {colour}")
                self.console.print(line)
                branch = Text()
                branch.append("  ↳ ", style=colour)
                branch.append(summary, style=colour if error else p["text"])
                if denied:
                    branch.append("  (denied)", style=f"{p['danger']} dim")
                self.console.print(branch)
            result = payload.get("result")
            if self.show_tool_details and isinstance(result, dict):
                try:
                    pretty = json.dumps(result, indent=2, default=str)
                except Exception:
                    pretty = str(result)
                if len(pretty) > 4000:
                    pretty = pretty[:4000] + "\n…"
                self.console.print(
                    Syntax(pretty, "json", theme="monokai", line_numbers=False, word_wrap=True),
                    style=p["muted"],
                )
            if isinstance(result, dict) and not error:
                if isinstance(result.get("run"), dict):
                    self._print_run_update(result["run"])
                elif name == "get_run" and isinstance(result.get("run"), dict):
                    self._print_run_update(result["run"])
                elif name == "get_clusters":
                    self._print_cluster_cards_for_result(result)
                elif name == "get_findings":
                    self._print_finding_cards_for_result(result)
            self.console.print()
            self._tool_line_printed = False
            self._current_tool_name = None
        elif kind in ("notice", "error"):
            text = payload.get("text") or ""
            if kind == "error":
                self.console.print(self._role_line("✗", "error", "danger"))
                self.console.print(Text(text, style=p["danger"]))
            else:
                self.console.print(self._role_line("●", "note", "evidence"))
                self.console.print(Text(text, style=p["muted"]))
            self.console.print()

    def _confirm(self, name: str, args: dict[str, Any]) -> bool:
        self._stop_tool_live()
        if not self._tool_line_printed:
            self.console.print(self._tool_request_text(name, args, "needs approval"))
            self._tool_line_printed = True
        try:
            return bool(
                Confirm.ask(
                    f"[{self.p['evidence']}]Allow[/] [bold {self.p['evidence']}]{name}[/]?",
                    console=self.console,
                    default=False,
                )
            )
        except (EOFError, KeyboardInterrupt):
            self.console.print()
            return False

    # ----------------------------------------------------------- pretty output
    def print_banner(self) -> None:
        p = self.p
        s = self.session
        prov = s.resolved or {}
        lines: list[Text] = []

        def row(label: str, value: str, colour: str = "") -> None:
            t = Text()
            t.append(f"{label:<11}", style=f"bold {p['muted']}")
            t.append(value, style=colour or p["text"])
            lines.append(t)

        provider_txt = str(prov.get("provider") or s.config.get("provider") or "-")
        if prov.get("plan"):
            provider_txt += f" ({prov.get('plan')})"
        row("provider", provider_txt, p["accent"])
        row("model", str(prov.get("model") or s.config.get("model") or "auto"), p["accent"])
        cwd = str(s.cwd)
        home = str(Path.home())
        if cwd.startswith(home):
            cwd = "~" + cwd[len(home) :]
        row("cwd", _short(cwd, 58), p["muted"])
        row(
            "approval",
            "auto" if s.auto_approve else "ask",
            p["evidence"] if s.auto_approve else p["success"],
        )
        row("credential", str(prov.get("credential_id") or "none"), p["muted"])
        if s.client is None:
            row("status", s.provider_error or "no LLM credential", p["danger"])
        # latest run rail, if any
        runs = s.store.list_runs()
        if runs:
            run = s.store.get_run(runs[0]["id"])
            if run:
                brief = dict(run)
                store = s.store
                brief["counts"] = {
                    "findings": len(store.list_artefacts(run["id"], kind="finding")),
                    "clusters": len(store.list_artefacts(run["id"], kind="cluster")),
                    "pocs": len(store.list_artefacts(run["id"], kind="poc")),
                    "chains": len(store.list_artefacts(run["id"], kind="chain")),
                }
                lines.append(Text(""))
                t = Text()
                t.append("last run  ", style=f"bold {p['muted']}")
                t.append(str(run["id"]), style=f"bold {p['accent']}")
                t.append(f"  {run.get('status')}", style=p["muted"])
                lines.append(t)
                lines.append(self._pipeline_rail(brief, show_counts=True))
        lines.append(Text(""))
        compact_view = self._plain or self._ansi_mode
        tip = (
            "/help · /run <target> --auto · /theme [name] · !shell · Ctrl+D quit"
            if compact_view
            else "/help commands · /run <target> --auto · /theme [fieldnotes|paper|amber|ice|mono] · "
            "!shell · --tui kiosk · Ctrl+D quit"
        )
        lines.append(Text(tip, style=p["muted"]))
        if self._plain:
            title = Text.assemble(
                ("vr-harness", f"bold {p['accent']}" if p["accent"] else "bold"),
                ("  ·  ", p["muted"]),
                (p["label"], f"bold {p['evidence']}" if p["evidence"] else "bold"),
            )
            self.console.print(title)
            for line in lines:
                self.console.print(line)
            self.console.print()
            return
        panel = Panel(
            Group(*lines),
            title=Text.assemble(
                ("vr-harness", f"bold {p['accent']}"),
                ("  ·  ", p["muted"]),
                (p["label"], p["evidence"]),
            ),
            title_align="left",
            border_style=p["accent"],
            box=box.ROUNDED,
            padding=(0, 2),
            expand=False,
        )
        self.console.print(panel)
        self.console.print()

    def print_help(self) -> None:
        p = self.p
        if self._plain:
            for cmd, desc in SLASH_COMMANDS:
                line = Text()
                line.append(f"  {cmd:<14}", style=f"bold {p['evidence']}" if p["evidence"] else "bold")
                line.append(desc, style=p["text"])
                self.console.print(line)
            self.console.print(
                Text(
                    "Anything else goes to the LLM assistant, which can call harness tools live. "
                    "Prefix with ! to run a shell command. Themes: /theme [fieldnotes|paper|amber|ice|mono].",
                    style=p["muted"],
                )
            )
            self.console.print()
            return
        table = Table(
            title="Commands",
            title_style=f"bold {p['accent']}",
            box=box.SIMPLE_HEAD,
            header_style=f"bold {p['muted']}",
            border_style=p["rule"],
            expand=False,
        )
        table.add_column("command", style=f"bold {p['evidence']}", no_wrap=True)
        table.add_column("what it does", style=p["text"])
        for cmd, desc in SLASH_COMMANDS:
            table.add_row(cmd, desc)
        self.console.print(table)
        self.console.print(
            Text(
                "Anything else goes to the LLM assistant, which can call harness tools live. "
                "Prefix with ! to run a shell command. Themes: /theme [fieldnotes|paper|amber|ice|mono].",
                style=p["muted"],
            )
        )
        self.console.print()

    def _default_run_id(self) -> str | None:
        return self.session._default_run_id()

    def _commander_table(self, title: str) -> Table:
        p = self.p
        return Table(
            title=title,
            title_style=f"bold {p['accent']}",
            box=box.SIMPLE_HEAD,
            header_style=f"bold {p['muted']}",
            border_style=p["rule"],
        )

    def _print_runs(self) -> None:
        p = self.p
        runs = self.session._tool_list_runs()["runs"]
        if not runs:
            self.console.print(Text("(no runs yet)", style=p["muted"]))
            return
        colours = {
            "completed": p["success"],
            "awaiting_checkpoint": p["evidence"],
            "failed": p["danger"],
            "rejected": p["danger"],
            "running": p["evidence"],
        }
        if self._plain:
            self.console.print(Text("Runs", style=f"bold {p['accent']}" if p["accent"] else "bold"))
            for r in runs:
                status = r.get("status", "")
                col = colours.get(status, p["text"])
                line = Text()
                line.append("● " if not p["accent"] else "● ", style=f"bold {col}" if col else "bold")
                line.append(r["id"], style=p["accent"])
                line.append("  ")
                line.append(status, style=f"bold {col}" if col else "bold")
                line.append(f"  {r.get('current_stage') or '-'}  {r['target']}", style=p["muted"])
                self.console.print(line)
            self.console.print()
            return
        table = self._commander_table("Runs")
        table.add_column("run id", style=p["accent"], no_wrap=True)
        table.add_column("status", no_wrap=True)
        table.add_column("stage", style=p["muted"])
        table.add_column("target", style=p["text"])
        for r in runs:
            status = r.get("status", "")
            table.add_row(
                r["id"],
                f"[{colours.get(status, p['text'])}]{status}[/]",
                r.get("current_stage") or "-",
                r["target"],
            )
        self.console.print(table)
        self.console.print()

    def _print_findings(self, run_id: str) -> None:
        p = self.p
        findings = self.session._tool_get_findings(run_id)["findings"]
        if not findings:
            self.console.print(Text("(no findings)", style=p["muted"]))
            return
        if self._plain:
            self.console.print(Text(f"Findings · {run_id}", style=f"bold {p['accent']}" if p["accent"] else "bold"))
            for f in findings:
                cls = f.get("classification") or f.get("kind") or ""
                col = p[CLASS_COLOR_KEY.get(cls, "accent")]
                line = Text()
                line.append(f"{f['id']}  ", style=f"bold {p['accent']}" if p["accent"] else "bold")
                line.append(f"[{cls}]  ", style=f"bold {col}" if col else "bold")
                line.append(f"{f.get('file')}:{f.get('line')}  ", style=p["muted"])
                line.append(str(f.get("title")), style=p["text"])
                if f.get("function"):
                    line.append(f"  ({f['function']})", style=p["muted"])
                self.console.print(line)
            self.console.print()
            return
        table = self._commander_table(f"Findings · {run_id}")
        table.add_column("id", style=p["accent"], no_wrap=True)
        table.add_column("class", no_wrap=True)
        table.add_column("location", style=p["muted"], no_wrap=True)
        table.add_column("title", style=p["text"])
        table.add_column("fn", style=p["muted"])
        for f in findings:
            cls = f.get("classification") or f.get("kind") or ""
            col = p[CLASS_COLOR_KEY.get(cls, "accent")]
            table.add_row(
                f["id"],
                f"[{col}]{cls}[/]",
                f"{f.get('file')}:{f.get('line')}",
                str(f.get("title")),
                str(f.get("function") or "-"),
            )
        self.console.print(table)
        self.console.print()

    def _print_clusters(self, run_id: str) -> None:
        p = self.p
        clusters = self.session._tool_get_clusters(run_id)["clusters"]
        if not clusters:
            self.console.print(Text("(no clusters)", style=p["muted"]))
            return
        if self._plain:
            self.console.print(Text(f"Clusters · {run_id}", style=f"bold {p['accent']}" if p["accent"] else "bold"))
            for c in clusters:
                cls = c.get("classification", "?")
                col = p[CLASS_COLOR_KEY.get(cls, "accent")]
                label = ", ".join(c.get("fields") or []) or ", ".join(c.get("functions") or [])
                line = Text()
                line.append(f"{c['id']}  ", style=f"bold {p['accent']}" if p["accent"] else "bold")
                line.append(f"[{cls}]  ", style=f"bold {col}" if col else "bold")
                line.append(f"score={c.get('score')}  ", style=p["muted"])
                line.append(label, style=p["text"])
                if c.get("rationale"):
                    line.append(f" — {c['rationale']}", style=p["muted"])
                self.console.print(line)
            self.console.print()
            return
        table = self._commander_table(f"Clusters · {run_id}")
        table.add_column("id", style=p["accent"], no_wrap=True)
        table.add_column("class", no_wrap=True)
        table.add_column("score", no_wrap=True, style=p["muted"])
        table.add_column("fields / functions", style=p["text"])
        table.add_column("rationale", style=p["muted"])
        for c in clusters:
            cls = c.get("classification", "?")
            col = p[CLASS_COLOR_KEY.get(cls, "accent")]
            label = ", ".join(c.get("fields") or []) or ", ".join(c.get("functions") or [])
            table.add_row(
                c["id"],
                f"[{col}]{cls}[/]",
                str(c.get("score")),
                label,
                str(c.get("rationale", "")),
            )
        self.console.print(table)
        self.console.print()

    def _print_pocs(self, run_id: str) -> None:
        p = self.p
        pocs = self.session._tool_get_pocs(run_id)["pocs"]
        if not pocs:
            self.console.print(Text("(no pocs)", style=p["muted"]))
            return
        if self._plain:
            self.console.print(Text(f"PoCs · {run_id}", style=f"bold {p['accent']}" if p["accent"] else "bold"))
            for poc in pocs:
                status = str(poc.get("status"))
                col = {
                    "confirmed": p["success"],
                    "rejected": p["evidence"],
                    "error": p["danger"],
                }.get(status, p["muted"])
                line = Text()
                line.append(f"{poc['id']}  ", style=f"bold {p['accent']}" if p["accent"] else "bold")
                line.append(f"[{status}]  ", style=f"bold {col}" if col else "bold")
                line.append(f"cluster={poc['cluster_id']}  rc={poc.get('returncode')}  ", style=p["muted"])
                line.append(_short(str(poc.get("command") or poc.get("harness_path") or ""), 70), style=p["text"])
                self.console.print(line)
            self.console.print()
            return
        table = self._commander_table(f"PoCs · {run_id}")
        table.add_column("poc", style=p["accent"], no_wrap=True)
        table.add_column("cluster", style=p["text"])
        table.add_column("status")
        table.add_column("rc", style=p["muted"])
        table.add_column("command / harness", style=p["muted"])
        for poc in pocs:
            status = str(poc.get("status"))
            col = {
                "confirmed": p["success"],
                "rejected": p["evidence"],
                "error": p["danger"],
            }.get(status, p["muted"])
            table.add_row(
                poc["id"],
                poc["cluster_id"],
                f"[{col}]{status}[/]",
                str(poc.get("returncode")),
                _short(str(poc.get("command") or poc.get("harness_path") or ""), 70),
            )
        self.console.print(table)
        self.console.print()

    def _print_chains(self, run_id: str) -> None:
        p = self.p
        chains = self.session._tool_get_chains(run_id)["chains"]
        if not chains:
            self.console.print(Text("(no chains: need >= 2 dynamically validated clusters)", style=p["muted"]))
            return
        for c in chains:
            t = Text()
            t.append("◆ ", style=f"bold {p['accent']}" if p["accent"] else "bold")
            t.append(c["id"], style=f"bold {p['accent']}" if p["accent"] else "bold")
            t.append(f"  clusters={c['cluster_ids']}  status={c.get('status')}\n", style=p["muted"])
            for prim in c.get("primitives", []):
                t.append(f"  {prim['cluster_id']}: {prim['primitive']} — {prim['description']}\n", style=p["text"])
            if self._plain:
                self.console.print(t)
            else:
                self.console.print(
                    Panel(t, border_style=p["accent"], box=box.ROUNDED, padding=(0, 1), expand=False)
                )
        self.console.print()

    def _print_exploit(self, run_id: str) -> None:
        p = self.p
        exploit = self.session._tool_get_exploit(run_id)["exploit"]
        if not exploit:
            self.console.print(Text("(no exploit artefact yet)", style=p["muted"]))
            return
        t = Text()
        t.append("exploit status: ", style=f"bold {p['muted']}")
        t.append(str(exploit.get("status")), style=f"bold {p['evidence']}")
        t.append("\n")
        for g in exploit.get("gates", []):
            status = g["status"]
            col, mark = {
                "passed": (p["success"], "✔"),
                "failed": (p["danger"], "✘"),
                "pending": (p["muted"], "…"),
            }.get(status, (p["text"], "-"))
            t.append(f"  {mark} ", style=f"bold {col}")
            t.append(f"{g['id']}: ", style=f"bold {p['text']}")
            t.append(status, style=col)
            if g.get("evidence"):
                t.append(f"\n      {g['evidence']}", style=p["muted"])
            t.append("\n")
        for iv in exploit.get("interventions", []):
            t.append(f"  -- intervention ({iv.get('actor')}): {iv.get('note')}\n", style=p["evidence"])
        if self._plain:
            head = Text("Exploit", style=f"bold {p['evidence']}" if p["evidence"] else "bold")
            self.console.print(head)
            self.console.print(t)
        else:
            self.console.print(
                Panel(
                    t,
                    title=Text("exploit", style=f"bold {p['evidence']}"),
                    title_align="left",
                    border_style=p["evidence"],
                    box=box.ROUNDED,
                    padding=(0, 1),
                    expand=False,
                )
            )
        self.console.print()

    def _print_credentials(self) -> None:
        p = self.p
        creds = self.session._tool_list_credentials()["credentials"]
        if not creds:
            self.console.print(Text("(no credentials — using provider from config/env)", style=p["muted"]))
            return
        if self._plain:
            self.console.print(Text("Credentials", style=f"bold {p['accent']}" if p["accent"] else "bold"))
            for c in creds:
                line = Text()
                line.append("* " if c.get("active") else "  ", style=p["success"])
                line.append(c["id"], style=p["accent"])
                line.append(
                    f"  {c['provider']}  {c.get('kind', '')}  plan={c.get('plan') or '-'}  model={c.get('model') or '-'}",
                    style=p["muted"],
                )
                self.console.print(line)
            self.console.print()
            return
        table = self._commander_table("Credentials")
        table.add_column("active", no_wrap=True, style=p["success"])
        table.add_column("id", style=p["accent"])
        table.add_column("provider", style=p["text"])
        table.add_column("kind", style=p["muted"])
        table.add_column("plan", style=p["evidence"])
        table.add_column("model", style=p["muted"])
        for c in creds:
            table.add_row(
                "●" if c.get("active") else "",
                c["id"],
                c["provider"],
                c.get("kind", ""),
                c.get("plan") or "-",
                c.get("model") or "-",
            )
        self.console.print(table)
        self.console.print()

    def _print_events(self, tokens: list[str]) -> None:
        p = self.p
        run_id = None
        since = 0
        limit = 20
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok == "--since" and i + 1 < len(tokens):
                try:
                    since = int(tokens[i + 1])
                except ValueError:
                    pass
                i += 1
            elif tok == "--limit" and i + 1 < len(tokens):
                try:
                    limit = int(tokens[i + 1])
                except ValueError:
                    pass
                i += 1
            elif tok.startswith("--"):
                pass
            elif run_id is None:
                run_id = tok
            i += 1
        if run_id is None:
            run_id = self._default_run_id()
        events = self.session._tool_list_events(run_id=run_id, since=since, limit=limit)["events"]
        if not events:
            self.console.print(Text("(no events)", style=p["muted"]))
            return
        if self._plain:
            self.console.print(Text("Events", style=f"bold {p['accent']}" if p["accent"] else "bold"))
            for ev in events:
                payload = json.dumps(ev.get("payload"), default=str)
                line = Text()
                line.append(f"{ev['seq']:>4}  ", style=p["muted"])
                line.append(str(ev["type"]), style=p["accent"])
                line.append(f"  {ev.get('run_id') or '-'}  ", style=p["muted"])
                line.append(_short(payload, 120), style=p["text"])
                self.console.print(line)
            self.console.print()
            return
        table = self._commander_table("Events")
        table.add_column("seq", justify="right", style=p["muted"])
        table.add_column("type", style=p["accent"])
        table.add_column("run", style=p["muted"])
        table.add_column("payload", style=p["muted"])
        for ev in events:
            payload = json.dumps(ev.get("payload"), default=str)
            table.add_row(
                str(ev["seq"]),
                str(ev["type"]),
                str(ev.get("run_id") or "-"),
                _short(payload, 100),
            )
        self.console.print(table)
        self.console.print()

    def _handle_run_command(self, rest_tokens: list[str]) -> None:
        p = self.p
        if not rest_tokens:
            self.console.print(
                Text(
                    "usage: /run <target> [--auto] [--from-stage STAGE] [--max-slices N] [--hypothesis TEXT]",
                    style=p["evidence"],
                )
            )
            return
        target = rest_tokens[0]
        auto = False
        from_stage = "graph"
        max_slices = None
        hypothesis = None
        i = 1
        while i < len(rest_tokens):
            tok = rest_tokens[i]
            if tok == "--auto":
                auto = True
            elif tok == "--from-stage" and i + 1 < len(rest_tokens):
                from_stage = rest_tokens[i + 1]
                i += 1
            elif tok == "--max-slices" and i + 1 < len(rest_tokens):
                try:
                    max_slices = int(rest_tokens[i + 1])
                except ValueError:
                    self.console.print(Text("error: --max-slices expects an integer", style=p["danger"]))
                    return
                i += 1
            elif tok == "--hypothesis" and i + 1 < len(rest_tokens):
                hypothesis = rest_tokens[i + 1]
                i += 1
            else:
                self.console.print(Text(f"error: unknown argument: {tok}", style=p["danger"]))
                return
            i += 1
        try:
            with self.console.status(f"[{p['evidence']}]running pipeline…[/]", spinner="dots"):
                result = self.session._tool_start_run(
                    target,
                    auto=auto,
                    from_stage=from_stage,
                    max_slices=max_slices,
                    hypothesis=hypothesis,
                )
        except Exception as exc:
            self.console.print(Text(f"error: {exc}", style=p["danger"]))
            return
        self._print_run_brief(result["run"])

    def _handle_resume_command(self, rest_tokens: list[str]) -> None:
        p = self.p
        run_id = None
        action = "approve"
        note = ""
        auto = False
        i = 0
        while i < len(rest_tokens):
            tok = rest_tokens[i]
            if tok == "--approve":
                action = "approve"
            elif tok == "--reject":
                action = "reject"
            elif tok == "--note" and i + 1 < len(rest_tokens):
                note = rest_tokens[i + 1]
                i += 1
            elif tok == "--auto":
                auto = True
            elif tok.startswith("-"):
                self.console.print(Text(f"error: unknown argument: {tok}", style=p["danger"]))
                return
            elif run_id is None:
                run_id = tok
            else:
                self.console.print(Text(f"error: unexpected argument: {tok}", style=p["danger"]))
                return
            i += 1
        run_id = run_id or self._default_run_id()
        if not run_id:
            self.console.print(Text("error: no run id and no runs exist", style=p["danger"]))
            return
        try:
            with self.console.status(f"[{p['evidence']}]advancing pipeline…[/]", spinner="dots"):
                result = self.session._tool_resume_run(
                    run_id, action=action, note=note, auto=auto
                )
        except Exception as exc:
            self.console.print(Text(f"error: {exc}", style=p["danger"]))
            return
        self._print_run_brief(result["run"])

    def _handle_pretty_slash(self, text: str) -> bool:
        p = self.p
        try:
            tokens = shlex.split(text)
        except ValueError as exc:
            self.console.print(Text(f"error: {exc}", style=p["danger"]))
            return True
        if not tokens:
            return True
        cmd, rest = tokens[0], tokens[1:]
        if cmd == "/help":
            self.print_help()
            return True
        if cmd == "/theme":
            self._set_theme(" ".join(rest).strip())
            return True
        if cmd == "/runs":
            self._print_runs()
            return True
        if cmd == "/run":
            self._handle_run_command(rest)
            return True
        if cmd == "/resume":
            self._handle_resume_command(rest)
            return True
        if cmd in ("/show", "/findings", "/clusters", "/pocs", "/chains", "/exploit"):
            run_id = rest[0] if rest and not rest[0].startswith("--") else self._default_run_id()
            if not run_id:
                self.console.print(Text("error: no run id and no runs exist", style=p["danger"]))
                return True
            try:
                if cmd == "/show":
                    self._print_run_brief(self.session._tool_get_run(run_id)["run"])
                elif cmd == "/findings":
                    self._print_findings(run_id)
                elif cmd == "/clusters":
                    self._print_clusters(run_id)
                elif cmd == "/pocs":
                    self._print_pocs(run_id)
                elif cmd == "/chains":
                    self._print_chains(run_id)
                elif cmd == "/exploit":
                    self._print_exploit(run_id)
            except Exception as exc:
                self.console.print(Text(f"error: {exc}", style=p["danger"]))
            return True
        if cmd == "/events":
            self._print_events(rest)
            return True
        if cmd == "/credentials":
            self._print_credentials()
            return True
        if cmd == "/side":
            return True
        return False

    # ---------------------------------------------------------------- input
    def _toolbar(self) -> Any:
        p = self.p
        s = self.session
        prov = s.resolved or {}
        provider = html_mod.escape(str(prov.get("provider") or s.config.get("provider") or "-"))
        model = html_mod.escape(str(prov.get("model") or s.config.get("model") or "auto"))
        approvals = "auto" if s.auto_approve else "ask"
        state = "no-credential" if s.client is None else "ready"
        parts = [
            f"<key>provider</key> {provider}",
            f"<key>model</key> {model}",
            f"<key>approvals</key> {approvals}",
            f"<key>state</key> {state}",
        ]
        rid = self._default_run_id()
        if rid:
            run = s.store.get_run(rid)
            if run:
                status = run.get("status", "")
                colour_class = {
                    "completed": "good",
                    "awaiting_checkpoint": "warn",
                    "failed": "bad",
                    "rejected": "bad",
                    "running": "warn",
                }.get(status, "muted")
                stages = {st["name"]: st for st in run.get("stages", [])}
                marks = {
                    "done": ("●", "good"),
                    "awaiting_checkpoint": ("◆", "warn"),
                    "running": ("◌", "warn"),
                    "failed": ("✕", "bad"),
                    "rejected": ("✕", "bad"),
                    "pending": ("○", "muted"),
                    "skipped": ("–", "muted"),
                }
                rail_parts = []
                for name in STAGE_ORDER:
                    status_s = stages.get(name, {}).get("status", "pending")
                    sym, cls = marks.get(status_s, ("○", "muted"))
                    rail_parts.append(f"<{cls}>{sym}</{cls}>{name[0].upper()}")
                rail = "".join(rail_parts)
                parts.append(f"<key>{html_mod.escape(short_run_id(rid))}</key> <{colour_class}>{html_mod.escape(status)}</{colour_class}> {rail}")
        parts.append("<key>/help</key>")
        return HTML("  │  ".join(parts))

    def _make_prompt_session(self) -> Any:
        if PromptSession is None:
            raise RuntimeError(
                "prompt_toolkit is not installed; install with `pip install -e .` or `uv pip install prompt_toolkit`"
            )
        self._data_dir.mkdir(parents=True, exist_ok=True)
        history = FileHistory(str(self._data_dir / "chat_history"))
        p = self.p
        style = Style.from_dict(
            {
                "prompt": f"bold {self._pt(p['accent'])}",
                "toolbar": f"bg:{self._pt(p['toolbar_bg'])} {self._pt(p['toolbar_fg'])}",
                "key": f"bold {self._pt(p['accent'])}",
                "good": self._pt(p["success"]),
                "warn": self._pt(p["evidence"]),
                "bad": self._pt(p["danger"]),
                "muted": self._pt(p["muted"]),
            }
        )
        try:
            width = int(self.console.width)
        except Exception:
            width = 100
        show_toolbar = not self._plain and not self._ansi_mode and width >= 110
        prompt_session = PromptSession(
            message=HTML("<prompt>❯ </prompt>"),
            style=style,
            history=history,
            completer=SlashCompleter(),
            complete_while_typing=True,
            auto_suggest=AutoSuggestFromHistory(),
            bottom_toolbar=self._toolbar if show_toolbar else None,
            reserve_space_for_menu=4,
        )
        # Silence the noisy "terminal doesn't support CPR" warning over SSH.
        app = getattr(prompt_session, "app", None)
        if app is not None:
            try:
                app.cpr_not_supported_callback = lambda: None
                renderer = getattr(app, "renderer", None)
                if renderer is not None:
                    renderer.cpr_not_supported_callback = lambda: None
            except Exception:
                pass
        return prompt_session

    def run_loop(self) -> int:
        self.print_banner()
        while not self.session.exit_requested:
            if self.input_func is None:
                if self._prompt_session is None:
                    self._prompt_session = self._make_prompt_session()
                try:
                    line = self._prompt_session.prompt()
                except KeyboardInterrupt:
                    self.console.print()
                    continue
                except EOFError:
                    break
            else:
                try:
                    line = self.input_func()  # type: ignore[misc]
                except (EOFError, KeyboardInterrupt):
                    break
            text = str(line).strip()
            if not text:
                continue
            if text in ("/exit", "/quit"):
                break
            if text == "/clear":
                self.console.clear()
                self.session.messages = [
                    {"role": "system", "content": self.session.system_prompt}
                ]
                self.console.print(Text("Conversation cleared.", style=self.p["success"]))
                continue
            if text.startswith("/") and self._handle_pretty_slash(text):
                continue
            if text.startswith("/") or text.startswith("!"):
                self.session.process_line(text)
                if self.session.exit_requested:
                    break
                continue
            self.session.ask(text)
        self.console.print(Text("bye", style=self.p["muted"]))
        return 0

    def run_once(self, text: str) -> int:
        text = text.strip()
        if not text:
            return 0
        if text.startswith("/") and self._handle_pretty_slash(text):
            return 0
        if text.startswith("/") or text.startswith("!"):
            self.session.process_line(text)
            return 0
        self.session.ask(text)
        return 0


def run_inline(session: ChatSession, *, show_tool_details: bool = False) -> int:
    chat = InlineChat(session, show_tool_details=show_tool_details)
    return chat.run_loop()


def run_inline_once(session: ChatSession, text: str, *, show_tool_details: bool = False) -> int:
    chat = InlineChat(session, show_tool_details=show_tool_details)
    return chat.run_once(text)
