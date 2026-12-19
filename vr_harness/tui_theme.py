"""Kiosk-style colour themes: Textual built-ins plus a `navi` accent colour, remembered per place (tty1/ssh/local)."""
from __future__ import annotations

import json
from dataclasses import dataclass, replace
from pathlib import Path

from textual.app import App
from textual.color import Color

DEFAULT = "tokyo-night"
NAVI = {"tokyo-night": "#7DCFFF"}


def register(app: App) -> None:
    for name, t in list(app.available_themes.items()):
        if name.startswith("ansi"):
            app.unregister_theme(name)
        else:
            app.register_theme(
                replace(t, variables={**t.variables, "navi": NAVI.get(name, t.primary)})
            )


@dataclass(frozen=True)
class Palette:
    navi: str
    accent: str
    success: str
    warning: str
    error: str
    muted: str
    background: str
    dark: bool


def palette(app: App) -> Palette:
    v = app.get_css_variables()
    bg = Color.parse(v["background"])
    return Palette(
        navi=v["navi"],
        accent=v["accent"],
        success=v["success"],
        warning=v["warning"],
        error=v["error"],
        muted=Color.parse(v["foreground"]).blend(bg, 0.6).hex,
        background=bg.hex,
        dark=app.current_theme.dark,
    )


def _file(data_dir: Path) -> Path:
    return Path(data_dir) / "ui-theme.json"


def saved(data_dir: Path) -> dict[str, str]:
    try:
        data = json.loads(_file(data_dir).read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def choose(app: App, data_dir: Path, place: str, configured: str) -> str:
    for name in (saved(data_dir).get(place), configured):
        if name in app.available_themes:
            return name
    return DEFAULT


def save(data_dir: Path, place: str, name: str) -> None:
    data = saved(data_dir) | {place: name}
    try:
        _file(data_dir).parent.mkdir(parents=True, exist_ok=True)
        _file(data_dir).write_text(json.dumps(data, indent=1) + "\n")
    except OSError:
        pass
