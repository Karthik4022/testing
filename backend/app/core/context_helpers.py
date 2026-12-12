"""Small helpers that need the settings singleton without circular imports."""

from __future__ import annotations

from pathlib import Path


def screenshot_dir(ctx) -> Path:  # noqa: ANN001
    directory = ctx.artifact_root / "screenshots"
    directory.mkdir(parents=True, exist_ok=True)
    return directory
