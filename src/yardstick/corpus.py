"""Walk sample folders. Files are only read by YARA; nothing is executed or extracted."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

MAX_BYTES = 64 * 1024 * 1024


def files(paths: list[Path] | list[str], max_bytes: int = MAX_BYTES) -> Iterator[Path]:
    for raw in paths:
        p = Path(raw)
        candidates = sorted(p.rglob("*")) if p.is_dir() else [p]
        for f in candidates:
            if f.is_file() and not f.is_symlink() and f.stat().st_size <= max_bytes:
                yield f
