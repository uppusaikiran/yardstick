"""Look inside containers without writing anything to disk: zip (and nested zip), rar (if the
`rarfile` package and an unrar tool are installed) and Office VBA macros (if `oletools` is).

Everything is read into memory with hard limits, so a hostile archive can't exhaust disk or RAM.
"""

from __future__ import annotations

import io
import zipfile
from collections.abc import Iterator
from pathlib import Path

MAX_MEMBERS = 1000
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_DEPTH = 2


def expand(path: Path) -> Iterator[tuple[str, bytes]]:
    """Yield (location, content) for everything inside `path` worth scanning on its own."""
    budget = [MAX_TOTAL_BYTES]
    data = path.read_bytes()
    yield from _zip(data, "", budget, depth=1)
    yield from _rar(path, budget)
    if _is_office_container(data):
        yield from _vba(path)


OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _is_office_container(data: bytes) -> bool:
    """OLE (legacy Office) or OOXML with a VBA project. oletools would otherwise also treat
    plain text as VBA source and rescan every text file."""
    if data.startswith(OLE_MAGIC):
        return True
    if data.startswith(b"PK"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                return any(n.lower().endswith("vbaproject.bin") for n in zf.namelist())
        except zipfile.BadZipFile:
            return False
    return False


def _zip(data: bytes, prefix: str, budget: list[int], depth: int) -> Iterator[tuple[str, bytes]]:
    if depth > MAX_DEPTH or not zipfile.is_zipfile(io.BytesIO(data)):
        return
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return
    with zf:
        for info in zf.infolist()[:MAX_MEMBERS]:
            if info.is_dir() or info.flag_bits & 0x1 or info.file_size > MAX_MEMBER_BYTES:
                continue  # directories, encrypted members, oversized members
            if info.file_size > budget[0]:
                return
            try:
                content = zf.read(info)
            except (zipfile.BadZipFile, RuntimeError, OSError, ValueError):
                continue
            budget[0] -= len(content)
            location = f"{prefix}zip:{info.filename}"
            yield location, content
            yield from _zip(content, location + "!", budget, depth + 1)


def _rar(path: Path, budget: list[int]) -> Iterator[tuple[str, bytes]]:
    try:
        import rarfile
    except ImportError:
        return
    if not rarfile.is_rarfile(str(path)):
        return
    try:
        with rarfile.RarFile(str(path)) as rf:
            for info in rf.infolist()[:MAX_MEMBERS]:
                if info.is_dir() or info.needs_password() or info.file_size > MAX_MEMBER_BYTES:
                    continue
                if info.file_size > budget[0]:
                    return
                content = rf.read(info)
                budget[0] -= len(content)
                yield f"rar:{info.filename}", content
    except (rarfile.Error, OSError):
        return  # unrar tool missing or archive damaged


def _vba(path: Path) -> Iterator[tuple[str, bytes]]:
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return
    try:
        parser = VBA_Parser(str(path))
    except Exception:  # noqa: BLE001  not an Office file oletools understands
        return
    try:
        if not parser.detect_vba_macros():
            return
        for _filename, _stream, module, code in parser.extract_macros():
            if code:
                text = code if isinstance(code, str) else code.decode("latin-1")
                yield f"vba:{module}", text.encode("utf-8", "replace")
    except Exception:  # noqa: BLE001  hostile documents can break oletools in many ways
        return
    finally:
        parser.close()
