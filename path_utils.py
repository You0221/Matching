from __future__ import annotations

import os
import posixpath
from typing import Any, Dict, Iterable, Optional, Tuple


def safe_int(value: Any, default: Optional[int] = 0) -> Optional[int]:
    """Best-effort integer conversion used by all warning converters."""
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return default


def normalize_relative_path(path: Any) -> str:
    """
    Normalize a warning/source path without changing case.

    The dataset is expected to store project-relative paths.  If an absolute path
    slips through, we keep a stable slash-normalized representation instead of
    silently collapsing it to a basename (which can create false file matches).
    """
    if path is None:
        return ""
    text = str(path).strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    if not text:
        return ""

    # posixpath.normpath keeps the representation platform-independent.
    text = posixpath.normpath(text)
    if text == ".":
        return ""
    return text


def join_source_path(source_root: str, relative_path: str) -> str:
    rel = normalize_relative_path(relative_path)
    return os.path.join(source_root, *rel.split("/")) if rel else source_root


def warning_range(warning: Dict[str, Any]) -> Tuple[int, int]:
    values = warning.get("line_range") or []
    parsed = [safe_int(v, None) for v in values]
    parsed = [v for v in parsed if isinstance(v, int) and v > 0]
    line = safe_int(warning.get("line_number"), 0) or 0
    if not parsed and line > 0:
        parsed = [line]
    if not parsed:
        return (0, 0)
    return (min(parsed), max(parsed))


def normalize_line_range(values: Optional[Iterable[Any]], fallback_line: int) -> list[int]:
    result = []
    for value in values or []:
        parsed = safe_int(value, None)
        if parsed is not None and parsed > 0:
            result.append(parsed)
    if not result and fallback_line > 0:
        result = [fallback_line]
    return sorted(set(result))
