from __future__ import annotations

import difflib
import os
import subprocess
from typing import Dict, List, Optional, Tuple

from git_diff_utils import build_range_opcodes, extract_file_diff


class LocationMatcher:
    """Paper-style location matcher backed by Git's Myers diff.

    For the real dataset flow, a changed same-path file pair is diffed once with::

        git diff --no-index --diff-algorithm=myers --unified=0

    The zero-context patch is converted into a complete sequence of paired line
    ranges (equal / replace / delete / insert).  Warning locations are then
    compared by their offsets inside the corresponding range, following the
    SOTA paper's location-matching definition.

    ``difflib.SequenceMatcher`` is retained only as a compatibility fallback when
    Git is unavailable or a caller does not provide file paths.  It is not the
    primary implementation used by the normal project workflow.
    """

    def __init__(self, epsilon: int = 3):
        self.EPSILON = int(epsilon)
        self._range_cache: Dict[Tuple[str, str], List[Dict]] = {}

    def get_diff_opcodes(self, parent_lines: List[str], child_lines: List[str]) -> List[Dict]:
        """Compatibility fallback based on SequenceMatcher."""
        matcher = difflib.SequenceMatcher(None, parent_lines, child_lines, autojunk=False)
        opcodes: List[Dict] = []
        for index, (tag, i1, i2, j1, j2) in enumerate(matcher.get_opcodes()):
            opcodes.append({
                "index": index,
                "tag": tag,
                "parent_range": (i1 + 1, i2),
                "child_range": (j1 + 1, j2),
                "parent_line_count": i2 - i1,
                "child_line_count": j2 - j1,
                "source": "sequence_matcher_fallback",
            })
        return opcodes

    # Compatibility with the earliest project code/tests.
    _get_diff_opcodes = get_diff_opcodes

    def get_git_diff_opcodes(
        self,
        full_diff: str,
        relative_path: str,
        parent_lines: List[str],
        child_lines: List[str],
    ) -> List[Dict]:
        """Compatibility helper for callers that already have a unified diff."""
        file_diff = extract_file_diff(full_diff, relative_path)
        if not file_diff:
            return []
        return build_range_opcodes(file_diff, len(parent_lines), len(child_lines))

    @staticmethod
    def _run_git_myers(parent_file_path: str, child_file_path: str) -> Optional[str]:
        """Return a zero-context Myers patch for two arbitrary files.

        ``git diff --no-index`` returns 1 when differences are found; that is a
        normal successful result.  Return ``None`` only when Git itself fails.
        """
        command = [
            "git",
            "diff",
            "--no-index",
            "--diff-algorithm=myers",
            "--unified=0",
            "--no-color",
            "--no-ext-diff",
            "--text",
            "--",
            parent_file_path,
            child_file_path,
        ]
        try:
            completed = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None

        if completed.returncode not in (0, 1):
            return None
        return completed.stdout

    @staticmethod
    def _whole_file_equal_range(parent_lines: List[str], child_lines: List[str]) -> List[Dict]:
        if parent_lines != child_lines:
            return []
        if not parent_lines and not child_lines:
            return []
        return [{
            "index": 0,
            "tag": "equal",
            "parent_range": (1, len(parent_lines)),
            "child_range": (1, len(child_lines)),
            "parent_line_count": len(parent_lines),
            "child_line_count": len(child_lines),
            "source": "git_myers",
        }]

    def get_myers_range_mapping(
        self,
        parent_file_path: str,
        child_file_path: str,
        parent_lines: List[str],
        child_lines: List[str],
    ) -> List[Dict]:
        """Compute and cache a complete paper-style range mapping using Git Myers."""
        cache_key = (os.path.abspath(parent_file_path), os.path.abspath(child_file_path))
        cached = self._range_cache.get(cache_key)
        if cached is not None:
            return cached

        patch = self._run_git_myers(parent_file_path, child_file_path)
        if patch is None:
            # Lower-level fallback only; normal experiments should have Git.
            mapping = self.get_diff_opcodes(parent_lines, child_lines)
        elif not patch.strip():
            mapping = self._whole_file_equal_range(parent_lines, child_lines)
        else:
            mapping = build_range_opcodes(patch, len(parent_lines), len(child_lines))
            if mapping:
                for opcode in mapping:
                    opcode["source"] = "git_myers"
            else:
                # Do not lose the whole comparison because of an unusual Git patch.
                mapping = self.get_diff_opcodes(parent_lines, child_lines)

        self._range_cache[cache_key] = mapping
        return mapping

    def get_range_mapping(
        self,
        parent_lines: List[str],
        child_lines: List[str],
        *,
        parent_file_path: Optional[str] = None,
        child_file_path: Optional[str] = None,
        # Kept only for compatibility with callers/tests from the previous revision.
        full_git_diff: Optional[str] = None,
        relative_path: Optional[str] = None,
    ) -> List[Dict]:
        if parent_file_path and child_file_path:
            return self.get_myers_range_mapping(
                parent_file_path,
                child_file_path,
                parent_lines,
                child_lines,
            )
        if full_git_diff is not None and relative_path:
            return self.get_git_diff_opcodes(full_git_diff, relative_path, parent_lines, child_lines)
        return self.get_diff_opcodes(parent_lines, child_lines)

    def _find_opcode_for_line(self, line_number: int, opcodes: List[Dict], *, is_parent: bool) -> Optional[Dict]:
        if line_number <= 0:
            return None
        key = "parent_range" if is_parent else "child_range"
        for opcode in opcodes:
            start, end = opcode[key]
            # insert/delete sides can be empty ranges (start > end)
            if start <= end and start <= line_number <= end:
                return opcode
        return None

    def location_based_match(self, parent_line: int, child_line: int, opcodes: List[Dict]) -> bool:
        if parent_line <= 0 or child_line <= 0 or not opcodes:
            return False

        parent_opcode = self._find_opcode_for_line(parent_line, opcodes, is_parent=True)
        child_opcode = self._find_opcode_for_line(child_line, opcodes, is_parent=False)
        if not parent_opcode or not child_opcode or parent_opcode["index"] != child_opcode["index"]:
            return False

        tag = parent_opcode["tag"]
        if tag in {"delete", "insert"}:
            return False

        parent_start, _ = parent_opcode["parent_range"]
        child_start, _ = parent_opcode["child_range"]
        offset_diff = abs((parent_line - parent_start) - (child_line - child_start))
        if tag == "equal":
            return offset_diff == 0
        return offset_diff <= self.EPSILON

    def projected_distance(self, parent_line: int, child_line: int, opcodes: List[Dict]) -> int:
        """Tie-break distance; lower is better. It never overrides matching evidence."""
        parent_opcode = self._find_opcode_for_line(parent_line, opcodes, is_parent=True)
        if not parent_opcode:
            return abs(parent_line - child_line)
        p_start, _ = parent_opcode["parent_range"]
        c_start, _ = parent_opcode["child_range"]
        projected = c_start + (parent_line - p_start)
        return abs(projected - child_line)


# Backward-compatible alias for older imports.
DifflibMatcher = LocationMatcher
