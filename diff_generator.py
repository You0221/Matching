from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from git_diff_utils import extract_file_diff
from path_utils import join_source_path, normalize_relative_path


class DiffGenerator:
    """
    Extracts warning-relevant snippets from the pre-generated project Git diffs.

    This deliberately keeps the original dataset workflow:
      source_code/<project>/diffs/vX-vY.diff  -> file block -> repair-scope hunks.

    The only storage change is that the selected snippet is returned as a string.
    It is no longer written to results/.../diffs/<warning>.diff and read back again.
    """

    DIFF_FILE_PATTERN = re.compile(r"^diff --git a/(.+?) b/(.+?)$", re.MULTILINE)
    HUNK_HEADER_PATTERN = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)

    def __init__(self, context_lines: int = 5, analyzer=None):
        self.context_lines = int(context_lines)
        if analyzer is None:
            # Lazy import avoids a module cycle; fix_analyzer does not depend on us.
            from fix_analyzer import ASTFixAnalyzer
            analyzer = ASTFixAnalyzer()
        self.analyzer = analyzer
        self._full_diff_cache: Dict[str, Optional[str]] = {}

    def _get_repair_scope(
        self,
        relative_path: str,
        line_number: int,
        old_source_dir: str,
        warning_dict: Optional[dict],
    ) -> Optional[Tuple[int, int]]:
        old_file_path = join_source_path(old_source_dir, relative_path)
        if not os.path.isfile(old_file_path):
            return None
        try:
            context = self.analyzer.locate_context(old_file_path, line_number)
            temp_warning = {"line_number": line_number}
            if warning_dict and warning_dict.get("line_range"):
                temp_warning["line_range"] = warning_dict["line_range"]
            start, end = self.analyzer.get_repair_scope(temp_warning, context)
            if start > 0 and end >= start:
                return start, end
        except Exception:
            return None
        return None

    def _load_full_diff(self, diff_path: str) -> Optional[str]:
        key = os.path.abspath(diff_path)
        if key in self._full_diff_cache:
            return self._full_diff_cache[key]
        try:
            with open(diff_path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
        except OSError:
            content = None
        self._full_diff_cache[key] = content
        return content

    def generate_diff(
        self,
        relative_path: str,
        line_number: int,
        old_source_dir: str,
        new_source_dir: str,
        old_version_index: Optional[int] = None,
        new_version_index: Optional[int] = None,
        warning_dict: Optional[dict] = None,
        **_: object,
    ) -> Optional[str]:
        """Return the relevant Git diff snippet; never writes a per-warning .diff file."""
        del new_source_dir  # retained for compatibility with the original call shape

        relative_path = normalize_relative_path(relative_path)
        repair_scope = self._get_repair_scope(relative_path, line_number, old_source_dir, warning_dict)
        if repair_scope is None:
            repair_scope = (
                max(1, int(line_number) - self.context_lines),
                int(line_number) + self.context_lines,
            )

        if old_version_index is None or new_version_index is None:
            return None

        full_diff = self.load_project_diff(
            old_source_dir,
            int(old_version_index),
            int(new_version_index),
        )
        if not full_diff:
            return None

        file_diff = self._extract_file_diff(full_diff, relative_path)
        if not file_diff:
            return None

        start_line, end_line = repair_scope
        snippet = self._extract_relevant_hunks(file_diff, start_line, end_line)
        if snippet:
            return snippet

        # Same as the original implementation: a file block with no overlapping
        # hunk yields its header.  The fix analyzer can then distinguish "no change
        # in repair scope" from "diff unavailable".
        header = self._extract_file_header(file_diff)
        return header if header.strip() else None

    def _extract_file_diff(self, full_diff: str, relative_path: str) -> Optional[str]:
        return extract_file_diff(full_diff, relative_path)

    def load_project_diff(
        self,
        old_source_dir: str,
        old_version_index: int,
        new_version_index: int,
    ) -> Optional[str]:
        """Load/cache one pre-generated project Git diff (vX-vY.diff)."""
        project_root = os.path.dirname(os.path.abspath(old_source_dir))
        git_diff_path = os.path.join(
            project_root,
            "diffs",
            f"v{old_version_index}-v{new_version_index}.diff",
        )
        return self._load_full_diff(git_diff_path)

    def _extract_relevant_hunks(self, file_diff: str, start_line: int, end_line: int) -> Optional[str]:
        lines = file_diff.splitlines(keepends=True)
        first_hunk = next((i for i, line in enumerate(lines) if line.startswith("@@")), None)
        if first_hunk is None:
            return None

        header = lines[:first_hunk]
        hunks: List[str] = []
        current: List[str] = []
        for line in lines[first_hunk:]:
            if line.startswith("@@"):
                if current:
                    text = "".join(current)
                    if self._hunk_overlaps_range(text, start_line, end_line):
                        hunks.append(text)
                current = [line]
            else:
                current.append(line)
        if current:
            text = "".join(current)
            if self._hunk_overlaps_range(text, start_line, end_line):
                hunks.append(text)

        if not hunks:
            return None
        return "".join(header) + "".join(hunks)

    def _hunk_overlaps_range(self, hunk_text: str, start_line: int, end_line: int) -> bool:
        match = self.HUNK_HEADER_PATTERN.search(hunk_text)
        if not match:
            return False
        old_start = int(match.group(1))
        old_count = int(match.group(2)) if match.group(2) is not None else 1
        # For a pure insertion Git reports old_count=0; anchor the hunk at old_start.
        old_end = old_start + max(old_count, 1) - 1
        return not (old_end < start_line or old_start > end_line)

    @staticmethod
    def _extract_file_header(file_diff: str) -> str:
        header: List[str] = []
        for line in file_diff.splitlines(keepends=True):
            if line.startswith("@@"):
                break
            header.append(line)
        return "".join(header)
