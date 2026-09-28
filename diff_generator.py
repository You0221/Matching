from __future__ import annotations

import hashlib
import os
import re
from typing import Dict, Iterable, List, Optional, Tuple

from path_utils import join_source_path, normalize_relative_path


class SnapshotRenameResolver:
    """
    Minimal file-level rename/move detector for Python snapshots.

    There is intentionally no similarity threshold here.  A mapping is created only
    when a warning-bearing file disappears from its old path and exactly one new
    file has identical content.  Changed renames are left to the later SOTA-style
    hash fallback (or to a future Python refactoring detector).
    """

    def __init__(self):
        self._content_cache: Dict[str, Optional[bytes]] = {}
        self._hash_cache: Dict[str, Optional[str]] = {}
        self._file_list_cache: Dict[str, List[str]] = {}

    def _content(self, path: str) -> Optional[bytes]:
        key = os.path.abspath(path)
        if key in self._content_cache:
            return self._content_cache[key]
        try:
            with open(path, "rb") as handle:
                content = handle.read()
        except OSError:
            content = None
        self._content_cache[key] = content
        return content

    def _sha1(self, path: str) -> Optional[str]:
        key = os.path.abspath(path)
        if key in self._hash_cache:
            return self._hash_cache[key]
        content = self._content(path)
        digest = hashlib.sha1(content).hexdigest() if content is not None else None
        self._hash_cache[key] = digest
        return digest

    def _list_files(self, root: str) -> List[str]:
        key = os.path.abspath(root)
        if key in self._file_list_cache:
            return self._file_list_cache[key]
        result: List[str] = []
        if os.path.isdir(root):
            for current_root, dirs, files in os.walk(root):
                dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", ".tox", ".venv", "venv"}]
                for filename in files:
                    full = os.path.join(current_root, filename)
                    result.append(normalize_relative_path(os.path.relpath(full, root)))
        self._file_list_cache[key] = result
        return result

    def detect(
        self,
        parent_source_dir: str,
        child_source_dir: str,
        parent_paths: Iterable[str],
        child_paths: Iterable[str],
    ) -> Dict[str, Dict[str, object]]:
        del child_paths  # kept in the signature for compatibility with callers

        warning_parent_paths = sorted({normalize_relative_path(p) for p in parent_paths if p})
        source_parent_paths = set(self._list_files(parent_source_dir))
        source_child_paths = set(self._list_files(child_source_dir))

        old_only = [
            path for path in warning_parent_paths
            if path in source_parent_paths and path not in source_child_paths
        ]
        if not old_only:
            return {}

        relevant_extensions = {os.path.splitext(path)[1].lower() for path in old_only}
        new_only = [
            path for path in source_child_paths
            if path not in source_parent_paths
            and os.path.splitext(path)[1].lower() in relevant_extensions
        ]

        new_by_hash: Dict[str, List[str]] = {}
        for new_rel in new_only:
            digest = self._sha1(join_source_path(child_source_dir, new_rel))
            if digest:
                new_by_hash.setdefault(digest, []).append(new_rel)

        mapping: Dict[str, Dict[str, object]] = {}
        used_new: set[str] = set()
        for old_rel in old_only:
            digest = self._sha1(join_source_path(parent_source_dir, old_rel))
            if not digest:
                continue
            candidates = [path for path in new_by_hash.get(digest, []) if path not in used_new]
            # Avoid guessing when several identical destination files exist.
            if len(candidates) != 1:
                continue
            new_rel = candidates[0]
            mapping[old_rel] = {
                "new_path": new_rel,
                "kind": "exact_content",
            }
            used_new.add(new_rel)
        return mapping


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

        project_root = os.path.dirname(os.path.abspath(old_source_dir))
        git_diff_path = os.path.join(
            project_root,
            "diffs",
            f"v{old_version_index}-v{new_version_index}.diff",
        )
        full_diff = self._load_full_diff(git_diff_path)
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
        target = normalize_relative_path(relative_path)
        blocks: List[str] = []
        current: List[str] = []

        for line in full_diff.splitlines(keepends=True):
            if line.startswith("diff --git "):
                if current:
                    blocks.append("".join(current))
                current = [line]
            elif current:
                current.append(line)
        if current:
            blocks.append("".join(current))

        fallback: Optional[str] = None
        for block in blocks:
            match = self.DIFF_FILE_PATTERN.search(block)
            if not match:
                continue
            a_path = normalize_relative_path(match.group(1))
            b_path = normalize_relative_path(match.group(2))
            if target == a_path or target == b_path:
                return block
            # Some generated diffs may carry an extra repository prefix.  Keep the
            # old suffix-tolerant behaviour without using an unrestricted substring.
            if a_path.endswith("/" + target) or b_path.endswith("/" + target):
                fallback = fallback or block
        return fallback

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
