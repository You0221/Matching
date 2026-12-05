from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from path_utils import normalize_relative_path


DIFF_FILE_PATTERN = re.compile(r"^diff --git a/(.+?) b/(.+?)$", re.MULTILINE)
HUNK_HEADER_PATTERN = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:.*)$"
)


def split_file_blocks(full_diff: str) -> List[str]:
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
    return blocks


def extract_file_diff(full_diff: str, relative_path: str) -> Optional[str]:
    """Return one Git unified-diff file block for *relative_path*.

    Exact normalized a/ or b/ path matching is preferred.  A suffix fallback is
    retained for datasets whose generated diff carries an extra repository prefix.
    """
    target = normalize_relative_path(relative_path)
    fallback: Optional[str] = None
    for block in split_file_blocks(full_diff):
        match = DIFF_FILE_PATTERN.search(block)
        if not match:
            continue
        a_path = normalize_relative_path(match.group(1))
        b_path = normalize_relative_path(match.group(2))
        if target == a_path or target == b_path:
            return block
        if a_path.endswith("/" + target) or b_path.endswith("/" + target):
            fallback = fallback or block
    return fallback


def parse_hunk_header(line: str) -> Optional[Tuple[int, int, int, int]]:
    match = HUNK_HEADER_PATTERN.match(line.rstrip("\r\n"))
    if not match:
        return None
    old_start = int(match.group(1))
    old_count = int(match.group(2)) if match.group(2) is not None else 1
    new_start = int(match.group(3))
    new_count = int(match.group(4)) if match.group(4) is not None else 1
    return old_start, old_count, new_start, new_count


def build_range_opcodes(
    file_diff: str,
    parent_line_count: int,
    child_line_count: int,
) -> List[Dict]:
    """Reconstruct paper-style corresponding line ranges from a Git patch.

    The helper is intentionally agnostic to how the patch was produced.  Location
    matching feeds it a zero-context Git Myers patch; Fix analysis may use the
    project's pre-generated unified diffs.  Rather than treating an entire ``@@``
    hunk as one opaque block, this parser reconstructs consecutive paired ranges
    tagged as ``equal`` / ``replace`` / ``delete`` / ``insert`` so warning offsets
    can be compared inside corresponding ranges.
    """
    lines = file_diff.splitlines(keepends=True)
    hunk_indices = [i for i, line in enumerate(lines) if line.startswith("@@")]
    if not hunk_indices:
        return []

    opcodes: List[Dict] = []

    def add(tag: str, p_start: int, p_end: int, c_start: int, c_end: int) -> None:
        # Ignore a fully empty pair.  One-sided empty ranges are meaningful for
        # insert/delete and represented with start > end.
        if p_start > p_end and c_start > c_end:
            return
        opcodes.append({
            "index": len(opcodes),
            "tag": tag,
            "parent_range": (p_start, p_end),
            "child_range": (c_start, c_end),
            "parent_line_count": max(0, p_end - p_start + 1),
            "child_line_count": max(0, c_end - c_start + 1),
            "source": "git_diff",
        })

    parent_cursor = 1
    child_cursor = 1

    for hunk_pos, start_index in enumerate(hunk_indices):
        header = parse_hunk_header(lines[start_index])
        if header is None:
            continue
        old_start, old_count, new_start, new_count = header
        # Unified diff encodes an empty side as a zero-length range anchored at
        # the line *before* the insertion/deletion point.  Convert that anchor to
        # the next real 1-based line so the range mapping never invents line 0.
        p_hunk_start = old_start if old_count > 0 else old_start + 1
        c_hunk_start = new_start if new_count > 0 else new_start + 1

        # Everything between the previous hunk and this hunk is unchanged.
        p_gap_end = p_hunk_start - 1
        c_gap_end = c_hunk_start - 1
        if parent_cursor <= p_gap_end or child_cursor <= c_gap_end:
            # In a valid unified diff these gaps have equal length.  If a malformed
            # or unusual patch violates that assumption, mark it as a diff range
            # rather than claiming exact correspondence.
            p_len = max(0, p_gap_end - parent_cursor + 1)
            c_len = max(0, c_gap_end - child_cursor + 1)
            add("equal" if p_len == c_len else "replace", parent_cursor, p_gap_end, child_cursor, c_gap_end)

        p_line = p_hunk_start
        c_line = c_hunk_start
        next_index = hunk_indices[hunk_pos + 1] if hunk_pos + 1 < len(hunk_indices) else len(lines)

        equal_p_start: Optional[int] = None
        equal_c_start: Optional[int] = None
        change_p_start: Optional[int] = None
        change_c_start: Optional[int] = None
        change_p_count = 0
        change_c_count = 0

        def flush_equal() -> None:
            nonlocal equal_p_start, equal_c_start
            if equal_p_start is None or equal_c_start is None:
                return
            add("equal", equal_p_start, p_line - 1, equal_c_start, c_line - 1)
            equal_p_start = None
            equal_c_start = None

        def flush_change() -> None:
            nonlocal change_p_start, change_c_start, change_p_count, change_c_count
            if change_p_start is None or change_c_start is None:
                return
            if change_p_count and change_c_count:
                tag = "replace"
            elif change_p_count:
                tag = "delete"
            else:
                tag = "insert"
            p_end = change_p_start + change_p_count - 1
            c_end = change_c_start + change_c_count - 1
            add(tag, change_p_start, p_end, change_c_start, c_end)
            change_p_start = None
            change_c_start = None
            change_p_count = 0
            change_c_count = 0

        for patch_line in lines[start_index + 1:next_index]:
            if patch_line.startswith("\\ No newline at end of file"):
                continue
            prefix = patch_line[:1]
            if prefix == " ":
                flush_change()
                if equal_p_start is None:
                    equal_p_start = p_line
                    equal_c_start = c_line
                p_line += 1
                c_line += 1
            elif prefix == "-":
                flush_equal()
                if change_p_start is None:
                    change_p_start = p_line
                    change_c_start = c_line
                change_p_count += 1
                p_line += 1
            elif prefix == "+":
                flush_equal()
                if change_p_start is None:
                    change_p_start = p_line
                    change_c_start = c_line
                change_c_count += 1
                c_line += 1
            else:
                # Metadata inside a file block is ignored.  Hunk boundaries are
                # handled by the outer loop.
                continue

        flush_equal()
        flush_change()
        parent_cursor = p_line
        child_cursor = c_line

    # Trailing unchanged range after the final hunk.
    if parent_cursor <= parent_line_count or child_cursor <= child_line_count:
        p_len = max(0, parent_line_count - parent_cursor + 1)
        c_len = max(0, child_line_count - child_cursor + 1)
        add(
            "equal" if p_len == c_len else "replace",
            parent_cursor,
            parent_line_count,
            child_cursor,
            child_line_count,
        )

    return opcodes
