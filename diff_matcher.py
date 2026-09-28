from __future__ import annotations

import difflib
from typing import Dict, List, Optional


class DifflibMatcher:
    """Line-location matcher inspired by StaticTracker's location matching."""

    def __init__(self, epsilon: int = 3):
        self.EPSILON = int(epsilon)

    def get_diff_opcodes(self, parent_lines: List[str], child_lines: List[str]) -> List[Dict]:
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
            })
        return opcodes

    # Compatibility with the previous implementation.
    _get_diff_opcodes = get_diff_opcodes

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
        if parent_line <= 0 or child_line <= 0:
            return False
        if not opcodes:
            return parent_line == child_line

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
