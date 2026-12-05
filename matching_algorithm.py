from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
from collections import Counter, defaultdict, deque
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import numpy as np
from scipy.optimize import linear_sum_assignment

from Warning_group import WarningGrouper
from diff_matcher import LocationMatcher
from path_utils import join_source_path, normalize_line_range, normalize_relative_path, safe_int, warning_range
from refactoring_support import RefactoringMapping, COMPLEX_TYPES


class Matcher:
    """
    Paper-inspired cross-version warning matcher adapted to Python snapshots.

    Baseline flow:
      unchanged same-path file -> exact matching
      changed same-path file   -> Git-Myers location + precise snippet -> Hungarian
      remaining warnings       -> SOTA-style global hash fallback with ambiguity exclusion

    No standalone rename/refactoring detector is used in this baseline.  Cross-file
    movement is left to the SOTA-style Hash stage until a reliable Python
    refactoring detector is introduced.

    TP/FP semantics are intentionally left to matcher.py (the dataset labelling layer).
    """

    def __init__(
        self,
        matching_threshold: int = 3,
        context_lines: int = 3,
        snippet_similarity: float = 0.9,
        hash_size: int = 100,
        cwe_mapping_dir: Optional[str] = None,
    ):
        self.MATCHING_THRESHOLD = int(matching_threshold)
        self.CONTEXT_LINES = int(context_lines)
        self.SNIPPET_SIMILARITY = float(snippet_similarity)  # retained for future experiments
        self.HASH_SIZE = int(hash_size)
        self.diff_matcher = LocationMatcher(epsilon=self.MATCHING_THRESHOLD)
        self._content_cache: Dict[str, Optional[str]] = {}
        self.tool_converters = {
            "bandit": self._convert_bandit,
            "codeql": self._convert_codeql,
            "horusec": self._convert_horusec,
            "pylint": self._convert_pylint,
            "semgrep": self._convert_semgrep,
        }
        self.cwe_mapper = None
        if cwe_mapping_dir:
            from cwe_mapper import CWEMapper
            self.cwe_mapper = CWEMapper(cwe_mapping_dir)

    # ------------------------------------------------------------------
    # Warning conversion / normalization
    # ------------------------------------------------------------------
    def load_warnings(self, json_file_path: str, strict: bool = False) -> List[Dict]:
        try:
            with open(json_file_path, "r", encoding="utf-8-sig") as handle:
                data = json.load(handle)
            if not isinstance(data, list):
                if strict:
                    raise ValueError("警告 JSON 必须为列表")
                print(f"警告: 文件 {json_file_path} 不是列表格式，跳过")
                return []
            tool = self._identify_tool(data, json_file_path)
            converter = self.tool_converters.get(tool)
            if converter is None:
                if strict:
                    raise ValueError(f"不支持的工具: {tool}")
                print(f"警告: 不支持的工具 {tool}，跳过文件 {json_file_path}")
                return []
            warnings = converter(data)
            if self.cwe_mapper:
                for warning in warnings:
                    if not warning.get("cwe"):
                        mapped = self.cwe_mapper.get_cwe(warning["tool"], warning["test_id"])
                        if mapped:
                            warning["cwe"] = mapped
            print(f"从 {os.path.basename(json_file_path)} 加载了 {len(warnings)} 个警告 (工具: {tool})")
            return warnings
        except Exception as exc:
            if strict:
                raise ValueError(f"加载警告文件失败: {json_file_path}: {exc}") from exc
            print(f"加载文件 {json_file_path} 时出错: {exc}")
            return []

    def _identify_tool(self, data: List[Dict], file_path: str) -> str:
        if data and data[0].get("tool"):
            return str(data[0]["tool"]).lower()
        basename = os.path.basename(file_path).lower()
        for tool in self.tool_converters:
            if basename.startswith(tool + "_"):
                return tool
        return "unknown"

    @staticmethod
    def _normalize_cwe_value(value) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, dict):
            for key in ("id", "cwe", "value"):
                if key in value:
                    normalized = Matcher._normalize_cwe_value(value[key])
                    if normalized:
                        return normalized
            return None
        if isinstance(value, list):
            for item in value:
                normalized = Matcher._normalize_cwe_value(item)
                if normalized:
                    return normalized
            return None
        if isinstance(value, (int, float)):
            return f"CWE-{int(value)}"
        text = str(value).strip()
        match = re.search(r"(?:CWE[-_ ]?)?(\d+)", text, flags=re.IGNORECASE)
        return f"CWE-{match.group(1)}" if match else None

    def _finalize_warnings(self, warnings: List[Dict]) -> List[Dict]:
        seen: Counter[str] = Counter()
        for index, warning in enumerate(warnings):
            warning["filename"] = normalize_relative_path(warning.get("filename", ""))
            warning["line_number"] = safe_int(warning.get("line_number"), 0) or 0
            warning["line_range"] = normalize_line_range(warning.get("line_range"), warning["line_number"])
            warning["col_offset"] = safe_int(warning.get("col_offset"), None)
            warning["end_col_offset"] = safe_int(warning.get("end_col_offset"), None)
            warning["test_id"] = str(warning.get("test_id", ""))

            original_id = warning.get("original_id")
            if original_id not in (None, ""):
                base_id = str(original_id)
            else:
                # Fallback is an *instance* identifier, not a cross-version identity.
                base_id = ":".join([
                    str(warning.get("tool", "")),
                    str(warning.get("project_name", "")),
                    str(warning.get("project_version", "")),
                    warning["filename"],
                    str(warning["line_number"]),
                    str(warning.get("col_offset") if warning.get("col_offset") is not None else ""),
                    warning["test_id"],
                    str(index),
                ])
            duplicate_index = seen[base_id]
            seen[base_id] += 1
            warning["unique_id"] = base_id if duplicate_index == 0 else f"{base_id}::dup:{duplicate_index}"
        return warnings

    def _base_warning(self, item: Dict, tool: str, extra: Dict) -> Dict:
        return {
            "tool": tool,
            "project_name": item.get("project_name", ""),
            "project_version": item.get("project_version", ""),
            "filename": item.get("file", ""),
            "line_number": item.get("line", 0),
            "test_id": item.get("rule_id", ""),
            "test_name": item.get("rule_name", item.get("rule_id", "")),
            "issue_severity": item.get("severity", ""),
            "issue_confidence": item.get("confidence", ""),
            "issue_text": item.get("message", ""),
            "code": extra.get("code_snippet", ""),
            "original_id": item.get("id"),  # keep exactly as provided by the dataset
        }

    def _convert_bandit(self, items: List[Dict]) -> List[Dict]:
        result: List[Dict] = []
        for item in items:
            extra = item.get("extra", {}) or {}
            warning = self._base_warning(item, "bandit", extra)
            warning.update({
                "line_range": extra.get("line_range", [item.get("line", 0)]),
                "col_offset": extra.get("col_offset"),
                "end_col_offset": extra.get("end_col_offset"),
                "cwe": self._normalize_cwe_value(item.get("cwe") or extra.get("issue_cwe") or item.get("issue_cwe")),
            })
            result.append(warning)
        return self._finalize_warnings(result)

    def _convert_codeql(self, items: List[Dict]) -> List[Dict]:
        result: List[Dict] = []
        for item in items:
            extra = item.get("extra", {}) or {}
            warning = self._base_warning(item, "codeql", extra)
            warning.update({
                "code": "",
                "line_range": [item.get("line", 0)],
                "col_offset": extra.get("startColumn"),
                "end_col_offset": extra.get("endColumn"),
                "cwe": self._normalize_cwe_value(item.get("cwe")),
            })
            result.append(warning)
        return self._finalize_warnings(result)

    def _convert_horusec(self, items: List[Dict]) -> List[Dict]:
        result: List[Dict] = []
        for item in items:
            extra = item.get("extra", {}) or {}
            warning = self._base_warning(item, "horusec", extra)
            # Some Horusec exports only expose CWE references inside the message.
            cwe = self._normalize_cwe_value(item.get("extracted_cwe") or item.get("cwe"))
            if not cwe:
                match = re.search(r"CWE-(\d+)", str(item.get("message", "")))
                cwe = f"CWE-{match.group(1)}" if match else None
            warning.update({
                "line_range": [item.get("line", 0)],
                "col_offset": extra.get("column"),
                "end_col_offset": None,
                "cwe": cwe,
            })
            result.append(warning)
        return self._finalize_warnings(result)

    def _convert_pylint(self, items: List[Dict]) -> List[Dict]:
        result: List[Dict] = []
        for item in items:
            extra = item.get("extra", {}) or {}
            start = item.get("line", 0)
            end = extra.get("endLine")
            warning = self._base_warning(item, "pylint", extra)
            warning.update({
                "code": "",
                "line_range": [start, end] if end else [start],
                "col_offset": extra.get("column"),
                "end_col_offset": extra.get("endColumn"),
                "cwe": self._normalize_cwe_value(item.get("cwe")),
            })
            result.append(warning)
        return self._finalize_warnings(result)

    def _convert_semgrep(self, items: List[Dict]) -> List[Dict]:
        result: List[Dict] = []
        for item in items:
            extra = item.get("extra", {}) or {}
            start = item.get("line", 0)
            end = extra.get("end_line")
            warning = self._base_warning(item, "semgrep", extra)
            warning.update({
                "code": "",
                "line_range": [start, end] if end else [start],
                "col_offset": extra.get("start_col"),
                "end_col_offset": extra.get("end_col"),
                "cwe": self._normalize_cwe_value(item.get("cwe")),
            })
            result.append(warning)
        return self._finalize_warnings(result)

    # ------------------------------------------------------------------
    # Paths / source helpers
    # ------------------------------------------------------------------
    def extract_relative_path(self, path: str) -> str:
        return normalize_relative_path(path)

    def is_same_file(self, path1: str, path2: str) -> bool:
        return normalize_relative_path(path1) == normalize_relative_path(path2)

    def get_file_content(self, file_path: str) -> Optional[str]:
        if file_path in self._content_cache:
            return self._content_cache[file_path]
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
        except OSError:
            content = None
        self._content_cache[file_path] = content
        return content

    def is_file_changed(self, parent_file_path: str, child_file_path: str) -> bool:
        parent = self.get_file_content(parent_file_path)
        child = self.get_file_content(child_file_path)
        if parent is None or child is None:
            return True
        return parent != child

    # ------------------------------------------------------------------
    # Exact / location / snippet
    # ------------------------------------------------------------------
    @staticmethod
    def _exact_signature(warning: Dict) -> Tuple:
        start, end = warning_range(warning)
        return (
            str(warning.get("test_id", "")),
            start,
            end,
            warning.get("col_offset"),
            warning.get("end_col_offset"),
        )

    def exact_matching(self, alarm1: Dict, alarm2: Dict, *, ignore_path: bool = False) -> bool:
        if not ignore_path and not self.is_same_file(alarm1.get("filename", ""), alarm2.get("filename", "")):
            return False
        return self._exact_signature(alarm1) == self._exact_signature(alarm2)

    def _exact_stage(self, parent_alarms: Sequence[Dict], child_alarms: Sequence[Dict]) -> List[Tuple[Dict, Dict, str]]:
        buckets: Dict[Tuple, deque] = defaultdict(deque)
        for child in child_alarms:
            buckets[self._exact_signature(child)].append(child)
        matches: List[Tuple[Dict, Dict, str]] = []
        for parent in parent_alarms:
            bucket = buckets.get(self._exact_signature(parent))
            if bucket:
                matches.append((parent, bucket.popleft(), "exact"))
        return matches

    def location_matching(self, parent_alarm: Dict, child_alarm: Dict, opcodes: List[Dict]) -> bool:
        if str(parent_alarm.get("test_id", "")) != str(child_alarm.get("test_id", "")):
            return False
        return self.diff_matcher.location_based_match(
            int(parent_alarm.get("line_number", 0)),
            int(child_alarm.get("line_number", 0)),
            opcodes,
        )

    @staticmethod
    def get_code_line(content: str, line_number: int) -> Optional[str]:
        lines = content.splitlines()
        if line_number < 1 or line_number > len(lines):
            return None
        return lines[line_number - 1]

    @staticmethod
    def normalize_code(code: str) -> str:
        if not code:
            return ""
        lines = [re.sub(r"\s+", " ", line.strip()) for line in code.splitlines() if line.strip()]
        return "\n".join(lines)

    def calculate_similarity(self, snippet1: str, snippet2: str) -> float:
        # Retained only for future experiments; the baseline snippet matcher below
        # uses exact source-text equality.
        norm1, norm2 = self.normalize_code(snippet1), self.normalize_code(snippet2)
        if not norm1 or not norm2:
            return 0.0
        return difflib.SequenceMatcher(None, norm1, norm2, autojunk=False).ratio()

    @staticmethod
    def _column_base(tool: str) -> Optional[int]:
        """Return the column base used by the normalized raw tool export.

        Bandit/Pylint expose Python-style zero-based columns.  SARIF/CodeQL and
        Semgrep positions are one-based.  Horusec exports in this dataset do not
        provide a reliable end column, so precise slicing is deliberately skipped.
        """
        tool = str(tool or "").lower()
        if tool in {"bandit", "pylint"}:
            return 0
        if tool in {"codeql", "semgrep"}:
            return 1
        return None

    def get_source_location_snippet(self, alarm: Dict, content: str) -> Optional[str]:
        """Extract the exact source text covered by a warning location when possible.

        If both start/end columns are available, use them in addition to the line
        range.  Otherwise fall back to the complete start..end lines.  This mirrors
        the SOTA definition while still supporting tools that only report line-level
        locations.
        """
        if not content:
            return None
        start_line, end_line = warning_range(alarm)
        lines = content.splitlines()
        if start_line < 1 or end_line < start_line or end_line > len(lines):
            return None

        start_col = alarm.get("col_offset")
        end_col = alarm.get("end_col_offset")
        base = self._column_base(str(alarm.get("tool", "")))
        if start_col is None or end_col is None or base is None:
            return "\n".join(lines[start_line - 1:end_line])

        try:
            start_idx = max(0, int(start_col) - base)
            end_idx = max(0, int(end_col) - base)
        except (TypeError, ValueError):
            return "\n".join(lines[start_line - 1:end_line])

        if start_line == end_line:
            line = lines[start_line - 1]
            if start_idx > len(line) or end_idx < start_idx:
                return "\n".join(lines[start_line - 1:end_line])
            return line[start_idx:min(end_idx, len(line))]

        first = lines[start_line - 1]
        last = lines[end_line - 1]
        if start_idx > len(first) or end_idx < 0:
            return "\n".join(lines[start_line - 1:end_line])
        parts = [first[start_idx:]]
        if end_line - start_line > 1:
            parts.extend(lines[start_line:end_line - 1])
        parts.append(last[:min(end_idx, len(last))])
        return "\n".join(parts)

    # Compatibility name retained for callers/tests from earlier versions.
    def get_line_alarm_snippet(self, alarm: Dict, content: str) -> Optional[str]:
        return self.get_source_location_snippet(alarm, content)

    def snippet_matching(self, parent_alarm: Dict, child_alarm: Dict, parent_content: str, child_content: str) -> bool:
        if str(parent_alarm.get("test_id", "")) != str(child_alarm.get("test_id", "")):
            return False
        parent_snippet = self.get_source_location_snippet(parent_alarm, parent_content)
        child_snippet = self.get_source_location_snippet(child_alarm, child_content)
        if parent_snippet is None or child_snippet is None or parent_snippet == "" or child_snippet == "":
            return False
        # SOTA-style baseline: exact source-text equality, no fuzzy threshold and no
        # whitespace stripping (important for Python indentation).
        return parent_snippet == child_snippet

    def _hungarian_stage(
        self,
        parent_alarms: Sequence[Dict],
        child_alarms: Sequence[Dict],
        parent_content: str,
        child_content: str,
        opcodes: List[Dict],
    ) -> List[Tuple[Dict, Dict, str]]:
        if not parent_alarms or not child_alarms:
            return []
        matches: List[Tuple[Dict, Dict, str]] = []

        # File grouping is an optimization; rule grouping further removes impossible pairs.
        parent_by_rule: Dict[str, List[Dict]] = defaultdict(list)
        child_by_rule: Dict[str, List[Dict]] = defaultdict(list)
        for warning in parent_alarms:
            parent_by_rule[str(warning.get("test_id", ""))].append(warning)
        for warning in child_alarms:
            child_by_rule[str(warning.get("test_id", ""))].append(warning)

        for rule_id, parents in parent_by_rule.items():
            children = child_by_rule.get(rule_id, [])
            if not children:
                continue
            evidence = np.zeros((len(parents), len(children)), dtype=int)
            loc_flags = np.zeros_like(evidence, dtype=bool)
            snippet_flags = np.zeros_like(evidence, dtype=bool)

            for i, parent in enumerate(parents):
                for j, child in enumerate(children):
                    loc = self.location_matching(parent, child, opcodes)
                    snip = self.snippet_matching(parent, child, parent_content, child_content)
                    loc_flags[i, j] = loc
                    snippet_flags[i, j] = snip
                    evidence[i, j] = int(loc) + int(snip)  # 1:1 evidence, both => 2

            if not np.any(evidence > 0):
                continue
            # StaticTracker-style matrix: each matching strategy contributes one
            # unit of evidence; Hungarian maximizes the total evidence globally.
            cost = -evidence.astype(np.int64)
            rows, cols = linear_sum_assignment(cost)
            for i, j in zip(rows, cols):
                if evidence[i, j] <= 0:
                    continue
                if loc_flags[i, j] and snippet_flags[i, j]:
                    base = "location_and_snippet"
                elif loc_flags[i, j]:
                    base = "location"
                else:
                    base = "snippet"
                matches.append((parents[i], children[j], base))
        return matches


    def _refactoring_stage(
        self,
        parents: Sequence[Dict],
        children: Sequence[Dict],
        parent_source_dir: str,
        child_source_dir: str,
        mappings: Sequence[RefactoringMapping],
    ) -> Tuple[List[Tuple[Dict, Dict, str]], Dict[str, str]]:
        """Use RefactoringMiner entity mappings before ordinary same-path matching.

        Refactoring information itself does not force a warning match.  It only
        changes the candidate search space from the old entity/file to the mapped
        entity/file.  A candidate still needs Location-style relative-position
        evidence and/or exact Snippet evidence, after which Hungarian performs the
        one-to-one assignment.
        """
        if not mappings or not parents:
            return [], {}

        parent_by_id = {str(w["unique_id"]): w for w in parents}
        child_by_id = {str(w["unique_id"]): w for w in children}
        pair_score: Dict[Tuple[str, str], int] = {}
        pair_loc: Set[Tuple[str, str]] = set()
        pair_snip: Set[Tuple[str, str]] = set()
        target_paths: Dict[str, Set[str]] = defaultdict(set)

        children_by_path_rule: Dict[Tuple[str, str], List[Dict]] = defaultdict(list)
        for child in children:
            children_by_path_rule[(normalize_relative_path(child.get("filename", "")), str(child.get("test_id", "")))].append(child)

        parents_by_path = defaultdict(list)
        for parent in parents:
            parents_by_path[normalize_relative_path(parent.get("filename", ""))].append(parent)
        content_cache: Dict[Tuple[str, str], Optional[str]] = {}
        for mapping in mappings:
            left_path = normalize_relative_path(mapping.left.file_path)
            right_path = normalize_relative_path(mapping.right.file_path)
            if not left_path or not right_path:
                continue
            affected_parents = [
                p for p in parents_by_path[left_path]
                if mapping.left.contains_line(int(p.get("line_number", 0) or 0))
            ]
            if not affected_parents:
                continue

            for parent in affected_parents:
                p_id = str(parent["unique_id"])
                target_paths[p_id].add(right_path)
                rule = str(parent.get("test_id", ""))
                candidates = children_by_path_rule.get((right_path, rule), [])
                if not candidates:
                    continue

                p_line = int(parent.get("line_number", 0) or 0)
                p_offset = p_line - mapping.left.start_line
                p_key = ("p", left_path)
                if p_key not in content_cache:
                    content_cache[p_key] = self.get_file_content(join_source_path(parent_source_dir, left_path))
                parent_content = content_cache[p_key]

                for child in candidates:
                    c_line = int(child.get("line_number", 0) or 0)
                    if not mapping.right.contains_line(c_line):
                        continue
                    c_id = str(child["unique_id"])
                    c_offset = c_line - mapping.right.start_line
                    edge = (p_id, c_id)
                    score = 0
                    has_loc = abs(p_offset - c_offset) <= self.MATCHING_THRESHOLD
                    has_snip = False
                    if has_loc:
                        score += 1

                    c_key = ("c", right_path)
                    if c_key not in content_cache:
                        content_cache[c_key] = self.get_file_content(join_source_path(child_source_dir, right_path))
                    child_content = content_cache[c_key]
                    if parent_content is not None and child_content is not None:
                        if self.snippet_matching(parent, child, parent_content, child_content):
                            score += 1
                            has_snip = True

                    if score > pair_score.get(edge, 0):
                        pair_score[edge] = score
                        # Both flags must come from the same mapping, not two unrelated ones.
                        pair_loc.discard(edge)
                        pair_snip.discard(edge)
                        if has_loc:
                            pair_loc.add(edge)
                        if has_snip:
                            pair_snip.add(edge)

        # A weak location-only edge cannot resolve equally strong competing edges.
        best_parent, best_child = defaultdict(int), defaultdict(int)
        for (pid, cid), score in pair_score.items():
            best_parent[pid] = max(best_parent[pid], score)
            best_child[cid] = max(best_child[cid], score)
        p_best_counts, c_best_counts = Counter(), Counter()
        for (pid, cid), score in pair_score.items():
            if score == best_parent[pid]:
                p_best_counts[pid] += 1
            if score == best_child[cid]:
                c_best_counts[cid] += 1
        for edge in list(pair_score):
            pid, cid = edge
            if edge in pair_loc and edge not in pair_snip and (
                best_parent[pid] > 1 or best_child[cid] > 1 or p_best_counts[pid] > 1 or c_best_counts[cid] > 1
            ):
                del pair_score[edge]
        if not pair_score:
            unique_targets = {pid: next(iter(paths)) for pid, paths in target_paths.items() if len(paths) == 1}
            return [], unique_targets

        p_ids = sorted({p for p, _ in pair_score})
        c_ids = sorted({c for _, c in pair_score})
        p_index = {pid: i for i, pid in enumerate(p_ids)}
        c_index = {cid: i for i, cid in enumerate(c_ids)}
        matrix = np.zeros((len(p_ids), len(c_ids)), dtype=int)
        for edge, score in pair_score.items():
            matrix[p_index[edge[0]], c_index[edge[1]]] = score

        rows, cols = linear_sum_assignment(-matrix)
        matches: List[Tuple[Dict, Dict, str]] = []
        for i, j in zip(rows, cols):
            if matrix[i, j] <= 0:
                continue
            edge = (p_ids[i], c_ids[j])
            has_loc = edge in pair_loc
            has_snip = edge in pair_snip
            if has_loc and has_snip:
                match_type = "refactoring_location_and_snippet"
            elif has_loc:
                match_type = "refactoring_location"
            else:
                match_type = "refactoring_snippet"
            matches.append((parent_by_id[edge[0]], child_by_id[edge[1]], match_type))

        unique_targets = {pid: next(iter(paths)) for pid, paths in target_paths.items() if len(paths) == 1}
        return matches, unique_targets

    def _complex_refactoring_stage(self, parents, children, parent_dir, child_dir, mappings):
        """Complex refactorings: require exact snippet and mutually unique warning pair.

        Run after ordinary matching; no location-only match or fix-target inference.
        """
        p_by_path, c_by_path = defaultdict(list), defaultdict(list)
        for p in parents:
            p_by_path[normalize_relative_path(p.get("filename", ""))].append(p)
        for c in children:
            c_by_path[normalize_relative_path(c.get("filename", ""))].append(c)
        p_edges, c_edges = defaultdict(set), defaultdict(set)
        p_index = {p["unique_id"]: p for p in parents}
        c_index = {c["unique_id"]: c for c in children}
        for m in mappings:
            left = p_by_path[m.left.file_path]
            right = c_by_path[m.right.file_path]
            if not left or not right:
                continue
            pc = self.get_file_content(join_source_path(parent_dir, m.left.file_path))
            cc = self.get_file_content(join_source_path(child_dir, m.right.file_path))
            if pc is None or cc is None:
                continue
            for p in left:
                ps, pe = warning_range(p)
                if not (m.left.contains_line(ps) and m.left.contains_line(pe)):
                    continue
                for c in right:
                    cs, ce = warning_range(c)
                    if not (m.right.contains_line(cs) and m.right.contains_line(ce)):
                        continue
                    snippet = self.get_source_location_snippet(p, pc)
                    if snippet and snippet.strip() and self.snippet_matching(p, c, pc, cc):
                        p_edges[p["unique_id"]].add(c["unique_id"])
                        c_edges[c["unique_id"]].add(p["unique_id"])
        result = []
        for pid, candidates in p_edges.items():
            if len(candidates) == 1:
                cid = next(iter(candidates))
                if len(c_edges[cid]) == 1:
                    result.append((p_index[pid], c_index[cid], "refactoring_complex_snippet"))
        return result

    # ------------------------------------------------------------------
    # Hash fallback
    # ------------------------------------------------------------------
    _GENERIC_TOKEN_PATTERN = re.compile(r"[A-Za-z_]\w*|\d+(?:\.\d+)?|[^\s]", re.UNICODE)

    @classmethod
    def _token_matches(cls, text: str):
        return list(cls._GENERIC_TOKEN_PATTERN.finditer(text or ""))

    @staticmethod
    def _line_start_offsets(content: str) -> List[int]:
        starts = [0]
        offset = 0
        for line in content.splitlines(keepends=True):
            offset += len(line)
            starts.append(offset)
        return starts

    def _warning_start_offset(self, warning: Dict, content: str) -> Optional[int]:
        line = int(warning.get("line_number", 0) or 0)
        source_lines = content.splitlines(keepends=True)
        if line < 1 or line > len(source_lines):
            return None
        starts = self._line_start_offsets(content)
        # starts[k-1] is the absolute beginning of 1-based line k.
        line_start = starts[line - 1]
        col = warning.get("col_offset")
        base = self._column_base(str(warning.get("tool", "")))
        if col is None or base is None:
            return line_start
        try:
            return line_start + max(0, int(col) - base)
        except (TypeError, ValueError):
            return line_start

    def _sota_hashes(self, warning: Dict, content: str) -> Tuple[Optional[str], Optional[str]]:
        """Compute the SOTA paper's two n-token directional context hashes.

        h_left uses exactly n tokens ending at (and including) the first token in
        the warning location.  h_right uses exactly n tokens starting at that token.
        A direction is undefined when fewer than n tokens are available.
        """
        token_matches = self._token_matches(content)
        if not token_matches:
            return None, None
        start_offset = self._warning_start_offset(warning, content)
        if start_offset is None:
            return None, None

        token_index: Optional[int] = None
        for idx, match in enumerate(token_matches):
            if match.start() <= start_offset < match.end() or match.start() >= start_offset:
                token_index = idx
                break
        if token_index is None:
            return None, None

        n = self.HASH_SIZE
        tokens = [m.group(0) for m in token_matches]
        left_hash: Optional[str] = None
        right_hash: Optional[str] = None
        if token_index + 1 >= n:
            left_tokens = tokens[token_index - n + 1:token_index + 1]
            left_hash = hashlib.md5("\x1f".join(left_tokens).encode("utf-8")).hexdigest()
        if len(tokens) - token_index >= n:
            right_tokens = tokens[token_index:token_index + n]
            right_hash = hashlib.md5("\x1f".join(right_tokens).encode("utf-8")).hexdigest()
        return left_hash, right_hash

    def _hash_stage(
        self,
        parents: Sequence[Dict],
        children: Sequence[Dict],
        parent_source_dir: str,
        child_source_dir: str,
    ) -> List[Tuple[Dict, Dict, str]]:
        """SOTA-style global hash fallback with ambiguity exclusion.

        Location/snippet have already failed at this point.  For each rule and each
        directional hash value, a hash is usable only when it occurs exactly once on
        both sides.  Conflicting or duplicate hash evidence is not forced into a
        match, matching the SOTA paper's conservative treatment of duplicated code.
        """
        parent_keys: Dict[Tuple[str, str, str], List[Dict]] = defaultdict(list)
        child_keys: Dict[Tuple[str, str, str], List[Dict]] = defaultdict(list)

        def add_warning(index: Dict[Tuple[str, str, str], List[Dict]], warning: Dict, source_dir: str) -> None:
            path = join_source_path(source_dir, warning.get("filename", ""))
            content = self.get_file_content(path)
            if content is None:
                return
            left_hash, right_hash = self._sota_hashes(warning, content)
            rule = str(warning.get("test_id", ""))
            if left_hash:
                index[(rule, "left", left_hash)].append(warning)
            if right_hash:
                index[(rule, "right", right_hash)].append(warning)

        for warning in parents:
            add_warning(parent_keys, warning, parent_source_dir)
        for warning in children:
            add_warning(child_keys, warning, child_source_dir)

        # Unique hash evidence proposes candidate edges.  Because a warning has two
        # hashes, require the resulting candidate relation itself to be one-to-one.
        candidate_pairs: Set[Tuple[str, str]] = set()
        parent_by_id = {str(w["unique_id"]): w for w in parents}
        child_by_id = {str(w["unique_id"]): w for w in children}
        for key, p_group in parent_keys.items():
            c_group = child_keys.get(key, [])
            if len(p_group) == 1 and len(c_group) == 1:
                candidate_pairs.add((str(p_group[0]["unique_id"]), str(c_group[0]["unique_id"])))

        p_adj: Dict[str, Set[str]] = defaultdict(set)
        c_adj: Dict[str, Set[str]] = defaultdict(set)
        for p_id, c_id in candidate_pairs:
            p_adj[p_id].add(c_id)
            c_adj[c_id].add(p_id)

        matches: List[Tuple[Dict, Dict, str]] = []
        for p_id, children_ids in p_adj.items():
            if len(children_ids) != 1:
                continue
            c_id = next(iter(children_ids))
            if len(c_adj[c_id]) != 1:
                continue
            matches.append((parent_by_id[p_id], child_by_id[c_id], "hash"))
        return matches

    # ------------------------------------------------------------------
    # Full two-version matching
    # ------------------------------------------------------------------
    def match_warnings_between_versions(
        self,
        parent_warnings: List[Dict],
        child_warnings: List[Dict],
        parent_source_dir: str,
        child_source_dir: str,
        full_git_diff: Optional[str] = None,
        refactorings: Optional[Sequence[RefactoringMapping]] = None,
    ) -> Dict[str, object]:
        del full_git_diff  # kept only for backwards-compatible callers; Location runs Git Myers directly.
        print(f"\n开始匹配: 父版本 {len(parent_warnings)} 条, 子版本 {len(child_warnings)} 条")
        parent_tracked: Set[str] = set()
        child_tracked: Set[str] = set()
        matched_pairs: List[Dict] = []
        stats: Counter[str] = Counter()

        def record(matches: Iterable[Tuple[Dict, Dict, str]]) -> None:
            for parent, child, match_type in matches:
                p_id, c_id = parent["unique_id"], child["unique_id"]
                if p_id in parent_tracked or c_id in child_tracked:
                    continue
                parent_tracked.add(p_id)
                child_tracked.add(c_id)
                matched_pairs.append({
                    "parent_warning": parent,
                    "child_warning": child,
                    "match_type": match_type,
                })
                stats[match_type] += 1

        # 0) Refactoring-aware candidate remapping.  This mirrors StaticTracker's
        #    idea of adjusting warning metadata before re-applying Location/Snippet,
        #    while keeping Hash as a fallback because Python support is newer and
        #    the dataset may contain transformations not covered by the detector.
        refactoring_target_paths: Dict[str, str] = {}
        if refactorings:
            ref_matches, refactoring_target_paths = self._refactoring_stage(
                parent_warnings, child_warnings, parent_source_dir, child_source_dir,
                [m for m in refactorings if m.type not in COMPLEX_TYPES]
            )
            record(ref_matches)

        # 1) Same-path matching. Grouping is an equivalent search-space optimization.
        #    Unchanged files use Exact. Changed files use Git Myers to reconstruct
        #    paper-style paired ranges, then Location + Snippet candidates are
        #    assigned one-to-one with Hungarian.
        groups = WarningGrouper.group_warnings(parent_warnings, child_warnings)
        for relative_path, group in groups.items():
            parents = [w for w in group["parent"] if w["unique_id"] not in parent_tracked]
            children = [w for w in group["child"] if w["unique_id"] not in child_tracked]
            if not parents or not children:
                continue
            parent_file = join_source_path(parent_source_dir, relative_path)
            child_file = join_source_path(child_source_dir, relative_path)
            parent_content = self.get_file_content(parent_file)
            child_content = self.get_file_content(child_file)
            if parent_content is None or child_content is None:
                continue
            if parent_content == child_content:
                record(self._exact_stage(parents, children))
            else:
                opcodes = self.diff_matcher.get_range_mapping(
                    parent_content.splitlines(),
                    child_content.splitlines(),
                    parent_file_path=parent_file,
                    child_file_path=child_file,
                )
                record(self._hungarian_stage(parents, children, parent_content, child_content, opcodes))

        # 2) Global SOTA-style hash fallback for warnings still unmatched after
        #    Exact / Location / Snippet.  This is intentionally retained because
        #    the Python baseline has no RefactoringMiner-equivalent stage.
        remaining_parents = [w for w in parent_warnings if w["unique_id"] not in parent_tracked]
        remaining_children = [w for w in child_warnings if w["unique_id"] not in child_tracked]
        complex_maps = [m for m in (refactorings or []) if m.type in COMPLEX_TYPES]
        if complex_maps:
            record(self._complex_refactoring_stage(remaining_parents, remaining_children,
                                                   parent_source_dir, child_source_dir, complex_maps))
            remaining_parents = [w for w in remaining_parents if w["unique_id"] not in parent_tracked]
            remaining_children = [w for w in remaining_children if w["unique_id"] not in child_tracked]
        record(self._hash_stage(remaining_parents, remaining_children, parent_source_dir, child_source_dir))

        true_positives = [w for w in parent_warnings if w["unique_id"] not in parent_tracked]
        new_origins = [w for w in child_warnings if w["unique_id"] not in child_tracked]
        print("匹配完成: " + ", ".join(f"{k}={v}" for k, v in sorted(stats.items())) + f"; 匹配对={len(matched_pairs)}")
        return {
            "true_positives": true_positives,
            "false_positives": matched_pairs,  # kept for the dataset's existing terminology
            "matched_pairs": matched_pairs,
            "unmatched_parent": true_positives,
            "new_origins": new_origins,
            "match_stats": dict(stats),
            "path_map": refactoring_target_paths,
            "refactoring_target_paths": refactoring_target_paths,
            "refactoring_count": len(refactorings or []),
        }
