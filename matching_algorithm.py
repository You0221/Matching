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
from diff_generator import SnapshotRenameResolver
from diff_matcher import DifflibMatcher
from path_utils import join_source_path, normalize_line_range, normalize_relative_path, safe_int, warning_range


class Matcher:
    """
    Paper-inspired cross-version warning matcher adapted to Python snapshots.

    Baseline flow:
      unchanged file -> exact matching
      changed file   -> location + snippet candidate evidence -> Hungarian assignment
      exact-content move/rename -> snapshot-level path mapping -> same matching logic
      remaining      -> SOTA-style cross-file hash fallback (first unmatched match)

    TP/FP semantics are intentionally left to matcher.py (the dataset labelling layer).
    """

    def __init__(
        self,
        matching_threshold: int = 3,
        context_lines: int = 3,
        snippet_similarity: float = 0.9,
        hash_size: int = 20,
        cwe_mapping_dir: Optional[str] = None,
    ):
        self.MATCHING_THRESHOLD = int(matching_threshold)
        self.CONTEXT_LINES = int(context_lines)
        self.SNIPPET_SIMILARITY = float(snippet_similarity)  # retained for future experiments
        self.HASH_SIZE = int(hash_size)
        self.diff_matcher = DifflibMatcher(epsilon=self.MATCHING_THRESHOLD)
        self.rename_resolver = SnapshotRenameResolver()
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
    def load_warnings(self, json_file_path: str) -> List[Dict]:
        try:
            with open(json_file_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if not isinstance(data, list):
                print(f"警告: 文件 {json_file_path} 不是列表格式，跳过")
                return []
            tool = self._identify_tool(data, json_file_path)
            converter = self.tool_converters.get(tool)
            if converter is None:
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

    def _exact_stage(self, parent_alarms: Sequence[Dict], child_alarms: Sequence[Dict], *, renamed: bool) -> List[Tuple[Dict, Dict, str]]:
        buckets: Dict[Tuple, deque] = defaultdict(deque)
        for child in child_alarms:
            buckets[self._exact_signature(child)].append(child)
        matches: List[Tuple[Dict, Dict, str]] = []
        for parent in parent_alarms:
            bucket = buckets.get(self._exact_signature(parent))
            if bucket:
                matches.append((parent, bucket.popleft(), "rename_exact" if renamed else "exact"))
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
        norm1, norm2 = self.normalize_code(snippet1), self.normalize_code(snippet2)
        if not norm1 or not norm2:
            return 0.0
        return difflib.SequenceMatcher(None, norm1, norm2, autojunk=False).ratio()

    def get_line_alarm_snippet(self, alarm: Dict, content: str) -> Optional[str]:
        if not content:
            return None
        start, end = warning_range(alarm)
        lines = content.splitlines()
        if start < 1 or end < start or end > len(lines):
            return None
        return "\n".join(lines[start - 1:end])

    def snippet_matching(self, parent_alarm: Dict, child_alarm: Dict, parent_content: str, child_content: str) -> bool:
        if str(parent_alarm.get("test_id", "")) != str(child_alarm.get("test_id", "")):
            return False
        parent_snippet = self.get_line_alarm_snippet(parent_alarm, parent_content)
        child_snippet = self.get_line_alarm_snippet(child_alarm, child_content)
        if not parent_snippet or not child_snippet:
            return False
        # Paper-like baseline: exact snippet equality. Similarity remains an optional future improvement.
        return parent_snippet.strip() == child_snippet.strip()

    def _hungarian_stage(
        self,
        parent_alarms: Sequence[Dict],
        child_alarms: Sequence[Dict],
        parent_content: str,
        child_content: str,
        opcodes: List[Dict],
        *,
        renamed: bool,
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
            distance = np.zeros((len(parents), len(children)), dtype=int)
            loc_flags = np.zeros_like(evidence, dtype=bool)
            snippet_flags = np.zeros_like(evidence, dtype=bool)

            for i, parent in enumerate(parents):
                for j, child in enumerate(children):
                    loc = self.location_matching(parent, child, opcodes)
                    snip = self.snippet_matching(parent, child, parent_content, child_content)
                    loc_flags[i, j] = loc
                    snippet_flags[i, j] = snip
                    evidence[i, j] = int(loc) + int(snip)  # 1:1 evidence, both => 2
                    distance[i, j] = self.diff_matcher.projected_distance(
                        int(parent.get("line_number", 0)), int(child.get("line_number", 0)), opcodes
                    )

            if not np.any(evidence > 0):
                continue
            # Evidence dominates. Distance only makes ties deterministic and less error-prone.
            cost = -(evidence.astype(np.int64) * 1_000_000) + distance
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
                match_type = f"rename_{base}" if renamed else base
                matches.append((parents[i], children[j], match_type))
        return matches

    # ------------------------------------------------------------------
    # Hash fallback
    # ------------------------------------------------------------------
    @staticmethod
    def _split_into_tokens(text: str) -> List[str]:
        """Tokenization kept close to the project's original SOTA-style hash matcher."""
        if not text:
            return []
        pattern = r"""
            \b(?:def|class|if|else|elif|for|while|try|except|finally|with|import|from|as|
                return|yield|pass|break|continue|assert|raise|global|nonlocal|
                True|False|None|and|or|not|in|is)\b|
            [a-zA-Z_]\w*|
            \d+|
            \S
        """
        return [match.group() for match in re.finditer(pattern, text, re.VERBOSE)]

    def _hash_first_tokens(self, text: str) -> Optional[str]:
        tokens = self._split_into_tokens(text)
        if not tokens:
            return None
        return hashlib.md5(" ".join(tokens[: self.HASH_SIZE]).encode("utf-8")).hexdigest()

    def _hash_last_tokens(self, text: str) -> Optional[str]:
        tokens = self._split_into_tokens(text)
        if len(tokens) <= self.HASH_SIZE:
            return None
        return hashlib.md5(" ".join(tokens[self.HASH_SIZE :]).encode("utf-8")).hexdigest()

    def get_code_snippet(self, content: str, line_number: int) -> Optional[str]:
        lines = content.splitlines()
        if line_number < 1 or line_number > len(lines):
            return None
        start = max(1, line_number - self.CONTEXT_LINES)
        end = min(len(lines), line_number + self.CONTEXT_LINES)
        snippet = lines[start - 1:end]
        nonempty = [len(line) - len(line.lstrip()) for line in snippet if line.strip()]
        min_indent = min(nonempty) if nonempty else 0
        return "\n".join(line[min_indent:] if len(line) >= min_indent else line for line in snippet)

    def _hash_evidence(self, parent: Dict, child: Dict, parent_content: str, child_content: str) -> int:
        if str(parent.get("test_id", "")) != str(child.get("test_id", "")):
            return 0
        p_snip = self.get_code_snippet(parent_content, int(parent.get("line_number", 0)))
        c_snip = self.get_code_snippet(child_content, int(child.get("line_number", 0)))
        if not p_snip or not c_snip:
            return 0
        p_first, p_last = self._hash_first_tokens(p_snip), self._hash_last_tokens(p_snip)
        c_first, c_last = self._hash_first_tokens(c_snip), self._hash_last_tokens(c_snip)
        score = int(bool(p_first and c_first and p_first == c_first))
        score += int(bool(p_last and c_last and p_last == c_last))
        return score

    def _hash_first_match_stage(
        self,
        parents: Sequence[Dict],
        children: Sequence[Dict],
        parent_source_dir: str,
        child_source_dir: str,
    ) -> List[Tuple[Dict, Dict, str]]:
        """
        SOTA-style hash fallback.

        Iterate unmatched parent warnings in their existing order and match each to
        the first still-unmatched child warning whose rule id and surrounding-code
        hash agree.  This intentionally mirrors the pre-StaticTracker SOTA fallback
        rather than introducing an additional Hungarian assignment not present in
        the paper.
        """
        matches: List[Tuple[Dict, Dict, str]] = []
        used_children: Set[str] = set()
        for parent in parents:
            parent_path = join_source_path(parent_source_dir, parent.get("filename", ""))
            parent_content = self.get_file_content(parent_path)
            if parent_content is None:
                continue
            for child in children:
                child_id = child.get("unique_id")
                if child_id in used_children:
                    continue
                if str(parent.get("test_id", "")) != str(child.get("test_id", "")):
                    continue
                child_path = join_source_path(child_source_dir, child.get("filename", ""))
                child_content = self.get_file_content(child_path)
                if child_content is None:
                    continue
                if self._hash_evidence(parent, child, parent_content, child_content) > 0:
                    matches.append((parent, child, "hash"))
                    used_children.add(str(child_id))
                    break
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
    ) -> Dict[str, object]:
        print(f"\n开始匹配: 父版本 {len(parent_warnings)} 条, 子版本 {len(child_warnings)} 条")
        parent_by_id = {w["unique_id"]: w for w in parent_warnings}
        child_by_id = {w["unique_id"]: w for w in child_warnings}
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

        # 1) Same-path matching. Grouping is an equivalent search-space optimization.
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
                record(self._exact_stage(parents, children, renamed=False))
            else:
                opcodes = self.diff_matcher.get_diff_opcodes(parent_content.splitlines(), child_content.splitlines())
                record(self._hungarian_stage(parents, children, parent_content, child_content, opcodes, renamed=False))

        # 2) Minimal file-level move/rename mapping: only identical-content path changes.
        parent_paths = [w.get("filename", "") for w in parent_warnings]
        child_paths = [w.get("filename", "") for w in child_warnings]
        rename_map = self.rename_resolver.detect(parent_source_dir, child_source_dir, parent_paths, child_paths)
        parent_by_path: Dict[str, List[Dict]] = defaultdict(list)
        child_by_path: Dict[str, List[Dict]] = defaultdict(list)
        for warning in parent_warnings:
            parent_by_path[normalize_relative_path(warning.get("filename", ""))].append(warning)
        for warning in child_warnings:
            child_by_path[normalize_relative_path(warning.get("filename", ""))].append(warning)

        for old_path, info in rename_map.items():
            new_path = str(info["new_path"])
            parents = [w for w in parent_by_path.get(old_path, []) if w["unique_id"] not in parent_tracked]
            children = [w for w in child_by_path.get(new_path, []) if w["unique_id"] not in child_tracked]
            if not parents or not children:
                continue
            parent_file = join_source_path(parent_source_dir, old_path)
            child_file = join_source_path(child_source_dir, new_path)
            parent_content = self.get_file_content(parent_file)
            child_content = self.get_file_content(child_file)
            if parent_content is None or child_content is None:
                continue
            if parent_content == child_content:
                record(self._exact_stage(parents, children, renamed=True))
            else:
                opcodes = self.diff_matcher.get_diff_opcodes(parent_content.splitlines(), child_content.splitlines())
                record(self._hungarian_stage(parents, children, parent_content, child_content, opcodes, renamed=True))

        # 3) Global SOTA-style hash fallback for warnings still unmatched after the StaticTracker-like core.
        remaining_parents = [w for w in parent_warnings if w["unique_id"] not in parent_tracked]
        remaining_children = [w for w in child_warnings if w["unique_id"] not in child_tracked]
        record(self._hash_first_match_stage(remaining_parents, remaining_children, parent_source_dir, child_source_dir))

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
            "path_map": rename_map,
        }
