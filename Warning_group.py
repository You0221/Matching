from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Tuple

from path_utils import normalize_relative_path


class WarningGrouper:
    """Efficiently partitions warnings before the expensive matching stages."""

    @staticmethod
    def extract_relative_path(path: str) -> str:
        return normalize_relative_path(path)

    @staticmethod
    def is_same_file(path1: str, path2: str) -> bool:
        # Python repositories can be case-sensitive.  Do not lowercase paths.
        return normalize_relative_path(path1) == normalize_relative_path(path2)

    @staticmethod
    def group_warnings(parent_warnings: List[dict], child_warnings: List[dict]) -> Dict[str, Dict[str, List[dict]]]:
        groups: Dict[str, Dict[str, List[dict]]] = defaultdict(lambda: {"parent": [], "child": []})
        for warning in parent_warnings:
            groups[normalize_relative_path(warning.get("filename", ""))]["parent"].append(warning)
        for warning in child_warnings:
            groups[normalize_relative_path(warning.get("filename", ""))]["child"].append(warning)
        return dict(groups)

    @staticmethod
    def group_by_path_and_rule(warnings: List[dict]) -> Dict[Tuple[str, str], List[dict]]:
        groups: Dict[Tuple[str, str], List[dict]] = defaultdict(list)
        for warning in warnings:
            key = (
                normalize_relative_path(warning.get("filename", "")),
                str(warning.get("test_id", "")),
            )
            groups[key].append(warning)
        return dict(groups)
