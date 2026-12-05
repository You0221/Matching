from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
from collections import Counter
from typing import Dict, List, Optional, Tuple

from packaging import version as pkg_version

from diff_generator import DiffGenerator
from fix_analyzer import ASTFixAnalyzer, FixStatus
from matching_algorithm import Matcher
from path_utils import join_source_path, normalize_relative_path, safe_int
from project_config import COMMIT_IDS, PROJECTS, TOOLS
from refactoring_support import RefactoringMinerRunner, COMPLEX_TYPES


class FixMatcher(Matcher):
    """Dataset labelling layer on top of the two-version matching core."""

    def __init__(
        self,
        matching_threshold: int = 3,
        context_lines: int = 3,
        snippet_similarity: float = 0.9,
        hash_size: int = 100,
        cwe_mapping_dir: Optional[str] = None,
        refactoring_miner_path: Optional[str] = None,
        refactoring_cache_dir: Optional[str] = None,
        enable_refactoring: bool = True,
        refactoring_timeout: int = 600,
        java_executable: Optional[str] = None,
        strict: bool = False,
    ):
        super().__init__(
            matching_threshold=matching_threshold,
            context_lines=context_lines,
            snippet_similarity=snippet_similarity,
            hash_size=hash_size,
            cwe_mapping_dir=cwe_mapping_dir,
        )
        self.strict = strict
        self.excluded_warnings = []
        self.fix_analyzer = ASTFixAnalyzer()
        self.diff_generator = DiffGenerator(context_lines=5, analyzer=self.fix_analyzer)
        self.refactoring_runner = RefactoringMinerRunner(
            executable=refactoring_miner_path,
            cache_dir=refactoring_cache_dir,
            timeout_seconds=refactoring_timeout,
            enabled=enable_refactoring,
            java_executable=java_executable,
            strict=strict,
        )

    @staticmethod
    def _version_name_from_file(file_path: str) -> str:
        basename = os.path.basename(file_path)
        for tool in TOOLS:
            prefix = tool + "_"
            if basename.startswith(prefix):
                basename = basename[len(prefix):]
                break
        return basename[:-5] if basename.endswith(".json") else basename

    @staticmethod
    def _ensure_global_unique_ids(versions: List[Dict]) -> None:
        """Keep original_id untouched while guaranteeing internal tracking keys are unique."""
        seen: Counter[str] = Counter()
        for version in versions:
            for warning in version["warnings"]:
                base = str(warning["unique_id"])
                count = seen[base]
                seen[base] += 1
                if count:
                    warning["unique_id"] = f"{base}::version:{version['name']}::dup:{count}"

    def analyze_fix_status(
        self,
        parent_warning: Dict,
        parent_source_dir: str,
        child_source_dir: str,
        child_relative_path: Optional[str] = None,
        diff_content: Optional[str] = None,
    ) -> Tuple[FixStatus, str, Optional[str]]:
        parent_rel = normalize_relative_path(parent_warning.get("filename", ""))
        child_rel = normalize_relative_path(child_relative_path or parent_rel)
        parent_file = join_source_path(parent_source_dir, parent_rel)
        child_file = join_source_path(child_source_dir, child_rel)
        try:
            return self.fix_analyzer.analyze_removal(
                parent_warning,
                parent_file,
                child_file,
                diff_content=diff_content,
            )
        except Exception as exc:
            return FixStatus.UNKNOWN, f"修复分析异常: {exc}", diff_content

    def _load_versions(
        self,
        version_files: List[str],
        source_base_dir: str,
        commit_list: Optional[List[str]],
    ) -> List[Dict]:
        versions: List[Dict] = []
        self.excluded_warnings = []
        project = os.path.basename(os.path.normpath(source_base_dir))
        canonical = _source_versions(source_base_dir, project) if self.strict else []
        for index, file_path in enumerate(version_files):
            warnings = self.load_warnings(file_path, strict=self.strict)
            name = self._version_name_from_file(file_path)
            source_index = index + 1
            excluded_count = 0
            if self.strict:
                name, source_index = _resolve_snapshot(name, project, canonical)
                with open(file_path, encoding="utf-8-sig") as handle:
                    raw = json.load(handle)
                if len(raw) != len(warnings):
                    raise ValueError(f"原始警告与转换记录数不一致: {file_path}")
                kept = []
                expected_tool = os.path.basename(file_path).split("_", 1)[0]
                for item, w in zip(raw, warnings):
                    if (str(item.get("tool") or expected_tool).lower() != expected_tool or
                        not _same_project(item.get("project_name"), project)):
                        raise ValueError(f"警告工具/项目与输入目录不一致: {file_path}")
                    reason = _known_exclusion(item, expected_tool)
                    if reason:
                        self.excluded_warnings.append({"tool": expected_tool, "project": project,
                            "version": name, "source_index": source_index, "warning_file": os.path.abspath(file_path),
                            "reason": reason, "warning": item})
                        excluded_count += 1
                        continue
                    rel = w.get("filename", "")
                    source_dir = os.path.join(source_base_dir, name)
                    if not rel or rel == ".." or rel.startswith(("/", "../")) or ":" in rel or not os.path.isfile(join_source_path(source_dir, rel)):
                        raise ValueError(f"警告源文件不存在或路径不合法: {name}/{rel} {w.get('original_id')}")
                    if not str(item.get("rule_id") or "").strip() or w.get("line_number", 0) < 1:
                        raise ValueError(f"警告缺少规则或有效行号: {file_path} {w.get('original_id')}")
                    w["project_name"] = project
                    kept.append(w)
                warnings = kept
            source_dir = os.path.join(source_base_dir, name)
            project_name = project if self.strict else (warnings[0].get("project_name", "") if warnings else project)
            versions.append({
                "name": name,
                "file": file_path,
                "warnings": warnings,
                "count": len(warnings),
                "excluded_count": excluded_count,
                "source_dir": source_dir,
                "commit_id": commit_list[source_index - 1] if commit_list and source_index <= len(commit_list) else None,
                "project_name": project_name or project,
                "index": source_index,
            })
        if self.strict and [v["index"] for v in versions] != sorted(set(v["index"] for v in versions)):
            raise ValueError("版本顺序或版本重复异常")
        self._ensure_global_unique_ids(versions)
        return versions

    @staticmethod
    def _save_manifest(output_dir: str, versions: List[Dict]) -> None:
        manifest = {
            "note": "Version order used by the cross-version experiment. Generated automatically.",
            "versions": [
                {
                    "index": v["index"],
                    "name": v["name"],
                    "project_name": v.get("project_name"),
                    "commit_id": v.get("commit_id"),
                    "warning_file": os.path.abspath(v["file"]),
                    "source_dir": os.path.abspath(v["source_dir"]),
                    "warning_count": v["count"],
                    "excluded_warning_count": v.get("excluded_count", 0),
                }
                for v in versions
            ],
        }
        with open(os.path.join(output_dir, "version_manifest.json"), "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2, ensure_ascii=False)

    def run_matching(
        self,
        version_files: List[str],
        source_base_dir: str,
        output_dir: str,
        commit_list: Optional[List[str]] = None,
    ):
        os.makedirs(output_dir, exist_ok=True)
        versions = self._load_versions(version_files, source_base_dir, commit_list)
        self._save_manifest(output_dir, versions)
        _write_audit(os.path.join(output_dir, "excluded_warnings.json"), self.excluded_warnings)

        warnings_tracking: Dict[str, Dict] = {}
        for version_index, version in enumerate(versions):
            evaluable = version_index < len(versions) - 1
            for warning in version["warnings"]:
                warnings_tracking[warning["unique_id"]] = {
                    "warning": warning,
                    "origin_version": version["name"],
                    "appearance_history": [version["name"]],
                    "disappeared_version": None,
                    "fix_status": None,
                    "fix_reason": "",
                    "diff": None,
                    "match_history": [],
                    "evaluable": evaluable,
                }

        global_match_stats: Counter[str] = Counter()
        global_fix_stats: Counter[str] = Counter()
        global_refactoring_mappings = 0
        pair_records = []
        # Only consecutive available observations are compared. Canonical indices
        # are kept, so a known missing report is not treated as an empty report.
        successors = {}
        predecessors = set()
        terminal = {}
        version_by_id = {w["unique_id"]: v for v in versions for w in v["warnings"]}
        if len(version_by_id) != sum(len(v["warnings"]) for v in versions):
            raise ValueError("警告内部 unique_id 重复，无法安全构建生命周期")
        print("\n开始相邻版本匹配与生命周期跟踪...")
        for parent_version, child_version in zip(versions, versions[1:]):
            parent_warnings = parent_version["warnings"]
            child_warnings = child_version["warnings"]
            key = (parent_version["index"], child_version["index"])
            project_name = parent_version.get("project_name") or child_version.get("project_name") or "unknown"
            print(f"  {parent_version['name']} -> {child_version['name']} ({len(parent_warnings)} -> {len(child_warnings)} 条)")
            refactorings = self.refactoring_runner.get_mappings(project_name, *key, parent_version["source_dir"], child_version["source_dir"])
            pair_records.append({"parent_index": key[0], "child_index": key[1],
                "parent_version": parent_version["name"], "child_version": child_version["name"],
                "status": self.refactoring_runner.last_status, "mapping_count": len(refactorings),
                "complex_mapping_count": sum(m.type in COMPLEX_TYPES for m in refactorings)})
            result = self.match_warnings_between_versions(
                parent_warnings, child_warnings, parent_version["source_dir"], child_version["source_dir"],
                refactorings=refactorings,
            )
            global_match_stats.update(result.get("match_stats", {}))
            global_refactoring_mappings += int(result.get("refactoring_count", 0) or 0)
            parent_ids = {w["unique_id"] for w in parent_warnings}
            child_ids = {w["unique_id"] for w in child_warnings}
            seen_parents, seen_children = set(), set()
            for pair in result["matched_pairs"]:
                parent, child = pair["parent_warning"], pair["child_warning"]
                pid, cid = parent["unique_id"], child["unique_id"]
                if (pid not in parent_ids or cid not in child_ids or
                    pid in seen_parents or cid in seen_children or pid in successors or cid in predecessors):
                    raise ValueError("相邻版本匹配违反一对一约束")
                seen_parents.add(pid)
                seen_children.add(cid)
                predecessors.add(cid)
                successors[pid] = (cid, {
                    "parent_version": parent_version["name"],
                    "child_version": child_version["name"],
                    "match_type": pair["match_type"],
                    # Legacy per-edge status, NOT the final lifecycle label.
                    "status": "false_positive",
                    "matched_child_id": child.get("original_id"),
                    "matched_child_unique_id": cid,
                })
            for parent in result["unmatched_parent"]:
                pid = parent["unique_id"]
                if pid not in parent_ids or pid in seen_parents:
                    raise ValueError("匹配结果包含重复或未知父警告")
                seen_parents.add(pid)
                parent_rel = normalize_relative_path(parent.get("filename", ""))
                child_rel = result.get("refactoring_target_paths", {}).get(pid, parent_rel)
                terminal[pid] = (parent_version, child_version, child_rel)
            if seen_parents != parent_ids:
                raise ValueError("匹配结果未覆盖全部父警告")

        # Each one-to-one, forward-only chain starts at a warning with no
        # predecessor. Keep all instances, including the last observation in
        # members, but do not output that observation as a labelled sample.
        visited = set()
        for head in warnings_tracking:
            if head in predecessors:
                continue
            ids, history = [head], []
            while ids[-1] in successors:
                child, edge = successors[ids[-1]]
                if child in visited or child in ids:
                    raise ValueError("生命周期包含重复成员")
                ids.append(child)
                history.append(edge)
            if visited.intersection(ids):
                raise ValueError("生命周期成员被重复分配")
            visited.update(ids)
            members = [{"version": version_by_id[uid]["name"],
                        "warning_id": warnings_tracking[uid]["warning"].get("original_id")} for uid in ids]
            match_types = [edge["match_type"] for edge in history]
            origin = members[0]["version"]
            disappeared_version, fix_status, fix_reason, diff_text = None, None, "", None
            tail = ids[-1]
            if tail in terminal:
                parent_version, child_version, child_rel = terminal[tail]
                disappeared_version = child_version["name"]
                parent = warnings_tracking[tail]["warning"]
                # Auxiliary analysis runs once at the actual disappearance edge.
                # It never influences the lifecycle label, even on exception.
                try:
                    diff_text = self.diff_generator.generate_diff(
                        relative_path=normalize_relative_path(parent.get("filename", "")),
                        line_number=int(parent.get("line_number", 0)),
                        old_source_dir=parent_version["source_dir"],
                        new_source_dir=child_version["source_dir"],
                        old_version_index=parent_version["index"],
                        new_version_index=child_version["index"],
                        warning_dict=parent,
                    )
                    status, fix_reason, diff_text = self.analyze_fix_status(
                        parent, parent_version["source_dir"], child_version["source_dir"],
                        child_relative_path=child_rel, diff_content=diff_text,
                    )
                except Exception as exc:
                    status, fix_reason = FixStatus.UNKNOWN, f"修复分析异常: {exc}"
                fix_status = status.value
                history.append({"parent_version": parent_version["name"],
                    "child_version": child_version["name"], "match_type": "none",
                    "status": fix_status, "fix_reason": fix_reason,
                    "child_path_used_for_fix_analysis": child_rel})
                # Preserve the original summary's warning-instance count unit.
                global_fix_stats[fix_status] += sum(warnings_tracking[uid]["evaluable"] for uid in ids)
            elif version_by_id[tail] is not versions[-1]:
                raise ValueError("生命周期未到末尾且缺少中断记录")
            for uid in ids:
                track = warnings_tracking[uid]
                track.update(origin_version=origin,
                    appearance_history=[m["version"] for m in members],
                    disappeared_version=disappeared_version,
                    true_positive_version=disappeared_version,
                    status=("not_evaluated" if not track["evaluable"] else
                            "true_positive" if disappeared_version is not None else "false_positive"),
                    fix_status=fix_status, fix_reason=fix_reason, diff=diff_text,
                    members=members, match_types=match_types, match_history=history)
        if visited != set(warnings_tracking):
            raise ValueError("生命周期未覆盖全部警告")

        final_results = self.generate_results(warnings_tracking, versions)
        final_results["global_match_statistics"] = dict(global_match_stats)
        final_results["global_fix_statistics"] = {
            "fixed": global_fix_stats.get("fixed", 0),
            "non_fix": global_fix_stats.get("non_fix", 0),
            "unknown": global_fix_stats.get("unknown", 0),
        }
        final_results["global_refactoring_statistics"] = {
            "detected_identity_preserving_mappings": sum(r["mapping_count"] - r["complex_mapping_count"] for r in pair_records),
            "detected_complex_mappings": sum(r["complex_mapping_count"] for r in pair_records),
            "mappings_in_matching_calls": global_refactoring_mappings,
            "pair_status_counts": dict(Counter(r["status"] for r in pair_records)),
            "pairs": pair_records,
        }
        self.save_results(final_results, output_dir, versions)
        return final_results, versions

    @staticmethod
    def generate_results(all_warnings_tracking: Dict[str, Dict], versions: List[Dict]) -> Dict:
        warnings_by_origin: Dict[str, List[Dict]] = {}
        for track in all_warnings_tracking.values():
            origin = track["origin_version"]
            warnings_by_origin.setdefault(origin, []).append({
                "warning": track["warning"],
                "final_status": track["status"],
                "origin_version": origin,
                "disappeared_version": track.get("disappeared_version"),
                "true_positive_version": track.get("true_positive_version"),
                "match_history": track["match_history"],
                "fix_status": track.get("fix_status"),
                "fix_reason": track.get("fix_reason"),
                "diff": track.get("diff"),
                "members": track["members"],
                "match_types": track["match_types"],
            })

        version_stats: Dict[str, Dict] = {}
        for version in versions:
            rows = warnings_by_origin.get(version["name"], [])
            evaluable_rows = [row for row in rows if row["final_status"] != "not_evaluated"]
            version_stats[version["name"]] = {
                "total_warnings": len(evaluable_rows),
                "true_positives": sum(row["final_status"] == "true_positive" for row in evaluable_rows),
                "false_positives": sum(row["final_status"] == "false_positive" for row in evaluable_rows),
            }

        evaluable_tracks = [t for t in all_warnings_tracking.values() if t["status"] != "not_evaluated"]
        return {
            "all_warnings": all_warnings_tracking,
            "warnings_by_origin": warnings_by_origin,
            "version_statistics": version_stats,
            "overall_statistics": {
                "total_warnings": len(evaluable_tracks),
                "total_true_positives": sum(t["status"] == "true_positive" for t in evaluable_tracks),
                "total_false_positives": sum(t["status"] == "false_positive" for t in evaluable_tracks),
            },
        }

    @staticmethod
    def save_results(final_results: Dict, output_dir: str, versions: List[Dict]) -> None:
        os.makedirs(output_dir, exist_ok=True)
        tracking = final_results["all_warnings"]
        all_project_rows: List[Dict] = []

        # v6 (last observation) is deliberately not labelled/output as TP or FP.
        for version in versions[:-1]:
            rows: List[Dict] = []
            for warning in version["warnings"]:
                track = tracking[warning["unique_id"]]
                row = {
                    "id": warning.get("original_id"),
                    "tool": warning.get("tool"),
                    "project_name": warning.get("project_name"),
                    "version": version["name"],
                    "commit_id": version.get("commit_id"),
                    "rule_id": warning.get("test_id"),
                    "rule_name": warning.get("test_name"),
                    "message": warning.get("issue_text"),
                    "origin_version": track.get("origin_version", version["name"]),
                    "disappeared_version": track.get("disappeared_version"),
                    "cwe": warning.get("cwe"),
                    "path": warning.get("filename"),
                    "line_number": warning.get("line_number"),
                    "slice": None,
                    "label": track["status"],
                    "fix_status": track.get("fix_status"),
                    "fix_reason": track.get("fix_reason"),
                    "diff": track.get("diff"),
                    # Public schema: original 18 fields + compact lifecycle history.
                    # Internal IDs and detailed edge history remain internal.
                    "match_history": track["members"],
                    "match_types": track["match_types"],
                }
                rows.append(row)
                all_project_rows.append(row)

            result = {
                "statistics": {
                    "total": len(rows),
                    "true_positives": sum(row["label"] == "true_positive" for row in rows),
                    "false_positives": sum(row["label"] == "false_positive" for row in rows),
                },
                "version": version["name"],
                "warnings": rows,
            }
            safe_name = version["name"].replace(" ", "_").replace(".", "_")
            with open(os.path.join(output_dir, f"{safe_name}_simplified.json"), "w", encoding="utf-8") as handle:
                json.dump(result, handle, indent=2, ensure_ascii=False)

        project_name = next((v.get("project_name") for v in versions if v.get("project_name")), "unknown")
        statistics = {
            "project": project_name,
            "total_warnings": len(all_project_rows),
            "true_positives": sum(row["label"] == "true_positive" for row in all_project_rows),
            "false_positives": sum(row["label"] == "false_positive" for row in all_project_rows),
        }
        with open(os.path.join(output_dir, "project_all_warnings.json"), "w", encoding="utf-8") as handle:
            json.dump({"statistics": statistics, "project": project_name, "warnings": all_project_rows}, handle, indent=2, ensure_ascii=False)
        with open(os.path.join(output_dir, "statistics.json"), "w", encoding="utf-8") as handle:
            json.dump(statistics, handle, indent=2, ensure_ascii=False)
        with open(os.path.join(output_dir, "matching_summary.json"), "w", encoding="utf-8") as handle:
            json.dump({
                "match_statistics": final_results.get("global_match_statistics", {}),
                "fix_statistics": final_results.get("global_fix_statistics", {}),
                "refactoring_statistics": final_results.get("global_refactoring_statistics", {}),
                "overall_statistics": final_results.get("overall_statistics", {}),
            }, handle, indent=2, ensure_ascii=False)


def _project_prefixes(project):
    return ("scikit-learn", "sklearn") if project == "scikit-learn" else (project,)


def _same_project(value, project):
    return not value or value in _project_prefixes(project)


def _snapshot_version(name, project):
    for prefix in _project_prefixes(project):
        if name.startswith(prefix + "-"):
            return name[len(prefix) + 1:]
    raise ValueError(f"版本名称不符合项目命名: {name}")


def _source_versions(source_base, project):
    # Derive original v1..v6 indices from source snapshots, never from a subset of reports.
    names = []
    for name in os.listdir(source_base):
        if os.path.isdir(os.path.join(source_base, name)) and any(name.startswith(p + "-") for p in _project_prefixes(project)):
            names.append(name)
    names.sort(key=lambda n: pkg_version.parse(_snapshot_version(n, project)))
    keys = [pkg_version.parse(_snapshot_version(n, project)) for n in names]
    if len(keys) != len(set(keys)):
        raise ValueError(f"源码快照存在重复版本或别名歧义: {names}")
    expected = len(COMMIT_IDS.get(project, []))
    if len(names) != expected:
        raise ValueError(f"需要 {expected} 个源码快照，实际 {len(names)}: {names}")
    return names


def _resolve_snapshot(name, project, canonical):
    raw = _snapshot_version(name, project)
    # Only the project prefix may differ. Do not substitute a different release.
    candidates = [(n, i) for i, n in enumerate(canonical, 1) if _snapshot_version(n, project) == raw]
    if len(candidates) != 1:
        raise FileNotFoundError(f"缺少源码快照或版本别名不唯一: {name}")
    return candidates[0]


def _known_exclusion(item, tool):
    extra = item.get("extra") or {}
    if (tool == "horusec" and str(extra.get("securityTool", "")).lower() == "trivy"
        and not str(item.get("rule_id") or "").strip() and safe_int(item.get("line"), 0) == 0
        and "missconfiguration" in str(item.get("message", "")).lower()):
        return "trivy_configuration_without_rule_or_source_line"
    if tool == "pylint" and str(item.get("file") or "").strip() == "<?>":
        return "pylint_unresolved_source_path"
    return None


def _write_audit(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"excluded_count": len(rows), "reason_counts": dict(Counter(r["reason"] for r in rows)),
                   "warnings": rows}, handle, indent=2, ensure_ascii=False)


def _version_from_filename(file_path: str, tool: str, project: str) -> str:
    name = FixMatcher._version_name_from_file(file_path)
    try:
        return _snapshot_version(name, project)
    except ValueError:
        return name


def _sort_warning_files(files: List[str], tool: str, project: str) -> List[str]:
    def key(path: str):
        raw = _version_from_filename(path, tool, project)
        try:
            return (0, pkg_version.parse(raw))
        except Exception:
            return (1, raw)
    return sorted(files, key=key)


def run_dataset(
    base_path: str, tools: List[str], projects: List[str],
    refactoring_miner_path: Optional[str] = None, enable_refactoring: bool = True,
    refactoring_timeout: int = 600, java_executable: Optional[str] = None,
    strict: bool = False, output_root: Optional[str] = None, preflight_only: bool = False,
    refactoring_cache_dir: Optional[str] = None,
) -> bool:
    output_root = os.path.abspath(output_root or os.path.join(base_path, "results_lifecycle_v4"))
    os.makedirs(output_root, exist_ok=True)
    cache_dir = os.path.abspath(refactoring_cache_dir or os.path.join(base_path, "refactoring_cache_lifecycle_v4"))
    report = {"tracking_mode": "adjacent_lifecycle", "refactoring_cache_dir": cache_dir, "status": "running", "strict": strict, "refactoring_enabled": enable_refactoring,
              "tools": tools, "projects": projects, "jobs": []}
    report_path = os.path.join(output_root, "run_report.json")
    def save_report():
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
    save_report()
    jobs, failures, excluded = [], [], []
    runner = RefactoringMinerRunner(refactoring_miner_path, cache_dir,
                                   refactoring_timeout, enable_refactoring, java_executable, strict)
    if strict and not shutil.which("git"):
        failures.append("Git 未安装或不在 PATH 中")
    # Validate the entire requested input matrix before writing any warning labels.
    for tool in tools:
        for project in projects:
            warning_dir = os.path.join(base_path, "warning_set", tool, project)
            source_base = os.path.join(base_path, "source_code", project)
            files = _sort_warning_files(glob.glob(os.path.join(warning_dir, "*.json")), tool, project)
            job = {"tool": tool, "project": project, "status": "pending"}
            report["jobs"].append(job)
            try:
                if not os.path.isdir(warning_dir) or not os.path.isdir(source_base):
                    raise FileNotFoundError(f"缺少输入目录: {warning_dir} 或 {source_base}")
                if len(files) < 2:
                    raise ValueError("版本数不足 2")
                names = [FixMatcher._version_name_from_file(f) for f in files]
                if len(set(names)) != len(names):
                    raise ValueError("存在重复版本名")
                if strict:
                    canonical = _source_versions(source_base, project)
                    resolved = [_resolve_snapshot(n, project, canonical) for n in names]
                    names = [n for n, i in resolved]
                    indices = [i for n, i in resolved]
                    if indices != sorted(set(indices)):
                        raise ValueError("版本顺序或版本重复异常")
                    missing = [n for n in canonical if n not in names]
                    allowed = False
                    if tool == "pylint" and project == "celery" and len(missing) == 1:
                        v = pkg_version.parse(_snapshot_version(missing[0], project))
                        allowed = v.release == (5, 6, 0) and v.is_prerelease
                    if missing and not allowed:
                        raise ValueError(f"缺少警告报告: {missing}")
                    for i, j in zip(indices, indices[1:]):
                        diff = os.path.join(source_base, "diffs", f"v{i}-v{j}.diff")
                        if not os.path.isfile(diff):
                            raise FileNotFoundError(f"缺少项目级 Git diff: {diff}")
                    validator = FixMatcher(enable_refactoring=False, strict=True)
                    versions = validator._load_versions(files, source_base, COMMIT_IDS.get(project))
                    excluded.extend(validator.excluded_warnings)
                    job.update(source_indices=indices, missing_warning_versions=missing,
                               expected_pair_count=len(indices)-1,
                               excluded_warning_count=len(validator.excluded_warnings),
                               warning_counts=[{"version": v["name"], "included": v["count"], "excluded": v["excluded_count"]} for v in versions])
                else:
                    for name in names:
                        if not os.path.isdir(os.path.join(source_base, name)):
                            raise FileNotFoundError(f"缺少源码快照: {name}")
                job["versions"] = names
                jobs.append((tool, project, source_base, files, job))
            except Exception as exc:
                job.update(status="invalid_input", error=str(exc))
                failures.append(f"{tool}/{project}: {exc}")
    # All strict jobs resolve against the same canonical source index sequence.
    if strict:
        _write_audit(os.path.join(output_root, "excluded_warnings.json"), excluded)
        report["data_quality"] = {"excluded_warning_count": len(excluded),
                                  "reason_counts": dict(Counter(r["reason"] for r in excluded)),
                                  "known_missing_warning_reports": [{"tool": j["tool"], "project": j["project"], "versions": j["missing_warning_versions"]} for j in report["jobs"] if j.get("missing_warning_versions")],
                                  "audit_scope": "validated jobs; check errors for unvalidated jobs"}
        print(f"已记录 {len(excluded)} 条不可定位警告 (excluded_warnings.json)")
    if (strict and failures) or preflight_only:
        report["status"] = "input_failed" if failures else "preflight_passed"
        report["errors"] = failures
        save_report()
        for error in failures:
            print(error)
        print(f"输入检查报告: {report_path}")
        return not failures
    global_warnings = []
    for tool, project, source_base, files, job in jobs:
        print(f"\n处理 工具={tool}, 项目={project}")
        output_dir = os.path.join(output_root, tool, project)
        job["status"] = "running"
        save_report()
        try:
            matcher = FixMatcher(cwe_mapping_dir=base_path if os.path.isfile(os.path.join(base_path, "merged_bandit_report.xlsx")) else os.path.dirname(os.path.abspath(__file__)), strict=strict)
            matcher.refactoring_runner = runner
            results, _ = matcher.run_matching(files, source_base, output_dir, COMMIT_IDS.get(project, []))
            with open(os.path.join(output_dir, "project_all_warnings.json"), encoding="utf-8") as f:
                global_warnings.extend(json.load(f)["warnings"])
            job.update(status="complete", refactoring=results["global_refactoring_statistics"], statistics=results["overall_statistics"])
            if enable_refactoring and any(k in {"error", "unavailable"} for k in job["refactoring"]["pair_status_counts"]):
                job["status"] = "degraded"
                failures.append(f"{tool}/{project}: 部分重构检测失败或不可用")
        except Exception as exc:
            job.update(status="failed", error=str(exc))
            failures.append(f"{tool}/{project}: {exc}")
            print(failures[-1])
        save_report()
    for tool in tools:
        rows = [r for r in global_warnings if r.get("tool") == tool]
        tool_dir = os.path.join(output_root, tool)
        os.makedirs(tool_dir, exist_ok=True)
        with open(os.path.join(tool_dir, "tool_statistics.json"), "w", encoding="utf-8") as f:
            json.dump({"tool": tool, "total_warnings": len(rows),
                       "true_positives": sum(r["label"] == "true_positive" for r in rows),
                       "false_positives": sum(r["label"] == "false_positive" for r in rows)}, f, indent=2, ensure_ascii=False)
    with open(os.path.join(output_root, "all_warnings.json"), "w", encoding="utf-8") as f:
        json.dump({"warnings": global_warnings, "statistics": {"total": len(global_warnings),
                   "true_positives": sum(r["label"] == "true_positive" for r in global_warnings),
                   "false_positives": sum(r["label"] == "false_positive" for r in global_warnings)}}, f, indent=2, ensure_ascii=False)
    report.update(status="incomplete" if failures else "complete", errors=failures)
    save_report()
    print(f"运行报告: {report_path} ({report['status']})")
    return not failures


def main() -> None:
    parser = argparse.ArgumentParser(description="Cross-version Python static-warning tracker")
    parser.add_argument("--base-path", default=os.getcwd(), help="Root containing warning_set/ and source_code/")
    parser.add_argument("--tools", nargs="*", default=TOOLS, choices=TOOLS)
    parser.add_argument("--projects", nargs="*", default=PROJECTS, choices=PROJECTS)
    parser.add_argument(
        "--refactoring-miner",
        default=None,
        help="Path to RefactoringMiner 3.1+ executable/script (e.g. bin/RefactoringMiner.bat on Windows)",
    )
    parser.add_argument(
        "--java",
        default=None,
        help=(
            "Optional path to Java executable. On Windows RefactoringMiner .bat is bypassed "
            "and Java is invoked directly with lib/* to avoid command-line length limits. "
            "For RefactoringMiner 3.1.6 use JDK 21."
        ),
    )
    parser.add_argument(
        "--no-refactoring",
        action="store_true",
        help="Disable RefactoringMiner integration and use Hash-only cross-file fallback",
    )
    parser.add_argument(
        "--refactoring-timeout",
        type=int,
        default=600,
        help="Timeout in seconds for one snapshot-pair RefactoringMiner analysis",
    )
    parser.add_argument("--strict", action="store_true", help="完整实验：检查版本及相邻观测 diff，重构失败不降级")
    parser.add_argument("--refactoring-cache-dir", help="独立重构缓存目录；默认 refactoring_cache_lifecycle_v4")
    parser.add_argument("--preflight-only", action="store_true", help="只检查数据集，不执行匹配")
    parser.add_argument("--output-dir", help="独立结果目录，避免覆盖原实验")
    args = parser.parse_args()
    if not args.tools or not args.projects or args.refactoring_timeout <= 0:
        parser.error("工具/项目不能为空，超时必须为正整数")
    ok = run_dataset(
        os.path.abspath(args.base_path),
        args.tools,
        args.projects,
        refactoring_miner_path=args.refactoring_miner,
        enable_refactoring=not args.no_refactoring,
        refactoring_timeout=args.refactoring_timeout,
        java_executable=args.java,
        strict=args.strict or args.preflight_only,
        output_root=args.output_dir,
        preflight_only=args.preflight_only,
        refactoring_cache_dir=args.refactoring_cache_dir,
    )
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
