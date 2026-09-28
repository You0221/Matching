from __future__ import annotations

import argparse
import glob
import json
import os
from collections import Counter
from typing import Dict, List, Optional, Tuple

from packaging import version as pkg_version

from diff_generator import DiffGenerator
from fix_analyzer import ASTFixAnalyzer, FixStatus
from matching_algorithm import Matcher
from path_utils import join_source_path, normalize_relative_path
from project_config import COMMIT_IDS, PROJECTS, TOOLS


class FixMatcher(Matcher):
    """Dataset labelling layer on top of the two-version matching core."""

    def __init__(
        self,
        matching_threshold: int = 3,
        context_lines: int = 3,
        snippet_similarity: float = 0.9,
        hash_size: int = 20,
        cwe_mapping_dir: Optional[str] = None,
    ):
        super().__init__(
            matching_threshold=matching_threshold,
            context_lines=context_lines,
            snippet_similarity=snippet_similarity,
            hash_size=hash_size,
            cwe_mapping_dir=cwe_mapping_dir,
        )
        self.fix_analyzer = ASTFixAnalyzer()
        self.diff_generator = DiffGenerator(context_lines=5, analyzer=self.fix_analyzer)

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
        for index, file_path in enumerate(version_files):
            warnings = self.load_warnings(file_path)
            name = self._version_name_from_file(file_path)
            source_dir = os.path.join(source_base_dir, name)
            project_name = warnings[0].get("project_name", "") if warnings else ""
            versions.append({
                "name": name,
                "file": file_path,
                "warnings": warnings,
                "count": len(warnings),
                "source_dir": source_dir,
                "commit_id": commit_list[index] if commit_list and index < len(commit_list) else None,
                "project_name": project_name,
                "index": index + 1,
            })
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

        print("\n开始跨版本匹配与修复分析...")
        for i in range(len(versions) - 1):
            parent_version = versions[i]
            parent_warnings = parent_version["warnings"]
            disappeared = {
                w["unique_id"]: warnings_tracking[w["unique_id"]]["disappeared_version"] is not None
                for w in parent_warnings
            }
            print(f"\n匹配 {parent_version['name']} ({len(parent_warnings)} 条) 与后续版本:")

            for j in range(i + 1, len(versions)):
                child_version = versions[j]
                active = [w for w in parent_warnings if not disappeared[w["unique_id"]]]
                if not active:
                    break
                print(f"  -> {child_version['name']} ({len(active)} 条仍需追踪)")
                result = self.match_warnings_between_versions(
                    active,
                    child_version["warnings"],
                    parent_version["source_dir"],
                    child_version["source_dir"],
                )
                global_match_stats.update(result.get("match_stats", {}))

                for pair in result["false_positives"]:
                    parent = pair["parent_warning"]
                    child = pair["child_warning"]
                    p_track = warnings_tracking[parent["unique_id"]]
                    if child_version["name"] not in p_track["appearance_history"]:
                        p_track["appearance_history"].append(child_version["name"])
                    p_track["match_history"].append({
                        "parent_version": parent_version["name"],
                        "child_version": child_version["name"],
                        "match_type": pair["match_type"],
                        "status": "false_positive",
                        "matched_child_id": child.get("original_id"),
                        "matched_child_unique_id": child["unique_id"],
                    })
                    # Preserve the existing origin propagation behaviour; original_id is never changed.
                    warnings_tracking[child["unique_id"]]["origin_version"] = p_track["origin_version"]

                path_map = result.get("path_map", {})
                for parent in result["true_positives"]:
                    warning_id = parent["unique_id"]
                    track = warnings_tracking[warning_id]
                    if track["disappeared_version"] is not None:
                        continue
                    parent_rel = normalize_relative_path(parent.get("filename", ""))
                    mapped = path_map.get(parent_rel, {}) if isinstance(path_map, dict) else {}
                    child_rel = str(mapped.get("new_path", parent_rel))
                    diff_text = self.diff_generator.generate_diff(
                        relative_path=parent_rel,
                        line_number=int(parent.get("line_number", 0)),
                        old_source_dir=parent_version["source_dir"],
                        new_source_dir=child_version["source_dir"],
                        old_version_index=parent_version["index"],
                        new_version_index=child_version["index"],
                        warning_dict=parent,
                    )
                    status, reason, diff_text = self.analyze_fix_status(
                        parent,
                        parent_version["source_dir"],
                        child_version["source_dir"],
                        child_relative_path=child_rel,
                        diff_content=diff_text,
                    )
                    track["disappeared_version"] = child_version["name"]
                    track["true_positive_version"] = child_version["name"]
                    track["fix_status"] = status.value
                    track["fix_reason"] = reason
                    track["diff"] = diff_text
                    disappeared[warning_id] = True
                    track["match_history"].append({
                        "parent_version": parent_version["name"],
                        "child_version": child_version["name"],
                        "match_type": "none",
                        "status": status.value,
                        "fix_reason": reason,
                        "child_path_used_for_fix_analysis": child_rel,
                    })
                    global_fix_stats[status.value] += 1

        for track in warnings_tracking.values():
            if not track["evaluable"]:
                track["status"] = "not_evaluated"
            elif track.get("disappeared_version") is not None:
                track["status"] = "true_positive"
            else:
                track["status"] = "false_positive"
            track["true_positive_version"] = track.get("disappeared_version")

        final_results = self.generate_results(warnings_tracking, versions)
        final_results["global_match_statistics"] = dict(global_match_stats)
        final_results["global_fix_statistics"] = {
            "fixed": global_fix_stats.get("fixed", 0),
            "non_fix": global_fix_stats.get("non_fix", 0),
            "unknown": global_fix_stats.get("unknown", 0),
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
                "overall_statistics": final_results.get("overall_statistics", {}),
            }, handle, indent=2, ensure_ascii=False)


def _version_from_filename(file_path: str, tool: str, project: str) -> str:
    basename = os.path.basename(file_path)
    prefix = f"{tool}_{project}-"
    if basename.startswith(prefix) and basename.endswith(".json"):
        return basename[len(prefix):-5]
    # Fallback only; project-aware prefix above correctly handles scikit-learn.
    name = basename[:-5] if basename.endswith(".json") else basename
    tool_prefix = tool + "_"
    if name.startswith(tool_prefix):
        name = name[len(tool_prefix):]
    project_prefix = project + "-"
    return name[len(project_prefix):] if name.startswith(project_prefix) else name


def _sort_warning_files(files: List[str], tool: str, project: str) -> List[str]:
    def key(path: str):
        raw = _version_from_filename(path, tool, project)
        try:
            return (0, pkg_version.parse(raw))
        except Exception:
            return (1, raw)
    return sorted(files, key=key)


def run_dataset(base_path: str, tools: List[str], projects: List[str]) -> None:
    global_warnings: List[Dict] = []
    for tool in tools:
        for project in projects:
            print("\n" + "=" * 80)
            print(f"处理 工具={tool}, 项目={project}")
            warning_dir = os.path.join(base_path, "warning_set", tool, project)
            source_base_dir = os.path.join(base_path, "source_code", project)
            output_dir = os.path.join(base_path, "results", tool, project)
            if not os.path.isdir(warning_dir) or not os.path.isdir(source_base_dir):
                print("目录缺失，跳过")
                continue
            files = _sort_warning_files(glob.glob(os.path.join(warning_dir, "*.json")), tool, project)
            if len(files) < 2:
                print("版本数不足，跳过")
                continue
            os.makedirs(output_dir, exist_ok=True)
            matcher = FixMatcher(cwe_mapping_dir=base_path)
            try:
                results, _ = matcher.run_matching(files, source_base_dir, output_dir, COMMIT_IDS.get(project, []))
            except Exception as exc:
                print(f"处理 {tool}/{project} 失败: {exc}")
                continue
            overall = results["overall_statistics"]
            print(f"统计: total={overall['total_warnings']}, TP={overall['total_true_positives']}, FP={overall['total_false_positives']}")
            project_file = os.path.join(output_dir, "project_all_warnings.json")
            if os.path.isfile(project_file):
                with open(project_file, "r", encoding="utf-8") as handle:
                    global_warnings.extend(json.load(handle).get("warnings", []))

        tool_rows = [row for row in global_warnings if row.get("tool") == tool]
        tool_stats = {
            "tool": tool,
            "total_warnings": len(tool_rows),
            "true_positives": sum(row.get("label") == "true_positive" for row in tool_rows),
            "false_positives": sum(row.get("label") == "false_positive" for row in tool_rows),
        }
        tool_dir = os.path.join(base_path, "results", tool)
        os.makedirs(tool_dir, exist_ok=True)
        with open(os.path.join(tool_dir, "tool_statistics.json"), "w", encoding="utf-8") as handle:
            json.dump(tool_stats, handle, indent=2, ensure_ascii=False)

    with open(os.path.join(base_path, "all_warnings.json"), "w", encoding="utf-8") as handle:
        json.dump({
            "warnings": global_warnings,
            "statistics": {
                "total": len(global_warnings),
                "true_positives": sum(row.get("label") == "true_positive" for row in global_warnings),
                "false_positives": sum(row.get("label") == "false_positive" for row in global_warnings),
            },
        }, handle, indent=2, ensure_ascii=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Cross-version Python static-warning tracker")
    parser.add_argument("--base-path", default=os.getcwd(), help="Root containing warning_set/ and source_code/")
    parser.add_argument("--tools", nargs="*", default=TOOLS, choices=TOOLS)
    parser.add_argument("--projects", nargs="*", default=PROJECTS, choices=PROJECTS)
    args = parser.parse_args()
    run_dataset(os.path.abspath(args.base_path), args.tools, args.projects)


if __name__ == "__main__":
    main()
