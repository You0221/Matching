from __future__ import annotations

import json
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from path_utils import normalize_relative_path


IDENTITY_PRESERVING_TYPES = {
    "Rename Method",
    "Move Method",
    "Move And Rename Method",
    "Pull Up Method",
    "Push Down Method",
    "Rename Class",
    "Move Class",
    "Move And Rename Class",
    "Move Attribute",
    "Rename Attribute",
    "Move And Rename Attribute",
    "Pull Up Attribute",
    "Push Down Attribute",
    "Rename Variable",
    "Rename Parameter",
}


# Complex changes only propose candidates; never infer identity from line offsets.
COMPLEX_TYPES = {"Extract Method", "Extract And Move Method", "Inline Method", "Move And Inline Method", "Split Method", "Merge Method"}
SUPPORTED_TYPES = IDENTITY_PRESERVING_TYPES | COMPLEX_TYPES
CACHE_SCHEMA = 2


def _complex_pairs(kind, lefts, rights):
    """Use explicit declaration/fragment roles, not arbitrary positional pairing."""
    def select(items, phrases):
        return [item for item in items if any(phrase in str(item.get("description", "")).lower() for phrase in phrases)]
    if kind in {"Extract Method", "Extract And Move Method"}:
        left = select(lefts, ("extracted code from",))
        right = select(rights, ("extracted code to",))
    elif kind in {"Inline Method", "Move And Inline Method"}:
        left = select(lefts, ("inlined code from",))
        right = select(rights, ("inlined code in", "inlined code to"))
    elif kind == "Split Method":
        left = select(lefts, ("original method declaration", "split method declaration before"))
        right = select(rights, ("split method declaration", "new method declaration"))
    elif kind == "Merge Method":
        left = select(lefts, ("merged method declaration", "original method declaration"))
        right = select(rights, ("new method declaration", "merged method declaration"))
    else:
        return []
    return [(a, b) for a in left for b in right]


@dataclass(frozen=True)
class RefactoringLocation:
    file_path: str
    start_line: int
    end_line: int
    start_column: Optional[int] = None
    end_column: Optional[int] = None
    code_element_type: str = ""
    description: str = ""
    code_element: str = ""

    @classmethod
    def from_json(cls, data: Dict) -> "RefactoringLocation":
        return cls(
            file_path=normalize_relative_path(data.get("filePath", "")),
            start_line=int(data.get("startLine") or 0),
            end_line=int(data.get("endLine") or data.get("startLine") or 0),
            start_column=_safe_int(data.get("startColumn")),
            end_column=_safe_int(data.get("endColumn")),
            code_element_type=str(data.get("codeElementType", "")),
            description=str(data.get("description", "")),
            code_element=str(data.get("codeElement", "")),
        )

    def contains_line(self, line: int) -> bool:
        return self.start_line > 0 and self.start_line <= line <= max(self.start_line, self.end_line)


@dataclass(frozen=True)
class RefactoringMapping:
    type: str
    description: str
    left: RefactoringLocation
    right: RefactoringLocation

    def to_json(self) -> Dict:
        return {
            "type": self.type,
            "description": self.description,
            "left": asdict(self.left),
            "right": asdict(self.right),
        }

    @classmethod
    def from_normalized_json(cls, data: Dict) -> "RefactoringMapping":
        return cls(
            type=str(data.get("type", "")),
            description=str(data.get("description", "")),
            left=RefactoringLocation(**data["left"]),
            right=RefactoringLocation(**data["right"]),
        )


def _safe_int(value) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _pair_locations(lefts: Sequence[Dict], rights: Sequence[Dict]) -> Iterable[Tuple[Dict, Dict]]:
    """Pair declaration-like locations conservatively.

    RefactoringMiner usually emits one declaration location on each side for the
    identity-preserving refactorings we use.  When there are multiple locations,
    pair same code-element types in order; otherwise pair the first locations.
    """
    if not lefts or not rights:
        return []

    pairs: List[Tuple[Dict, Dict]] = []
    used_right: set[int] = set()
    for left in lefts:
        left_type = str(left.get("codeElementType", ""))
        chosen: Optional[int] = None
        for idx, right in enumerate(rights):
            if idx in used_right:
                continue
            if left_type and str(right.get("codeElementType", "")) == left_type:
                chosen = idx
                break
        if chosen is not None:
            used_right.add(chosen)
            pairs.append((left, rights[chosen]))

    if pairs:
        return pairs
    return [(lefts[0], rights[0])]


def parse_refactoringminer_json(data: Dict) -> List[RefactoringMapping]:
    mappings: List[RefactoringMapping] = []
    for commit in data.get("commits", []) or []:
        for ref in commit.get("refactorings", []) or []:
            ref_type = str(ref.get("type", ""))
            if ref_type not in SUPPORTED_TYPES:
                continue
            lefts = ref.get("leftSideLocations", []) or []
            rights = ref.get("rightSideLocations", []) or []
            pairs = _complex_pairs(ref_type, lefts, rights) if ref_type in COMPLEX_TYPES else _pair_locations(lefts, rights)
            for left_raw, right_raw in pairs:
                left = RefactoringLocation.from_json(left_raw)
                right = RefactoringLocation.from_json(right_raw)
                if not left.file_path or not right.file_path or min(left.start_line, right.start_line) < 1 or left.end_line < left.start_line or right.end_line < right.start_line:
                    continue
                # The current dataset and matcher are Python-only.
                if not left.file_path.lower().endswith((".py", ".pyi")):
                    continue
                if not right.file_path.lower().endswith((".py", ".pyi")):
                    continue
                mappings.append(
                    RefactoringMapping(
                        type=ref_type,
                        description=str(ref.get("description", "")),
                        left=left,
                        right=right,
                    )
                )
    return list(dict.fromkeys(mappings))


class RefactoringMinerRunner:
    """Optional RefactoringMiner 3.1+ bridge for snapshot directories.

    The user's dataset stores six source snapshots rather than a full Git checkout.
    To keep the integration independent of the original repository, we create a
    temporary two-commit Git repository containing only Python files from the two
    snapshots and invoke RefactoringMiner's normal `-c` CLI on the child commit.

    Results are cached by project/version pair so all five warning tools reuse one
    refactoring analysis.
    """

    def __init__(
        self,
        executable: Optional[str] = None,
        cache_dir: Optional[str] = None,
        timeout_seconds: int = 600,
        enabled: bool = True,
        java_executable: Optional[str] = None,
        strict: bool = False,
    ):
        self.executable = (shutil.which(os.path.expanduser(executable)) or os.path.abspath(os.path.expanduser(executable))) if executable else None
        self.java_executable = java_executable
        self.cache_dir = os.path.abspath(cache_dir) if cache_dir else None
        self.timeout_seconds = int(timeout_seconds)
        self.enabled = bool(enabled)
        self._warned_unavailable = False
        self.strict = strict
        self.last_status = "not_run"
        self._fingerprints = {}

    def available(self) -> bool:
        if not self.enabled or not self.executable:
            return False
        path = os.path.expanduser(self.executable)
        return os.path.isfile(path) or shutil.which(path) is not None

    def _cache_path(self, project: str, parent_index: int, child_index: int) -> Optional[str]:
        if not self.cache_dir:
            return None
        directory = os.path.join(self.cache_dir, project)
        os.makedirs(directory, exist_ok=True)
        return os.path.join(directory, f"v{parent_index}-v{child_index}.json")

    def _snapshot_fingerprint(self, source_dir: str) -> str:
        # Snapshots must be immutable throughout an experiment. Hash once per runner.
        root = os.path.abspath(source_dir)
        if root not in self._fingerprints:
            if not os.path.isdir(root):
                raise FileNotFoundError(root)
            digest = hashlib.sha256()
            for folder, dirs, files in os.walk(root):
                dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__", ".venv", "venv"})
                for name in sorted(files):
                    if not name.lower().endswith((".py", ".pyi")):
                        continue
                    path = os.path.join(folder, name)
                    digest.update(os.path.relpath(path, root).replace(os.sep, "/").encode("utf-8"))
                    digest.update(b"\0")
                    with open(path, "rb") as handle:
                        digest.update(hashlib.sha256(handle.read()).digest())
            self._fingerprints[root] = digest.hexdigest()
        return self._fingerprints[root]

    def get_mappings(
        self,
        project: str,
        parent_index: int,
        child_index: int,
        parent_source_dir: str,
        child_source_dir: str,
    ) -> List[RefactoringMapping]:
        if not self.enabled:
            self.last_status = "disabled"
            return []
        fingerprints = [self._snapshot_fingerprint(parent_source_dir), self._snapshot_fingerprint(child_source_dir)]
        cache_path = self._cache_path(project, parent_index, child_index)
        if cache_path and os.path.isfile(cache_path):
            try:
                with open(cache_path, "r", encoding="utf-8") as handle:
                    cached = json.load(handle)
                status = cached.get("status")
                # Only successful analyses are reusable.  v5 wrote failed analyses
                # as status=error; those must be retried after the environment is fixed.
                if (status == "ok" and cached.get("schema") == CACHE_SCHEMA
                        and cached.get("fingerprints") == fingerprints
                        and cached.get("supported_types") == sorted(SUPPORTED_TYPES)
                        and isinstance(cached.get("mappings"), list)):
                    result = [RefactoringMapping.from_normalized_json(x) for x in cached["mappings"]]
                    self.last_status = "cache_hit"
                    return result
                if status == "error":
                    print(
                        f"提示: 发现失败的 RefactoringMiner 缓存 {project} "
                        f"v{parent_index}->v{child_index}，本次自动重新分析。"
                    )
            except Exception:
                # Corrupt/incompatible cache: recompute when possible.
                pass

        if not self.available():
            if self.enabled and not self._warned_unavailable:
                print("提示: 未配置可用的 RefactoringMiner 3.1+，本次运行跳过重构检测并继续使用 Hash fallback。")
                self._warned_unavailable = True
            self.last_status = "unavailable"
            if self.strict:
                raise RuntimeError("严格模式：未配置可用的 RefactoringMiner，且没有有效缓存")
            return []

        started = time.perf_counter()
        try:
            raw = self._run_snapshot_pair(parent_source_dir, child_source_dir)
            if not isinstance(raw, dict) or not isinstance(raw.get("commits"), list) or not raw["commits"] or any(not isinstance(c, dict) or not isinstance(c.get("refactorings"), list) for c in raw["commits"]):
                raise RuntimeError("RefactoringMiner JSON 缺少有效的 commit/refactorings 记录")
            mappings = parse_refactoringminer_json(raw)
            status = "ok"
            error = None
            elapsed = time.perf_counter() - started
            print(
                f"     RefactoringMiner 完成 {project} v{parent_index}->v{child_index}: "
                f"{elapsed:.1f}s，解析到 {len(mappings)} 个可用映射"
            )
        except Exception as exc:
            mappings = []
            status = "error"
            error = str(exc)
            elapsed = time.perf_counter() - started
            print(
                f"警告: RefactoringMiner 分析失败 {project} v{parent_index}->v{child_index} "
                f"({elapsed:.1f}s): {exc}"
            )

        if cache_path:
            payload = {
                "project": project,
                "parent_index": parent_index,
                "child_index": child_index,
                "status": status,
                "error": error,
                "schema": CACHE_SCHEMA,
                "fingerprints": fingerprints,
                "supported_types": sorted(SUPPORTED_TYPES),
                "mappings": [m.to_json() for m in mappings],
            }
            # Atomic replace: an interrupted write must not look like valid cache.
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=os.path.dirname(cache_path), delete=False) as handle:
                tmp_path = handle.name
                json.dump(payload, handle, indent=2, ensure_ascii=False)
            try:
                os.replace(tmp_path, cache_path)
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
        self.last_status = status
        if status == "error" and self.strict:
            raise RuntimeError(f"严格模式：重构检测失败 {project} v{parent_index}-v{child_index}: {error}")
        return mappings

    @staticmethod
    def _copy_python_tree(source_dir: str, destination_dir: str) -> None:
        for root, dirs, files in os.walk(source_dir):
            dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", ".venv", "venv"}]
            rel_root = os.path.relpath(root, source_dir)
            for name in files:
                if not name.lower().endswith((".py", ".pyi")):
                    continue
                src = os.path.join(root, name)
                dst_root = destination_dir if rel_root == "." else os.path.join(destination_dir, rel_root)
                os.makedirs(dst_root, exist_ok=True)
                shutil.copy2(src, os.path.join(dst_root, name))

    @staticmethod
    def _run(cmd: Sequence[str], cwd: Optional[str] = None, timeout: int = 120) -> subprocess.CompletedProcess:
        return subprocess.run(
            list(cmd),
            cwd=cwd,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )

    def _resolve_java_executable(self) -> str:
        """Resolve Java without relying on RefactoringMiner's Windows .bat launcher.

        RefactoringMiner distributions contain many jars.  On Windows the generated
        .bat file expands them into a very long classpath and can exceed cmd.exe's
        command-line limit ("The input line is too long").  Invoking Java directly
        with the classpath wildcard ``lib/*`` avoids that expansion.
        """
        candidates: List[str] = []
        if self.java_executable:
            candidates.append(os.path.expanduser(str(self.java_executable)))
        java_home = os.environ.get("JAVA_HOME")
        if java_home:
            candidates.append(os.path.join(java_home, "bin", "java.exe" if os.name == "nt" else "java"))
        which_java = shutil.which("java")
        if which_java:
            candidates.append(which_java)

        for candidate in candidates:
            if os.path.isfile(candidate):
                return os.path.abspath(candidate)
            resolved = shutil.which(candidate)
            if resolved:
                return resolved
        raise RuntimeError(
            "未找到可用的 Java。RefactoringMiner 3.1.6 需要 Java 21；"
            "请安装 JDK 21，并通过 --java 指定 java.exe，或设置 JAVA_HOME/PATH。"
        )

    def _build_refactoringminer_command(self, args: List[str]) -> List[str]:
        executable = os.path.expanduser(str(self.executable))
        if os.name == "nt" and executable.lower().endswith((".bat", ".cmd")):
            # Distribution layout: <root>/bin/RefactoringMiner.bat + <root>/lib/*.jar
            bin_dir = os.path.dirname(os.path.abspath(executable))
            root_dir = os.path.dirname(bin_dir)
            lib_dir = os.path.join(root_dir, "lib")
            if not os.path.isdir(lib_dir):
                raise RuntimeError(
                    f"无法定位 RefactoringMiner lib 目录: {lib_dir}。"
                    "请传入官方发行版 bin/RefactoringMiner.bat 路径。"
                )
            java = self._resolve_java_executable()
            classpath = os.path.join(lib_dir, "*")
            return [
                java,
                "-cp",
                classpath,
                "org.refactoringminer.RefactoringMiner",
                *args,
            ]
        return [executable, *args]

    @staticmethod
    def _friendly_refactoringminer_error(proc: subprocess.CompletedProcess) -> str:
        raw = (proc.stderr.strip() or proc.stdout.strip() or str(proc.returncode))
        if "UnsupportedClassVersionError" in raw or "class file version 65.0" in raw:
            return (
                "Java 版本过低。RefactoringMiner 3.1.6 使用 Java 21 编译；"
                "请使用 JDK 21，并通过 --java 指定 java.exe。原始错误: " + raw
            )
        if "The input line is too long" in raw:
            return (
                "Windows RefactoringMiner 启动脚本的 classpath 超过命令行长度限制。"
                "当前版本应自动绕过 .bat；若仍出现此错误，请确认传入的是官方 "
                "bin/RefactoringMiner.bat 路径。原始错误: " + raw
            )
        return raw

    def _invoke_refactoringminer(self, args: List[str], cwd: Optional[str] = None) -> subprocess.CompletedProcess:
        cmd = self._build_refactoringminer_command(args)
        return self._run(cmd, cwd=cwd, timeout=self.timeout_seconds)

    def _git_checked(self, cmd, cwd):
        proc = self._run(cmd, cwd=cwd)
        if proc.returncode:
            raise RuntimeError(f"Git command failed: {proc.stderr.strip()}")
        return proc

    def _run_snapshot_pair(self, parent_source_dir: str, child_source_dir: str) -> Dict:
        with tempfile.TemporaryDirectory(prefix="warning-rminer-") as temp_root:
            repo_dir = os.path.join(temp_root, "repo")
            os.makedirs(repo_dir)
            init = self._run(["git", "init", "-q"], cwd=repo_dir)
            if init.returncode != 0:
                raise RuntimeError(f"git init 失败: {init.stderr.strip()}")
            self._git_checked(["git", "config", "user.email", "warning-tracker@example.invalid"], repo_dir)
            self._git_checked(["git", "config", "user.name", "Warning Tracker"], repo_dir)

            self._copy_python_tree(parent_source_dir, repo_dir)
            self._git_checked(["git", "add", "-f", "-A"], repo_dir)
            commit1 = self._run(["git", "commit", "-q", "--allow-empty", "-m", "parent snapshot"], cwd=repo_dir)
            if commit1.returncode != 0:
                raise RuntimeError(f"创建 parent commit 失败: {commit1.stderr.strip()}")

            # Replace only source files.  The temporary repo contains Python files only.
            for child in Path(repo_dir).iterdir():
                if child.name == ".git":
                    continue
                if child.is_dir():
                    shutil.rmtree(child)
                else:
                    child.unlink()
            self._copy_python_tree(child_source_dir, repo_dir)
            self._git_checked(["git", "add", "-f", "-A"], repo_dir)
            commit2 = self._run(["git", "commit", "-q", "--allow-empty", "-m", "child snapshot"], cwd=repo_dir)
            if commit2.returncode != 0:
                raise RuntimeError(f"创建 child commit 失败: {commit2.stderr.strip()}")
            child_sha = self._git_checked(["git", "rev-parse", "HEAD"], repo_dir).stdout.strip()

            output_json = os.path.join(temp_root, "refactorings.json")
            proc = self._invoke_refactoringminer([
                "-c", repo_dir, child_sha, "-json", output_json,
            ])
            if proc.returncode != 0:
                raise RuntimeError(
                    "RefactoringMiner 返回非零状态: "
                    + self._friendly_refactoringminer_error(proc)
                )
            if not os.path.isfile(output_json):
                raise RuntimeError("RefactoringMiner 未生成 JSON 输出")
            with open(output_json, "r", encoding="utf-8") as handle:
                return json.load(handle)
