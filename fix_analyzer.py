from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import Dict, Iterable, List, Optional, Tuple

from path_utils import warning_range


class FixStatus(Enum):
    FIXED = "fixed"
    NON_FIX = "non_fix"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class DiffChange:
    change_type: str  # add / delete
    old_start: int = -1
    old_end: int = -1
    new_start: int = -1
    new_end: int = -1
    content: str = ""
    hunk_id: int = -1
    hunk_old_start: int = -1
    hunk_old_end: int = -1
    hunk_new_start: int = -1
    hunk_new_end: int = -1

    def overlaps_old_scope(self, start: int, end: int) -> bool:
        if self.old_start > 0 and self.old_end > 0:
            return not (self.old_end < start or self.old_start > end)
        # Added lines have no old-side coordinate.  Anchor them to their Git hunk's
        # old range, which is the same context used by the original implementation.
        if self.hunk_old_start <= 0:
            return False
        anchor_end = max(self.hunk_old_start, self.hunk_old_end)
        return not (anchor_end < start or self.hunk_old_start > end)


@dataclass(frozen=True)
class EntityContext:
    kind: str
    name: str
    qualname: str
    start_line: int
    end_line: int
    declaration_start: int
    declaration_end: int


@dataclass
class WarningContext:
    class_context: Optional[EntityContext] = None
    function_context: Optional[EntityContext] = None
    field_context: Optional[EntityContext] = None
    statement_context: Optional[EntityContext] = None
    parse_ok: bool = True

    @property
    def method_range(self) -> Optional[Tuple[int, int]]:
        if not self.function_context:
            return None
        return (self.function_context.start_line, self.function_context.end_line)


class _ContextCollector(ast.NodeVisitor):
    def __init__(self, target_line: int):
        self.target_line = target_line
        self.class_stack: List[str] = []
        self.function_stack: List[str] = []
        self.classes: List[EntityContext] = []
        self.functions: List[EntityContext] = []
        self.fields: List[EntityContext] = []
        self.statements: List[EntityContext] = []

    @staticmethod
    def _node_end(node: ast.AST) -> int:
        return int(getattr(node, "end_lineno", getattr(node, "lineno", -1)))

    @staticmethod
    def _decorated_start(node: ast.AST) -> int:
        starts = [int(getattr(node, "lineno", -1))]
        starts.extend(int(getattr(d, "lineno", starts[0])) for d in getattr(node, "decorator_list", []))
        return min(v for v in starts if v > 0)

    @staticmethod
    def _declaration_end(node: ast.AST) -> int:
        start = int(getattr(node, "lineno", -1))
        body = getattr(node, "body", None)
        if isinstance(body, list) and body:
            first_body = int(getattr(body[0], "lineno", start))
            return max(start, first_body - 1)
        return start

    def _qualname(self, name: str) -> str:
        parts = self.class_stack + self.function_stack + [name]
        return ".".join(p for p in parts if p)

    def _contains(self, node: ast.AST) -> bool:
        start = int(getattr(node, "lineno", -1))
        end = self._node_end(node)
        return start > 0 and start <= self.target_line <= end

    @staticmethod
    def _target_names(target: ast.AST) -> List[str]:
        names: List[str] = []
        if isinstance(target, ast.Name):
            names.append(target.id)
        elif isinstance(target, ast.Attribute):
            names.append(target.attr)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                names.extend(_ContextCollector._target_names(elt))
        return names

    def visit_ClassDef(self, node: ast.ClassDef):
        if not self._contains(node):
            return
        ctx = EntityContext(
            "class", node.name, self._qualname(node.name),
            self._decorated_start(node), self._node_end(node),
            self._decorated_start(node), self._declaration_end(node),
        )
        self.classes.append(ctx)
        self.class_stack.append(node.name)
        self.generic_visit(node)
        self.class_stack.pop()

    def _visit_function(self, node: ast.AST):
        if not self._contains(node):
            return
        name = str(getattr(node, "name", ""))
        ctx = EntityContext(
            "function", name, self._qualname(name),
            self._decorated_start(node), self._node_end(node),
            self._decorated_start(node), self._declaration_end(node),
        )
        self.functions.append(ctx)
        self.function_stack.append(name)
        self.generic_visit(node)
        self.function_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._visit_function(node)

    def _record_assignment(self, node: ast.AST, targets: Iterable[ast.AST]):
        if not self._contains(node):
            return
        names: List[str] = []
        for target in targets:
            names.extend(self._target_names(target))
        name = names[0] if names else ""
        qual = self._qualname(name) if name else self._qualname("<assignment>")
        ctx = EntityContext(
            "field", name, qual,
            int(getattr(node, "lineno", -1)), self._node_end(node),
            int(getattr(node, "lineno", -1)), self._node_end(node),
        )
        self.fields.append(ctx)
        self._record_statement(node)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        self._record_assignment(node, node.targets)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        self._record_assignment(node, [node.target])

    def visit_AugAssign(self, node: ast.AugAssign):
        self._record_assignment(node, [node.target])

    def _record_statement(self, node: ast.AST):
        if not self._contains(node):
            return
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        start = int(getattr(node, "lineno", -1))
        end = self._node_end(node)
        self.statements.append(EntityContext("statement", "", "", start, end, start, end))

    def generic_visit(self, node: ast.AST):
        if isinstance(node, ast.stmt) and not isinstance(
            node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Assign, ast.AnnAssign, ast.AugAssign)
        ):
            self._record_statement(node)
        super().generic_visit(node)


class _EntityIndex(ast.NodeVisitor):
    """Indexes Python entities so an old context can be located in the new file by qualname."""

    def __init__(self):
        self.class_stack: List[str] = []
        self.function_stack: List[str] = []
        self.entities: List[EntityContext] = []

    @staticmethod
    def _end(node: ast.AST) -> int:
        return int(getattr(node, "end_lineno", getattr(node, "lineno", -1)))

    @staticmethod
    def _decl_start(node: ast.AST) -> int:
        starts = [int(getattr(node, "lineno", -1))]
        starts.extend(int(getattr(d, "lineno", starts[0])) for d in getattr(node, "decorator_list", []))
        return min(v for v in starts if v > 0)

    @staticmethod
    def _decl_end(node: ast.AST) -> int:
        start = int(getattr(node, "lineno", -1))
        body = getattr(node, "body", None)
        if isinstance(body, list) and body:
            return max(start, int(getattr(body[0], "lineno", start)) - 1)
        return start

    def _qualname(self, name: str) -> str:
        return ".".join(self.class_stack + self.function_stack + [name])

    @staticmethod
    def _target_names(target: ast.AST) -> List[str]:
        return _ContextCollector._target_names(target)

    def visit_ClassDef(self, node: ast.ClassDef):
        self.entities.append(EntityContext(
            "class", node.name, self._qualname(node.name), self._decl_start(node), self._end(node),
            self._decl_start(node), self._decl_end(node)
        ))
        self.class_stack.append(node.name)
        self.generic_visit(node)
        self.class_stack.pop()

    def _visit_function(self, node: ast.AST):
        name = str(getattr(node, "name", ""))
        self.entities.append(EntityContext(
            "function", name, self._qualname(name), self._decl_start(node), self._end(node),
            self._decl_start(node), self._decl_end(node)
        ))
        self.function_stack.append(name)
        self.generic_visit(node)
        self.function_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._visit_function(node)

    def _visit_assignment(self, node: ast.AST, targets: Iterable[ast.AST]):
        names: List[str] = []
        for target in targets:
            names.extend(self._target_names(target))
        for name in names:
            self.entities.append(EntityContext(
                "field", name, self._qualname(name), int(getattr(node, "lineno", -1)), self._end(node),
                int(getattr(node, "lineno", -1)), self._end(node)
            ))
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        self._visit_assignment(node, node.targets)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        self._visit_assignment(node, [node.target])

    def visit_AugAssign(self, node: ast.AugAssign):
        self._visit_assignment(node, [node.target])


class ASTFixAnalyzer:
    """
    Python adaptation of StaticTracker Algorithm 3.

    TP/FP labelling is intentionally independent from this class.  This analyzer
    only explains *why an already-disappeared warning may have disappeared*.
    """

    def __init__(self):
        self._tree_cache: Dict[str, Tuple[Optional[ast.AST], Optional[str]]] = {}
        self._context_cache: Dict[Tuple[str, int], WarningContext] = {}
        self._index_cache: Dict[str, List[EntityContext]] = {}

    def _parse_file(self, file_path: str) -> Tuple[Optional[ast.AST], Optional[str]]:
        key = os.path.abspath(file_path)
        if key in self._tree_cache:
            return self._tree_cache[key]
        if not os.path.isfile(file_path):
            result = (None, "file_missing")
        else:
            try:
                with open(file_path, "r", encoding="utf-8", errors="replace") as handle:
                    content = handle.read()
                result = (ast.parse(content, filename=file_path), None)
            except SyntaxError as exc:
                result = (None, f"syntax_error: {exc}")
            except OSError as exc:
                result = (None, f"io_error: {exc}")
        self._tree_cache[key] = result
        return result

    @staticmethod
    def _innermost(contexts: List[EntityContext]) -> Optional[EntityContext]:
        if not contexts:
            return None
        return min(contexts, key=lambda c: (c.end_line - c.start_line, -c.start_line))

    def locate_context(self, file_path: str, line_number: int) -> WarningContext:
        key = (os.path.abspath(file_path), int(line_number))
        if key in self._context_cache:
            return self._context_cache[key]
        tree, error = self._parse_file(file_path)
        if tree is None:
            context = WarningContext(parse_ok=False)
        else:
            collector = _ContextCollector(int(line_number))
            collector.visit(tree)
            context = WarningContext(
                class_context=self._innermost(collector.classes),
                function_context=self._innermost(collector.functions),
                field_context=self._innermost(collector.fields),
                statement_context=self._innermost(collector.statements),
                parse_ok=True,
            )
        self._context_cache[key] = context
        return context

    def _entity_index(self, file_path: str) -> List[EntityContext]:
        key = os.path.abspath(file_path)
        if key in self._index_cache:
            return self._index_cache[key]
        tree, _ = self._parse_file(file_path)
        if tree is None:
            self._index_cache[key] = []
            return []
        visitor = _EntityIndex()
        visitor.visit(tree)
        self._index_cache[key] = visitor.entities
        return visitor.entities

    def find_corresponding_entity(self, old_entity: Optional[EntityContext], new_file_path: str) -> Optional[EntityContext]:
        if old_entity is None:
            return None
        entities = [e for e in self._entity_index(new_file_path) if e.kind == old_entity.kind]
        exact = [e for e in entities if e.qualname == old_entity.qualname]
        if len(exact) == 1:
            return exact[0]
        # Python files can move code between scopes. A unique same-name entity is a conservative fallback.
        same_name = [e for e in entities if old_entity.name and e.name == old_entity.name]
        if len(same_name) == 1:
            return same_name[0]
        return None

    @staticmethod
    def _warning_overlaps_declaration(warning: Dict, entity: Optional[EntityContext]) -> bool:
        if entity is None:
            return False
        start, end = warning_range(warning)
        if start <= 0:
            return False
        return not (end < entity.declaration_start or start > entity.declaration_end)

    @staticmethod
    def _extract_range(file_path: str, start: int, end: int) -> Optional[str]:
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.readlines()
        except OSError:
            return None
        if start < 1 or start > len(lines):
            return None
        end = min(max(start, end), len(lines))
        return "".join(lines[start - 1:end])

    def is_declaration_modified(
        self,
        old_entity: EntityContext,
        new_entity: EntityContext,
        old_file_path: str,
        new_file_path: str,
    ) -> Optional[bool]:
        old_code = self._extract_range(old_file_path, old_entity.declaration_start, old_entity.declaration_end)
        new_code = self._extract_range(new_file_path, new_entity.declaration_start, new_entity.declaration_end)
        if old_code is None or new_code is None:
            return None
        return old_code.strip() != new_code.strip()

    def get_repair_scope(self, warning: Dict, context: WarningContext) -> Tuple[int, int]:
        start, end = warning_range(warning)
        if context.function_context:
            # Algorithm 3 uses the method as default repair scope. One-line warnings
            # are later narrowed to warning.end -> method.end.
            return (context.function_context.start_line, context.function_context.end_line)
        if context.field_context:
            return (context.field_context.start_line, context.field_context.end_line)
        if context.statement_context:
            return (context.statement_context.start_line, context.statement_context.end_line)
        return (start, end)

    @staticmethod
    def parse_diff_content(diff_content: Optional[str]) -> List[DiffChange]:
        """Parse the selected Git unified-diff snippet into line-level changes."""
        if not diff_content:
            return []
        changes: List[DiffChange] = []
        lines = diff_content.splitlines()
        i = 0
        hunk_id = -1
        while i < len(lines):
            line = lines[i]
            i += 1
            if not line.startswith("@@"):
                continue
            match = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if not match:
                continue
            hunk_id += 1
            old_start = int(match.group(1))
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_count = int(match.group(4)) if match.group(4) is not None else 1
            hunk_old_end = old_start + max(old_count, 1) - 1
            hunk_new_end = new_start + max(new_count, 1) - 1
            current_old = old_start
            current_new = new_start

            while i < len(lines) and not lines[i].startswith("@@"):
                diff_line = lines[i]
                if diff_line.startswith("diff --git "):
                    break
                i += 1
                if diff_line.startswith("-") and not diff_line.startswith("---"):
                    changes.append(DiffChange(
                        "delete", old_start=current_old, old_end=current_old,
                        content=diff_line[1:].strip(), hunk_id=hunk_id,
                        hunk_old_start=old_start, hunk_old_end=hunk_old_end,
                        hunk_new_start=new_start, hunk_new_end=hunk_new_end,
                    ))
                    current_old += 1
                elif diff_line.startswith("+") and not diff_line.startswith("+++"):
                    changes.append(DiffChange(
                        "add", new_start=current_new, new_end=current_new,
                        content=diff_line[1:].strip(), hunk_id=hunk_id,
                        hunk_old_start=old_start, hunk_old_end=hunk_old_end,
                        hunk_new_start=new_start, hunk_new_end=hunk_new_end,
                    ))
                    current_new += 1
                elif diff_line.startswith(" "):
                    current_old += 1
                    current_new += 1
        return changes

    @staticmethod
    def _changes_in_scope(changes: List[DiffChange], scope: Tuple[int, int]) -> List[DiffChange]:
        start, end = scope
        return [change for change in changes if change.overlaps_old_scope(start, end)]

    @staticmethod
    def _only_deletions(scope_changes: List[DiffChange], all_changes: List[DiffChange]) -> bool:
        """Preserve the original hunk-aware pure-deletion rule."""
        if not scope_changes or not all(change.change_type == "delete" for change in scope_changes):
            return False
        relevant_hunks = {change.hunk_id for change in scope_changes if change.hunk_id >= 0}
        if not relevant_hunks:
            return True
        # A replacement often appears as delete(s)+add(s) in the same Git hunk.
        # In that situation the original code did not classify it as pure deletion.
        return not any(
            change.change_type == "add" and change.hunk_id in relevant_hunks
            for change in all_changes
        )

    @staticmethod
    def _identifier_modified(changes: List[DiffChange], identifier: str) -> bool:
        if not identifier:
            return False
        pattern = re.compile(rf"\b{re.escape(identifier)}\b")
        return any(pattern.search(change.content or "") for change in changes)

    def analyze_removal(
        self,
        warning: Dict,
        old_file_path: str,
        new_file_path: str,
        diff_content: Optional[str] = None,
    ) -> Tuple[FixStatus, str, Optional[str]]:
        """Return (fix_status, factual_reason, selected_git_diff_text)."""
        if not os.path.isfile(old_file_path):
            return FixStatus.UNKNOWN, "父版本源文件不存在，无法进行修复分析", diff_content
        if not os.path.isfile(new_file_path):
            return FixStatus.NON_FIX, "文件在后续版本中被删除", diff_content

        old_context = self.locate_context(old_file_path, int(warning.get("line_number", 0)))
        if not old_context.parse_ok:
            return FixStatus.UNKNOWN, "父版本 Python AST 解析失败", diff_content
        new_tree, new_error = self._parse_file(new_file_path)
        if new_tree is None:
            return FixStatus.UNKNOWN, f"子版本 Python AST 解析失败: {new_error}", diff_content

        # First handle source-entity disappearance.  Because no Python refactoring
        # detector is available, renamed/moved entities can still be indistinguishable
        # from deletions here; that limitation is kept explicit in the method docs.
        for label, old_entity in (
            ("类", old_context.class_context),
            ("函数", old_context.function_context),
            ("变量/赋值实体", old_context.field_context),
        ):
            if old_entity and self.find_corresponding_entity(old_entity, new_file_path) is None:
                return FixStatus.NON_FIX, f"{label}在后续版本中未找到", diff_content

        # Warning overlaps a class/function/assignment declaration.
        declaration_entity = None
        for entity in (old_context.field_context, old_context.function_context, old_context.class_context):
            if self._warning_overlaps_declaration(warning, entity):
                declaration_entity = entity
                break
        if declaration_entity:
            new_entity = self.find_corresponding_entity(declaration_entity, new_file_path)
            if new_entity is None:
                return FixStatus.NON_FIX, "警告对应的声明实体在后续版本中未找到", diff_content
            modified = self.is_declaration_modified(declaration_entity, new_entity, old_file_path, new_file_path)
            if modified is None:
                return FixStatus.UNKNOWN, "无法比较警告对应的声明代码", diff_content
            if modified:
                return FixStatus.FIXED, "警告对应的声明发生代码修改", diff_content
            return FixStatus.NON_FIX, "警告对应的声明未发生代码修改", diff_content

        if diff_content is None:
            return FixStatus.UNKNOWN, "未获取到对应的 Git diff，无法判断修复范围内的代码变化", None

        diff_changes = self.parse_diff_content(diff_content)
        repair_scope = self.get_repair_scope(warning, old_context)
        scope_changes = self._changes_in_scope(diff_changes, repair_scope)
        if not scope_changes:
            return FixStatus.NON_FIX, "估计修复范围内没有代码修改", diff_content
        if self._only_deletions(scope_changes, diff_changes):
            return FixStatus.NON_FIX, "估计修复范围内只有代码删除", diff_content

        field = old_context.field_context
        if field and field.name:
            if self._identifier_modified(scope_changes, field.name):
                return FixStatus.FIXED, f"相关变量/字段 {field.name} 发生代码修改", diff_content
            return FixStatus.NON_FIX, f"相关变量/字段 {field.name} 未发生可见代码修改", diff_content

        warn_start, warn_end = warning_range(warning)
        if warn_start > 0 and warn_start == warn_end and old_context.function_context:
            narrowed_scope = (warn_end, old_context.function_context.end_line)
            narrowed_changes = self._changes_in_scope(diff_changes, narrowed_scope)
            if not narrowed_changes:
                return FixStatus.NON_FIX, "单行警告之后至函数结尾的范围内没有代码修改", diff_content

        return FixStatus.FIXED, "函数/修复范围内存在非纯删除的代码修改", diff_content

    # Compatibility helpers for callers that still use the old two-step interface.
    def analyze_diff_changes(
        self,
        old_file_path: str,
        new_file_path: str,
        *,
        diff_content: Optional[str] = None,
        **_: object,
    ) -> List[DiffChange]:
        del old_file_path, new_file_path
        return self.parse_diff_content(diff_content)

    def classify_removed_warning(
        self,
        warning: Dict,
        old_file_path: str,
        new_file_path: str,
        diff_changes: List[DiffChange],
    ) -> Tuple[FixStatus, str]:
        context = self.locate_context(old_file_path, int(warning.get("line_number", 0)))
        if not context.parse_ok:
            return FixStatus.UNKNOWN, "父版本 Python AST 解析失败"
        if not os.path.isfile(new_file_path):
            return FixStatus.NON_FIX, "文件在后续版本中被删除"
        scope = self.get_repair_scope(warning, context)
        relevant = self._changes_in_scope(diff_changes, scope)
        if not relevant:
            return FixStatus.NON_FIX, "估计修复范围内没有代码修改"
        if self._only_deletions(relevant, diff_changes):
            return FixStatus.NON_FIX, "估计修复范围内只有代码删除"
        return FixStatus.FIXED, "修复范围内存在代码修改"

