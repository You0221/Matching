import os
import tempfile
import unittest
from unittest.mock import patch

from diff_generator import DiffGenerator
from diff_matcher import LocationMatcher
from fix_analyzer import ASTFixAnalyzer, FixStatus
from matching_algorithm import Matcher
from refactoring_support import RefactoringLocation, RefactoringMapping, RefactoringMinerRunner, parse_refactoringminer_json


class RefactorTests(unittest.TestCase):
    def test_original_id_is_preserved_and_internal_id_is_unique(self):
        matcher = Matcher()
        items = [
            {"tool": "semgrep", "project_name": "p", "project_version": "1", "rule_id": "r", "rule_name": "r", "file": "a.py", "line": 1, "id": "same", "extra": {"start_col": 1}},
            {"tool": "semgrep", "project_name": "p", "project_version": "1", "rule_id": "r", "rule_name": "r", "file": "a.py", "line": 1, "id": "same", "extra": {"start_col": 7}},
        ]
        converted = matcher._convert_semgrep(items)
        self.assertEqual(converted[0]["original_id"], "same")
        self.assertEqual(converted[1]["original_id"], "same")
        self.assertNotEqual(converted[0]["unique_id"], converted[1]["unique_id"])

    def test_location_hungarian_uses_git_myers_range_mapping(self):
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(pdir); os.makedirs(cdir)
            parent_file = os.path.join(pdir, "a.py")
            child_file = os.path.join(cdir, "a.py")
            with open(parent_file, "w", encoding="utf-8") as f:
                f.write("x=0\nprint('a')\nprint('b')\n")
            with open(child_file, "w", encoding="utf-8") as f:
                f.write("# new\n# new2\nx=0\nprint('a')\nprint('b')\n")

            mapper = LocationMatcher()
            opcodes = mapper.get_myers_range_mapping(
                parent_file, child_file,
                ["x=0", "print('a')", "print('b')"],
                ["# new", "# new2", "x=0", "print('a')", "print('b')"],
            )
            self.assertTrue(opcodes)
            self.assertTrue(all(op.get("source") == "git_myers" for op in opcodes))

            parent = [{"unique_id":"p1","filename":"a.py","test_id":"R","line_number":2,"line_range":[2],"col_offset":0,"end_col_offset":10,"tool":"bandit"}]
            child = [{"unique_id":"c1","filename":"a.py","test_id":"R","line_number":4,"line_range":[4],"col_offset":0,"end_col_offset":10,"tool":"bandit"}]
            result = Matcher().match_warnings_between_versions(parent, child, pdir, cdir)
            self.assertEqual(len(result["false_positives"]), 1)
            self.assertIn(result["false_positives"][0]["match_type"], {"location", "location_and_snippet"})

    def test_git_diff_range_mapping_separates_context_from_changes(self):
        parent = ["a", "old", "c", "d"]
        child = ["a", "new", "c", "d"]
        full_diff = (
            "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
            "@@ -1,4 +1,4 @@\n"
            " a\n-old\n+new\n c\n d\n"
        )
        opcodes = LocationMatcher().get_git_diff_opcodes(full_diff, "a.py", parent, child)
        tags = [op["tag"] for op in opcodes]
        self.assertEqual(tags, ["equal", "replace", "equal"])
        self.assertEqual(opcodes[1]["parent_range"], (2, 2))
        self.assertEqual(opcodes[1]["child_range"], (2, 2))

    def test_snippet_uses_precise_columns_when_available(self):
        matcher = Matcher()
        parent_content = "a = dangerous(x) + 1\n"
        child_content = "b = dangerous(x) + 2\n"
        # Semgrep columns are one-based and end is the exclusive position.
        parent = {"tool":"semgrep","test_id":"R","line_number":1,"line_range":[1],"col_offset":5,"end_col_offset":17}
        child = {"tool":"semgrep","test_id":"R","line_number":1,"line_range":[1],"col_offset":5,"end_col_offset":17}
        self.assertEqual(matcher.get_source_location_snippet(parent, parent_content), "dangerous(x)")
        self.assertEqual(matcher.get_source_location_snippet(child, child_content), "dangerous(x)")
        self.assertTrue(matcher.snippet_matching(parent, child, parent_content, child_content))

    def test_no_standalone_rename_mapping_for_short_context(self):
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(os.path.join(pdir, "old")); os.makedirs(os.path.join(cdir, "new"))
            text = "def f():\n    return 1\n"
            with open(os.path.join(pdir, "old", "a.py"), "w", encoding="utf-8") as f:
                f.write(text)
            with open(os.path.join(cdir, "new", "b.py"), "w", encoding="utf-8") as f:
                f.write(text)
            parent = [{"unique_id":"p1","filename":"old/a.py","test_id":"R","line_number":2,"line_range":[2],"col_offset":4,"end_col_offset":12,"tool":"bandit"}]
            child = [{"unique_id":"c1","filename":"new/b.py","test_id":"R","line_number":2,"line_range":[2],"col_offset":4,"end_col_offset":12,"tool":"bandit"}]
            result = Matcher().match_warnings_between_versions(parent, child, pdir, cdir)
            # No rename pre-mapping is performed. The file is too short for the
            # SOTA 100-token directional Hash, so this intentionally stays unmatched.
            self.assertEqual(len(result["false_positives"]), 0)
            self.assertEqual(len(result["true_positives"]), 1)
            self.assertEqual(result.get("path_map"), {})


    def test_refactoringminer_json_parser_and_cross_file_mapping(self):
        raw = {
            "commits": [{
                "refactorings": [{
                    "type": "Move And Rename Method",
                    "description": "Move And Rename Method f to g",
                    "leftSideLocations": [{
                        "filePath": "old/a.py", "startLine": 1, "endLine": 3,
                        "startColumn": 1, "endColumn": 10,
                        "codeElementType": "METHOD_DECLARATION",
                        "description": "original method declaration", "codeElement": "f"
                    }],
                    "rightSideLocations": [{
                        "filePath": "new/b.py", "startLine": 10, "endLine": 12,
                        "startColumn": 1, "endColumn": 10,
                        "codeElementType": "METHOD_DECLARATION",
                        "description": "moved and renamed method declaration", "codeElement": "g"
                    }]
                }]
            }]
        }
        mappings = parse_refactoringminer_json(raw)
        self.assertEqual(len(mappings), 1)
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(os.path.join(pdir, "old")); os.makedirs(os.path.join(cdir, "new"))
            with open(os.path.join(pdir, "old", "a.py"), "w", encoding="utf-8") as f:
                f.write("def f():\n    danger(x)\n    return x\n")
            with open(os.path.join(cdir, "new", "b.py"), "w", encoding="utf-8") as f:
                f.write("\n" * 9 + "def g():\n    danger(x)\n    return x\n")
            parent = [{"unique_id":"p1","filename":"old/a.py","test_id":"R","line_number":2,"line_range":[2]}]
            child = [{"unique_id":"c1","filename":"new/b.py","test_id":"R","line_number":11,"line_range":[11]}]
            result = Matcher().match_warnings_between_versions(parent, child, pdir, cdir, refactorings=mappings)
            self.assertEqual(len(result["false_positives"]), 1)
            self.assertTrue(result["false_positives"][0]["match_type"].startswith("refactoring_"))
            self.assertEqual(result["refactoring_target_paths"]["p1"], "new/b.py")

    def test_refactoring_information_does_not_force_match_without_location_or_snippet_evidence(self):
        mapping = RefactoringMapping(
            type="Move Method", description="move",
            left=RefactoringLocation("old.py", 1, 5),
            right=RefactoringLocation("new.py", 20, 24),
        )
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(pdir); os.makedirs(cdir)
            with open(os.path.join(pdir, "old.py"), "w", encoding="utf-8") as f:
                f.write("a\nb\nc\nd\ne\n")
            with open(os.path.join(cdir, "new.py"), "w", encoding="utf-8") as f:
                f.write("x\n" * 30)
            parent = [{"unique_id":"p1","filename":"old.py","test_id":"R","line_number":2,"line_range":[2]}]
            child = [{"unique_id":"c1","filename":"new.py","test_id":"R","line_number":24,"line_range":[24]}]
            result = Matcher(matching_threshold=1).match_warnings_between_versions(parent, child, pdir, cdir, refactorings=[mapping])
            self.assertEqual(len(result["false_positives"]), 0)
            self.assertEqual(result["refactoring_target_paths"]["p1"], "new.py")


    def test_refactoringminer_runner_snapshot_bridge_and_cache(self):
        if os.name == "nt":
            self.skipTest("fake shell executable test is POSIX-only")
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(pdir); os.makedirs(cdir)
            with open(os.path.join(pdir, "a.py"), "w", encoding="utf-8") as f:
                f.write("def f():\n    return 1\n")
            with open(os.path.join(cdir, "b.py"), "w", encoding="utf-8") as f:
                f.write("def g():\n    return 1\n")
            fake = os.path.join(root, "RefactoringMiner")
            payload = '{"commits":[{"refactorings":[{"type":"Move And Rename Method","description":"x","leftSideLocations":[{"filePath":"a.py","startLine":1,"endLine":2,"codeElementType":"METHOD_DECLARATION"}],"rightSideLocations":[{"filePath":"b.py","startLine":1,"endLine":2,"codeElementType":"METHOD_DECLARATION"}]}]}]}'
            with open(fake, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\n")
                f.write('out=""\nwhile [ $# -gt 0 ]; do if [ "$1" = "-json" ]; then shift; out="$1"; fi; shift; done\n')
                f.write('cat > "$out" <<\'EOF\'\n' + payload + "\nEOF\n")
            os.chmod(fake, 0o755)
            runner = RefactoringMinerRunner(fake, os.path.join(root, "cache"))
            mappings = runner.get_mappings("p", 1, 2, pdir, cdir)
            self.assertEqual(len(mappings), 1)
            cache = os.path.join(root, "cache", "p", "v1-v2.json")
            self.assertTrue(os.path.isfile(cache))
            # Cache must remain usable even if the executable disappears.
            os.remove(fake)
            cached = runner.get_mappings("p", 1, 2, pdir, cdir)
            self.assertEqual(len(cached), 1)


    def test_windows_batch_command_bypasses_bat_with_java_classpath_wildcard(self):
        with tempfile.TemporaryDirectory() as root:
            bin_dir = os.path.join(root, "bin")
            lib_dir = os.path.join(root, "lib")
            os.makedirs(bin_dir); os.makedirs(lib_dir)
            bat = os.path.join(bin_dir, "RefactoringMiner.bat")
            java = os.path.join(root, "java.exe")
            with open(bat, "w", encoding="utf-8") as f:
                f.write("@echo off\n")
            with open(java, "w", encoding="utf-8") as f:
                f.write("fake")
            runner = RefactoringMinerRunner(
                executable=bat,
                cache_dir=os.path.join(root, "cache"),
                java_executable=java,
            )
            with patch("refactoring_support.os.name", "nt"):
                cmd = runner._build_refactoringminer_command(["-h"])
            self.assertEqual(cmd[0], os.path.abspath(java))
            self.assertEqual(cmd[1], "-cp")
            self.assertEqual(cmd[2], os.path.join(lib_dir, "*"))
            self.assertEqual(cmd[3], "org.refactoringminer.RefactoringMiner")
            self.assertEqual(cmd[4:], ["-h"])

    def test_failed_refactoring_cache_is_retried(self):
        if os.name == "nt":
            self.skipTest("fake shell executable test is POSIX-only")
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(pdir); os.makedirs(cdir)
            with open(os.path.join(pdir, "a.py"), "w", encoding="utf-8") as f:
                f.write("def f():\n    return 1\n")
            with open(os.path.join(cdir, "b.py"), "w", encoding="utf-8") as f:
                f.write("def g():\n    return 1\n")

            cache_dir = os.path.join(root, "cache")
            project_cache = os.path.join(cache_dir, "p")
            os.makedirs(project_cache)
            with open(os.path.join(project_cache, "v1-v2.json"), "w", encoding="utf-8") as f:
                json_payload = {
                    "status": "error",
                    "error": "old launch failure",
                    "mappings": [],
                }
                import json
                json.dump(json_payload, f)

            fake = os.path.join(root, "RefactoringMiner")
            payload = '{"commits":[{"refactorings":[{"type":"Move And Rename Method","description":"x","leftSideLocations":[{"filePath":"a.py","startLine":1,"endLine":2,"codeElementType":"METHOD_DECLARATION"}],"rightSideLocations":[{"filePath":"b.py","startLine":1,"endLine":2,"codeElementType":"METHOD_DECLARATION"}]}]}]}'
            with open(fake, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\n")
                f.write('out=""\nwhile [ $# -gt 0 ]; do if [ "$1" = "-json" ]; then shift; out="$1"; fi; shift; done\n')
                f.write('cat > "$out" <<\'EOF\'\n' + payload + "\nEOF\n")
            os.chmod(fake, 0o755)

            runner = RefactoringMinerRunner(fake, cache_dir)
            mappings = runner.get_mappings("p", 1, 2, pdir, cdir)
            self.assertEqual(len(mappings), 1)

    @staticmethod
    def _long_token_file(suffix: str) -> str:
        # The warning starts at token 1, so the right-hand SOTA hash uses the first
        # 100 tokens.  A later suffix changes the file hash without changing h_right.
        prefix = " ".join(f"t{i}" for i in range(130))
        return prefix + " " + suffix + "\n"

    def test_hash_fallback_matches_unique_sota_hash(self):
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(pdir); os.makedirs(cdir)
            with open(os.path.join(pdir, "old.py"), "w", encoding="utf-8") as f:
                f.write(self._long_token_file("parent_suffix"))
            with open(os.path.join(cdir, "new.py"), "w", encoding="utf-8") as f:
                f.write(self._long_token_file("child_suffix"))
            parent = [{"unique_id":"p1","filename":"old.py","test_id":"R","line_number":1,"line_range":[1]}]
            child = [{"unique_id":"c1","filename":"new.py","test_id":"R","line_number":1,"line_range":[1]}]
            result = Matcher().match_warnings_between_versions(parent, child, pdir, cdir)
            self.assertEqual(len(result["false_positives"]), 1)
            self.assertEqual(result["false_positives"][0]["match_type"], "hash")

    def test_hash_fallback_excludes_ambiguous_duplicate_hashes(self):
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(pdir); os.makedirs(cdir)
            with open(os.path.join(pdir, "old.py"), "w", encoding="utf-8") as f:
                f.write(self._long_token_file("parent_suffix"))
            for name, suffix in (("first.py", "child_one"), ("second.py", "child_two")):
                with open(os.path.join(cdir, name), "w", encoding="utf-8") as f:
                    f.write(self._long_token_file(suffix))
            parent = [{"unique_id":"p1","filename":"old.py","test_id":"R","line_number":1,"line_range":[1]}]
            child = [
                {"unique_id":"c1","filename":"first.py","test_id":"R","line_number":1,"line_range":[1]},
                {"unique_id":"c2","filename":"second.py","test_id":"R","line_number":1,"line_range":[1]},
            ]
            result = Matcher().match_warnings_between_versions(parent, child, pdir, cdir)
            self.assertEqual(len(result["false_positives"]), 0)
            self.assertEqual(len(result["true_positives"]), 1)

    def test_diff_generator_reads_prebuilt_git_diff_and_does_not_write_warning_file(self):
        with tempfile.TemporaryDirectory() as root:
            project = os.path.join(root, "project")
            old_dir = os.path.join(project, "1.0")
            new_dir = os.path.join(project, "2.0")
            diff_dir = os.path.join(project, "diffs")
            os.makedirs(old_dir); os.makedirs(new_dir); os.makedirs(diff_dir)
            old_file = os.path.join(old_dir, "a.py")
            new_file = os.path.join(new_dir, "a.py")
            with open(old_file, "w", encoding="utf-8") as f:
                f.write("def f():\n    x = 1\n    return x\n")
            with open(new_file, "w", encoding="utf-8") as f:
                f.write("def f():\n    x = 2\n    return x\n")
            diff_text = (
                "diff --git a/a.py b/a.py\n"
                "index 1111111..2222222 100644\n"
                "--- a/a.py\n"
                "+++ b/a.py\n"
                "@@ -1,3 +1,3 @@\n"
                " def f():\n"
                "-    x = 1\n"
                "+    x = 2\n"
                "     return x\n"
            )
            with open(os.path.join(diff_dir, "v1-v2.diff"), "w", encoding="utf-8") as f:
                f.write(diff_text)
            analyzer = ASTFixAnalyzer()
            generator = DiffGenerator(analyzer=analyzer)
            snippet = generator.generate_diff(
                "a.py", 2, old_dir, new_dir,
                old_version_index=1, new_version_index=2,
                warning_dict={"line_number": 2, "line_range": [2]},
            )
            self.assertIn("-    x = 1", snippet)
            self.assertIn("+    x = 2", snippet)
            self.assertFalse(os.path.exists(os.path.join(root, "results", "diffs")))

    def test_fix_analyzer_uses_git_diff_and_reason_is_factual(self):
        with tempfile.TemporaryDirectory() as root:
            old = os.path.join(root, "old.py")
            new = os.path.join(root, "new.py")
            with open(old, "w", encoding="utf-8") as f:
                f.write("def f():\n    x = 1\n    return x\n")
            with open(new, "w", encoding="utf-8") as f:
                f.write("def f():\n    x = 2\n    return x\n")
            diff_text = (
                "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
                "@@ -1,3 +1,3 @@\n def f():\n-    x = 1\n+    x = 2\n     return x\n"
            )
            warning = {"line_number":2, "line_range":[2]}
            analyzer = ASTFixAnalyzer()
            status, reason, returned_diff = analyzer.analyze_removal(warning, old, new, diff_content=diff_text)
            self.assertEqual(status, FixStatus.FIXED)
            self.assertTrue(returned_diff)
            self.assertNotIn("论文", reason)
            self.assertIn("修改", reason)


if __name__ == "__main__":
    unittest.main()
