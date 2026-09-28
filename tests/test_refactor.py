import os
import tempfile
import unittest

from diff_generator import DiffGenerator
from fix_analyzer import ASTFixAnalyzer, FixStatus
from matching_algorithm import Matcher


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

    def test_location_hungarian_handles_line_shift(self):
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(pdir); os.makedirs(cdir)
            with open(os.path.join(pdir, "a.py"), "w", encoding="utf-8") as f:
                f.write("x=0\nprint('a')\nprint('b')\n")
            with open(os.path.join(cdir, "a.py"), "w", encoding="utf-8") as f:
                f.write("# new\n# new2\nx=0\nprint('a')\nprint('b')\n")
            parent = [{"unique_id":"p1","filename":"a.py","test_id":"R","line_number":2,"line_range":[2],"col_offset":0,"end_col_offset":1}]
            child = [{"unique_id":"c1","filename":"a.py","test_id":"R","line_number":4,"line_range":[4],"col_offset":0,"end_col_offset":1}]
            result = Matcher().match_warnings_between_versions(parent, child, pdir, cdir)
            self.assertEqual(len(result["false_positives"]), 1)
            self.assertIn(result["false_positives"][0]["match_type"], {"location", "location_and_snippet"})

    def test_exact_content_rename_only(self):
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(os.path.join(pdir, "old")); os.makedirs(os.path.join(cdir, "new"))
            text = "def f():\n    return 1\n"
            with open(os.path.join(pdir, "old", "a.py"), "w", encoding="utf-8") as f:
                f.write(text)
            with open(os.path.join(cdir, "new", "b.py"), "w", encoding="utf-8") as f:
                f.write(text)
            parent = [{"unique_id":"p1","filename":"old/a.py","test_id":"R","line_number":2,"line_range":[2],"col_offset":4,"end_col_offset":12}]
            child = [{"unique_id":"c1","filename":"new/b.py","test_id":"R","line_number":2,"line_range":[2],"col_offset":4,"end_col_offset":12}]
            result = Matcher().match_warnings_between_versions(parent, child, pdir, cdir)
            self.assertEqual(result["false_positives"][0]["match_type"], "rename_exact")
            self.assertEqual(result["path_map"]["old/a.py"]["new_path"], "new/b.py")
            self.assertNotIn("similarity", result["path_map"]["old/a.py"])

    def test_hash_fallback_is_sota_first_match(self):
        with tempfile.TemporaryDirectory() as root:
            pdir, cdir = os.path.join(root, "p"), os.path.join(root, "c")
            os.makedirs(pdir); os.makedirs(cdir)
            # Different filenames prevent same-path matching.  Identical local context
            # makes both children hash candidates; SOTA-style fallback picks the first.
            with open(os.path.join(pdir, "old.py"), "w", encoding="utf-8") as f:
                f.write("a=1\nb=2\nc=3\nprint(x)\nd=4\ne=5\nf=6\n")
            for name in ("first.py", "second.py"):
                with open(os.path.join(cdir, name), "w", encoding="utf-8") as f:
                    f.write("a=1\nb=2\nc=3\nprint(x)\nd=4\ne=5\nf=6\n")
            parent = [{"unique_id":"p1","filename":"old.py","test_id":"R","line_number":4,"line_range":[4]}]
            child = [
                {"unique_id":"c1","filename":"first.py","test_id":"R","line_number":4,"line_range":[4]},
                {"unique_id":"c2","filename":"second.py","test_id":"R","line_number":4,"line_range":[4]},
            ]
            # Exact-content rename mapping is deliberately ambiguous (two identical
            # destination files), so the warning reaches the hash fallback.
            result = Matcher().match_warnings_between_versions(parent, child, pdir, cdir)
            self.assertEqual(result["false_positives"][0]["match_type"], "hash")
            self.assertEqual(result["false_positives"][0]["child_warning"]["unique_id"], "c1")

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
