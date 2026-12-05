import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from matcher import run_dataset
from matching_algorithm import Matcher
from refactoring_support import RefactoringMinerRunner, parse_refactoringminer_json


def loc(path, line, description):
    return dict(filePath=path, startLine=line, endLine=line, description=description, codeElementType="STATEMENT")


def raw(kind, left, right):
    return {"commits": [{"refactorings": [{"type": kind, "leftSideLocations": left, "rightSideLocations": right}]}]}


class FullRunTests(unittest.TestCase):
    def test_disabled_cache_and_fingerprint_invalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a, b = root / 'a', root / 'b'
            a.mkdir(); b.mkdir()
            (a / 'x.py').write_text('x=1\n'); (b / 'y.py').write_text('x=1\n')
            runner = RefactoringMinerRunner(cache_dir=str(root / 'cache'))
            payload = raw('Move Method', [loc('x.py', 1, '')], [loc('y.py', 1, '')])
            with patch.object(runner, 'available', return_value=True), patch.object(runner, '_run_snapshot_pair', return_value=payload):
                self.assertEqual(len(runner.get_mappings('p', 1, 2, str(a), str(b))), 1)
            disabled = RefactoringMinerRunner(cache_dir=str(root / 'cache'), enabled=False)
            self.assertEqual(disabled.get_mappings('p', 1, 2, str(a), str(b)), [])
            self.assertEqual(disabled.last_status, 'disabled')
            cached = RefactoringMinerRunner(cache_dir=str(root / 'cache'), strict=True)
            self.assertEqual(len(cached.get_mappings('p', 1, 2, str(a), str(b))), 1)
            (b / 'y.py').write_text('x=2\n')
            changed = RefactoringMinerRunner(cache_dir=str(root / 'cache'), strict=True)
            with self.assertRaises(RuntimeError):
                changed.get_mappings('p', 1, 2, str(a), str(b))

    def test_complex_parser_roles(self):
        for kind, l, r in [
            ('Extract Method', 'extracted code from source method declaration', 'extracted code to extracted method declaration'),
            ('Extract And Move Method', 'extracted code from source method declaration', 'extracted code to extracted method declaration'),
            ('Inline Method', 'inlined code from inlined method declaration', 'inlined code in target method declaration'),
            ('Move And Inline Method', 'inlined code from inlined method declaration', 'inlined code in target method declaration'),
            ('Split Method', 'original method declaration', 'split method declaration'),
            ('Merge Method', 'merged method declaration', 'new method declaration'),
        ]:
            with self.subTest(kind=kind):
                maps = parse_refactoringminer_json(raw(kind, [loc('a.py', 1, l), loc('a.py', 2, 'unrelated')], [loc('b.py', 3, r), loc('b.py', 4, 'unrelated')]))
                self.assertEqual(len(maps), 1)
                self.assertEqual(maps[0].right.start_line, 3)

    def test_complex_match_unique_and_no_location_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); a = root/'a'; b=root/'b'; a.mkdir(); b.mkdir()
            (a/'a.py').write_text('print(1)\n'); (b/'b.py').write_text('print(1)\nprint(2)\nprint(1)\n')
            maps = parse_refactoringminer_json(raw('Extract Method', [loc('a.py',1,'extracted code from source method declaration')], [loc('b.py',i,'extracted code to extracted method declaration') for i in (1,2,3)]))
            def w(uid, path, line):
                return dict(unique_id=uid, filename=path, line_number=line, line_range=[line], test_id='R')
            p = w('p','a.py',1); c = w('c','b.py',1); wrong = w('wrong','b.py',2); dup = w('dup','b.py',3)
            matcher = Matcher()
            def match(children):
                return matcher.match_warnings_between_versions([p], children, str(a), str(b), refactorings=maps)['matched_pairs']
            self.assertEqual(match([c,wrong])[0]['match_type'], 'refactoring_complex_snippet')
            self.assertEqual(match([wrong]), [])
            self.assertEqual(match([c,dup]), [])

    def test_strict_malformed_warning_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'bandit_bad.json'; path.write_text('{')
            with self.assertRaises(ValueError):
                Matcher().load_warnings(str(path), strict=True)

    def test_strict_full_six_versions_and_ablation(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            root = Path(tmp); warnings=root/'warning_set'/'bandit'/'ansible'; warnings.mkdir(parents=True)
            source=root/'source_code'/'ansible'; (source/'diffs').mkdir(parents=True)
            for i in range(1,7):
                version=f'ansible-{i}.0'; folder=source/version; folder.mkdir()
                (folder/'a.py').write_text('print(1)\n')
                (warnings/f'bandit_{version}.json').write_text(json.dumps([dict(tool='bandit',project_name='ansible',project_version=f'{i}.0',file='a.py',line=1,rule_id='R',id=f'w{i}')]))
                for j in range(1,i):
                    (source/'diffs'/f'v{j}-v{i}.diff').write_text('')
            with patch.object(RefactoringMinerRunner, 'available', return_value=True), patch.object(RefactoringMinerRunner, '_run_snapshot_pair', return_value={'commits':[{'refactorings':[]}]}) as mine:
                self.assertTrue(run_dataset(str(root), ['bandit'], ['ansible'], strict=True, output_root=str(root/'on')))
                self.assertEqual(mine.call_count,5)
                self.assertTrue(run_dataset(str(root), ['bandit'], ['ansible'], strict=True, enable_refactoring=False, output_root=str(root/'off')))
                self.assertEqual(mine.call_count,5)
            for name, status in [('on','ok'),('off','disabled')]:
                report=json.loads((root/name/'run_report.json').read_text(encoding="utf-8"))
                self.assertEqual(report['status'],'complete')
                self.assertEqual(report['jobs'][0]['refactoring']['pair_status_counts'],{status:5})
                self.assertEqual(report['jobs'][0]['statistics']['total_warnings'],5)
                self.assertEqual(report['jobs'][0]['statistics']['total_false_positives'],5)
            (source/'diffs'/'v1-v2.diff').unlink()
            self.assertFalse(run_dataset(str(root), ['bandit'], ['ansible'], strict=True, output_root=str(root/'bad'), preflight_only=True))
            self.assertEqual(json.loads((root/'bad'/'run_report.json').read_text(encoding="utf-8"))['status'],'input_failed')

    def test_empty_child_keeps_identity_fix_target(self):
        mapping = parse_refactoringminer_json(raw('Move Method',[loc('a.py',1,'')],[loc('b.py',1,'')]))
        result=Matcher().match_warnings_between_versions([dict(unique_id='p',filename='a.py',line_number=1,line_range=[1],test_id='R')],[],'unused','unused',refactorings=mapping)
        self.assertEqual(result['refactoring_target_paths'],{'p':'b.py'})


if __name__ == '__main__':
    unittest.main()
