"""Lifecycle regression tests; synthetic reports use the real two-version matcher."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fix_analyzer import FixStatus
from matcher import FixMatcher, run_dataset
from refactoring_support import RefactoringMinerRunner
from warning_export import compact_warning

BASE_FIELDS = {
    'id', 'tool', 'project_name', 'version', 'commit_id', 'rule_id', 'rule_name',
    'message', 'origin_version', 'disappeared_version', 'cwe', 'path', 'line_number',
    'slice', 'label', 'fix_status', 'fix_reason', 'diff',
}

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'source_code' / 'ansible'
        self.reports = self.root / 'warning_set' / 'bandit' / 'ansible'
        self.reports.mkdir(parents=True)
        (self.source / 'diffs').mkdir(parents=True)
        # R1 vanishes at V4, reappears V5; R2 persists through V6 with
        # repeated raw IDs; R3 is introduced at V2 then vanishes at V3;
        # R4 is last-only. All files are unchanged; real Exact matches.
        self.files = []
        for i in range(1, 7):
            name = f'ansible-{i}.0'
            directory = self.source / name
            directory.mkdir()
            (directory/'a.py').write_text('x = 1\ny = 2\nz = 3\nw = 4\n', encoding='utf-8')
            rows = [(f'A{i}', 'R1', 1)] if i != 4 else []
            rows += [('same', 'R2', 2)]
            if i == 2:
                rows += [('new', 'R3', 3)]
            if i == 6:
                rows += [('last-only', 'R4', 4)]
            path = self.reports / f'bandit_{name}.json'
            path.write_text(json.dumps([dict(id=uid, tool='bandit', project_name='ansible',
                project_version=f'{i}.0', file='a.py', line=line, rule_id=rule) for uid, rule, line in rows]), encoding='utf-8')
            self.files.append(str(path))
            if i > 1:
                (self.source/'diffs'/f'v{i-1}-v{i}.diff').write_text('', encoding='utf-8')

    def run_lifecycle(self, fix_status=FixStatus.NON_FIX, *, raise_fix=False):
        matcher = FixMatcher(enable_refactoring=False, strict=True)
        out = self.root/'out'
        with contextlib.redirect_stdout(io.StringIO()), \
                patch.object(matcher.diff_generator, 'generate_diff', return_value='terminal diff') as diff, \
                patch.object(matcher, 'analyze_fix_status', return_value=(fix_status, 'auxiliary only', 'terminal diff'),
                             side_effect=RuntimeError('synthetic fix exception') if raise_fix else None) as fix, \
                patch.object(matcher, 'match_warnings_between_versions', wraps=matcher.match_warnings_between_versions) as match:
            result, versions = matcher.run_matching(self.files, str(self.source), str(out))
        rows = json.loads((out/'project_all_warnings.json').read_text(encoding='utf-8'))['warnings']
        return result, rows, fix, diff, match

    def test_chain_disappearance_persistence_reappearance_and_schema(self):
        result, rows, fix, diff, match = self.run_lifecycle()
        by_id = {r['id']: r for r in rows if r['id'] != 'same'}
        self.assertEqual(match.call_count, 5)
        self.assertEqual(fix.call_count, 2)
        self.assertEqual(diff.call_count, 2)
        self.assertEqual({c.args[0]['original_id'] for c in fix.call_args_list}, {'A3', 'new'})
        self.assertEqual({(c.kwargs['old_version_index'], c.kwargs['new_version_index']) for c in diff.call_args_list}, {(3,4),(2,3)})
        expected_members = [{'version':f'ansible-{i}.0','warning_id':f'A{i}'} for i in (1,2,3)]
        for i in (1,2,3):
            row = by_id[f'A{i}']
            self.assertEqual(row['version'], f'ansible-{i}.0')
            self.assertEqual(row['label'], 'true_positive')
            self.assertEqual(row['origin_version'], 'ansible-1.0')
            self.assertEqual(row['disappeared_version'], 'ansible-4.0')
            self.assertEqual(row['fix_status'], 'non_fix')
            self.assertEqual(row['diff'], 'terminal diff')
            self.assertEqual(row['match_history'], expected_members)
            self.assertEqual(row['match_types'], ['exact','exact'])
            self.assertEqual(row['match_history'][-1], {'version':'ansible-3.0','warning_id':'A3'})
            self.assertEqual(row['match_history'], by_id['A1']['match_history'])
        self.assertEqual(by_id['new']['match_history'], [{'version':'ansible-2.0','warning_id':'new'}])
        self.assertEqual(by_id['new']['match_types'], [])
        self.assertEqual(by_id['new']['label'], 'true_positive')
        self.assertEqual(by_id['A5']['label'], 'false_positive')
        self.assertEqual(by_id['A5']['origin_version'], 'ansible-5.0')
        self.assertEqual([m['warning_id'] for m in by_id['A5']['match_history']], ['A5','A6'])
        persistent = [r for r in rows if r['id']=='same']
        self.assertEqual(len(persistent), 5)
        self.assertEqual(len({r['version'] for r in persistent}), 5)
        self.assertEqual(len([t for t in result['all_warnings'].values() if t['warning']['original_id'] == 'same']), 6)
        for row in persistent:
            self.assertEqual(row['label'], 'false_positive')
            self.assertEqual(len(row['match_history']), 6)
            self.assertIsNone(row['fix_status'])
            self.assertIsNone(row['disappeared_version'])
        for row in rows:
            self.assertEqual(set(row), BASE_FIELDS | {'match_history','match_types'})
            self.assertEqual(compact_warning(row), row)
            self.assertEqual(len(row['match_types']),len(row['match_history'])-1)
            self.assertTrue(all(set(m) == {'version','warning_id'} for m in row['match_history']))
            self.assertNotEqual(row['version'], 'ansible-6.0')
        self.assertNotIn('last-only', by_id)
        self.assertEqual(result['overall_statistics'], dict(total_warnings=10,total_true_positives=4,total_false_positives=6))
        self.assertEqual(result['global_fix_statistics'], dict(fixed=0, non_fix=4, unknown=0))
        self.assertEqual(result['global_refactoring_statistics']['pair_status_counts'], {'disabled':5})

    def test_fix_status_and_exception_do_not_affect_labels(self):
        for status, raises in [(FixStatus.FIXED,False),(FixStatus.UNKNOWN,False),(FixStatus.NON_FIX,True)]:
            with self.subTest(status=status, raises=raises):
                _, rows, fix, _, _ = self.run_lifecycle(status,raise_fix=raises)
                tp = [r for r in rows if r['label']=='true_positive']
                self.assertEqual(len(tp),4)
                self.assertEqual({r['fix_status'] for r in tp},{'unknown' if raises else status.value})
                self.assertEqual(fix.call_count,2)

    def test_empty_report_breaks_chain(self):
        Path(self.files[2]).write_text('[]',encoding='utf-8')
        _, rows, _, _, match = self.run_lifecycle()
        a1 = next(r for r in rows if r['id']=='A1')
        self.assertEqual(a1['disappeared_version'],'ansible-3.0')
        self.assertEqual([m['warning_id'] for m in a1['match_history']],['A1','A2'])
        self.assertEqual(match.call_count,5)

    def test_strict_only_requires_adjacent_diffs_and_cache_isolated(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(RefactoringMinerRunner,'available',return_value=True), \
                patch.object(RefactoringMinerRunner,'_run_snapshot_pair',return_value={'commits':[{'refactorings':[]}]}) as mine:
            self.assertTrue(run_dataset(str(self.root),['bandit'],['ansible'],strict=True,output_root=str(self.root/'strict')))
            self.assertEqual(mine.call_count,5)
            self.assertTrue(run_dataset(str(self.root),['bandit'],['ansible'],strict=True,output_root=str(self.root/'strict2')))
            self.assertEqual(mine.call_count,5)
        self.assertTrue((self.root/'refactoring_cache_lifecycle_v4').is_dir())
        self.assertFalse((self.root/'refactoring_cache_v2').exists())
        report = json.loads((self.root/'strict'/'run_report.json').read_text(encoding='utf-8'))
        self.assertEqual(report['jobs'][0]['expected_pair_count'],5)
        self.assertEqual([(p['parent_index'],p['child_index']) for p in report['jobs'][0]['refactoring']['pairs']],[(i,i+1) for i in range(1,6)])

    def test_legacy_baseline_retains_all_pairs_and_schema(self):
        from matcher_direct import run_dataset as run_direct
        for i in range(1,7):
            for j in range(i+1,7):
                (self.source/'diffs'/f'v{i}-v{j}.diff').write_text('', encoding='utf-8')
        with contextlib.redirect_stdout(io.StringIO()), patch.object(RefactoringMinerRunner,'available',return_value=True), \
                patch.object(RefactoringMinerRunner,'_run_snapshot_pair',return_value={'commits':[{'refactorings':[]}]}) as mine:
            self.assertTrue(run_direct(str(self.root),['bandit'],['ansible'],strict=True,
                output_root=str(self.root/'direct'),refactoring_cache_dir=str(self.root/'baseline_cache')))
            self.assertEqual(mine.call_count,15)
        report=json.loads((self.root/'direct'/'run_report.json').read_text(encoding='utf-8'))
        self.assertEqual(report['tracking_mode'],'fixed_origin_direct')
        self.assertEqual(report['jobs'][0]['expected_pair_count'],15)
        rows=json.loads((self.root/'direct'/'all_warnings.json').read_text(encoding='utf-8'))['warnings']
        self.assertTrue(all(set(row)==BASE_FIELDS | {'match_types'} for row in rows))

    def test_detector_failure_is_not_a_tp(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(RefactoringMinerRunner,'available',return_value=True), \
                patch.object(RefactoringMinerRunner,'_run_snapshot_pair',return_value={'commits':[]}):
            self.assertFalse(run_dataset(str(self.root),['bandit'],['ansible'],strict=True,output_root=str(self.root/'failed')))
        report=json.loads((self.root/'failed'/'run_report.json').read_text(encoding='utf-8'))
        self.assertEqual(report['status'],'incomplete')
        self.assertFalse((self.root/'failed'/'bandit'/'ansible'/'project_all_warnings.json').exists())

if __name__=='__main__':
    unittest.main()
