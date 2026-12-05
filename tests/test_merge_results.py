import contextlib
import io
import json
import tempfile
import unittest
from itertools import combinations
from pathlib import Path

from merge_results import merge, ORDER
from project_config import TOOLS
from warning_export import BASE_FIELDS, DIRECT_FIELDS, PUBLIC_FIELDS, compact_direct_warning


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding='utf-8')


def fixture(root, mode, nested=True):
    groups = [(root / p, [p]) for p in ORDER] if nested else [(root, ORDER)]
    for folder, projects in groups:
        jobs, rows = [], []
        for p in projects:
            for t in TOOLS:
                indices = [1, 2, 3, 4, 6] if (p,t) == ('celery','pylint') else list(range(1,7))
                pairs = list(combinations(indices,2) if mode == 'direct' else zip(indices,indices[1:]))
                jobs.append(dict(project=p,tool=t,status='complete',source_indices=indices,expected_pair_count=len(pairs),
                    refactoring={'pairs':[dict(parent_index=i,child_index=j,status='cache_hit') for i,j in pairs]},
                    statistics=dict(total_warnings=1,total_true_positives=1,total_false_positives=0)))
                row = dict.fromkeys(BASE_FIELDS)
                row.update(id='A',project_name=p,tool=t,version='v1',label='true_positive')
                if mode == 'direct':
                    row.update(match_history=[dict(match_type='exact',status='false_positive'),dict(match_type='exact',status='false_positive'),dict(match_type='none',status='unknown')],unique_id='internal')
                else:
                    row.update(members=[dict(version='v1',warning_id='A'),dict(version='v2',warning_id='B')],match_types=['exact'],unique_id='internal')
                rows.append(row)
        report = dict(status='complete',strict=True,refactoring_enabled=True,jobs=jobs)
        if mode == 'lifecycle': report['tracking_mode']='adjacent_lifecycle'
        write(folder/'run_report.json', report)
        write(folder/'all_warnings.json',dict(warnings=rows,statistics=dict(total=len(rows),true_positives=len(rows),false_positives=0)))


class MergeTests(unittest.TestCase):
    def test_modes_and_verify(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            for mode,nested,fields in [('direct',True,DIRECT_FIELDS),('lifecycle',False,PUBLIC_FIELDS)]:
                root=Path(d)/mode; out=Path(d)/(mode+'.json')
                fixture(root,mode,nested)
                stats=merge(root,out,mode)
                self.assertEqual(stats['warnings'],50)
                rows=json.loads(out.read_text(encoding='utf-8'))
                self.assertTrue(all(set(r)==set(fields) for r in rows))
                if mode=='direct':
                    self.assertEqual(rows[0]['match_types'],['exact','exact'])
                    self.assertNotIn('match_history',rows[0])
                    self.assertEqual(compact_direct_warning(rows[0]),rows[0])
                write(out,list(reversed(rows)))
                self.assertEqual(merge(root,out,mode,True)['warnings'],50)
                rows[0]['label']='false_positive';write(out,rows)
                with self.assertRaises(ValueError): merge(root,out,mode,True)
    def test_incomplete_or_wrong_pair_never_publishes(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            root=Path(d)/'old';out=Path(d)/'output.json';fixture(root,'direct')
            p=root/ORDER[-1]/'run_report.json';r=json.loads(p.read_text());r['jobs'][0]['refactoring']['pairs'].pop();write(p,r)
            with self.assertRaises(ValueError): merge(root,out,'direct')
            self.assertFalse(out.exists())
            self.assertFalse(list(Path(d).glob('.merge_*')))
    def test_wrong_method(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/'old';fixture(root,'lifecycle')
            with self.assertRaises(ValueError): merge(root,Path(d)/'out.json','direct')

if __name__=='__main__': unittest.main()
