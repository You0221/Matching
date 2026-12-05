import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from matcher import run_dataset
from project_config import COMMIT_IDS


class DataQualityTests(unittest.TestCase):
    def make_dataset(self, root, tool, project, releases, missing=(), alias=None):
        source = root/'source_code'/project
        reports = root/'warning_set'/tool/project
        (source/'diffs').mkdir(parents=True, exist_ok=True)
        reports.mkdir(parents=True, exist_ok=True)
        for i, release in enumerate(releases, 1):
            name = f'{project}-{release}'
            folder = source/name
            folder.mkdir(exist_ok=True)
            (folder/'a.py').write_text('x = 1\n', encoding='utf-8')
            for j in range(1, i):
                (source/'diffs'/f'v{j}-v{i}.diff').write_text('', encoding='utf-8')
            if release in missing:
                continue
            row = dict(tool=tool, project_name=alias or project, project_version=release,
                       file='a.py', line=1, rule_id='R', id=f'{tool}-{i}')
            (reports/f'{tool}_{alias or project}-{release}.json').write_text(json.dumps([row]), encoding='utf-8')
        return reports

    def run_case(self, root, tools, project, output, preflight=False):
        with contextlib.redirect_stdout(io.StringIO()):
            return run_dataset(str(root), tools, [project], strict=True, enable_refactoring=False,
                               output_root=str(root/output), preflight_only=preflight)

    def read(self, root, path):
        return json.loads((root/path).read_text(encoding='utf-8'))

    def test_known_exclusions_preserve_raw_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            releases = [f'{i}.0' for i in range(1, 7)]
            h = self.make_dataset(root, 'horusec', 'numpy', releases)
            p = self.make_dataset(root, 'pylint', 'numpy', releases)
            for path, row in [
                (h/'horusec_numpy-1.0.json', dict(tool='horusec',project_name='numpy',id='trivy', rule_id='',line='0',file='dockerfile',message='MissConfiguration',extra={'securityTool':'Trivy'})),
                (p/'pylint_numpy-1.0.json', dict(tool='pylint',project_name='numpy',id='unknown-path',rule_id='W0622',line=96,file='<?>')),
            ]:
                path.write_text(json.dumps(self.read(path.parent,path.name)+[row]), encoding='utf-8')
            self.assertTrue(self.run_case(root,['horusec','pylint'],'numpy','out'))
            audit=self.read(root,'out/excluded_warnings.json')
            self.assertEqual(audit['excluded_count'],2)
            self.assertEqual({r['warning']['id'] for r in audit['warnings']},{'trivy','unknown-path'})
            result=self.read(root,'out/all_warnings.json')
            self.assertEqual(result['statistics']['total'],10)
            self.assertNotIn('trivy',{w['id'] for w in result['warnings']})
            self.assertEqual(self.read(root,'out/horusec/numpy/excluded_warnings.json')['excluded_count'],1)
            self.assertEqual(len(self.read(h,'horusec_numpy-1.0.json')),2)
            # An unrelated missing rule must still fail strict preflight.
            path=h/'horusec_numpy-2.0.json'
            row=self.read(h,path.name)[0]; row['rule_id']=''
            path.write_text(json.dumps([row]),encoding='utf-8')
            self.assertFalse(self.run_case(root,['horusec'],'numpy','bad',True))

    def test_celery_missing_middle_release_preserves_indices(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            releases=['5.2.0','5.3.0','5.4.0','5.5.0','5.6.0b1','5.6.0rc1']
            self.make_dataset(root,'bandit','celery',releases)
            reports=self.make_dataset(root,'pylint','celery',releases,missing=['5.6.0b1'])
            self.assertTrue(self.run_case(root,['bandit','pylint'],'celery','out'))
            report=self.read(root,'out/run_report.json'); j=report['jobs'][1]
            self.assertEqual(j['source_indices'],[1,2,3,4,6])
            self.assertEqual(j['missing_warning_versions'],['celery-5.6.0b1'])
            self.assertEqual(j['refactoring']['pair_status_counts'],{'disabled':4})
            self.assertEqual(j['expected_pair_count'],4)
            manifest=self.read(root,'out/pylint/celery/version_manifest.json')['versions']
            self.assertEqual(manifest[-1]['index'],6)
            self.assertEqual(manifest[-1]['commit_id'],COMMIT_IDS['celery'][5])
            self.assertEqual([(p['parent_index'], p['child_index']) for p in j['refactoring']['pairs']], [(1,2),(2,3),(3,4),(4,6)])
            rows=self.read(root,'out/pylint/celery/project_all_warnings.json')['warnings']
            self.assertEqual(len(rows),4)
            self.assertTrue(all(w['label']=='false_positive' for w in rows))
            self.assertEqual([m['version'] for m in rows[0]['match_history']], [f'celery-{v}' for v in releases if v!='5.6.0b1'])
            (reports/'pylint_celery-5.3.0.json').unlink()
            self.assertFalse(self.run_case(root,['pylint'],'celery','bad',True))

    def test_sklearn_alias_numeric_order_and_no_wrong_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            releases=['1.4.0','1.4.1','1.4.2','1.5.0','1.5.1','1.5.2']
            self.make_dataset(root,'bandit','scikit-learn',releases)
            reports=self.make_dataset(root,'pylint','scikit-learn',releases,alias='sklearn')
            self.assertTrue(self.run_case(root,['bandit','pylint'],'scikit-learn','out',True))
            j=self.read(root,'out/run_report.json')['jobs'][1]
            self.assertEqual(j['versions'],[f'scikit-learn-{v}' for v in releases])
            (reports/'pylint_sklearn-1.4.0.json').rename(reports/'pylint_sklearn-1.3.0.json')
            self.assertFalse(self.run_case(root,['pylint'],'scikit-learn','bad',True))


if __name__ == '__main__':
    unittest.main()
