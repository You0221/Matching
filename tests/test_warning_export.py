"""Migration tests: no real experiment is needed to change the JSON schema."""
import json
import tempfile
import unittest
from pathlib import Path

from warning_export import BASE_FIELDS, PUBLIC_FIELDS, compact_warning, convert_file


def old_row():
    row = {key: None for key in BASE_FIELDS}
    row.update(id=17, tool='bandit', project_name='flask', version='v1',
               origin_version='v1', disappeared_version='v3', label='true_positive',
               fix_status='non_fix', fix_reason='辅助', diff='代码差异', cwe=['CWE-1'],
               members=[{'version':'v1','warning_id':17}, {'version':'v2','warning_id':'C'}],
               match_types=['exact'], unique_id='private',
               match_history=[{'parent_version':'v1','child_version':'v2','status':'false_positive'},
                              {'parent_version':'v2','child_version':'v3','match_type':'none'}])
    return row


class WarningExportTests(unittest.TestCase):
    def test_old_schema_preserves_values_and_compact_is_idempotent(self):
        old = old_row()
        clean = compact_warning(old)
        self.assertEqual(tuple(clean), PUBLIC_FIELDS)
        self.assertEqual(len(clean), 20)
        self.assertEqual(clean['match_history'], old['members'])
        self.assertEqual(clean['match_types'], old['match_types'])
        self.assertEqual({k: clean[k] for k in BASE_FIELDS}, {k: old[k] for k in BASE_FIELDS})
        self.assertEqual(compact_warning(clean), clean)
        trimmed = {k:v for k,v in old.items() if k not in ('match_history','unique_id')}
        self.assertEqual(compact_warning(trimmed), clean)

    def test_in_place_backup_and_no_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'合并.json'
            row = old_row()
            data = [row, row, {**row, 'id':None, 'label':'false_positive', 'members':[{'version':'v1','warning_id':None,'extra':'drop'}], 'match_types':[]}]
            original = json.dumps(data, ensure_ascii=False).encode('utf-8-sig')
            path.write_bytes(original)
            result = convert_file(path, in_place=True)
            self.assertEqual(result['backup'].read_bytes(), original)
            cleaned = json.loads(path.read_text(encoding='utf-8'))
            self.assertEqual(cleaned, [compact_warning(r) for r in data])
            self.assertEqual(result['warnings'], 3)
            self.assertEqual(result['labels'], {'true_positive':2, 'false_positive':1})
            self.assertEqual(cleaned[2]['match_history'], [{'version':'v1','warning_id':None}])

    def test_malformed_input_does_not_replace_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'data.json'
            for row in ({**old_row(), 'match_types':[]}, {k:v for k,v in old_row().items() if k!='members'}):
                original = json.dumps([old_row(),row]).encode()
                path.write_bytes(original)
                with self.assertRaises(ValueError):
                    convert_file(path, in_place=True)
                self.assertEqual(path.read_bytes(), original)
                self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_new_output_array_from_wrapper_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'data.json'
            output = Path(tmp)/'final.json'
            source.write_text(json.dumps({'warnings':[old_row()],'statistics':{'total':1}}),encoding='utf-8')
            before = source.read_bytes()
            result = convert_file(source, output)
            self.assertEqual(json.loads(output.read_text(encoding='utf-8')), [compact_warning(old_row())])
            self.assertEqual(source.read_bytes(),before)
            self.assertIsNone(result['backup'])
            with self.assertRaises(FileExistsError):
                convert_file(source, output)


if __name__ == '__main__':
    unittest.main()
