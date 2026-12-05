"""Convert an existing V4 lifecycle warning dataset to the compact public schema.

No matching, source scanning, or RefactoringMiner calls. Uses only the standard library.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from uuid import uuid4

BASE_FIELDS = (
    'id', 'tool', 'project_name', 'version', 'commit_id', 'rule_id',
    'rule_name', 'message', 'origin_version', 'disappeared_version', 'cwe',
    'path', 'line_number', 'slice', 'label', 'fix_status', 'fix_reason', 'diff',
)
PUBLIC_FIELDS = BASE_FIELDS + ('match_history', 'match_types')


def compact_warning(row: dict) -> dict:
    """Use V4 members, never the old detailed match_history edge records.

    Already compact records are supported as well. Do not invent missing fields,
    change original ID types, coerce labels, or deduplicate records.
    """
    if not isinstance(row, dict):
        raise ValueError('Warning must be an object')
    missing = [key for key in BASE_FIELDS + ('match_types',) if key not in row]
    if missing:
        raise ValueError(f'Missing fields: {missing}')
    members = row['members'] if 'members' in row else row.get('match_history')
    if not isinstance(members, list) or not members:
        raise ValueError('Missing or empty lifecycle members')
    history = []
    for member in members:
        if not isinstance(member, dict) or not {'version', 'warning_id'} <= member.keys():
            raise ValueError('Lifecycle history must contain version and warning_id; old edge history cannot replace missing members')
        history.append({'version': member['version'], 'warning_id': member['warning_id']})
    types = row['match_types']
    if not isinstance(types, list) or not all(isinstance(t, str) for t in types):
        raise ValueError('match_types must be a list of strings')
    if len(types) != len(history) - 1:
        raise ValueError('match_types length must equal match_history length minus one')
    return {**{key: row[key] for key in BASE_FIELDS}, 'match_history': history, 'match_types': types}


DIRECT_FIELDS = BASE_FIELDS + ('match_types',)


def compact_direct_warning(row: dict) -> dict:
    """Export fixed-origin direct matches, not a lifecycle chain.

    The legacy edge history records successful direct comparisons in order and
    may end with an unmatched edge (match_type='none'). Only successes are kept.
    Repeated match types are retained; no missing history is fabricated.
    """
    if not isinstance(row, dict) or any(k not in row for k in BASE_FIELDS):
        raise ValueError('Missing direct-warning base fields')
    if 'members' in row:
        raise ValueError('Lifecycle record is not a direct baseline record')
    if 'match_history' in row:
        history = row['match_history']
        if not isinstance(history, list):
            raise ValueError('Direct history must be a list')
        types = []
        for edge in history:
            if not isinstance(edge, dict) or not isinstance(edge.get('match_type'), str):
                raise ValueError('Missing direct edge match_type')
            if edge['match_type'] != 'none':
                if edge.get('status') != 'false_positive':
                    raise ValueError('Unexpected successful direct edge status')
                types.append(edge['match_type'])
        if 'match_types' in row and row['match_types'] != types:
            raise ValueError('Inconsistent direct match_types')
    else:
        types = row.get('match_types')
        if not isinstance(types, list) or any(not isinstance(t, str) or t == 'none' for t in types):
            raise ValueError('Missing or invalid direct match_types')
    return {**{key: row[key] for key in BASE_FIELDS}, 'match_types': types}


def convert_file(source: Path, output: Path | None = None, *, in_place: bool = False):
    source = Path(source).resolve(strict=True)
    if in_place:
        if output is not None:
            raise ValueError('Choose --in-place or --output, not both')
        output = source
    else:
        output = Path(output or source.with_name(source.stem + '_clean.json')).resolve()
        if output == source:
            raise ValueError('Use --in-place to replace the source with a backup')
        if output.exists():
            raise FileExistsError(f'Output already exists: {output}')
    with source.open(encoding='utf-8-sig') as handle:
        data = json.load(handle)
    rows = data.get('warnings') if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise ValueError('Input must be a warning array or an object containing a warnings array')
    cleaned = []
    for index, row in enumerate(rows):
        try:
            cleaned.append(compact_warning(row))
        except (ValueError, TypeError) as exc:
            raise ValueError(f'Warning at index {index}: {exc}') from exc
    labels = Counter(row['label'] for row in cleaned)
    # Write fully and close first; replace only after successful validation and save.
    # Keep the original bytes in a separate backup for in-place conversion.
    backup = None
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                         dir=output.parent, prefix='.warnings_', suffix='.tmp', delete=False) as handle:
            temp_path = Path(handle.name)
            json.dump(cleaned, handle, ensure_ascii=False, indent=2)
            handle.write('\n')
        if in_place:
            stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            backup = source.with_name(f'{source.name}.backup_{stamp}_{uuid4().hex[:8]}')
            shutil.copy2(source, backup)
        elif output.exists():
            raise FileExistsError(f'Output already exists: {output}')
        os.replace(temp_path, output)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return {'warnings': len(cleaned), 'labels': dict(labels), 'output': output, 'backup': backup}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='Existing merged V4 JSON')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--output', type=Path, help='New JSON path (must not already exist)')
    group.add_argument('--in-place', action='store_true', help='Replace source after creating a backup')
    args = parser.parse_args()
    result = convert_file(args.source, args.output, in_place=args.in_place)
    print('SUCCESS')
    print('Warnings:', result['warnings'])
    print('Fields per warning:', len(PUBLIC_FIELDS))
    print('Labels:', result['labels'])
    print('Output:', result['output'])
    if result['backup'] is not None:
        print('Backup:', result['backup'])


if __name__ == '__main__':
    main()
