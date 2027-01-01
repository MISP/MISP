"""Contract of app/files/scripts/stix2/stix2misp.py as MISP's PHP side calls it.

Event::convertStixToMisp() runs the wrapper as a subprocess, JSON-decodes the
last stdout line and shows its ``error`` value to whoever started the import.
That value therefore has to say what went wrong in operator terms, not name a
Python exception class.

Runs against whatever misp-stix the interpreter running the tests can import,
exactly as the real call does.
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = (Path(__file__).resolve().parents[1]
          / 'app' / 'files' / 'scripts' / 'stix2' / 'stix2misp.py')
NIL_UUID = '00000000-0000-0000-0000-000000000000'


def run_import(path):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), '-i', str(path),
         '--distribution', '0', '--org-uuid', NIL_UUID],
        capture_output=True, text=True, timeout=300,
    )
    last_line = result.stdout.strip().splitlines()[-1]
    return result.returncode, json.loads(last_line)


class Stix2ImportWrapperContract(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def assert_error(self, path, expected_prefix):
        returncode, payload = run_import(path)
        self.assertEqual(returncode, 1)
        self.assertIn('error', payload)
        self.assertTrue(
            payload['error'].startswith(expected_prefix),
            f'{payload["error"]!r} does not start with {expected_prefix!r}',
        )

    def test_malformed_json_is_reported_as_unparseable(self):
        path = self.dir / 'malformed.json'
        path.write_text('{not json')
        self.assert_error(path, 'The STIX 2 document is not valid JSON: ')

    def test_document_without_stix_content_is_reported_as_unloadable(self):
        path = self.dir / 'empty.json'
        path.write_text('{}')
        self.assert_error(path, 'The STIX 2 document could not be loaded: ')

    def test_oversized_input_is_reported_as_too_large(self):
        # A sparse file: the size check reads stat(), not the content.
        path = self.dir / 'huge.json'
        with open(path, 'wb') as f:
            f.truncate(101 * 1024 * 1024)
        self.assert_error(path, 'The STIX 2 document is too large to import: ')

    def assert_stix_version(self, bundle, expected):
        path = self.dir / 'bundle.json'
        path.write_text(json.dumps(bundle))
        returncode, payload = run_import(path)
        self.assertEqual(returncode, 0, payload)
        self.assertEqual(payload.get('stix_version'), expected)
        self.assertNotIn('stix_conversion', payload)

    def test_duplicate_warning_is_separate_from_saved_event(self):
        path = self.dir / 'duplicate.json'
        tool = {
            'type': 'tool', 'name': 'Example', 'spec_version': '2.1',
            'id': 'tool--5b2ea4b4-8d8a-4a1d-8b4e-0c1b0d5a6f04',
            'created': '2026-01-01T00:00:00.000Z',
            'modified': '2026-01-01T00:00:00.000Z'
        }
        path.write_text(json.dumps({
            'type': 'bundle',
            'id': 'bundle--5b2ea4b4-8d8a-4a1d-8b4e-0c1b0d5a6f03',
            'objects': [tool, tool]
        }))
        code, result = run_import(path)
        self.assertEqual(code, 0)
        report = result['stix_conversion']
        self.assertEqual(report['counts'], {'warnings': 1, 'errors': 0})
        self.assertIn(tool['id'], report['warnings'][0])
        event = json.loads(Path(f'{path}.out').read_text())
        self.assertNotIn('stix_conversion', event)
        self.assertNotIn('stix_conversion', event.get('Event', {}))

    def test_summary_bounds_messages_and_omits_internal_errors(self):
        spec = importlib.util.spec_from_file_location(
            'stix_import_diagnostics',
            SCRIPT.parents[1] / 'stix_import_diagnostics.py'
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        class Parser:
            warnings = {'bundle': [str(i) + 'x' * 400 for i in range(12)]}

            def diagnostics(self):
                return {
                    'counts': {'warnings': 12, 'errors': 1},
                    'errors': {'bundle': ['internal details']}
                }

        report = module.import_result(Parser(), '2.1')['stix_conversion']
        self.assertEqual(report['counts'], {'warnings': 12, 'errors': 1})
        self.assertEqual(len(report['warnings']), 10)
        self.assertEqual(len(report['warnings'][0]), 384)
        self.assertNotIn('internal details', json.dumps(report))

    def test_stix20_bundle_is_reported_as_stix20(self):
        self.assert_stix_version(
            {
                'type': 'bundle',
                'id': 'bundle--5b2ea4b4-8d8a-4a1d-8b4e-0c1b0d5a6f01',
                'spec_version': '2.0',
                'objects': [{
                    'type': 'indicator',
                    'id': 'indicator--5b2ea4b4-8d8a-4a1d-8b4e-0c1b0d5a6f02',
                    'created': '2026-01-01T00:00:00.000Z',
                    'modified': '2026-01-01T00:00:00.000Z',
                    'labels': ['malicious-activity'],
                    'pattern': "[ipv4-addr:value = '198.51.100.1']",
                    'valid_from': '2026-01-01T00:00:00Z'
                }]
            },
            '2.0'
        )

    def test_stix21_bundle_is_reported_as_stix21(self):
        self.assert_stix_version(
            {
                'type': 'bundle',
                'id': 'bundle--5b2ea4b4-8d8a-4a1d-8b4e-0c1b0d5a6f03',
                'objects': [{
                    'type': 'indicator',
                    'spec_version': '2.1',
                    'id': 'indicator--5b2ea4b4-8d8a-4a1d-8b4e-0c1b0d5a6f04',
                    'created': '2026-01-01T00:00:00.000Z',
                    'modified': '2026-01-01T00:00:00.000Z',
                    'pattern': "[ipv4-addr:value = '198.51.100.1']",
                    'pattern_type': 'stix',
                    'valid_from': '2026-01-01T00:00:00Z'
                }]
            },
            '2.1'
        )


if __name__ == '__main__':
    unittest.main()
