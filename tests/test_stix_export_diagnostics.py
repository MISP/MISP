"""Both export wrappers report conversion issues outside the STIX output."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

SCRIPTS = Path(__file__).resolve().parents[1] / 'app' / 'files' / 'scripts'


class ExportDiagnosticsTest(unittest.TestCase):
    def test_unmapped_object_without_debug(self):
        timestamp = '1767225600'
        event = {
            'info': 'Unmapped template', 'uuid': str(uuid4()),
            'timestamp': timestamp, 'date': '2026-01-01', 'published': False,
            'Orgc': {'name': 'Example', 'uuid': str(uuid4())},
            'Attribute': [],
            'Object': [{
                'name': 'example-model', 'meta-category': 'misc',
                'uuid': str(uuid4()), 'timestamp': timestamp,
                'Attribute': [{
                    'type': 'text', 'object_relation': 'provider',
                    'category': 'Other', 'value': 'Example', 'to_ids': False,
                    'timestamp': timestamp, 'uuid': str(uuid4()),
                }],
            }],
        }
        for script in ('misp2stix.py', 'stix2/misp2stix2.py'):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'event.json'
                path.write_text(json.dumps({'response': [{'Event': event}]}))
                result = subprocess.run(
                    [sys.executable, str(SCRIPTS / script), '-i', str(path)],
                    capture_output=True, text=True, timeout=120,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout.splitlines()[-1]), {
                    'success': 1, 'stix_conversion': {'warnings': 1, 'errors': 0},
                })
                document = Path(f'{path}.out').read_text()
                self.assertTrue(document)
                self.assertNotIn('stix_conversion', document)
