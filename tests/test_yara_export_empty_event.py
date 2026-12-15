"""An event without attributes does not break the YARA export of its batch."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

YARA = Path(__file__).resolve().parents[1] / 'app' / 'files' / 'scripts' / 'yara'
sys.path.insert(0, str(YARA))

import misp2yara  # noqa: E402

OBJECTS_ONLY = {
    'uuid': '11111111-1111-4111-8111-111111111111',
    'info': 'only objects',
    'Attribute': [],
    'Object': [{'Attribute': [{
        'type': 'md5', 'uuid': '22222222-2222-4222-8222-222222222222',
        'value': 'd41d8cd98f00b204e9800998ecf8427e'}]}],
}
WITH_ATTRIBUTE = {
    'uuid': '33333333-3333-4333-8333-333333333333',
    'info': 'with attribute',
    'Attribute': [{
        'type': 'domain', 'uuid': '44444444-4444-4444-8444-444444444444',
        'value': 'evil.example'}],
    'Object': [],
}


class YaraExportEmptyEventTest(unittest.TestCase):

    def setUp(self):
        # plyara writes its parser tables next to the parser module
        self._tables = YARA / 'parsetab.py'
        self._had_tables = self._tables.exists()
        self._cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()
        if not self._had_tables:
            self._tables.unlink(missing_ok=True)

    def test_event_without_attributes_yields_no_rules(self):
        self.assertEqual(misp2yara.mispevent2yara(OBJECTS_ONLY), ([], [], []))

    def test_event_without_attribute_key_yields_no_rules(self):
        event = {k: v for k, v in OBJECTS_ONLY.items() if k != 'Attribute'}
        self.assertEqual(misp2yara.mispevent2yara(event), ([], [], []))

    def test_no_attributes_yields_no_rules(self):
        self.assertEqual(misp2yara.mispattrs2yara([]), ([], [], []))

    def test_batch_with_an_empty_event_is_exported(self):
        tmp = Path(self._tmp.name)
        source = tmp / 'in.json'
        source.write_text(json.dumps({'response': [
            {'Event': OBJECTS_ONLY}, {'Event': WITH_ATTRIBUTE}]}))
        generated = tmp / 'generated'
        asis = tmp / 'asis'
        generated.touch()
        asis.touch()
        result = subprocess.run(
            [sys.executable, str(YARA / 'yaraexport.py'), '--raw',
             '--input', str(source), '--out-generated', str(generated),
             '--out-asis', str(asis)],
            capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"evil.example"', generated.read_text())


if __name__ == '__main__':
    unittest.main()
