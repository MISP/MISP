"""yara-json output stays valid when a batch produces no rules."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

YARA = Path(__file__).resolve().parents[1] / 'app' / 'files' / 'scripts' / 'yara'

WITH_RULES = [
    {'type': 'domain', 'uuid': '44444444-4444-4444-8444-444444444444',
     'value': 'evil.example'},
    {'type': 'yara', 'uuid': '55555555-5555-4555-8555-555555555555',
     'value': 'rule ok { condition: true }'},
]
# filename has no YARA handler, so this batch yields no rule at all
WITHOUT_RULES = [
    {'type': 'filename', 'uuid': '66666666-6666-4666-8666-666666666666',
     'value': 'a.exe'},
]


class YaraJsonBatchesTest(unittest.TestCase):

    def setUp(self):
        # plyara writes its parser tables next to the parser module
        self._tables = YARA / 'parsetab.py'
        self._had_tables = self._tables.exists()
        self._cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)
        self.dir = Path(self._tmp.name)
        self.generated = self.dir / 'generated'
        self.asis = self.dir / 'asis'
        self.generated.touch()
        self.asis.touch()

    def tearDown(self):
        os.chdir(self._cwd)
        self._tmp.cleanup()
        if not self._had_tables:
            self._tables.unlink(missing_ok=True)

    def export_batch(self, attributes):
        # YaraExport.php runs the script once per batch on the same outputs
        source = self.dir / 'in.json'
        source.write_text(json.dumps({'response': {'Attribute': attributes}}))
        result = subprocess.run(
            [sys.executable, str(YARA / 'yaraexport.py'),
             '--input', str(source), '--out-generated', str(self.generated),
             '--out-asis', str(self.asis)],
            capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def document(self):
        # the wrapping YaraExport::footer() writes around both files
        generated = self.generated.read_text()
        asis = self.asis.read_text()
        return json.loads(f'{{"generated":[{generated}],"as-is":[{asis}]}}')

    def test_empty_batch_after_rules(self):
        self.export_batch(WITH_RULES)
        self.export_batch(WITHOUT_RULES)
        exported = self.document()
        self.assertEqual(len(exported['generated']), 1)
        self.assertEqual(len(exported['as-is']), 1)

    def test_empty_batch_between_rules(self):
        self.export_batch(WITH_RULES)
        self.export_batch(WITHOUT_RULES)
        self.export_batch(WITH_RULES)
        exported = self.document()
        self.assertEqual(len(exported['generated']), 2)
        self.assertEqual(len(exported['as-is']), 2)


if __name__ == '__main__':
    unittest.main()
