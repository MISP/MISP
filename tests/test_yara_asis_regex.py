"""YARA rules exported as-is keep the flags of their regular expressions."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

YARA = Path(__file__).resolve().parents[1] / 'app' / 'files' / 'scripts' / 'yara'
sys.path.insert(0, str(YARA))

import misp2yara  # noqa: E402
import plyara  # noqa: E402


class YaraAsIsRegexTest(unittest.TestCase):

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

    def export(self, value):
        attr = {'type': 'yara', 'uuid': '00000000-0000-4000-8000-000000000001',
                'value': value}
        _, valid, broken = misp2yara.mispattrs2yara([attr])
        self.assertEqual((len(valid), broken), (1, []))
        return str(valid[0])

    def exported_strings(self, value):
        reparsed = plyara.Plyara().parse_string(self.export(value))
        return {s['name']: s['value'] for s in reparsed[0]['strings']}

    def test_flags_are_kept(self):
        strings = self.exported_strings(
            r'rule r { strings: $a = /evil\.example/is condition: $a }')
        self.assertEqual(strings['$a'], r'/evil\.example/is')

    def test_flags_with_an_escaped_slash(self):
        strings = self.exported_strings(
            r'rule r { strings: $a = /a\/b/i nocase condition: $a }')
        self.assertEqual(strings['$a'], r'/a\/b/i')

    def test_regex_without_flags(self):
        strings = self.exported_strings(
            r'rule r { strings: $a = /a\/b/ condition: $a }')
        self.assertEqual(strings['$a'], r'/a\/b/')

    def test_generated_regex_is_unchanged(self):
        attr = {'type': 'email-body', 'value': 'a/b\nc',
                'uuid': '00000000-0000-4000-8000-000000000002'}
        value = misp2yara.mispattrs2yara([attr])[0][0].strings[0].value
        self.assertTrue(value.startswith(r'/a\/b('), value)
        self.assertTrue(value.endswith(')?c/'), value)


if __name__ == '__main__':
    unittest.main()
