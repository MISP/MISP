"""permissive_plyara repairs a rule body that has no header, and only that."""

import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

YARA = Path(__file__).resolve().parents[1] / 'app' / 'files' / 'scripts' / 'yara'
sys.path.insert(0, str(YARA))

import permissive_plyara  # noqa: E402
from plyara.exceptions import ParseError  # noqa: E402


class PermissivePlyaraNoNameTest(unittest.TestCase):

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

    def parse(self, source):
        return permissive_plyara.PermissivePlyara().parse_string(source)

    def test_headerless_body_is_named(self):
        rules = self.parse('{ condition: true }')
        self.assertEqual(rules[0]['rule_name'], 'UnnamedRule')
        self.assertEqual(rules[0]['permissive_plyara_comment'],
                         'Missing rule name')

    def test_headerless_body_after_comment_is_named(self):
        rules = self.parse('/* c */ { condition: true }')
        self.assertEqual(rules[0]['rule_name'], 'UnnamedRule')

    def test_text_before_the_body_is_not_prefixed(self):
        for source in ('private { condition: true }',
                       'import "pe"\n{ condition: true }'):
            with mock.patch.object(permissive_plyara, '_fix_noname',
                                   wraps=permissive_plyara._fix_noname) as fix:
                with self.assertRaises(ParseError):
                    self.parse(source)
            self.assertFalse(fix.called, source)


def _old_starts_with_body(yara_src):
    uncommented = re.sub(r'/\*.*?\*/|//[^\n]*', '', yara_src, flags=re.DOTALL)
    return uncommented.lstrip().startswith('{')


class StartsWithBodyTest(unittest.TestCase):

    def assertFast(self, source, expected, limit=0.5):
        start = time.perf_counter()
        result = permissive_plyara._starts_with_body(source)
        elapsed = time.perf_counter() - start
        self.assertIs(result, expected)
        self.assertLess(elapsed, limit)

    def test_many_unterminated_comment_openers_after_brace(self):
        self.assertFast('{' + '/*a' * 21844, True)

    def test_many_unterminated_comment_openers_before_brace(self):
        self.assertFast('/*a' * 21844 + '{', False)

    def test_many_line_comment_openers_without_newline(self):
        self.assertFast('// x' * 16000, False)

    def test_equivalent_to_the_regex_implementation(self):
        for source in ('{ condition: true }', '  \n{ x }', '/* c */ { x }',
                       '// c\n{ x }', '/* a */ /* b */\n// c\n  {',
                       'rule a { condition: true }', '/* unterminated { ',
                       '// only comment', '', '   ', '/**/{', '/*/ {',
                       '{/* x */'):
            self.assertEqual(permissive_plyara._starts_with_body(source),
                             _old_starts_with_body(source), repr(source))

    def test_parse_string_of_pathological_value_is_fast(self):
        tmp = tempfile.TemporaryDirectory()
        tables = YARA / 'parsetab.py'
        had_tables = tables.exists()
        cwd = os.getcwd()
        os.chdir(tmp.name)
        try:
            start = time.perf_counter()
            with self.assertRaises(ParseError):
                permissive_plyara.PermissivePlyara().parse_string(
                    '{' + '/*a' * 21844)
            self.assertLess(time.perf_counter() - start, 2)
        finally:
            os.chdir(cwd)
            tmp.cleanup()
            if not had_tables:
                tables.unlink(missing_ok=True)


if __name__ == '__main__':
    unittest.main()
