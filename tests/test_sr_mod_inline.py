"""Compile localized helpers to check namespace lookup independently."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.sr_mod_inline import expand


@unittest.skipUnless(shutil.which('g++'), 'C++ compiler required')
class SrModInlineTests(unittest.TestCase):
    def fixture(self, name, value, *, macro=False):
        header = ('namespace builtin::owner::nested { constexpr int limit = '+str(value)
                  +'; inline int '+name+'() { return limit; } }\n').encode()
        begin, end = header.index(b'inline int'), header.index(b'}') + 1
        function = dict(kind='FunctionDecl', id=name, name=name,
            range=dict(begin=dict(offset=begin), end=dict(offset=end-1, tokLen=1)),
            inner=[dict(kind='CompoundStmt', inner=[dict(kind='ReturnStmt')])])
        if macro:
            function['range']['begin']['spellingLoc'] = dict(offset=begin)
        root = dict(kind='NamespaceDecl', name='owner', loc=dict(file='helpers.h'),
            inner=[dict(kind='NamespaceDecl', name='nested', inner=[
                dict(kind='VarDecl', name='limit'), function])])
        unit = ('#include "helpers.h"\nnamespace builtin::owner { namespace { constexpr int limit = 99; } '
                +'int result() { return nested::'+name+'(); } }\n'
                +'int main() { return builtin::owner::result() == '+str(value)+' ? 0 : 1; }\n').encode()
        called = ('nested::'+name).encode()
        offset = unit.index(called)
        callee = dict(kind='DeclRefExpr', referencedDecl=dict(id=name),
            range=dict(begin=dict(offset=offset), end=dict(offset=offset+len(called)-1, tokLen=1)))
        unit_root = dict(kind='NamespaceDecl', name='owner', loc=dict(file='unit.cpp'),
            inner=[dict(kind='CallExpr', inner=[callee])])
        return header, root, unit, unit_root

    def compile_and_run(self, header, unit):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'helpers.h').write_bytes(header)
            (root/'unit.cpp').write_bytes(unit)
            subprocess.run(['g++', '-std=c++17', str(root/'unit.cpp'), '-o', str(root/'run')],
                           check=True, capture_output=True)
            subprocess.run([str(root/'run')], check=True, capture_output=True)

    def test_nested_namespace_constant_keeps_original_lookup_despite_unit_shadow(self):
        for name, value in (('read_limit', 8), ('another_limit', 17)):
            with self.subTest(name=name):
                header, root, unit, unit_root = self.fixture(name, value)
                self.compile_and_run(header, unit)
                localized, count = expand([root], unit_root, 'unit.cpp', unit, lambda _: header)
                self.assertEqual(count, 1)
                self.assertIn((name+'_sr_local').encode(), localized)
                self.compile_and_run(header, localized)

    def test_unowned_macro_definition_is_not_relocated(self):
        header, root, unit, unit_root = self.fixture('macro_helper', 23, macro=True)
        localized, count = expand([root], unit_root, 'unit.cpp', unit, lambda _: header)
        self.assertEqual((localized, count), (unit, 0))
        self.compile_and_run(header, localized)
