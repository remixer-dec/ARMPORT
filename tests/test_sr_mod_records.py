"""Record ownership, legal probes, and qualified compiler layout admission."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.sr_mod_ast import ModObjectError
from armport.sr_mod_object import plan_builtin, record_layouts
from armport.sr_mod_records import RecordIndex
from tests.test_sr_mod_object import fixture


def record(name, *children, tag='struct', **extra):
    return dict(kind='CXXRecordDecl', name=name, tagUsed=tag, completeDefinition=True, inner=list(children), **extra)


class SrModRecordTests(unittest.TestCase):
    def test_probes_preserve_owners_and_do_not_name_private_local_or_dependent_records(self):
        for unit, owner in [('first', 'Holder'), ('renamed', 'DifferentOwner')]:
            root = dict(kind='NamespaceDecl', name=unit, inner=[
                record(owner, record('Private'), dict(kind='AccessSpecDecl', access='public'), record('Public'), tag='class'),
                record('Closed', dict(kind='AccessSpecDecl', access='private'),
                       record('Hidden', dict(kind='AccessSpecDecl', access='public'), record('Inner'))),
                dict(kind='FunctionDecl', name='function', inner=[dict(kind='CompoundStmt', inner=[record('Local')])]),
                dict(kind='ClassTemplateDecl', name='Template', inner=[record('Template')]),
                record(''), dict(kind='NamespaceDecl', inner=[record('Flat')])])
            index = RecordIndex(root)
            self.assertEqual(index.probes(), sorted([
                f'static_assert(sizeof(builtin::{unit}::Closed) > 0);',
                f'static_assert(sizeof(builtin::{unit}::Flat) > 0);',
                f'static_assert(sizeof(builtin::{unit}::{owner}) > 0);',
                f'static_assert(sizeof(builtin::{unit}::{owner}::Public) > 0);']))
            self.assertEqual(index.excluded, dict(LOCAL_RECORD=1, DEPENDENT_RECORD=1, ANONYMOUS_RECORD=1))
            self.assertIn(owner+'::Private', index.layout_names())
            with self.assertRaisesRegex(ModObjectError, 'PRIVATE_RECORD'):
                index.resolve(owner+'::Private *', root)
            with self.assertRaisesRegex(ModObjectError, 'PRIVATE_RECORD'):
                index.resolve('Closed::Hidden::Inner *', root)

    def test_qualified_lookup_preserves_same_leaf_names_and_rejects_local_shadowing(self):
        casts = [dict(kind='CXXReinterpretCastExpr') for _ in range(3)]
        branches = [dict(kind='NamespaceDecl', name=name, inner=[record('Packet'),
            dict(kind='FunctionDecl', inner=[dict(kind='CompoundStmt', inner=[casts[index]])])])
            for index, name in enumerate(('alpha', 'beta'))]
        local = record('Packet')
        root = dict(kind='NamespaceDecl', name='unit', inner=[record('Packet'), *branches,
            dict(kind='FunctionDecl', inner=[dict(kind='CompoundStmt', inner=[local, casts[2]])])])
        index = RecordIndex(root)
        for name, cast in zip(('alpha', 'beta'), casts):
            self.assertEqual(index.resolve('Packet *', cast)[0], name+'::Packet')
            self.assertEqual(index.resolve('builtin::unit::'+name+'::Packet *', root)[0], name+'::Packet')
        with self.assertRaisesRegex(ModObjectError, 'LOCAL_RECORD'):
            index.resolve('Packet *', casts[2])
        self.assertEqual(index.resolve('unrelated::Packet *', root), (None, None))
        self.assertEqual(index.resolve('Packet *', root)[0], 'Packet')

    def test_out_of_line_definitions_use_compiler_owner_and_original_access(self):
        for visibility in ('public', 'private'):
            forward = dict(kind='CXXRecordDecl', id='forward', name='Nested')
            owner = record('Owner', dict(kind='AccessSpecDecl', access=visibility), forward, id='owner')
            definition = record('Nested', id='definition', previousDecl='forward', parentDeclContextId='owner')
            root = dict(kind='NamespaceDecl', name='unit', id='root', inner=[owner, definition])
            index = RecordIndex(root)
            self.assertEqual(('sizeof(builtin::unit::Owner::Nested)' in '\n'.join(index.probes())), visibility=='public')
            self.assertNotIn('sizeof(builtin::unit::Nested)', '\n'.join(index.probes()))
        definition['parentDeclContextId'] = 'unknown-owner'
        with self.assertRaisesRegex(ModObjectError, 'COMPILER_RECORD_OWNER_REQUIRED'):
            RecordIndex(root)
        definition['parentDeclContextId'] = 'definition'
        with self.assertRaisesRegex(ModObjectError, 'CYCLIC_COMPILER_RECORD_OWNER'):
            RecordIndex(root)

    def test_layout_parser_keeps_qualified_names_direct_fields_and_rejects_duplicates(self):
        def layout(name, size=8):
            return f'''*** Dumping AST Record Layout
         0 | struct builtin::unit::(anonymous namespace)::{name}
         0 |   int number
         4 |   struct builtin::unit::Other nested
         4 |     int child
           | [sizeof={size}, dsize={size}, align=4,
           |  nvsize={size}, nvalign=4]
'''
        text = layout('alpha::Packet')+layout('beta::Packet', 12)+layout('Packet')
        measured = record_layouts(text, 'unit')
        self.assertEqual(set(measured), {'alpha::Packet', 'beta::Packet', 'Packet'})
        self.assertEqual(measured['alpha::Packet'], dict(size=8, alignment=4, fields=dict(number=0, nested=4)))
        self.assertEqual(record_layouts(text, 'unit', names={'beta::Packet'}), {'beta::Packet': measured['beta::Packet']})
        with self.assertRaisesRegex(ModObjectError, 'AMBIGUOUS_COMPILER_RECORD_LAYOUT'):
            record_layouts(text+layout('Packet', 16), 'unit')
        root = dict(kind='NamespaceDecl', name='unit', inner=[record('Duplicate'), record('Duplicate')])
        with self.assertRaisesRegex(ModObjectError, 'AMBIGUOUS_COMPILER_RECORD_IDENTITY'):
            RecordIndex(root)

    def test_nested_guest_view_uses_qualified_layout_and_never_a_same_named_leaf(self):
        source, root = fixture()
        extra = b'\nstruct Owner { struct Nested { int value; void* pointer; }; };\nreinterpret_cast<Owner::Nested*>(object);\n'
        source += extra
        begin = source.index(b'void* pointer')
        field = dict(kind='FieldDecl', id='field', name='pointer', type=dict(qualType='void *'),
                     range=dict(begin=dict(offset=begin), end=dict(offset=begin+12, tokLen=1)),
                     loc=dict(offset=source.index(b'pointer;')))
        root['inner'].insert(1, record('Owner', record('Nested', field)))
        begin = source.index(b'reinterpret_cast<Owner::Nested*>')
        cast = dict(kind='CXXReinterpretCastExpr', type=dict(qualType='Owner::Nested *'),
                    range=dict(begin=dict(offset=begin), end=dict(offset=source.index(b');',begin), tokLen=1)),
                    inner=[dict(kind='DeclRefExpr', referencedDecl=dict(id='parameter'))])
        root['inner'][2]['inner'][-1]['inner'] = [cast]
        measured = {'Owner::Nested': dict(size=8, alignment=4, fields=dict(pointer=4))}
        plan, view = plan_builtin(source, root, 'mods/builtin/fixture.cpp', layouts=measured)
        self.assertEqual(set(plan['guest_records']), {'Owner::Nested'})
        self.assertIn(b'sr_mod::GuestPointer<void> pointer', view)
        self.assertIn(b'sizeof(builtin::fixture::Owner::Nested) == 8', view)
        with self.assertRaisesRegex(ModObjectError, 'COMPILER_GAME_RECORD_LAYOUT_REQUIRED'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp', layouts={'Nested': measured['Owner::Nested']})

    @unittest.skipUnless(shutil.which('g++'), 'requires native C++ compiler')
    def test_generated_probes_compile_with_private_members_and_function_local_types(self):
        source = '''namespace builtin::unit { namespace {
class Owner {
    struct Hidden { int value; }; Hidden storage;
public: struct Visible { int value; };
};
void local() { struct Row { int value; }; Row row{}; (void)row; }
template<class T> struct Generic { T value; };
}}
'''
        root = dict(kind='NamespaceDecl', name='unit', inner=[dict(kind='NamespaceDecl', inner=[
            record('Owner', record('Hidden'), dict(kind='AccessSpecDecl', access='public'), record('Visible'), tag='class'),
            dict(kind='FunctionDecl', inner=[dict(kind='CompoundStmt', inner=[record('Row')])]),
            dict(kind='ClassTemplateDecl', inner=[record('Generic')])])])
        source += '\n'.join(RecordIndex(root).probes())
        with tempfile.TemporaryDirectory(prefix='sr-record-layout-') as temporary:
            path = Path(temporary)/'probe.cpp'; path.write_text(source)
            result = subprocess.run(['g++', '-std=c++17', '-fsyntax-only', str(path)], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr[-1500:])
