"""Shared SDK guest storage follows compiler provenance, never helper names."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.sr_mod_headers import plan_header_slots
from armport.sr_mod_object import ModObjectError

REPO = Path(__file__).resolve().parents[1]


def fixture(handle='EGLConfig', helper='config', offset='0x10', reference=True):
    filename = 'mods/builtin/shared.h'
    returned = handle + ('&' if reference else '')
    expression = 'static_cast<char*>(context) + '+offset
    cast = 'reinterpret_cast<'+handle+'*>('+expression+')'
    source = ('using EGLConfig = void*; using EGLDisplay = void*;\ninline '+
              returned+' '+helper+'(void* context) { return *'+cast+'; }\n').encode()
    begin = source.index(b'inline ')
    name = source.index((helper+'(').encode())
    start = source.index(cast.encode())
    arg = source.index(expression.encode())
    slot = dict(kind='CXXReinterpretCastExpr', id='slot', type={'qualType':handle+' *'},
                range={'begin':{'offset':start},'end':{'offset':start+len(cast)-1,'tokLen':1}},
                inner=[dict(kind='BinaryOperator',
                    range={'begin':{'offset':arg},'end':{'offset':arg+len(expression)-1,'tokLen':1}},
                    inner=[dict(kind='DeclRefExpr', referencedDecl={'id':'context'})])])
    function = dict(kind='FunctionDecl', id='helper', name=helper,
                    type={'qualType':returned+' (void *)'}, loc={'offset':name},
                    range={'begin':{'offset':begin},'end':{'offset':len(source)-2,'tokLen':1}},
                    inner=[dict(kind='ParmVarDecl',id='context',type={'qualType':'void *'}),
                           dict(kind='CompoundStmt',inner=[dict(kind='ReturnStmt',inner=[slot])])])
    call = dict(kind='CallExpr',inner=[
        dict(kind='DeclRefExpr',referencedDecl={'kind':'FunctionDecl','id':'helper'}),
        dict(kind='DeclRefExpr',referencedDecl={'id':'hook-context'})])
    hook = dict(kind='FunctionDecl',id='hook',mangledName='_hook',inner=[
        dict(kind='ParmVarDecl',id='hook-context',type={'qualType':'void *'}),
        dict(kind='CompoundStmt',inner=[call])])
    roots = [dict(kind='NamespaceDecl',loc={'file':filename},inner=[function]),
             dict(kind='NamespaceDecl',loc={'file':'mods/builtin/unit.cpp'},inner=[hook])]
    return roots, [{'symbol':'_hook'}], {filename:source}, function, slot


class SrModHeaderTests(unittest.TestCase):
    def test_resource_slots_generalize_handle_family_helper_and_offset(self):
        for handle,name,offset in [('EGLConfig','pick','0x30'),('EGLDisplay','other','0x08')]:
            roots,hooks,sources,_,_=fixture(handle,name,offset)
            views,contracts=plan_header_slots(roots,hooks,sources)
            view=next(iter(views.values())).decode()
            self.assertIn('GuestHandle<'+handle,view)
            self.assertIn('>& '+name,view)
            self.assertIn(offset,view)
            self.assertEqual(contracts[0]['slots'],1)
            self.assertIn('guest_slot_cast',view)
            self.assertNotIn(b'GuestHandle',next(iter(sources.values())))

    def test_private_native_storage_and_native_allocation_results_keep_width(self):
        roots,hooks,sources,function,slot=fixture()
        slot['inner'][0]=dict(kind='CallExpr',inner=[dict(kind='DeclRefExpr',
            referencedDecl={'kind':'FunctionDecl','id':'native-allocator'}),
            dict(kind='DeclRefExpr',referencedDecl={'id':'context'})])
        self.assertEqual(plan_header_slots(roots,hooks,sources),({},[]))
        roots,hooks,sources,_,_=fixture()
        self.assertEqual(plan_header_slots(roots,[],sources),({},[]))

    def test_deeper_unknown_guest_slots_and_mixed_reference_returns_reject(self):
        roots,hooks,sources,function,slot=fixture()
        slot['type']['qualType']='int ***'
        with self.assertRaisesRegex(ModObjectError,'UNSUPPORTED_HEADER_GUEST_POINTER_SLOT'):
            plan_header_slots(roots,hooks,sources)
        roots,hooks,sources,function,slot=fixture()
        function['inner'][-1]['inner'].append(dict(kind='ReturnStmt',inner=[dict(kind='DeclRefExpr')]))
        with self.assertRaisesRegex(ModObjectError,'UNIFORM_GUEST_SLOT_REFERENCE_RETURN_REQUIRED'):
            plan_header_slots(roots,hooks,sources)

    def test_primitive_pointer_slot_and_multiple_namespace_declarations(self):
        roots,hooks,sources,_,_=fixture('char *',reference=False)
        roots.insert(1,dict(kind='NamespaceDecl',loc=roots[0]['loc'],inner=[]))
        views,contracts=plan_header_slots(roots,hooks,sources)
        self.assertIn(b'GuestPointer<char>',next(iter(views.values())))
        self.assertEqual(len(contracts),1)

    @unittest.skipUnless(shutil.which('g++'),'requires native C++ compiler')
    def test_generated_resource_reference_header_compiles_for_native_abi(self):
        roots,hooks,sources,_,_=fixture()
        view=next(iter(plan_header_slots(roots,hooks,sources)[0].values()))
        with tempfile.TemporaryDirectory(prefix='sr-mod-header-') as temporary:
            source=Path(temporary)/'view.cpp'
            source.write_bytes(view+b'\nvoid assign(void* ctx, EGLConfig h) { config(ctx) = h; }\n')
            command=['g++','-std=c++17','-Wall','-Wextra','-Werror','-fsyntax-only',
                     '-I'+str(REPO/'native/sr_hook'),'-I'+str(REPO/'native/sr_marshal'),
                     '-I'+str(REPO/'native/sr_runtime'),str(source)]
            result=subprocess.run(command,capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr[-2000:])


if __name__ == '__main__': unittest.main()
