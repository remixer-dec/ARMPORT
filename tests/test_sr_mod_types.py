"""Semantic type resolution and independent resource ABI execution."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.sr_mod_ast import ModObjectError
from armport.sr_mod_object import plan_builtin, companion_source, object_routes
from armport.sr_mod_types import resolve_type, resolve_signatures, bind_native_contract, compiler_probe
from armport.sr_marshal import _HANDLE_ENUM
from tests.configured_paths import MOD_CPP_DIR, available
from tests.test_sr_mod_object import fixture

REPO=Path(__file__).resolve().parents[1]


def scalar(name): return dict(kind='BuiltinType', type={'qualType':name})
def pointer(node): return dict(kind='PointerType', inner=[node])
def alias(name, target, identifier=None):
    return dict(kind='TypedefType', decl=dict(name=name,id=identifier or name), inner=[target])


class SrModTypeTests(unittest.TestCase):
    def test_scalar_pointer_cast_aliases_require_compiler_type_proof(self):
        from armport.sr_mod_types import signature_requests
        for name, primitive in [('ByteAlias', 'unsigned char'), ('SampleAlias', 'float')]:
            source, root = fixture()
            expression = 'reinterpret_cast<'+name+'*>(buffer)'
            begin = len(source)
            source += expression.encode()+b';\n'
            cast = dict(kind='CXXReinterpretCastExpr', id='data-cast', castKind='BitCast',
                type=dict(qualType=name+' *'),
                range=dict(begin=dict(offset=begin), end=dict(offset=begin+len(expression)-1, tokLen=1)),
                inner=[dict(kind='DeclRefExpr', type=dict(qualType='char *'),
                            referencedDecl=dict(id='buffer', kind='VarDecl', name='buffer'))])
            root['inner'].append(cast)
            request = ('data-cast', 'void (*)('+name+' *)')
            self.assertIn(request, signature_requests(root))
            proto = dict(kind='FunctionProtoType', cc='cdecl', inner=[scalar('void'),
                pointer(alias(name, scalar(primitive)))])
            probe = dict(kind='TypeAliasDecl', name='type_0', inner=[pointer(proto)])
            abi = resolve_signatures([probe], [request], require_sdk_definitions=False)
            _, transformed = plan_builtin(source, root, 'mods/builtin/fixture.cpp', abi_types=abi)
            self.assertIn(expression.encode(), transformed)
            # Identical spelling without compiler evidence is insufficient.
            with self.assertRaisesRegex(ModObjectError, 'UNSUPPORTED_GAME_RECORD_LAYOUT'):
                plan_builtin(source, root, 'mods/builtin/fixture.cpp')
            for pointee in (dict(kind='RecordType', type=dict(qualType='struct Opaque')),
                            scalar('unsigned long')):
                proto['inner'][1] = pointer(alias(name, pointee))
                bad = resolve_signatures([probe], [request], require_sdk_definitions=False)
                with self.assertRaisesRegex(ModObjectError, 'UNSUPPORTED_GAME_RECORD_LAYOUT'):
                    plan_builtin(source, root, 'mods/builtin/fixture.cpp', abi_types=bad)

    def test_same_named_static_callbacks_bind_distinct_compiler_symbols(self):
        source, root = fixture(name='call')
        callback = root['inner'][1]
        callback.update(kind='CXXMethodDecl', storageClass='static', mangledName='_ZFirstCall')
        plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
        other = dict(callback, id='other', mangledName='_ZOtherCall')
        root['inner'].append(other)
        plan['hooks'].append(dict(plan['hooks'][0], symbol='_ZOtherCall', original='other_original'))
        abi = dict(result='int', arguments=['void *'], result_handle=None, argument_handles=[None])
        bound = bind_native_contract(plan, root, {'function': abi, 'other': abi})
        self.assertEqual([hook['native_symbol'] for hook in bound['hooks']], ['_ZFirstCall', '_ZOtherCall'])
        root['inner'].append(dict(other, id='duplicate'))
        with self.assertRaisesRegex(ModObjectError, 'DISTINCT_NATIVE_REPLACEMENT'):
            bind_native_contract(plan, root, {'function': abi, 'other': abi, 'duplicate': abi})

    def test_static_callback_has_function_abi_and_instance_callback_rejects(self):
        source, root = fixture()
        callback = root['inner'][1]
        callback.update(kind='CXXMethodDecl', storageClass='static')
        plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
        abi = dict(result='int', arguments=['void *'], result_handle=None, argument_handles=[None])
        bound = bind_native_contract(plan, root, {'function': abi})
        self.assertEqual(bound['hooks'][0]['native_symbol'], callback['mangledName'])
        del callback['storageClass']
        with self.assertRaisesRegex(ModObjectError, 'REPLACEMENT_BODY_REQUIRED'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def test_probe_uses_each_request_lexical_namespace(self):
        root = dict(kind='NamespaceDecl', name='owner', inner=[
            dict(kind='NamespaceDecl', name='worker', inner=[
                dict(kind='NamespaceDecl', inner=[dict(kind='FunctionDecl', id='callback')])])])
        result = compiler_probe(b'// original', root, [('callback', 'decltype(&replacement)')])
        self.assertIn(b'namespace builtin { namespace owner { namespace worker { namespace  { ', result)
        self.assertIn(b'using type_0 = decltype(&replacement);', result)
        with self.assertRaisesRegex(ModObjectError, 'ABI_PROBE_LEXICAL_SCOPE_REQUIRED'):
            compiler_probe(b'', root, [('foreign', 'decltype(&replacement)')])

    def test_native_symbols_come_from_compiler_after_fixed_width_abi_comparison(self):
        for name, native in [('first','unsigned long'),('other','unsigned long long')]:
            source,root=fixture(name=name,pointer='unsigned long long')
            plan,_=plan_builtin(source,root,'mods/builtin/fixture.cpp')
            function=root['inner'][1]
            function['mangledName']='native_'+name
            contract=dict(result='int',arguments=[native],result_handle=None,argument_handles=[None])
            bound=bind_native_contract(plan,root,{'function':contract})
            self.assertEqual(bound['hooks'][0]['symbol'],'_Z'+name)
            self.assertEqual(bound['hooks'][0]['native_symbol'],'native_'+name)
            routes=object_routes(bound,{'native_'+name,'_ZN12modframework7Runtime22hook_built_in_functionEPKcS2_mPvPS3_'})
            self.assertIn(('native_'+name,'sr_mod_object_fixture_replacement_0'),routes)
            for wrong in ('unsigned int','long','double','void *'):
                with self.assertRaisesRegex(ModObjectError,'SOURCE_NATIVE_ABI_MISMATCH'):
                    bind_native_contract(plan,root,{'function':dict(contract,arguments=[wrong])})
            with self.assertRaisesRegex(ModObjectError,'SOURCE_NATIVE_ABI_MISMATCH'):
                bind_native_contract(plan,root,{'function':dict(contract,argument_handles=['SR_HANDLE_EGL_DISPLAY'])})
            root['inner'].append(dict(function,id='second-function'))
            with self.assertRaisesRegex(ModObjectError,'DISTINCT_NATIVE_REPLACEMENT'):
                bind_native_contract(plan,root,{'function':contract,'second-function':contract})

    def test_signature_tree_requires_complete_nonvariadic_base_aapcs(self):
        sdk=[dict(kind='TypeAliasDecl',name='sdk_'+name,inner=[alias(name,pointer(scalar('void')))])
             for name in _HANDLE_ENUM]
        proto=dict(kind='FunctionProtoType',cc='cdecl',inner=[alias('Boolean',scalar('unsigned int')),
            alias('EGLDisplay',pointer(scalar('void'))),alias('Tick',scalar('unsigned long long'))])
        probe=dict(kind='TypeAliasDecl',name='type_0',inner=[pointer(dict(kind='ParenType',inner=[proto]))])
        roots=[dict(inner=[*sdk,probe])]
        resolved=resolve_signatures(roots,[('source-id','call type')])['source-id']
        self.assertEqual(resolved['result'],'unsigned int')
        self.assertEqual(resolved['arguments'],['void *','unsigned long long'])
        self.assertEqual(resolved['argument_handles'],['SR_HANDLE_EGL_DISPLAY',None])
        for change in (dict(variadic=True),dict(cc='aapcs-vfp'),dict(inner=[])):
            prior=dict(proto); proto.update(change)
            with self.assertRaisesRegex(ModObjectError,'UNSUPPORTED_COMPILER_FUNCTION_ABI'):
                resolve_signatures(roots,[('source-id','call type')])
            proto.clear(); proto.update(prior)
        with self.assertRaisesRegex(ModObjectError,'SIGNATURE_REQUIRED'):
            resolve_signatures(roots,[('one','type'),('two','missing')])

    def test_nested_scalar_aliases_use_compiler_types_not_names(self):
        for name, primitive in [('renamed_flag','unsigned int'),('other_tick','unsigned long long')]:
            resolved=resolve_type(alias(name,alias('internal',scalar(primitive))),{})
            self.assertEqual(resolved,dict(type=primitive,handle=None))
        self.assertEqual(resolve_type(pointer(dict(kind='QualType',qualifiers='const',inner=[alias('byte',scalar('char'))])),{}),dict(type='const char *',handle=None))

    def test_decltype_wrapper_uses_resolved_type_and_rejects_missing_or_ambiguous(self):
        expression=dict(kind='CallExpr',inner=[dict(kind='DeclRefExpr')])
        self.assertEqual(resolve_type(dict(kind='DecltypeType',inner=[expression,alias('word',scalar('unsigned int'))]),{}),dict(type='unsigned int',handle=None))
        for children in ([expression],[expression,scalar('int'),scalar('float')]):
            with self.assertRaisesRegex(ModObjectError,'AMBIGUOUS_COMPILER_TYPE'):
                resolve_type(dict(kind='DecltypeType',inner=children),{})

    def test_resource_aliases_keep_sdk_declaration_identity(self):
        for name, kind in [('EGLDisplay','SR_HANDLE_EGL_DISPLAY'),('EGLSurface','SR_HANDLE_EGL_SURFACE')]:
            original=alias(name,pointer(scalar('void')),'sdk-'+name)
            resolved=resolve_type(alias('local_alias',alias('another',original)),{name:{'sdk-'+name}})
            self.assertEqual(resolved,dict(type='void *',handle=kind))
            with self.assertRaisesRegex(ModObjectError,'RESOURCE_DECLARATION_NOT_SDK'):
                resolve_type(alias(name,pointer(scalar('void')),'forged'),{name:{'sdk-'+name}})
            with self.assertRaisesRegex(ModObjectError,'RESOURCE_POINTER_SLOT'):
                resolve_type(pointer(original),{name:{'sdk-'+name}})
        record=dict(kind='RecordType',type={'qualType':'struct AInputEvent'},decl=dict(name='AInputEvent',id='sdk-event'))
        self.assertEqual(resolve_type(pointer(record),{'AInputEvent':{'sdk-event'}})['handle'],'SR_HANDLE_AINPUT_EVENT')

    def test_unknown_ambiguous_and_nonpointer_resource_shapes_reject(self):
        for node in (dict(kind='LValueReferenceType',inner=[scalar('int')]),dict(kind='FunctionProtoType'),dict(kind='AttributedType')):
            with self.assertRaisesRegex(ModObjectError,'UNSUPPORTED_COMPILER_ABI_TYPE'):
                resolve_type(node,{})
        with self.assertRaisesRegex(ModObjectError,'NONPOINTER_RESOURCE'):
            resolve_type(alias('EGLDisplay',scalar('int')),{ 'EGLDisplay':{'EGLDisplay'}})
        with self.assertRaisesRegex(ModObjectError,'AMBIGUOUS_RESOURCE_FAMILY'):
            resolve_type(alias('EGLDisplay',alias('EGLSurface',pointer(scalar('void')))),{'EGLDisplay':{'EGLDisplay'},'EGLSurface':{'EGLSurface'}})

    def test_generated_resource_call_and_hook_share_semantic_codecs(self):
        for namespace, offset in [('one',0x1234),('different',0x4568)]:
            source,root=fixture(namespace)
            cast=dict(kind='CXXReinterpretCastExpr',id='resource-call',type={'qualType':'EGLBoolean (*)(EGLDisplay, EGLSurface)'},inner=[dict(kind='CXXMemberCallExpr',inner=[dict(kind='MemberExpr',name='resolve_built_in_game_function'),{},{},dict(kind='IntegerLiteral',value=str(offset))])])
            root['inner'].append(cast)
            abi=dict(result='unsigned int',arguments=['void *','void *'],result_handle=None,argument_handles=['SR_HANDLE_EGL_DISPLAY','SR_HANDLE_EGL_SURFACE'])
            plan,_=plan_builtin(source,root,'mods/builtin/fixture.cpp',abi_types={'resource-call':abi})
            contract=plan['game_calls'][0]
            self.assertEqual(contract['pointer_bytes'],[0,0])
            self.assertEqual(contract['argument_handles'],abi['argument_handles'])
            generated=companion_source(plan)
            self.assertIn('ResourceGuestCall<unsigned int (*)(void *, void *)',generated)
            self.assertIn('ResourceCoreCodec<SR_HANDLE_INVALID, SR_HANDLE_EGL_DISPLAY, SR_HANDLE_EGL_SURFACE>',generated)
            # Same policy on a replacement callback; ordinary scalar/pointer
            # admission still rejects unsupported canonical types.
            hook_abi=dict(result='int',arguments=['void *'],result_handle=None,argument_handles=['SR_HANDLE_EGL_DISPLAY'])
            plan,_=plan_builtin(source,root,'mods/builtin/fixture.cpp',abi_types={'resource-call':abi,'function':hook_abi})
            self.assertEqual(plan['hooks'][0]['argument_handles'],['SR_HANDLE_EGL_DISPLAY'])
            self.assertIn('NativeHook<&sr_mod_object_'+namespace+'_replacement_0, Hook0Tag, sr_mod::ResourceCoreCodec<',companion_source(plan))
            for unsupported in ('long','__int128','void (*)(int)'):
                bad=dict(abi,result=unsupported)
                with self.assertRaisesRegex(ModObjectError,'UNSUPPORTED_GUEST_CALL_PROTOTYPE'):
                    plan_builtin(source,root,'mods/builtin/fixture.cpp',abi_types={'resource-call':bad})

    @unittest.skipUnless(shutil.which('g++') and shutil.which('gcc') and available(MOD_CPP_DIR),
                         'requires native compilers and ARMPORT_MOD_CPP_DIR')
    def test_resource_calls_hooks_chains_and_returns_against_real_handle_table(self):
        with tempfile.TemporaryDirectory(prefix='sr-resource-abi-') as temporary:
            folder=Path(temporary); table=folder/'table.o'; binary=folder/'abi-tests'
            include=['-I'+str(REPO/'native/sr_hook'),'-I'+str(REPO/'native/sr_runtime'),'-I'+str(REPO/'native/sr_marshal'),'-I'+str(MOD_CPP_DIR)]
            c=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror',*include,'-c',str(REPO/'native/sr_marshal/sr_marshal_handle.c'),'-o',str(table)],capture_output=True,text=True,timeout=30)
            self.assertEqual(c.returncode,0,c.stderr[-2000:])
            built=subprocess.run(['g++','-std=c++17','-O2','-Wall','-Wextra','-Werror',*include,str(REPO/'native/sr_hook/sr_mod_handle.cpp'),str(REPO/'native/sr_hook/tests/mod_resource_abi_tests.cpp'),str(MOD_CPP_DIR/'modding/callbacks.cpp'),str(table),'-pthread','-o',str(binary)],capture_output=True,text=True,timeout=30)
            self.assertEqual(built.returncode,0,built.stderr[-4000:])
            run=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30)
            self.assertEqual(run.returncode,0,run.stderr[-2000:])
            self.assertIn('resource_abi=PASS directions=4',run.stdout)

if __name__=='__main__': unittest.main()
