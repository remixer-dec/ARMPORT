"""Native ABI facts generalize across mod/helper names without raw fallbacks."""
import copy
import unittest

from armport.sr_mod_provenance import native_address_origins, NATIVE, UNKNOWN
from armport.sr_mod_ast import ModObjectError
from armport.sr_mod_object import plan_builtin


def ref(declaration):
    return dict(kind='DeclRefExpr',referencedDecl=declaration)


def call(function, *arguments):
    return dict(kind='CallExpr',inner=[ref(function),*arguments])


def function(identifier, name, parameters, statements, signature='void ()'):
    return dict(kind='FunctionDecl',id=identifier,name=name,type={'qualType':signature},
                inner=[*parameters,dict(kind='CompoundStmt',inner=statements)])


def fixture(helper_name='report', callback_name='collect'):
    storage=dict(kind='VarDecl',id='storage',name='storage',type={'qualType':'Trace'})
    context=dict(kind='ParmVarDecl',id='context',type={'qualType':'_Unwind_Context *'})
    opaque=dict(kind='ParmVarDecl',id='opaque',type={'qualType':'void *'})
    pc=dict(kind='ParmVarDecl',id='address',name='address',type={'qualType':'uintptr_t'})
    provider=dict(kind='FunctionDecl',id='sdk-ip',name='_Unwind_GetIP',
                  type={'qualType':'_Unwind_Word (struct _Unwind_Context *)'})
    backtrace=dict(kind='FunctionDecl',id='sdk-trace',name='_Unwind_Backtrace',
                   type={'qualType':'_Unwind_Reason_Code (_Unwind_Trace_Fn, void *)'})
    value=dict(kind='VarDecl',id='value',name='value',type={'qualType':'const uintptr_t'},
               inner=[dict(kind='CXXStaticCastExpr',type={'qualType':'uintptr_t'},inner=[call(provider,ref(context))])])
    cast=dict(kind='CXXReinterpretCastExpr',castKind='IntegralToPointer',type={'qualType':'void *'},inner=[ref(pc)])
    helper=function('helper',helper_name,[pc],[cast])
    callback=function('callback',callback_name,[context,opaque],[value,call(helper,ref(value))],
                      '_Unwind_Reason_Code (_Unwind_Context *, void *)')
    root=dict(kind='NamespaceDecl',name='arbitrary_mod',inner=[storage,helper,callback,
        call(backtrace,ref(callback),dict(kind='UnaryOperator',opcode='&',inner=[ref(storage)])),
        dict(kind='CXXMemberCallExpr',inner=[dict(kind='MemberExpr',name='register_built_in')])])
    return root,cast,helper,callback,value,provider


class SrModProvenanceTests(unittest.TestCase):
    def test_native_unwind_pc_generalizes_helpers_and_preserves_source_abi(self):
        for helper,callback in [('report','collect'),('unrelated_name','different_callback')]:
            root,cast,*_=fixture(helper,callback)
            origins=native_address_origins(root,set())
            self.assertEqual(origins(cast['inner'][0]),NATIVE)
            plan,_=plan_builtin(b'',root,'mods/builtin/arbitrary.cpp')
            self.assertEqual(plan['guest_pointer_casts'],0)
            self.assertEqual(plan['guest_records'],{})

    def test_native_owned_pointer_roundtrip_and_private_record_cast_keep_width(self):
        root,cast,helper,callback,value,_=fixture()
        value['inner']=[dict(kind='CXXReinterpretCastExpr',type={'qualType':'uintptr_t'},
                            inner=[dict(kind='UnaryOperator',opcode='&',inner=[ref(root['inner'][0])])])]
        cast['type']['qualType']='UnknownNativeRecord *'
        plan,_=plan_builtin(b'',root,'mods/builtin/arbitrary.cpp')
        self.assertEqual(plan['guest_pointer_casts'],0)
        self.assertEqual(plan['guest_records'],{})

    def test_forwarded_native_context_is_independent_of_helper_definition_order(self):
        root,cast,helper,callback,value,provider=fixture()
        parameter=dict(kind='ParmVarDecl',id='forward-context',type={'qualType':'_Unwind_Context *'})
        value['inner'][0]['inner'][0]['inner'][1]=ref(parameter)
        forward=function('forward','inspect_context',[parameter],callback['inner'][-1]['inner'])
        callback['inner'][-1]['inner']=[call(forward,ref(callback['inner'][0]))]
        root['inner'].insert(2,forward)
        self.assertEqual(native_address_origins(root,set())(cast['inner'][0]),NATIVE)
        plan,_=plan_builtin(b'',root,'mods/builtin/arbitrary.cpp')
        self.assertEqual(plan['guest_pointer_casts'],0)
        cast['castKind']='BitCast'
        cast['inner']=[dict(kind='UnaryOperator',opcode='&',inner=[ref(root['inner'][0])])]
        plan,_=plan_builtin(b'',root,'mods/builtin/arbitrary.cpp')
        self.assertEqual(plan['guest_records'],{})

    def test_reference_alias_writes_cannot_preserve_initializer_origin(self):
        for owned in (False,True,'member','nested-prototype'):
            root,cast,helper,callback,value,provider=fixture()
            mutator=function('mutator','modify',[
                dict(kind='ParmVarDecl',id='alias',type={'qualType':'uintptr_t &'})],[],
                'void (uintptr_t &)')
            if owned is True: root['inner'].append(mutator)
            if owned=='member':
                invocation=dict(kind='CXXMemberCallExpr',inner=[dict(kind='MemberExpr',name='modify'),ref(value)])
            elif owned=='nested-prototype':
                mutator['type']['qualType']='void (void (*)(int, int), uintptr_t &)'
                invocation=call(mutator,dict(kind='IntegerLiteral',value='0'),ref(value))
            else: invocation=call(mutator,ref(value))
            callback['inner'][-1]['inner'].append(invocation)
            with self.subTest(owned=owned),self.assertRaisesRegex(ModObjectError,'MIXED_INTEGER_ADDRESS_ORIGINS'):
                plan_builtin(b'',root,'mods/builtin/arbitrary.cpp')

    def test_unknown_caller_assignment_and_guest_native_merge_reject(self):
        for mode in ('caller','assignment','guest'):
            root,cast,helper,callback,value,_=fixture()
            if mode=='caller': root['inner'].append(call(helper,dict(kind='IntegerLiteral',value='42')))
            elif mode=='assignment':
                callback['inner'][-1]['inner'].append(dict(kind='BinaryOperator',opcode='=',
                    inner=[ref(value),dict(kind='IntegerLiteral',value='42')]))
            else:
                guest=dict(kind='ParmVarDecl',id='guest',type={'qualType':'void *'})
                root['inner'].append(call(helper,ref(guest)))
                origins=native_address_origins(root,{'guest'})
                self.assertEqual(origins(cast['inner'][0]),frozenset({'native','guest'}))
                continue
            with self.assertRaisesRegex(ModObjectError,'MIXED_INTEGER_ADDRESS_ORIGINS'):
                plan_builtin(b'',root,'mods/builtin/arbitrary.cpp')

    def test_escaping_helper_and_narrow_integer_storage_reject(self):
        for mode in ('escape','narrow','unknown_provider','owned_provider','bad_signature',
                     'address_escape','compound_assignment','implicit_narrowing'):
            root,cast,helper,callback,value,provider=fixture()
            if mode=='escape': root['inner'].append(ref(helper))
            elif mode=='narrow': value['type']['qualType']='uint32_t'
            elif mode=='unknown_provider': provider['name']='looks_native'
            elif mode=='owned_provider': root['inner'].append(copy.deepcopy(provider))
            elif mode=='bad_signature': provider['type']['qualType']='unsigned int (void *)'
            elif mode=='implicit_narrowing':
                value['inner']=[dict(kind='ImplicitCastExpr',castKind='IntegralCast',
                                    type={'qualType':'uint32_t'},inner=value['inner'])]
            else:
                callback['inner'][-1]['inner'].append(dict(
                    kind='UnaryOperator' if mode=='address_escape' else 'CompoundAssignOperator',
                    opcode='&' if mode=='address_escape' else '+=',inner=[ref(value)]))
            with self.subTest(mode=mode),self.assertRaises(ModObjectError):
                plan_builtin(b'',root,'mods/builtin/arbitrary.cpp')

    def test_unqualified_unwind_context_and_native_argument_do_not_taint_call_result(self):
        root,cast,helper,callback,value,provider=fixture()
        # A bare callback parameter is not proof of a platform-supplied context.
        root['inner'].pop(3)
        self.assertNotEqual(native_address_origins(root,set())(cast['inner'][0]),NATIVE)
        root,cast,helper,callback,value,provider=fixture()
        value['inner']=[call(dict(kind='FunctionDecl',id='unknown',name='allocator'),
                            dict(kind='UnaryOperator',opcode='&',inner=[ref(root['inner'][0])]))]
        self.assertEqual(native_address_origins(root,set())(cast['inner'][0]),UNKNOWN)


if __name__ == '__main__': unittest.main()
