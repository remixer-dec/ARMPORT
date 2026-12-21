"""Recursive guest views: compiler admission and independent byte/ABI checks."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.sr_mod_object import ModObjectError
from armport.sr_mod_pointer_views import stored_type, plan_pointer_views
from armport.sr_mod_pointer_views import pointer_origins
from armport.sr_mod_field_accessors import field_accessors
from tests.configured_paths import MOD_CPP_DIR, available

REPO = Path(__file__).resolve().parents[1]


class SrModPointerViewTests(unittest.TestCase):
    def test_operator_return_provenance_excludes_closure_storage_but_keeps_native_returns(self):
        from armport.sr_mod_object import nodes
        def ref(key):
            return dict(kind='DeclRefExpr', type=dict(qualType='void *'), referencedDecl=dict(id=key))
        parameter = dict(kind='ParmVarDecl', id='argument', type=dict(qualType='void *'))
        body = dict(kind='CompoundStmt', inner=[dict(kind='ReturnStmt', inner=[ref('argument')])])
        method = dict(kind='CXXMethodDecl', id='operator', name='operator()', inner=[parameter, body])
        closure = dict(kind='UnaryOperator', opcode='&', type=dict(qualType='Closure *'), inner=[ref('closure')])
        call = dict(kind='CXXOperatorCallExpr', type=dict(qualType='void *'), inner=[
            dict(kind='ImplicitCastExpr', inner=[dict(kind='DeclRefExpr', referencedDecl=dict(
                id='operator', kind='CXXMethodDecl', type=dict(qualType='void *(void *)')))]),
            closure, ref('guest')])
        result = dict(kind='VarDecl', id='result', type=dict(qualType='void *'), inner=[call])
        root = dict(inner=[method, result])
        _, values = pointer_origins(list(nodes(root)), {'guest'})
        self.assertEqual(values['result'], {'guest'})
        body['inner'].append(dict(kind='ReturnStmt', inner=[closure]))
        _, values = pointer_origins(list(nodes(root)), {'guest'})
        self.assertEqual(values['result'], {'guest', 'native'})
        root['inner'] = [result]  # Unknown operator body cannot establish a return origin.
        origins, _ = pointer_origins(list(nodes(root)), {'guest'})
        self.assertEqual(origins(call), {'unknown'})

    def test_local_return_summaries_reach_fixed_point_and_keep_unknown_returns(self):
        def ref(key): return dict(kind='DeclRefExpr', type=dict(qualType='void **'), referencedDecl=dict(id=key))
        def call(key, value):
            return dict(kind='CallExpr',type=dict(qualType='void **'),inner=[dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id=key,type=dict(qualType='void **(void **)'))),value])
        for order in (False, True):
            parameter=dict(kind='ParmVarDecl',id='input',type=dict(qualType='void **'))
            body=dict(kind='CompoundStmt',inner=[dict(kind='ReturnStmt',inner=[ref('input')])])
            function=dict(kind='FunctionDecl',id='helper',inner=[parameter,body])
            a=dict(kind='VarDecl',id='a',type=dict(qualType='void **'),inner=[call('helper',ref('seed'))])
            b=dict(kind='VarDecl',id='b',type=dict(qualType='void **'),inner=[ref('a')])
            # Include all compiler references in the usual flattened graph.
            from armport.sr_mod_object import nodes
            root=dict(inner=[function,a,b]); rows=list(nodes(root))
            if order: rows.reverse()
            origins,values=pointer_origins(rows,{'seed'})
            self.assertEqual(values['b'],{'guest'})
            body['inner'].append(dict(kind='ReturnStmt',inner=[dict(kind='CallExpr',type=dict(qualType='void **'))]))
            origins,values=pointer_origins(list(nodes(root)),{'seed'})
            self.assertEqual(values['b'],{'guest','unknown'})

    @staticmethod
    def accessor_fixture(name, type_name):
        source=(f'template<class {type_name}> {type_name}& {name}(void* base, unsigned offset) {{ return *reinterpret_cast<{type_name}*>(static_cast<char*>(base)+offset); }} '
                f'void use(void* object) {{ auto cursor={name}<void* const*>(object,4); }}').encode()
        def ranged(kind,text,**kw):
            begin=source.index(text.encode())
            return dict(kind=kind,range=dict(begin=dict(offset=begin),end=dict(offset=begin+len(text)-1,tokLen=1)),**kw)
        def ref(key,value): return dict(kind='DeclRefExpr',type=dict(qualType=value),referencedDecl=dict(id=key))
        cast=ranged('CXXReinterpretCastExpr',f'reinterpret_cast<{type_name}*>(static_cast<char*>(base)+offset)',id='cast',type=dict(qualType=type_name+' *'),inner=[dict(kind='BinaryOperator',opcode='+',inner=[dict(kind='CXXStaticCastExpr',type=dict(qualType='char *'),inner=[ref('base','void *')]),ref('offset','unsigned int')])])
        parameters=[dict(kind='ParmVarDecl',id='base',type=dict(qualType='void *')),dict(kind='ParmVarDecl',id='offset',type=dict(qualType='unsigned int'))]
        body=dict(kind='CompoundStmt',inner=[dict(kind='ReturnStmt',inner=[dict(kind='UnaryOperator',opcode='*',inner=[cast])])])
        primary=dict(kind='FunctionDecl',id='primary',type=dict(qualType=type_name+' &(void *, unsigned int)'),inner=[*parameters,body])
        import copy
        instance=copy.deepcopy(primary); instance['id']='instance'; instance['type']['qualType']='void *const *&(void *, unsigned int)'
        instance['inner'].insert(0,dict(kind='TemplateArgument',type=dict(qualType='void *const *')))
        # Specialization declarations have distinct compiler identities.
        instance['inner'][1]['id']='instance_base'; instance['inner'][2]['id']='instance_offset'
        special_cast=instance['inner'][3]['inner'][0]['inner'][0]['inner'][0]
        special_cast['id']='special_cast'; special_cast['type']=dict(qualType=type_name+' *',desugaredQualType='void *const **')
        special_cast['inner'][0]['inner'][0]['inner'][0]['referencedDecl']['id']='instance_base'
        special_cast['inner'][0]['inner'][1]['referencedDecl']['id']='instance_offset'
        template=dict(kind='FunctionTemplateDecl',inner=[dict(kind='TemplateTypeParmDecl',name=type_name),primary,instance])
        callee=ranged('DeclRefExpr',name+'<void* const*>',referencedDecl=dict(kind='FunctionDecl',id='instance',type=instance['type']))
        argument=ref('object','void *'); begin=source.rindex(b'object')
        argument['range']=dict(begin=dict(offset=begin),end=dict(offset=begin+5,tokLen=1))
        call=ranged('CallExpr',name+'<void* const*>(object,4)',type=dict(qualType='void *const *'),inner=[callee,argument,ranged('IntegerLiteral','4',value='4')])
        var=ranged('VarDecl','auto cursor='+name+'<void* const*>(object,4)',id='cursor',loc=dict(offset=source.index(b'cursor')),type=dict(qualType='void *const *'),inner=[call])
        return source,dict(inner=[template,var]),primary

    def test_pure_field_accessor_calls_preserve_template_and_reject_effectful_near_miss(self):
        for name,type_name in [('read_slot','Value'),('entirely_different','Other')]:
            source,root,primary=self.accessor_fixture(name,type_name)
            accessors,casts=field_accessors(root)
            self.assertEqual(accessors,{'instance':'void *const *'})
            edits,handled,contract=plan_pointer_views(source,root,'unit.cpp',{'object'}, {})
            result=source
            for a,b,data in sorted(edits,reverse=True):result=result[:a]+data+result[b:]
            self.assertIn(b'sr_mod::guest_field<void *const *>(object, 4)',result)
            self.assertIn(b'sr_mod::GuestPointer<const sr_mod::GuestPointer<void>> cursor',result)
            self.assertTrue(result.startswith(source[:source.index(b'void use')]))
            self.assertEqual(contract['guest_field_accessors'],1)
            primary['inner'][-1]['inner'].insert(0,dict(kind='CallExpr'))
            self.assertEqual(field_accessors(root)[0],{})
            with self.assertRaisesRegex(ModObjectError,'COMPILER_GUEST_SLOT_ALIAS_REQUIRED'):
                plan_pointer_views(source,root,'unit.cpp',{'object'}, {})

    def test_const_alias_byte_accessor_preserves_primary_template_and_cv(self):
        source,root,primary=self.accessor_fixture('read_slot','Value')
        primary['type']['qualType']='const Value &(void *, unsigned int)'
        cast=primary['inner'][-1]['inner'][0]['inner'][0]['inner'][0]
        cast['type']['qualType']='const Value *'
        cast['inner'][0]['inner'][0]['type']['qualType']='const std::uint8_t *'
        accessors,casts=field_accessors(root)
        self.assertEqual(accessors['instance'],'void *const * const')
        self.assertIn('cast',casts)
        edits,_,_=plan_pointer_views(source,root,'unit.cpp',{'object'}, {})
        result=source
        for a,b,data in sorted(edits,reverse=True): result=result[:a]+data+result[b:]
        self.assertTrue(result.startswith(source[:source.index(b'void use')]))
        self.assertIn(b'guest_field<void *const * const>(object, 4)',result)
        primary['type']['qualType']='Value &(void *, unsigned int)'
        self.assertNotIn('instance',field_accessors(root)[0])

    def test_recursive_types_preserve_every_cv_level_and_reject_native_width_leaves(self):
        self.assertEqual(stored_type('void **const *'), 'sr_mod::GuestPointer<const sr_mod::GuestPointer<sr_mod::GuestPointer<void>>>')
        self.assertEqual(stored_type('const unsigned int *volatile *'), 'sr_mod::GuestPointer<volatile sr_mod::GuestPointer<const unsigned int>>')
        for value in ('Unknown **', 'long **', 'void (*)(int)', 'int *restrict *'):
            with self.subTest(value=value), self.assertRaises(ModObjectError): stored_type(value)

    def test_byte_storage_field_views_and_const_base_cast_are_compiler_owned(self):
        import copy
        source, root, primary = self.accessor_fixture('byte_field', 'Value')
        # Compiler-proven byte arrays have no native pointer fields. A source
        # field read still uses ILP32 slots, even for a mod-owned game buffer.
        root['inner'][-1]['inner'][0]['inner'][1]['type']['qualType']='unsigned char [64]'
        edits, _, contract = plan_pointer_views(source,root,'unit.cpp',set(),{})
        self.assertEqual(contract['guest_field_accessors'],1)
        self.assertTrue(any(b'guest_field<' in data for _,_,data in edits))
        # A typed record buffer cannot acquire byte provenance; an unknown one is
        # a checked game read, and only proven native storage keeps native width.
        argument=root['inner'][-1]['inner'][0]['inner'][1]
        argument['type']['qualType']='NativeRecord *'
        self.assertEqual(plan_pointer_views(source,root,'unit.cpp',set(),{})[2]['guest_field_accessors'],1)
        root['inner'][-1]['inner'][0]['inner'][1]=self.native_address()
        self.assertEqual(plan_pointer_views(source,root,'unit.cpp',set(),{})[2]['guest_field_accessors'],0)
        root['inner'][-1]['inner'][0]['inner'][1]=argument
        cast=primary['inner'][-1]['inner'][0]['inner'][0]['inner'][0]['inner'][0]['inner'][0]
        primary['inner'][0]['type']['qualType']='const void *'
        base=cast['inner'][0]
        cast['type']['qualType']='std::uint8_t *'
        cast['inner']=[dict(kind='CXXConstCastExpr',type=dict(qualType='void *'),inner=[base])]
        self.assertIn('instance',field_accessors(root)[0])
        cast['inner'][0]['type']['qualType']='unsigned int *'
        self.assertEqual(field_accessors(root)[0],{})

    def test_reference_to_pointed_scalar_keeps_base_but_pointer_reference_poison_remains(self):
        from armport.sr_mod_object import nodes
        parameter=dict(kind='ParmVarDecl',id='p',type=dict(qualType='void *'))
        ref=dict(kind='DeclRefExpr',type=dict(qualType='void *'),referencedDecl=dict(id='p'))
        scalar=dict(kind='UnaryOperator',opcode='*',type=dict(qualType='int'),inner=[ref])
        callee=dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',type=dict(qualType='void (int &)')))
        call=dict(kind='CallExpr',inner=[callee,scalar]);root=dict(inner=[parameter,call])
        self.assertEqual(pointer_origins(list(nodes(root)),{'p'})[1]['p'],{'guest'})
        call['inner'][1]=ref;callee['referencedDecl']['type']['qualType']='void (void *&)'
        self.assertEqual(pointer_origins(list(nodes(root)),{'p'})[1]['p'],{'guest','unknown'})

    def test_owned_aggregate_pointer_views_track_all_fields_and_reject_mutation(self):
        source,root=self.fixture('object')
        suffix=b' struct Cache { void** entry; };'
        start=len(source)+suffix.index(b'void**'); name=len(source)+suffix.index(b'entry')
        source+=suffix
        field=dict(kind='FieldDecl',id='entry',name='entry',type=dict(qualType='void **'),loc=dict(offset=name),range=dict(begin=dict(offset=start),end=dict(offset=name,tokLen=5)))
        record=dict(kind='CXXRecordDecl',name='Cache',completeDefinition=True,definitionData=dict(isPOD=True),inner=[field])
        reference=dict(kind='DeclRefExpr',type=dict(qualType='void **'),referencedDecl=dict(id='cursor'))
        initializer=dict(kind='InitListExpr',type=dict(qualType='builtin::unit::Cache'),inner=[reference])
        root.update(name='unit'); root['inner'] += [record,initializer]
        edits,_,_=plan_pointer_views(source,root,'unit.cpp',{'argument'}, {})
        result=source
        for a,b,value in sorted(edits,reverse=True):result=result[:a]+value+result[b:]
        self.assertIn(b'struct Cache { sr_mod::GuestPointer<sr_mod::GuestPointer<void>> entry;',result)
        field_reference=dict(kind='MemberExpr',referencedMemberDecl='entry',type=dict(qualType='void **'))
        for mutation in ('unknown_assignment','address','reference','native_assignment','nontrivial'):
            import copy
            changed=copy.deepcopy(root)
            if mutation=='unknown_assignment':
                changed['inner'].append(dict(kind='BinaryOperator',opcode='=',inner=[field_reference,dict(kind='CallExpr',type=dict(qualType='void **'))]))
            elif mutation=='native_assignment':
                changed['inner'].append(dict(kind='BinaryOperator',opcode='=',inner=[field_reference,self.native_address()]))
            elif mutation=='address': changed['inner'].append(dict(kind='UnaryOperator',opcode='&',inner=[field_reference]))
            elif mutation=='reference':
                changed['inner'].append(dict(kind='CallExpr',inner=[dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id='mutator',type=dict(qualType='void (void **&)'))),field_reference]))
            else: changed['inner'][-2]['definitionData']['isPOD']=False
            with self.subTest(mutation=mutation):
                if mutation in ('native_assignment','nontrivial'):
                    with self.assertRaisesRegex(ModObjectError,'MIXED_NATIVE_FIELD_INPUTS|NONTRIVIAL_NATIVE_GUEST_VIEW_RECORD'):
                        plan_pointer_views(source,changed,'unit.cpp',{'argument'}, {})
                else:
                    # Unknown writers keep the checked guest slot type.
                    edits,_,_=plan_pointer_views(source,changed,'unit.cpp',{'argument'}, {})
                    self.assertTrue(any(b'sr_mod::GuestPointer<sr_mod::GuestPointer<void>> entry' in data or
                                        data==b'sr_mod::GuestPointer<sr_mod::GuestPointer<void>> ' for _,_,data in edits))
        cache=dict(kind='DeclRefExpr',type=dict(qualType='builtin::unit::Cache'),referencedDecl=dict(id='cache'))
        address=dict(kind='UnaryOperator',opcode='&',inner=[cache])
        for exposure in ('address','sdk'):
            import copy
            changed=copy.deepcopy(root)
            changed['inner'].append(address if exposure=='address' else dict(kind='CallExpr',inner=[dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id='sdk')),address]))
            with self.subTest(exposure=exposure),self.assertRaisesRegex(ModObjectError,'ESCAPING_NATIVE_VIEW_RECORD_ADDRESS|UNPROVED_NATIVE_VIEW_RECORD_BOUNDARY'):
                plan_pointer_views(source,changed,'unit.cpp',{'argument'}, {})

    @staticmethod
    def native_address(name='storage'):
        # Addressing owned storage is the compiler-proven native origin.
        return dict(kind='UnaryOperator',opcode='&',type=dict(qualType='int *'),
                    inner=[dict(kind='DeclRefExpr',referencedDecl=dict(id=name),type=dict(qualType='int'))])

    @classmethod
    def fixture(cls, name, mixed=None):
        source = ('void f(void* '+name+') { auto** cursor = reinterpret_cast<void**>('+name+'); }').encode()
        def ranged(kind, text, **kwargs):
            begin = source.index(text.encode())
            return dict(kind=kind, range=dict(begin=dict(offset=begin), end=dict(offset=begin+len(text)-1,tokLen=1)), **kwargs)
        reference = ranged('DeclRefExpr', name+');', referencedDecl=dict(id='argument'),type=dict(qualType='void *'))
        reference['range']['end']['offset'] -= 2
        cast = ranged('CXXReinterpretCastExpr', 'reinterpret_cast<void**>('+name+')', id='cast',type=dict(qualType='void **'),inner=[reference])
        variable = ranged('VarDecl', 'auto** cursor = reinterpret_cast<void**>('+name+')',id='cursor',name='cursor',
                          loc=dict(offset=source.index(b'cursor')),type=dict(qualType='void **'),inner=[cast])
        children = [dict(kind='ParmVarDecl',id='argument',type=dict(qualType='void *')),variable]
        if mixed:
            value = cls.native_address() if mixed == 'native' else \
                dict(kind='CallExpr',type=dict(qualType='void *'),inner=[dict(kind='DeclRefExpr',referencedDecl=dict(id='allocator',kind='FunctionDecl'))])
            children.append(dict(kind='BinaryOperator',opcode='=',inner=[dict(kind='DeclRefExpr',referencedDecl=dict(id='argument'),type=dict(qualType='void *')),value]))
        return source, dict(inner=children)

    def assert_checked_guest_view(self, source, root, seeds):
        # Unknown origins are game memory by contract (2026-10-10 policy):
        # the view is admitted and GuestPointer aborts on a non-game address.
        edits, handled, contract = plan_pointer_views(source,root,'unit.cpp',seeds,{})
        self.assertEqual(handled, {'cast'})
        self.assertEqual(contract['guest_pointer_views'],1)
        self.assertTrue(any(b'guest_view_cast<sr_mod::GuestPointer<void>>' in data for _,_,data in edits))

    def test_compiler_ranges_generalize_names_and_reject_mixed_origins(self):
        for name in ('object', 'entirely_different_argument'):
            source, root = self.fixture(name)
            edits, handled, contract = plan_pointer_views(source,root,'unit.cpp',{'argument'}, {})
            view = source
            for begin,end,data in sorted(edits,reverse=True): view=view[:begin]+data+view[end:]
            self.assertIn(b'sr_mod::GuestPointer<sr_mod::GuestPointer<void>> cursor',view)
            self.assertIn(('guest_view_cast<sr_mod::GuestPointer<void>>('+name+')').encode(),view)
            self.assertEqual(handled, {'cast'})
            self.assertEqual(contract['guest_pointer_views'],1)
            source, root = self.fixture(name,'unknown')
            self.assert_checked_guest_view(source, root, {'argument'})
            source, root = self.fixture(name,'native')
            with self.assertRaisesRegex(ModObjectError,'MIXED_GUEST_POINTER_INPUTS'):
                plan_pointer_views(source,root,'unit.cpp',{'argument'}, {})

    def test_address_exposure_and_reference_mutation_keep_unknown_evidence(self):
        for mutation in ('address', 'reference'):
            source, root = self.fixture('object')
            reference = dict(kind='DeclRefExpr',referencedDecl=dict(id='argument'),type=dict(qualType='void *'))
            if mutation == 'address':
                root['inner'].append(dict(kind='UnaryOperator',opcode='&',inner=[reference]))
            else:
                root['inner'].append(dict(kind='CallExpr',inner=[
                    dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id='mutator',type=dict(qualType='void (void *&)'))),reference]))
            with self.subTest(mutation=mutation):
                from armport.sr_mod_object import nodes
                self.assertEqual(pointer_origins(list(nodes(root)),{'argument'})[1]['argument'],{'guest','unknown'})
                self.assert_checked_guest_view(source, root, {'argument'})

    def test_desugared_resource_or_unknown_slot_alias_does_not_become_a_data_pointer(self):
        for alias in ('EGLDisplay *', 'UnqualifiedSlotAlias'):
            source,root=self.fixture('object')
            root['inner'][1]['inner'][0]['type']=dict(qualType=alias,desugaredQualType='void **')
            with self.subTest(alias=alias),self.assertRaisesRegex(ModObjectError,'COMPILER_GUEST_SLOT_ALIAS_REQUIRED'):
                plan_pointer_views(source,root,'unit.cpp',{'argument'}, {})

    def test_virtual_cast_uses_compiler_abi_and_scopes_pointer_size_to_game_index(self):
        for alias, argument in (('Type','object'),('OtherSignature','different_object')):
            source=('constexpr unsigned index=0xEC/sizeof(void*); auto fn=reinterpret_cast<'+alias+'>((*reinterpret_cast<void***>('+argument+'))[index]); unsigned native_size=sizeof(void*);').encode()
            def ranged(kind,text,**kwargs):
                begin=source.index(text.encode())
                return dict(kind=kind,range=dict(begin=dict(offset=begin),end=dict(offset=begin+len(text)-1,tokLen=1)),**kwargs)
            index=ranged('VarDecl','constexpr unsigned index=0xEC/sizeof(void*)',id='index',constexpr=True,type=dict(qualType='const unsigned int'),inner=[dict(kind='BinaryOperator',opcode='/',inner=[dict(kind='IntegerLiteral',value='0xEC'),ranged('UnaryExprOrTypeTraitExpr','sizeof(void*)',name='sizeof',argType=dict(qualType='void *'))])])
            pointer=ranged('CXXReinterpretCastExpr','reinterpret_cast<void***>('+argument+')',id='view',type=dict(qualType='void ***'),inner=[ranged('DeclRefExpr',argument,referencedDecl=dict(id='object'),type=dict(qualType='void *'))])
            array=ranged('ArraySubscriptExpr','(*reinterpret_cast<void***>('+argument+'))[index]',type=dict(qualType='void *'),inner=[dict(kind='UnaryOperator',opcode='*',type=dict(qualType='void **'),inner=[pointer]),ranged('DeclRefExpr','index]',type=dict(qualType='const unsigned int'),referencedDecl=dict(id='index'))])
            array['inner'][1]['range']['end']['offset']-=1
            cast=ranged('CXXReinterpretCastExpr','reinterpret_cast<'+alias+'>((*reinterpret_cast<void***>('+argument+'))[index])',id='call',type=dict(qualType=alias,desugaredQualType='int (*)(void *)'),inner=[array])
            root=dict(inner=[index,cast])
            abi={'call':dict(result='int',arguments=['void *'],result_handle=None,argument_handles=[None])}
            edits,handled,contract=plan_pointer_views(source,root,'unit.cpp',{'object'},abi)
            view=source
            previous=len(source)
            for begin,end,data in sorted(edits,reverse=True):
                self.assertLessEqual(end,previous);previous=begin
                view=view[:begin]+data+view[end:]
            self.assertIn(b'constexpr unsigned index=0xEC/sizeof(void*)',view)
            self.assertIn(b'native_size=sizeof(void*)',view)
            self.assertIn(b'static_cast<void>(index), 59',view)
            self.assertIn(('sizeof('+alias+')').encode(),view)
            self.assertIn(b'DynamicGuestCall<int (*)(void *)>',view)
            self.assertEqual(handled,{'view','call'})
            self.assertEqual(len(contract['indirect_game_calls']),1)
            with self.assertRaisesRegex(ModObjectError,'COMPILER_INDIRECT_GAME_ABI_REQUIRED'):
                plan_pointer_views(source,root,'unit.cpp',{'object'}, {})
            abi['call']['argument_handles']=['SR_HANDLE_EGL_DISPLAY']
            with self.assertRaisesRegex(ModObjectError,'UNSUPPORTED_INDIRECT_RESOURCE_ABI'):
                plan_pointer_views(source,root,'unit.cpp',{'object'},abi)
            abi['call']['argument_handles']=[None]
            index['inner'][0]['opcode']='<<'
            with self.assertRaisesRegex(ModObjectError,'UNSUPPORTED_GUEST_SIZE_EXPRESSION'):
                plan_pointer_views(source,root,'unit.cpp',{'object'},abi)

    def test_all_helper_callers_and_escaping_addresses_are_required_for_admission(self):
        for unsafe in ('unknown_caller','escape','native_caller'):
            source,root=self.fixture('object')
            parameter=root['inner'].pop(0)
            function=dict(kind='FunctionDecl',id='helper',type=dict(qualType='void (void *)'),inner=[parameter,root['inner'].pop()])
            def call(argument):
                return dict(kind='CallExpr',inner=[dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id='helper',type=dict(qualType='void (void *)'))),argument])
            root['inner']=[function,call(dict(kind='DeclRefExpr',type=dict(qualType='void *'),referencedDecl=dict(id='seed')))]
            plan_pointer_views(source,root,'unit.cpp',{'seed'}, {})
            if unsafe=='unknown_caller':
                root['inner'].append(call(dict(kind='CallExpr',type=dict(qualType='void *'))))
            elif unsafe=='escape':
                root['inner'].append(dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id='helper')))
            else:
                root['inner'].append(call(self.native_address()))
            with self.subTest(unsafe=unsafe):
                from armport.sr_mod_object import nodes
                expected={'guest','native'} if unsafe=='native_caller' else {'guest','unknown'}
                self.assertEqual(pointer_origins(list(nodes(root)),{'seed'})[1]['argument'],expected)
                if unsafe=='native_caller':
                    with self.assertRaisesRegex(ModObjectError,'MIXED_GUEST_POINTER_INPUTS'):
                        plan_pointer_views(source,root,'unit.cpp',{'seed'}, {})
                else:
                    self.assert_checked_guest_view(source, root, {'seed'})

    @unittest.skipUnless(shutil.which('g++') and available(MOD_CPP_DIR),
                         'requires C++ compiler and ARMPORT_MOD_CPP_DIR')
    def test_native_views_match_arm32_bytes_and_reject_invalid_access(self):
        with tempfile.TemporaryDirectory(prefix='sr-pointer-views-') as directory:
            binary=Path(directory)/'views'
            flags=['g++','-std=c++17','-O2','-Wall','-Wextra','-Werror','-pthread',
                   '-I'+str(REPO/'native/sr_hook'),'-I'+str(REPO/'native/sr_runtime'),
                   '-I'+str(MOD_CPP_DIR),
                   str(REPO/'native/sr_hook/tests/mod_pointer_view_tests.cpp'),'-o',str(binary)]
            built=subprocess.run(flags,capture_output=True,text=True,timeout=60)
            self.assertEqual(built.returncode,0,built.stderr[-4000:])
            result=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr[-2000:])
            self.assertIn('nested_pointer_views=PASS',result.stdout)


if __name__ == '__main__': unittest.main()
