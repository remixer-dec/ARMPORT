"""Concrete template and closed resolver contracts; no mod-name admission."""
import copy
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from armport.sr_mod_templates import concrete_nodes, executable_nodes, static_game_offsets
from armport.sr_mod_templates import code_value_resolver_edits
from armport.sr_mod_object import ModObjectError, nodes
from armport.sr_mod_provenance import direct_function, parameter_types
from armport.sr_mod_field_accessors import virtual_accessors

class SrModTemplateTests(unittest.TestCase):
    def test_template_methods_and_lambda_duplicate_bodies_have_one_concrete_owner(self):
        primary = dict(kind='CXXRecordDecl', id='dependent', inner=[
            dict(kind='CXXMethodDecl', id='dependent-method')])
        method = dict(kind='CXXMethodDecl', id='method', inner=[dict(kind='CompoundStmt', id='body')])
        instance = dict(kind='ClassTemplateSpecializationDecl', id='specialized', inner=[method])
        template = dict(kind='ClassTemplateDecl', inner=[primary, instance])
        call = dict(kind='CXXMethodDecl', id='operator', inner=[dict(kind='CompoundStmt', id='operator-body')])
        closure = dict(kind='LambdaExpr', inner=[dict(kind='CXXRecordDecl', inner=[call]),
            dict(kind='CompoundStmt', id='duplicate-body')])
        root = dict(kind='TranslationUnitDecl', inner=[template, closure])
        for traversal in (concrete_nodes, executable_nodes):
            ids = [node.get('id') for node in traversal(root)]
            self.assertIn('method', ids)
            self.assertEqual(ids.count('operator-body'), 1)
            self.assertNotIn('dependent-method', ids)
            self.assertNotIn('duplicate-body', ids)

    def test_only_concrete_instantiations_enter_analysis(self):
        primary=dict(kind='FunctionDecl',id='primary',inner=[dict(kind='CXXReinterpretCastExpr',type=dict(qualType='F'))])
        instance=dict(kind='FunctionDecl',id='concrete',inner=[dict(kind='TemplateArgument',type=dict(qualType='void (*)(int)'))])
        root=dict(kind='FunctionTemplateDecl',inner=[primary,instance])
        self.assertNotIn('primary',[n.get('id') for n in concrete_nodes(root)])
        self.assertIn('concrete',[n.get('id') for n in concrete_nodes(root)])

    def test_anonymous_function_closure_keeps_exports_initializers_and_address_references(self):
        def fn(key,refs=()):return dict(kind='FunctionDecl',id=key,inner=[dict(kind='CompoundStmt',inner=[ref(x) for x in refs])])
        def ref(key):return dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id=key))
        root=dict(kind='NamespaceDecl',name='unit',inner=[fn('export',('helper',)),dict(kind='NamespaceDecl',inner=[fn('helper',('callback',)),fn('callback'),fn('dead'),fn('initializer')]),dict(kind='VarDecl',inner=[ref('initializer')])])
        ids={n.get('id') for n in executable_nodes(root)}
        self.assertTrue({'export','helper','callback','initializer'}<=ids);self.assertNotIn('dead',ids)
        root['inner'][0]['inner'][0]['inner'].append(ref('dead'))
        self.assertIn('dead',{n.get('id') for n in executable_nodes(root)})

    def test_callback_forward_declarations_retain_the_definition_and_its_callees(self):
        def ref(key): return dict(kind='DeclRefExpr', referencedDecl=dict(kind='FunctionDecl', id=key))
        forward = dict(kind='FunctionDecl', id='forward')
        redeclared = dict(kind='FunctionDecl', id='redeclared', previousDecl='forward')
        body = dict(kind='FunctionDecl', id='body', previousDecl='redeclared', inner=[
            dict(kind='CompoundStmt', inner=[ref('helper')])])
        helper = dict(kind='FunctionDecl', id='helper', inner=[dict(kind='CompoundStmt')])
        for declarations in ([forward, redeclared, body, helper], [body, helper, redeclared, forward]):
            alias = dict(kind='TypeAliasDecl', inner=[dict(kind='TemplateArgument', inner=[ref('forward')])])
            root = dict(kind='NamespaceDecl', inner=[*declarations, alias])
            self.assertTrue({'body', 'helper'} <= {n.get('id') for n in executable_nodes(root)})
            alias['inner'] = [ref('unrelated_external')]
            self.assertFalse({'body', 'helper'} & {n.get('id') for n in executable_nodes(root)})
        redeclared['previousDecl'] = 'body'
        with self.assertRaisesRegex(ModObjectError, 'CYCLIC_FUNCTION_REDECLARATION'):
            list(executable_nodes(root))

    @staticmethod
    def resolver(name='lookup'):
        param=dict(kind='ParmVarDecl',id='offset',type=dict(qualType='unsigned int'))
        expression=dict(kind='DeclRefExpr',referencedDecl=param)
        target=dict(kind='CXXMemberCallExpr',inner=[dict(kind='MemberExpr',name='resolve_built_in_game_function'),{},{},expression])
        cast=dict(kind='CXXReinterpretCastExpr',inner=[target])
        fn=dict(kind='FunctionDecl',id='helper',name=name,inner=[param,dict(kind='CompoundStmt',inner=[dict(kind='ReturnStmt',inner=[cast])])])
        def call(value):return dict(kind='CallExpr',inner=[dict(kind='ImplicitCastExpr',inner=[dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id='helper'))]),dict(kind='IntegerLiteral',value=str(value))])
        root=dict(inner=[fn,call(32),call(64),call(32)])
        return root,expression,cast,fn

    def test_closed_resolver_collects_all_offsets_and_rejects_dynamic_escape_effects(self):
        for name in ('lookup','entirely_different'):
            root,expression,cast,fn=self.resolver(name)
            self.assertEqual(static_game_offsets(expression,cast,list(nodes(root)),{}),[32,64])
            for failure in ('dynamic','escape','effects','comma'):
                changed=copy.deepcopy(root); owner=changed['inner'][0]; c=owner['inner'][-1]['inner'][0]['inner'][0]; e=c['inner'][0]['inner'][3]
                if failure=='dynamic':changed['inner'][1]['inner'][1]=dict(kind='CallExpr')
                elif failure=='escape':changed['inner'].append(dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id='helper')))
                elif failure=='effects':owner['inner'][-1]['inner'].insert(0,dict(kind='CallExpr'))
                else:owner['inner'][-1]['inner'][0]['inner']=[dict(kind='BinaryOperator',opcode=',',inner=[dict(kind='CallExpr'),c])]
                with self.subTest(failure=failure),self.assertRaises(ModObjectError):static_game_offsets(e,c,list(nodes(changed)),{})

    def test_nested_invocation_is_indirect_and_pointer_prototypes_keep_all_parameters(self):
        ref=dict(kind='DeclRefExpr',referencedDecl=dict(kind='FunctionDecl',id='getter'))
        self.assertEqual(direct_function(dict(kind='ImplicitCastExpr',inner=[ref]))['id'],'getter')
        self.assertIsNone(direct_function(dict(kind='CallExpr',inner=[ref])))
        self.assertEqual(parameter_types('void (*)(void *, void *, const void *)'),['void *','void *','const void *'])

    def test_code_identity_helper_keeps_argument_once_and_rejects_callable_or_escaped_uses(self):
        source = b'modframework::kGameLibrary helper(offsets[index++])'
        root, _, cast, fn = self.resolver()
        cast['type'] = dict(qualType='void *')
        cast['inner'][0]['inner'][1] = dict(kind='StringLiteral', value='owner')
        library_end = source.index(b' ')
        cast['inner'][0]['inner'][2] = dict(kind='DeclRefExpr', range=dict(
            begin=dict(offset=0), end=dict(offset=library_end-1, tokLen=1)))
        call = root['inner'][1]
        begin = source.index(b'helper')
        arg_begin = source.index(b'offsets')
        call['range'] = dict(begin=dict(offset=begin), end=dict(offset=len(source)-1, tokLen=1))
        call['inner'][1] = dict(kind='ArraySubscriptExpr', range=dict(
            begin=dict(offset=arg_begin), end=dict(offset=len(source)-2, tokLen=1)))
        consumer = dict(kind='CXXReinterpretCastExpr', castKind='PointerToIntegral', inner=[call])
        root['inner'] = [fn, consumer]
        edits, excluded = code_value_resolver_edits(list(nodes(root)), source, 'fixture.cpp')
        self.assertEqual(len(edits), 1)
        self.assertIn(id(cast), excluded)
        if shutil.which('g++'):
            code = b'''#include <cstdint>
void* helper(unsigned value) { return reinterpret_cast<void*>(0x1000u+value); }
void* sr_mod_game_code_pointer(std::uint32_t value) { return helper(value); }
int main() { unsigned offsets[] = {16, 32}; unsigned index=0;
auto result = reinterpret_cast<std::uintptr_t>(''' + edits[0][2] + b''');
return result==0x1010 && index==1 ? 0 : 1; }
'''
            with tempfile.TemporaryDirectory() as temporary:
                binary = Path(temporary)/'identity'
                subprocess.run(['g++', '-std=c++17', '-x', 'c++', '-', '-o', str(binary)],
                               input=code, check=True, capture_output=True)
                subprocess.run([str(binary)], check=True, capture_output=True)
        for failure in ('callable', 'escape', 'effects', 'other_library'):
            changed = copy.deepcopy(root)
            if failure == 'callable': changed['inner'][1]['castKind'] = 'BitCast'
            elif failure == 'escape': changed['inner'].append(dict(kind='DeclRefExpr',
                referencedDecl=dict(kind='FunctionDecl', id='helper')))
            elif failure == 'effects': changed['inner'][0]['inner'][-1]['inner'].insert(0, dict(kind='CallExpr'))
            else: changed['inner'][0]['inner'][-1]['inner'][0]['inner'][0]['inner'][0]['inner'][2]['kind'] = 'CallExpr'
            with self.subTest(failure=failure):
                self.assertEqual(code_value_resolver_edits(list(nodes(changed)), source, 'fixture.cpp'), ([], set()))

    def test_pure_vtable_getters_generalize_signature_and_reject_extra_reads_effects(self):
        for name, signature in (('getter','int (*)(void *, int)'),('other','void (*)(void *, const float *)')):
            def ref(key):return dict(kind='DeclRefExpr',referencedDecl=dict(id=key))
            def callee(key):return dict(kind='DeclRefExpr',referencedDecl=dict(id=key,kind='FunctionDecl'))
            data=dict(kind='CallExpr',inner=[callee('data'),ref('base'),dict(kind='IntegerLiteral',value='0')])
            code=dict(kind='CallExpr',inner=[callee('code'),data,ref('offset')])
            body=dict(kind='CompoundStmt',inner=[dict(kind='ReturnStmt',inner=[code])])
            function=dict(kind='FunctionDecl',id=name,inner=[dict(kind='TemplateArgument',type=dict(qualType=signature)),dict(kind='ParmVarDecl',id='base'),dict(kind='ParmVarDecl',id='offset'),body])
            root=dict(kind='FunctionTemplateDecl',inner=[function]);accessors={'data':'void *','code':signature}
            self.assertEqual(virtual_accessors(root,accessors)[0],{name:signature})
            data['inner'][2]['value']='4'
            self.assertEqual(virtual_accessors(root,accessors)[0],{})
            data['inner'][2]['value']='0';body['inner'].insert(0,dict(kind='CallExpr'))
            self.assertEqual(virtual_accessors(root,accessors)[0],{})

if __name__=='__main__':unittest.main()
