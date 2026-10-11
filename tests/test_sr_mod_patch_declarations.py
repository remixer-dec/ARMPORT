"""Closed ARM32 patch buffers, including compiler padding and typed callbacks."""
import copy
import unittest

from armport.sr_mod_object import ModObjectError, nodes
from armport.sr_mod_patch_declarations import extract_patch_buffers


def typed(kind, spelling, **fields):
    return dict(kind=kind, type=dict(qualType=spelling), **fields)


def integer(value, spelling='unsigned int'):
    return typed('IntegerLiteral', spelling, value=str(value))


def reference(declaration):
    return typed('DeclRefExpr', declaration['type']['qualType'], referencedDecl=declaration)


def array(values, spelling='unsigned char [4]', padded=False):
    if padded:
        return typed('InitListExpr', spelling,
                     array_filler=[typed('ImplicitValueInitExpr', spelling.split(' [')[0]), *values])
    return typed('InitListExpr', spelling, inner=values)


def patch(offset, before, after, size, receiver='modframework::Runtime'):
    return dict(kind='CXXMemberCallExpr', inner=[
        dict(kind='MemberExpr', name='patch_built_in_bytes',
             inner=[typed('CallExpr', receiver)]), {}, {}, offset, before, after, size, {}])


def root(*rows):
    return dict(kind='NamespaceDecl', name='variable_mod_namespace', inner=[
        dict(kind='FunctionDecl', id='entry', name='entry',
             inner=[dict(kind='CompoundStmt', inner=list(rows))])])


def public_patch(offset=48, library='libIndependent.so', *, c=False):
    names = ['struct_size', 'behavior', 'hook_id', 'target_library', 'offset',
             'expected_bytes', 'replacement_bytes', 'byte_count']
    record_type = ('struct ' if c else '')+'mf_byte_patch_v1'
    api_type = ('struct ' if c else '')+'mf_api_v1'
    fields = [dict(kind='FieldDecl', id='field-'+name, name=name) for name in names]
    request_record = dict(kind='RecordDecl' if c else 'CXXRecordDecl',
                          name='mf_byte_patch_v1', completeDefinition=True, inner=fields)
    sdk_field = dict(kind='FieldDecl', id='patch-service', name='patch_bytes')
    api_record = dict(kind='RecordDecl' if c else 'CXXRecordDecl', name='mf_api_v1',
                      completeDefinition=True, inner=[sdk_field])
    request = typed('VarDecl', record_type, id='request', inner=[
        typed('InitListExpr', record_type, inner=[integer(32), integer(1), {},
            typed('StringLiteral', 'const char [18]', value='"'+library+'"'), integer(offset),
            array([integer(0, 'unsigned char') for _ in range(4)]),
            array([integer(value, 'unsigned char') for value in (1, 2, 3, 4)]), integer(4)])])
    call = typed('CallExpr', 'mf_result_v1', inner=[
        typed('ImplicitCastExpr', 'service pointer', inner=[
            typed('MemberExpr', 'service pointer', name='patch_bytes', referencedMemberDecl='patch-service',
                  inner=[typed('DeclRefExpr', 'const '+api_type+' *')])]), {},
        typed('UnaryOperator', record_type+' *', opcode='&', inner=[reference(request)])])
    graph = dict(kind='TranslationUnitDecl', inner=[request_record, api_record, root(request, call)])
    return graph, request, call


class SrModPatchDeclarationTests(unittest.TestCase):
    def test_public_field_assembly_is_closed_and_shared_with_helpers(self):
        graph, request, call = public_patch(192, 'libDifferent.so')
        body = graph['inner'][-1]['inner'][0]['inner'][0]['inner']
        fields = graph['inner'][0]['inner']
        original_values = request['inner'][0]['inner']
        request['inner'][0]['inner'] = [typed('ImplicitValueInitExpr', 'unsigned int') for _ in fields]
        assignments = [dict(kind='BinaryOperator', opcode='=', inner=[
            typed('MemberExpr', 'field type', name=field['name'], referencedMemberDecl=field['id'],
                  inner=[reference(request)]), value]) for field, value in zip(fields, original_values)]
        body[1:1] = assignments
        self.assertEqual(extract_patch_buffers(graph)[0]['rva'], 192)
        # No request-field name or target address special case: the complete
        # compiler record determines both aggregate and field-assignment forms.
        constant = typed('VarDecl', 'const char [16]', id='library-constant', constexpr=True,
                         inner=[original_values[3]])
        graph['inner'].append(constant)
        assignments[3]['inner'][1] = reference(constant)
        self.assertEqual(extract_patch_buffers(graph)[0]['target_library'], 'libDifferent.so')
        for invalid in ('conditional', 'after-use', 'duplicate', 'alias'):
            candidate = copy.deepcopy(graph)
            candidate_body = candidate['inner'][-2]['inner'][0]['inner'][0]['inner']
            if invalid == 'conditional':
                candidate_body[5] = dict(kind='IfStmt', inner=[integer(1), candidate_body[5]])
            elif invalid == 'after-use':
                candidate_body.append(candidate_body.pop(5))
            elif invalid == 'duplicate':
                candidate_body.insert(6, copy.deepcopy(candidate_body[5]))
            else:
                candidate_body.insert(6, typed('VarDecl', 'mf_byte_patch_v1 *', id='alias', inner=[
                    typed('UnaryOperator', 'mf_byte_patch_v1 *', opcode='&', inner=[reference(request)])]))
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ModObjectError, 'IMMUTABLE_PUBLIC_PATCH_REQUEST'):
                extract_patch_buffers(candidate)

    def test_public_sdk_c_and_cpp_requests_need_no_private_namespace_or_const_annotation(self):
        for c in (False, True):
            graph, _, _ = public_patch(176, 'libNewGame.so', c=c)
            self.assertEqual(extract_patch_buffers(graph), [dict(rva=176,
                expected='00000000', replacement=[1, 2, 3, 4], target_library='libNewGame.so')])
        graph, _, _ = public_patch(176)
        other, _, _ = public_patch(176, 'libOther.so')
        # Keep one SDK definition while varying package scope and target DSO.
        for row in nodes(other['inner'][-1]):
            if row.get('id') in ('request', 'entry'): row['id'] += '-other'
            if row.get('referencedDecl', {}).get('id') == 'request': row['referencedDecl']['id'] += '-other'
        graph['inner'].append(other['inner'][-1])
        self.assertEqual(len(extract_patch_buffers(graph)), 2)

    def test_public_sdk_mutation_escape_dynamic_library_and_fake_receiver_reject(self):
        graph, request, _ = public_patch()
        body = graph['inner'][-1]['inner'][0]['inner'][0]['inner']
        body.append(dict(kind='BinaryOperator', opcode='=', inner=[reference(request), integer(0)]))
        with self.assertRaisesRegex(ModObjectError, 'IMMUTABLE_PUBLIC_PATCH_REQUEST'):
            extract_patch_buffers(graph)
        graph, request, _ = public_patch()
        graph['inner'][-1]['inner'][0]['inner'][0]['inner'].append(typed('CallExpr', 'void', inner=[{},
            typed('UnaryOperator', 'mf_byte_patch_v1 *', opcode='&', inner=[reference(request)])]))
        with self.assertRaisesRegex(ModObjectError, 'IMMUTABLE_PUBLIC_PATCH_REQUEST'):
            extract_patch_buffers(graph)
        graph, request, _ = public_patch()
        request['inner'][0]['inner'][3] = typed('DeclRefExpr', 'const char *')
        with self.assertRaisesRegex(ModObjectError, 'LITERAL_PUBLIC_PATCH_LIBRARY'):
            extract_patch_buffers(graph)
        graph, _, call = public_patch()
        call['inner'][0]['inner'][0]['inner'][0]['type']['qualType'] = 'const unrelated_api *'
        with self.assertRaisesRegex(ModObjectError, 'PUBLIC_PATCH_SDK_RECEIVER'):
            extract_patch_buffers(graph)

    def test_public_sdk_callback_words_remain_typed_and_escaped_service_rejects(self):
        graph, request, _ = public_patch()
        callback = typed('FunctionDecl', 'int (int)', id='callback', mangledName='independent_callback')
        graph['inner'].append(callback)
        replacement = typed('VarDecl', 'const unsigned int', id='replacement-word', inner=[
            typed('CStyleCastExpr', 'unsigned int', inner=[reference(callback)])])
        graph['inner'][-2]['inner'][0]['inner'][0]['inner'].insert(0, replacement)
        request['inner'][0]['inner'][6] = typed('UnaryOperator', 'const unsigned int *', opcode='&',
                                              inner=[reference(replacement)])
        result = extract_patch_buffers(graph)[0]
        self.assertEqual(result['replacement'], [dict(callback='independent_callback', prototype='int (int)', byte=i)
                                                for i in range(4)])
        graph, _, call = public_patch()
        graph['inner'][-1]['inner'][0]['inner'][0]['inner'][-1] = typed('VarDecl', 'service pointer',
            id='escaped-service', inner=[call['inner'][0]])
        with self.assertRaisesRegex(ModObjectError, 'DIRECT_PUBLIC_PATCH_SERVICE'):
            extract_patch_buffers(graph)

    def test_partial_and_empty_arrays_preserve_compiler_zero_fill(self):
        before = array([integer(92, 'unsigned char')], padded=True)
        after = array([integer(47, 'unsigned char')], padded=True)
        rows = extract_patch_buffers(root(patch(integer(127), before, after, integer(4))))
        self.assertEqual(rows, [dict(rva=127, expected='5c000000', replacement=[47, 0, 0, 0])])
        before['array_filler'] = before['array_filler'][:1]
        self.assertEqual(extract_patch_buffers(root(patch(integer(128), before, after, integer(4))))[0]['expected'], '00000000')
        before['array_filler'] *= 6
        with self.assertRaisesRegex(ModObjectError, 'BOUNDED_PATCH_ARRAY'):
            extract_patch_buffers(root(patch(integer(128), before, after, integer(4))))

    def test_const_scalar_addresses_and_array_decay_retain_source_width(self):
        before = typed('VarDecl', 'const unsigned int', id='old', inner=[integer(0xE3012906)])
        after = typed('VarDecl', 'const unsigned int', id='new', inner=[integer(0xE3012908)])
        def address(declaration):
            return typed('ImplicitCastExpr', 'const void *', inner=[
                typed('UnaryOperator', 'const unsigned int *', opcode='&', inner=[reference(declaration)])])
        declaration = patch(integer(32), address(before), address(after), integer(4))
        result = extract_patch_buffers(root(before, after, declaration))[0]
        self.assertEqual(result['expected'], '062901e3')
        self.assertEqual(bytes(result['replacement']).hex(), '082901e3')

    def test_callback_word_remains_symbolic_and_typed_across_integral_casts(self):
        for symbol in ('_Z8callbackPvPKv', '_Z16another_callbackPvPKv'):
            callback = typed('FunctionDecl', 'void (void *, const void *)', id='cb', mangledName=symbol)
            pointer = typed('UnaryOperator', 'void (*)(void *, const void *)', opcode='&', inner=[reference(callback)])
            wide_cast = typed('CXXReinterpretCastExpr', 'unsigned int', inner=[pointer])
            word = typed('CXXStaticCastExpr', 'unsigned int', inner=[wide_cast])
            before = array([integer(0)], 'unsigned int [1]')
            after = array([word], 'unsigned int [1]')
            result = extract_patch_buffers(root(callback, patch(integer(64), before, after, integer(4))))[0]
            self.assertEqual(result['replacement'], [dict(callback=symbol, prototype='void (void *, const void *)', byte=i) for i in range(4)])
            with self.assertRaisesRegex(ModObjectError, 'COMPLETE_PATCH_SOURCE_BUFFERS'):
                extract_patch_buffers(root(callback, patch(integer(64), after, before, integer(4))))

    def test_closed_helper_call_expands_every_declared_offset_and_deduplicates(self):
        parameter = typed('ParmVarDecl', 'unsigned int', id='offset')
        values = array([integer(0)], 'unsigned int [1]')
        body = patch(reference(parameter), values, values, integer(4))
        helper = dict(kind='FunctionDecl', id='helper', name='different_helper',
                      inner=[parameter, dict(kind='CompoundStmt', inner=[body])])
        def call(value):
            return dict(kind='CallExpr', inner=[dict(kind='DeclRefExpr', referencedDecl=dict(id='helper', kind='FunctionDecl')), value])
        contract = root(helper, call(integer(12)), call(integer(88)), call(integer(12)))
        self.assertEqual([r['rva'] for r in extract_patch_buffers(contract)], [12, 88])
        contract['inner'][0]['inner'][0]['inner'][-1]['inner'][1] = dict(kind='CallExpr')
        with self.assertRaisesRegex(ModObjectError, 'DYNAMIC_PATCH_ARGUMENT'):
            extract_patch_buffers(contract)

    def test_mutated_or_escaping_helper_parameter_is_not_a_constant(self):
        parameter = typed('ParmVarDecl', 'unsigned int', id='offset')
        word = array([integer(0)], 'unsigned int [1]')
        helper = dict(kind='FunctionDecl', id='helper', inner=[parameter,
                      dict(kind='CompoundStmt', inner=[patch(reference(parameter), word, word, integer(4))])])
        call = dict(kind='CallExpr', inner=[dict(kind='DeclRefExpr', referencedDecl=dict(kind='FunctionDecl', id='helper')), integer(12)])
        for operation in [dict(kind='UnaryOperator', opcode='++', inner=[reference(parameter)]),
                          dict(kind='UnaryOperator', opcode='&', inner=[reference(parameter)]),
                          dict(kind='BinaryOperator', opcode='=', inner=[reference(parameter), integer(20)]),
                          dict(kind='CXXConstCastExpr', inner=[reference(parameter)])]:
            changed = copy.deepcopy(helper)
            changed['inner'][-1]['inner'].insert(0, operation)
            with self.assertRaisesRegex(ModObjectError, 'IMMUTABLE_CLOSED_PATCH_BINDING'):
                extract_patch_buffers(root(changed, call))
        escaped = dict(kind='DeclRefExpr', referencedDecl=dict(kind='FunctionDecl', id='helper'))
        with self.assertRaisesRegex(ModObjectError, 'IMMUTABLE_CLOSED_PATCH_BINDING'):
            extract_patch_buffers(root(helper, call, escaped))

    def test_compiler_range_loop_expands_initializer_list_without_name_rules(self):
        values = array([integer(20), integer(44)], 'unsigned int [2]')
        range_variable = typed('VarDecl', 'std::initializer_list<unsigned int> &&', id='range', isImplicit=True,
                               inner=[typed('CXXStdInitializerListExpr', 'std::initializer_list<unsigned int>', inner=[values])])
        iteration = typed('VarDecl', 'unsigned int', id='item')
        word = array([integer(0)], 'unsigned int [1]')
        loop = dict(kind='CXXForRangeStmt', inner=[dict(kind='DeclStmt', inner=[range_variable]),
                    dict(kind='DeclStmt', inner=[iteration]),
                    patch(reference(iteration), word, word, integer(4))])
        self.assertEqual([r['rva'] for r in extract_patch_buffers(root(loop))], [20, 44])
        range_variable['inner'] = [typed('CallExpr', 'unsigned int [2]')]
        with self.assertRaises(ModObjectError):
            extract_patch_buffers(root(loop))

    def test_integral_casts_use_arm32_width_and_numeric_pointer_buffers_reject(self):
        word = array([integer(0)], 'unsigned int [1]')
        for spelling, number, expected in [('unsigned char', 256, 0), ('unsigned int', -1, 2**32-1), ('bool', 256, 1)]:
            narrowed = typed('CXXStaticCastExpr', spelling, inner=[integer(number)])
            self.assertEqual(extract_patch_buffers(root(patch(narrowed, word, word, integer(1))))[0]['rva'], expected)
        raw = typed('CXXReinterpretCastExpr', 'const void *', inner=[integer(0)])
        with self.assertRaisesRegex(ModObjectError, 'PATCH_BUFFER_STORAGE_ADDRESS'):
            extract_patch_buffers(root(patch(integer(4), raw, word, integer(4))))

    def test_rejects_fake_sdk_mutable_dynamic_short_and_conflicting_buffers(self):
        word = array([integer(0)], 'unsigned int [1]')
        good = patch(integer(4), word, word, integer(4))
        failures = [patch(integer(4), word, word, integer(4), receiver='lookalike::Runtime'),
                    patch(dict(kind='CallExpr'), word, word, integer(4)),
                    patch(integer(4), word, word, integer(5)),
                    patch(integer(-1), word, word, integer(4)),
                    patch(integer(4), word, word, integer(0))]
        for failure in failures:
            with self.subTest(kind=failure['inner'][3].get('kind')), self.assertRaises(ModObjectError):
                extract_patch_buffers(root(failure))
        mutable = typed('VarDecl', 'unsigned int', id='mutable', inner=[integer(0)])
        with self.assertRaisesRegex(ModObjectError, 'IMMUTABLE_PATCH_CONSTANT'):
            extract_patch_buffers(root(mutable, patch(integer(4), reference(mutable), word, integer(4))))
        conflicting = copy.deepcopy(good)
        conflicting['inner'][5] = array([integer(1)], 'unsigned int [1]')
        with self.assertRaisesRegex(ModObjectError, 'AMBIGUOUS_PATCH_SOURCE'):
            extract_patch_buffers(root(good, conflicting))


if __name__ == '__main__':
    unittest.main()
