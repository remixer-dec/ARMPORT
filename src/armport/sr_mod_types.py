"""Resolve nested ABI aliases from Clang type trees, keeping resource identity.

A resource family must refer to the same declaration as the global Android SDK
probe in the same compiler invocation. Spelling alone never grants handle ABI.
"""
from .sr_mod_object import (HOOK_REGISTRATION_PAIRS, ModObjectError, canonical_type, hook_arguments, nodes,
                            one_reference, supported_type)
from .sr_marshal import _HANDLE_ENUM
from .sr_mod_templates import executable_nodes, static_game_offsets

PROBE = '__armport_abi_probe'
SDK_HEADERS = ('EGL/egl.h', 'android/asset_manager.h', 'android/configuration.h',
               'android/input.h', 'android/looper.h', 'android/native_activity.h',
               'android/native_window.h', 'android/storage_manager.h', 'stdio.h')


def signature_requests(root):
    """Stable per-source requests; compiler IDs are never persisted as contracts."""
    rows = list(executable_nodes(root))
    functions = {row['id']: row for row in rows if (row.get('kind') == 'FunctionDecl' or
                 row.get('kind') == 'CXXMethodDecl' and row.get('storageClass') == 'static')
                 and any(child.get('kind') == 'CompoundStmt' for child in row.get('inner', ()))}
    requests = {}
    from .sr_mod_templates import resolver_helper_call
    declarations = {row['id']: row for row in rows if row.get('kind') == 'VarDecl' and row.get('inner')}
    from .sr_mod_field_accessors import field_accessors, virtual_accessors
    from .sr_mod_provenance import direct_function
    accessors, _ = field_accessors(root)
    virtuals, bodies = virtual_accessors(root, accessors)
    for row in rows:
        # Clang's expression spelling does not desugar pointee typedefs (for
        # example Bytef *). Ask its type tree before treating such a cast as
        # a record view. This grants no address-origin or record-layout proof.
        value = canonical_type(row)
        if (row.get('kind') in ('CXXReinterpretCastExpr', 'CStyleCastExpr')
                and row.get('id') and value.count('*') == 1 and '(' not in value
                and not supported_type(value)):
            requests[row['id']] = 'void (*)('+value+')'
        if row.get('kind') == 'CallExpr' and row.get('inner') and id(row) not in bodies:
            callee = direct_function(row['inner'][0])
            value = ({**accessors, **virtuals}).get(callee.get('id')) if callee else None
            if value and '(*' in value.replace(' ', ''): requests[row['id']] = value
        if row.get('kind') in ('CXXReinterpretCastExpr', 'CStyleCastExpr') and '(*' in canonical_type(row).replace(' ', '') and any(
                child.get('kind') == 'ArraySubscriptExpr' and child.get('inner') and
                canonical_type(child['inner'][0]).count('*') >= 2 for child in nodes(row)):
            requests[row['id']] = canonical_type(row)
        if row.get('kind') in ('CXXReinterpretCastExpr', 'CStyleCastExpr') and '(*' in canonical_type(row).replace(' ', '') and (any(
                child.get('kind') == 'CXXMemberCallExpr' and
                child.get('inner', [{}])[0].get('name') == 'resolve_built_in_game_function'
                for child in nodes(row)) or '(*' in canonical_type(row).replace(' ', '') and
                resolver_helper_call(row, rows, declarations)):
            requests[row['id']] = canonical_type(row)
        if row.get('kind') == 'CXXMemberCallExpr' and row.get('inner', [{}])[0].get('name') in HOOK_REGISTRATION_PAIRS:
            for replacement, _ in hook_arguments(row, functions, rows):
                function = functions[one_reference(replacement, 'FunctionDecl')['id']]
                if function.get('kind') == 'CXXMethodDecl' or any(
                        child.get('kind') == 'TemplateArgument' for child in function.get('inner', ())):
                    # A static method has the ordinary function ABI. Its
                    # instantiated type avoids reopening a class template.
                    import re
                    value = re.fullmatch(r'([^()]+?)\s*\((.*)\)', canonical_type(function))
                    if not value:
                        raise ModObjectError('STATIC_CALLBACK_FUNCTION_TYPE_REQUIRED')
                    requests[function['id']] = value[1]+' (*)('+value[2]+')'
                else:
                    requests[function['id']] = 'decltype(&'+function['name']+')'
    # Original-chain casts are independently resolved too: forwarding a widened
    # native scalar is safe only into the matching, compiler-owned guest ABI.
    originals = set()
    for row in rows:
        if row.get('kind') == 'CXXMemberCallExpr' and row.get('inner', [{}])[0].get('name') in HOOK_REGISTRATION_PAIRS:
            for _, original in hook_arguments(row, functions, rows):
                originals.add(one_reference(original, 'VarDecl')['name'])
    for row in rows:
        if row.get('kind') in ('CXXReinterpretCastExpr', 'CStyleCastExpr') and '(*' in canonical_type(row).replace(' ', '') and any(
                child.get('kind') == 'DeclRefExpr' and child.get('referencedDecl', {}).get('name') in originals
                for child in nodes(row)):
            requests[row['id']] = canonical_type(row)
    return list(requests.items())


def compiler_probe(source_bytes, root, requests):
    includes = ''.join('#include <'+header+'>\n' for header in SDK_HEADERS)
    sdk = 'namespace '+PROBE+'_sdk {\n'+''.join(
        'using sdk_'+name+' = ::'+name+';\n' for name in _HANDLE_ENUM)+'}\n'
    scopes = {}
    def collect(node, scope):
        if node.get('kind') == 'NamespaceDecl':
            scope = (*scope, node.get('name', ''))
        if node.get('id'):
            scopes[node['id']] = scope
        for child in node.get('inner', ()):
            collect(child, scope)
    parent = root.get('armport_namespace_parent', 'builtin')
    collect(root, tuple(parent.split('::')) if parent else ())
    local = ''
    for index, (identifier, expression) in enumerate(requests):
        # These are compiler-produced type expressions, never source patches.
        if ';' in expression or '{' in expression or '}' in expression:
            raise ModObjectError('UNSUPPORTED_ABI_TYPE_EXPRESSION')
        if identifier not in scopes:
            raise ModObjectError('ABI_PROBE_LEXICAL_SCOPE_REQUIRED')
        scope = scopes[identifier]
        local += ''.join('namespace '+name+' { ' for name in scope)
        local += 'namespace '+PROBE+'_source {\nusing type_'+str(index)+' = '+expression+';\n'
        local += '}'*(len(scope)+1)+'\n'
    return source_bytes + ('\n'+includes+sdk+local).encode()


def _type_child(node):
    children = node.get('inner', ())
    if node.get('kind') == 'DecltypeType':
        # Clang includes the unevaluated expression AND its resolved type.
        children = [child for child in children if child.get('kind', '').endswith('Type')]
    if len(children) != 1:
        raise ModObjectError('AMBIGUOUS_COMPILER_TYPE')
    return children[0]


def _unwrap(node):
    while node.get('kind') in ('TypedefType', 'ElaboratedType', 'ParenType', 'DecltypeType'):
        node = _type_child(node)
    return node


def resolve_type(node, sdk_ids):
    family = None
    while node.get('kind') in ('TypedefType', 'ElaboratedType', 'ParenType', 'DecltypeType'):
        declaration = node.get('decl', {})
        name = declaration.get('name')
        if name in _HANDLE_ENUM:
            if declaration.get('id') not in sdk_ids.get(name, ()):
                raise ModObjectError('RESOURCE_DECLARATION_NOT_SDK '+name)
            if family and family != _HANDLE_ENUM[name]:
                raise ModObjectError('AMBIGUOUS_RESOURCE_FAMILY')
            family = _HANDLE_ENUM[name]
        node = _type_child(node)
    if family:
        if node.get('kind') != 'PointerType':
            raise ModObjectError('UNSUPPORTED_NONPOINTER_RESOURCE_ABI')
        return dict(type='void *', handle=family)
    if node.get('kind') == 'PointerType' and len(node.get('inner', ())) == 1:
        inner = node['inner'][0]
        terminal = _unwrap(inner)
        if terminal.get('kind') == 'RecordType':
            candidates = [row.get('decl', {}) for row in nodes(inner)
                          if row.get('decl', {}).get('name') in _HANDLE_ENUM]
            for declaration in candidates:
                name = declaration['name']
                if declaration.get('id') not in sdk_ids.get(name, ()):
                    raise ModObjectError('RESOURCE_DECLARATION_NOT_SDK '+name)
            families = {_HANDLE_ENUM[row['name']] for row in candidates}
            if len(families) > 1:
                raise ModObjectError('AMBIGUOUS_RESOURCE_FAMILY')
            if families:
                return dict(type='void *', handle=families.pop())
        pointee = resolve_type(node['inner'][0], sdk_ids)
        if pointee['handle']:
            raise ModObjectError('UNSUPPORTED_RESOURCE_POINTER_SLOT_CALL')
        return dict(type=pointee['type']+' *', handle=None)
    if node.get('kind') == 'QualType' and len(node.get('inner', ())) == 1:
        qualifiers = node.get('qualifiers', '')
        if qualifiers not in ('const', 'volatile', 'const volatile'):
            raise ModObjectError('UNSUPPORTED_ABI_QUALIFIERS')
        resolved = resolve_type(node['inner'][0], sdk_ids)
        return dict(type=qualifiers+' '+resolved['type'], handle=resolved['handle'])
    # Record pointers retain their spelled compiler identity for the existing
    # record-layout admission path. Unsupported terminal types fail there.
    if node.get('kind') in ('BuiltinType', 'RecordType', 'EnumType'):
        return dict(type=canonical_type(node).removeprefix('struct ').removeprefix('class '), handle=None)
    raise ModObjectError('UNSUPPORTED_COMPILER_ABI_TYPE '+node.get('kind', 'missing'))


def resolve_signatures(roots, requests, *, source_model=False, require_sdk_definitions=True):
    aliases = {row['name']: row for root in roots for row in nodes(root)
               if row.get('kind') == 'TypeAliasDecl'}
    sdk_ids = {}
    for name in _HANDLE_ENUM:
        alias = aliases.get('sdk_'+name)
        if not alias:
            if not require_sdk_definitions:
                continue
            raise ModObjectError('SDK_RESOURCE_DECLARATION_REQUIRED '+name)
        declarations = [row.get('decl', {}) for row in nodes(alias)
                        if row.get('kind') in ('TypedefType', 'RecordType') and
                        row.get('decl', {}).get('name') == name]
        if not declarations:
            raise ModObjectError('SDK_RESOURCE_DECLARATION_AMBIGUOUS '+name)
        sdk_ids[name] = {row['id'] for row in declarations}
    result = {}
    for index, (identifier, _) in enumerate(requests):
        alias = aliases.get('type_'+str(index))
        if not alias or len(alias.get('inner', ())) != 1:
            raise ModObjectError('COMPILER_ABI_SIGNATURE_REQUIRED')
        pointer = _unwrap(alias['inner'][0])
        if pointer.get('kind') != 'PointerType' or len(pointer.get('inner', ())) != 1:
            raise ModObjectError('FUNCTION_POINTER_ABI_REQUIRED')
        function = _unwrap(pointer['inner'][0])
        parts = function.get('inner', ())
        if function.get('kind') != 'FunctionProtoType' or function.get('cc') != 'cdecl' or \
                function.get('variadic') or not parts or len(parts) > 33:
            raise ModObjectError('UNSUPPORTED_COMPILER_FUNCTION_ABI')
        types = [resolve_type(part, sdk_ids) for part in parts]
        result[identifier] = dict(result=types[0]['type'], arguments=[row['type'] for row in types[1:]],
            result_handle=types[0]['handle'], argument_handles=[row['handle'] for row in types[1:]])
        if source_model:
            # This invocation targets ARM32. Its resolved type, rather than
            # the LP64 host or an alias's name, defines the guest width. Explicit
            # long long/int64_t/uint64_t remain two words; ARM32 long is one.
            original = result[identifier]
            fixed = {'long': 'int', 'unsigned long': 'unsigned int'}
            result[identifier] = dict(original,
                result=fixed.get(original['result'], original['result']),
                arguments=[fixed.get(value, value) for value in original['arguments']],
                source_width_policy='arm32_explicit_wide_v1')
            if result[identifier]['result'] != original['result'] or result[identifier]['arguments'] != original['arguments']:
                result[identifier].update(native_result=original['result'], native_arguments=original['arguments'])
    return result


def bind_native_contract(plan, root, abi_types):
    """Bind source callbacks to native compiler symbols after semantic ABI checks.

    LP64 long aliases may mangle differently despite identical fixed-width ABI.
    Game scalar widths come from the original compiler contract. Native SDK
    prototypes remain native; width-changing game scalars require a checked
    forwarding body and distinct source/native adapters.
    """
    import re
    from .sr_mod_object import constant_integer
    rows = list(executable_nodes(root))
    functions = {}
    function_ids = {row['id']: row for row in rows if (row.get('kind') == 'FunctionDecl' or
                    row.get('kind') == 'CXXMethodDecl' and row.get('storageClass') == 'static') and any(
        child.get('kind') == 'CompoundStmt' for child in row.get('inner', ()))}
    original_ids = {}
    for row in rows:
        if row.get('kind') == 'CXXMemberCallExpr' and row.get('inner', [{}])[0].get('name') in HOOK_REGISTRATION_PAIRS:
            for replacement, original in hook_arguments(row, function_ids, rows):
                replacement_decl = one_reference(replacement, 'FunctionDecl')
                function = function_ids.get(replacement_decl['id'])
                if not function:
                    raise ModObjectError('NATIVE_CALLBACK_BODY_REQUIRED')
                name = function.get('mangledName', function['name'])
                slot = one_reference(original, 'VarDecl')
                if name in original_ids:
                    raise ModObjectError('DISTINCT_NATIVE_ORIGINAL_SLOT_REQUIRED '+name)
                original_ids[name] = slot.get('base_id', slot['id'])
    for row in rows:
        if row.get('id') in function_ids and row.get('id') in abi_types and any(
                child.get('kind') == 'CompoundStmt' for child in row.get('inner', ())):
            functions.setdefault(row['name'], []).append(row)
    calls = {}
    call_nodes = {}
    parents = {id(child): row for row in rows for child in row.get('inner', ())}
    declarations = {row['id']: row for row in rows if row.get('kind') == 'VarDecl' and row.get('inner')}
    for row in rows:
        if row.get('kind') not in ('CXXReinterpretCastExpr', 'CStyleCastExpr') or row.get('id') not in abi_types:
            continue
        targets = [child for child in nodes(row) if child.get('kind') == 'CXXMemberCallExpr' and
                   child.get('inner', [{}])[0].get('name') == 'resolve_built_in_game_function']
        from .sr_mod_templates import resolver_helper_call
        helper_call = None if targets else resolver_helper_call(row, rows, declarations)
        if helper_call: targets = [helper_call[0]]
        if not targets:
            continue  # Independently probed original-chain ABI, not a target.
        if len(targets) != 1 or len(targets[0].get('inner', ())) != 4:
            raise ModObjectError('DIRECT_TYPED_GAME_CALL_REQUIRED')
        for offset in (helper_call[1] if helper_call else static_game_offsets(targets[0]['inner'][3], row, rows, declarations)):
            if offset in calls and calls[offset] != abi_types[row['id']]:
                raise ModObjectError('AMBIGUOUS_NATIVE_GAME_CALL')
            calls[offset] = abi_types[row['id']]
            call_nodes[offset] = row

    def fixed_native(value):
        # The object compiler target is explicitly AArch64 Android LP64. Long
        # is eight bytes here; the source contract still admits only fixed ABI.
        match = re.fullmatch(r'((?:const |volatile |const volatile )?)(unsigned long|long)(\s*\*)?', value)
        if not match:
            return value
        return match[1]+('unsigned long long' if match[2] == 'unsigned long' else 'long long')+(match[3] or '')

    def validate(source, native):
        native_types = [fixed_native(native['result']), *map(fixed_native, native['arguments'])]
        # Source-owned record pointers are intentionally erased only after
        # their original layouts have been admitted. Native record identity
        # must still match the original compiler signature supplied below.
        expected = source.get('abi_arguments', source['arguments'])
        source_types = [source['result'], *expected]
        compatible = native_types == source_types
        if source.get('source_width_policy') == 'arm32_explicit_wide_v1' and len(native_types) == len(source_types):
            compatible = all(actual == expected or (expected, spelled) in
                {('int', 'long'), ('unsigned int', 'unsigned long')}
                for actual, expected, spelled in zip(native_types, source_types, [native['result'], *native['arguments']]))
        if not compatible or native['result_handle'] != source.get('result_handle') or \
                native['argument_handles'] != source.get('argument_handles', [None]*len(source['arguments'])):
            raise ModObjectError('SOURCE_NATIVE_ABI_MISMATCH')

    hooks = []
    for hook in plan['hooks']:
        matches = functions.get(hook['name'], ())
        exact = [row for row in matches if row.get('mangledName') == hook['symbol']]
        if exact:
            matches = exact
        if len(matches) != 1 or not matches[0].get('mangledName'):
            raise ModObjectError('DISTINCT_NATIVE_REPLACEMENT_DECLARATION_REQUIRED '+hook['name'])
        function = matches[0]
        validate(hook, abi_types[function['id']])
        native = abi_types[function['id']]
        original_key = function.get('mangledName', hook['name'])
        original_identifier = original_ids.get(original_key, original_ids.get(hook['name']))
        if any((source, target) in {('int', 'long'), ('unsigned int', 'unsigned long')}
               for source, target in zip(hook['arguments'], native['arguments'])) and original_identifier is None:
            raise ModObjectError('DISTINCT_NATIVE_ORIGINAL_SLOT_REQUIRED '+hook['name'])
        from .sr_mod_widths import validate_width_forwarding
        validate_width_forwarding(hook, function, native, abi_types, original_identifier=original_identifier)
        hooks.append(dict(hook, native_symbol=function['mangledName'],
                          native_result=native['result'], native_arguments=native['arguments']))
    bound_calls = []
    for call in plan.get('game_calls', ()):
        if call['offset'] not in calls:
            raise ModObjectError('NATIVE_GAME_CALL_DECLARATION_REQUIRED')
        validate(call, calls[call['offset']])
        native = calls[call['offset']]
        from .sr_mod_widths import validate_width_call
        validate_width_call(call, native, call_nodes[call['offset']], parents)
        bound_calls.append(dict(call, native_result=native['result'],
            native_arguments=[actual if expected == erased else erased for actual, expected, erased in
                zip(native['arguments'], call.get('abi_arguments', call['arguments']), call['arguments'])]))
    if sum(map(len, functions.values())) != len(hooks) or \
            len({hook['native_symbol'] for hook in hooks}) != len(hooks) or \
            len(calls) != len(plan.get('game_calls', ())):
        raise ModObjectError('COMPLETE_NATIVE_ABI_BINDING_REQUIRED')
    return dict(plan, hooks=hooks, game_calls=bound_calls, native_abi_binding='compiler_decl_and_type_v1')
