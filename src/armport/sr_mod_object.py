"""Build-time contracts for native ARM64 mods of an ARM32 game.

The original mod remains untouched. Clang's ARM32 AST supplies the original
prototype and source ranges. A narrow generated compilation view retargets
explicit guest-pointer guards; the native object is then routed through typed
adapters by rewriting its framework-call relocation and linking a companion.
Unsupported game layouts/calls are construction failures, never raw fallbacks.
"""
import json
import re
from pathlib import Path


class ModObjectError(ValueError):
    pass


def nodes(node):
    yield node
    for child in node.get('inner', ()):
        yield from nodes(child)


def compiler_roots(output):
    """NDK 14 prefixes filtered JSON declarations with 'Dumping ...:'."""
    roots = []
    decoder = json.JSONDecoder()
    remaining = output.strip()
    while remaining:
        if remaining.startswith('Dumping '):
            _, separator, remaining = remaining.partition('\n')
            if not separator:
                raise ModObjectError('AST_DUMP_HEADER_INVALID')
        try:
            node, end = decoder.raw_decode(remaining)
        except ValueError as error:
            raise ModObjectError('AST_DUMP_INVALID') from error
        roots.append(node)
        remaining = remaining[end:].strip()
    if not roots:
        raise ModObjectError('AST_DUMP_EMPTY')
    return roots


def source_root(roots, source, *, namespace_parent="builtin", namespace=None):
    candidates = [row for row in roots if row.get('loc', {}).get('file') == source
                  and row.get('kind') == 'NamespaceDecl'
                  and (namespace is None or row.get('name') == namespace)]
    if len(candidates) != 1:
        raise ModObjectError('AST_SOURCE_NAMESPACE_REQUIRED')
    return dict(candidates[0], armport_namespace_parent=namespace_parent)


def span(node, source):
    location = node.get('range', {})
    begin, end = location.get('begin', {}), location.get('end', {})
    if any('offset' not in item or 'spellingLoc' in item or 'expansionLoc' in item
           or item.get('file', source) != source for item in (begin, end)):
        raise ModObjectError('SOURCE_RANGE_NOT_OWNED')
    return begin['offset'], end['offset'] + end['tokLen']


def canonical_type(node):
    value = node.get('type', {})
    return value.get('desugaredQualType', value.get('qualType', '')).replace('(anonymous namespace)::', '')


SCALARS = {'void', 'bool', 'char', 'signed char', 'unsigned char', 'short',
           'short int', 'unsigned short', 'unsigned short int', 'int',
           'unsigned int', 'float', 'double', 'long long', 'unsigned long long'}
DATA_SCALARS = SCALARS | {'double', 'long long', 'unsigned long long',
    'std::uint8_t', 'std::int8_t', 'std::uint16_t', 'std::int16_t',
    'std::uint32_t', 'std::int32_t', 'std::uint64_t', 'std::int64_t',
    'uint8_t', 'int8_t', 'uint16_t', 'int16_t', 'uint32_t', 'int32_t',
    'uint64_t', 'int64_t', 'GLuint', 'GLint', 'GLenum', 'GLsizei', 'GLboolean'}



GUEST_WIDTH_INTEGERS = {'int', 'unsigned int', 'std::uint32_t', 'std::int32_t', 'uint32_t', 'int32_t'}
NATIVE_WIDTH_INTEGERS = {'unsigned long', 'long', 'std::uintptr_t', 'std::intptr_t', 'uintptr_t', 'intptr_t',
                         'std::size_t', 'size_t', 'unsigned long long', 'long long'}


def strip_casts(node):
    """The operand as written: implicit conversions and parentheses removed."""
    while node.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(node.get('inner', ())) == 1:
        node = node['inner'][0]
    return node


def integer_pointer_operand(node):
    """Look through integral widening, retaining the original address width.

    The compiler graph is ILP32, where uintptr_t/size_t alias unsigned int.
    Their spelling alone cannot make a widened ARM32 word a native address.
    Only integral casts are transparent; arithmetic and other conversions
    require their own semantics and must not inherit a nested word's width.
    """
    node = strip_casts(node)
    while (node.get('kind') in ('CXXStaticCastExpr', 'CStyleCastExpr', 'CXXFunctionalCastExpr')
           and node.get('castKind') in ('IntegralCast', 'NoOp')
           and len(node.get('inner', ())) == 1):
        spelled = node.get('type', {}).get('qualType', '').removeprefix('const ')
        width = canonical_type(node).removeprefix('const ')
        if spelled not in NATIVE_WIDTH_INTEGERS and width not in NATIVE_WIDTH_INTEGERS:
            break
        node = strip_casts(node['inner'][0])
    return node


def integer_pointer_native_width(node):
    """Recover pointer-width address arithmetic erased by the ILP32 AST.

    A uintptr_t member plus a guest word compiles as a native-width sum on
    LP64, although Clang spells the ARM32 sum as unsigned int. Keep the
    operands' declared widths across addition/subtraction. Explicit guest
    narrowing and widening of a guest word remain their own boundaries.
    """
    node = integer_pointer_operand(node)
    spelled = node.get('type', {}).get('qualType', '').removeprefix('const ')
    width = canonical_type(node).removeprefix('const ')
    if spelled in NATIVE_WIDTH_INTEGERS or width in NATIVE_WIDTH_INTEGERS:
        return True
    if (node.get('kind') == 'BinaryOperator' and node.get('opcode') in ('+', '-')
            and width in GUEST_WIDTH_INTEGERS and len(node.get('inner', ())) == 2):
        return any(integer_pointer_native_width(child) for child in node['inner'])
    return False


def supported_type(value, *, result=False):
    value = ' '.join(value.split())
    if '*' in value:
        if value.count('*') != 1 or '(' in value:
            return False
        value = value.replace('*', '').replace('const', '').replace('volatile', '').strip()
        return value in DATA_SCALARS
    return value in SCALARS and (result or value != 'void')


def overlap_error(source_bytes, source, edit, applied):
    """Name the rejected edit and the already applied one it overlaps.

    Offsets index the original source: line, original text, replacement.
    """
    def label(begin, end, data):
        line = source_bytes.count(b'\n', 0, max(begin, 0)) + 1
        text = ' '.join(source_bytes[max(begin, 0):max(end, 0)].decode(errors='replace').split())[:120]
        replacement = ' '.join(data.decode(errors='replace').split())[:120]
        return f'{source}:{line} [{text}] -> [{replacement}]'
    detail = label(*edit)+(' overlaps '+label(*applied) if applied else ' (empty or outside the source)')
    return ModObjectError('SOURCE_EDITS_OVERLAP '+detail)


def one_reference(node, kind):
    refs = [row['referencedDecl'] for row in nodes(node)
            if row.get('kind') == 'DeclRefExpr' and row.get('referencedDecl', {}).get('kind') in
            (('FunctionDecl', 'CXXMethodDecl') if kind == 'FunctionDecl' else (kind,))]
    if len(refs) != 1:
        raise ModObjectError('DIRECT_'+kind.upper()+'_REFERENCE_REQUIRED')
    return refs[0]


HOOK_REGISTRATION_PAIRS = {'hook_built_in_function': (4, 6), 'hook_built_in_filter': (6, 8)}


def hook_arguments(call, functions, all_nodes):
    """Expand a transparent local registration wrapper from its actual callers.

    Callback and slot parameters must reach the framework call unchanged.
    Other uses reject admission, except null checks and clearing the original
    slot to null.
    Logging/control flow may surround that call without affecting forwarding.
    No callee name is guessed, and escaping wrapper addresses reject admission.
    """
    children = call.get('inner', ())
    pair = HOOK_REGISTRATION_PAIRS.get(children[0].get('name')) if children else None
    if pair is None or len(children) != pair[1]:
        raise ModObjectError('BUILTIN_HOOK_ARGUMENT_CONTRACT')
    replacement, original = children[pair[0]:pair[1]]
    from .sr_mod_hook_tables import resolve_hook_arguments
    if any(row.get('referencedDecl', {}).get('kind') in ('FunctionDecl', 'CXXMethodDecl')
           for row in nodes(replacement)):
        return resolve_hook_arguments([(replacement, original, call)], all_nodes[0])
    if not any(row.get('referencedDecl', {}).get('kind') == 'ParmVarDecl' for row in nodes(replacement)):
        return resolve_hook_arguments([(replacement, original, call)], all_nodes[0])
    forwarded = [one_reference(argument, 'ParmVarDecl') for argument in (replacement, original)]
    if forwarded[0]['id'] == forwarded[1]['id']:
        raise ModObjectError('DISTINCT_FORWARDED_HOOK_PARAMETERS_REQUIRED')
    owners = [function for function in all_nodes
              if function.get('kind') in ('FunctionDecl', 'CXXMethodDecl')
              and any(row.get('kind') == 'CompoundStmt' for row in function.get('inner', ()))
              if any(row is call for row in nodes(function))]
    # A lambda's operator is lexically inside its enclosing function. Select
    # the actual callable body, excluding that enclosing declaration.
    owners = [owner for owner in owners if not any(
        other is not owner and any(row is other for row in nodes(owner)) for other in owners)]
    if len(owners) != 1:
        raise ModObjectError('LOCAL_HOOK_WRAPPER_REQUIRED')
    owner = owners[0]
    body = next(row for row in owner['inner'] if row.get('kind') == 'CompoundStmt')
    parameters = [row for row in owner['inner'] if row.get('kind') == 'ParmVarDecl']
    positions = {row['id']: index for index, row in enumerate(parameters)}
    if any(reference['id'] not in positions for reference in forwarded):
        raise ModObjectError('LOCAL_HOOK_WRAPPER_PARAMETERS_REQUIRED')
    for argument, reference in zip((replacement, original), forwarded):
        value = argument
        while (value.get('kind') in ('ImplicitCastExpr', 'ParenExpr') or
               value.get('kind') == 'CXXReinterpretCastExpr' and value.get('castKind') == 'BitCast'
               and canonical_type(value) == 'void *') and len(value.get('inner', ())) == 1:
            value = value['inner'][0]
        if value.get('kind') != 'DeclRefExpr' or value.get('referencedDecl', {}).get('id') != reference['id']:
            raise ModObjectError('DIRECT_HOOK_PARAMETER_FORWARDING_REQUIRED')
    allowed = {id(row) for argument in (replacement, original) for row in nodes(argument)}
    forwarded_ids = {reference['id'] for reference in forwarded}
    for row in nodes(body):
        operation = row.get('opcode')
        if row.get('kind') != 'BinaryOperator' or operation not in ('=', '==', '!=') or len(row.get('inner', ())) != 2:
            continue
        left, right = map(strip_casts, row['inner'])
        pairs = ((left, right),) if operation == '=' else ((left, right), (right, left))
        for target, value in pairs:
            if (value.get('kind') not in ('CXXNullPtrLiteralExpr', 'GNUNullExpr', 'IntegerLiteral')
                    or value.get('kind') == 'IntegerLiteral' and value.get('value') != '0'):
                continue
            if (target.get('kind') == 'UnaryOperator' and target.get('opcode') == '*'
                    and len(target.get('inner', ())) == 1):
                pointer = strip_casts(target['inner'][0])
                valid = pointer.get('referencedDecl', {}).get('id') == forwarded[1]['id']
            else:
                valid = operation != '=' and target.get('kind') == 'DeclRefExpr' and \
                    target.get('referencedDecl', {}).get('id') in forwarded_ids
            if valid:
                allowed.update(id(item) for item in nodes(target))
    if any(row.get('kind') == 'DeclRefExpr'
           and row.get('referencedDecl', {}).get('id') in forwarded_ids
           and id(row) not in allowed for row in nodes(body)):
        raise ModObjectError('UNCHANGED_NONESCAPING_HOOK_PARAMETERS_REQUIRED')
    uses = [row for row in all_nodes if row.get('kind') == 'DeclRefExpr'
            and row.get('referencedDecl', {}).get('id') == owner['id']]
    callers = []
    for row in all_nodes:
        if row.get('kind') not in ('CallExpr', 'CXXOperatorCallExpr') or not row.get('inner'):
            continue
        references = [item for item in nodes(row['inner'][0]) if item in uses]
        if not references:
            continue
        start = 2 if row.get('kind') == 'CXXOperatorCallExpr' else 1
        if len(references) != 1 or len(row['inner']) != len(parameters)+start:
            raise ModObjectError('DIRECT_HOOK_WRAPPER_CALL_REQUIRED')
        callers.append((row, start))
    if not callers or len(callers) != len(uses):
        raise ModObjectError('HOOK_WRAPPER_ADDRESS_ESCAPE')
    return resolve_hook_arguments([(row['inner'][start+positions[forwarded[0]['id']]],
             row['inner'][start+positions[forwarded[1]['id']]], row) for row, start in callers], all_nodes[0])


def admit_hook(replacement, original, original_argument, functions, original_slots, abi_types):
    function = functions.get(replacement['id'])
    if function is None:
        raise ModObjectError('REPLACEMENT_BODY_REQUIRED')
    if any(child.get('kind') == 'FunctionTemplateDecl' for child in function.get('inner', ())):
        raise ModObjectError('TEMPLATE_REPLACEMENT_UNSUPPORTED')
    arguments = [canonical_type(child) for child in function.get('inner', ())
                 if child.get('kind') == 'ParmVarDecl']
    parsed = re.fullmatch(r'([^()]+?)\s*\(([^()]*)\)', canonical_type(function))
    result = parsed[1].strip() if parsed else ''
    abi = abi_types.get(function['id'])
    if abi:
        result, arguments = abi['result'], abi['arguments']
    if '...' in canonical_type(function) or len(arguments) > 32 or \
            not supported_type(result, result=True) or not all(supported_type(arg) for arg in arguments):
        raise ModObjectError('UNSUPPORTED_CORE_PROTOTYPE '+function['name'])
    if canonical_type(original) != 'void *' or original_argument.get('opcode') != '&':
        raise ModObjectError('BUILTIN_ORIGINAL_SLOT_REQUIRED')
    if original['id'] in original_slots:
        raise ModObjectError('ORIGINAL_SLOT_REUSED')
    original_slots.add(original['id'])
    if not function.get('mangledName'):
        raise ModObjectError('REPLACEMENT_LINKAGE_REQUIRED')
    contract = dict(name=function['name'], symbol=function['mangledName'],
                    result=result, arguments=arguments, original=original['name'])
    if 'slot_index' in original:
        contract['original_index'] = original['slot_index']
    if abi:
        contract.update({key: abi[key] for key in ('source_width_policy', 'native_result', 'native_arguments') if key in abi})
    if abi and (abi['result_handle'] or any(abi['argument_handles'])):
        contract.update(result_handle=abi['result_handle'], argument_handles=abi['argument_handles'])
    return contract


def native_entry_pointer(node):
    """Recognize the platform's declared native GL entry provider.

    This is an external API contract, not permission to infer that an unknown
    pointer-returning function produces native executable addresses.
    """
    argument = node.get('inner', [{}])[0]
    while argument.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(argument.get('inner', ())) == 1:
        argument = argument['inner'][0]
    if argument.get('kind') != 'CallExpr' or len(argument.get('inner', ())) != 2:
        return False
    references = [row.get('referencedDecl', {}) for row in nodes(argument['inner'][0])
                  if row.get('kind') == 'DeclRefExpr']
    return len(references) == 1 and references[0].get('kind') == 'FunctionDecl' and \
        references[0].get('name') == 'eglGetProcAddress' and \
        canonical_type(references[0]) == '__eglMustCastToProperFunctionPointerType (const char *)'


def constant_integer(node, declarations, seen=None):
    seen=set() if seen is None else seen
    if node.get('kind') in ('IntegerLiteral','ConstantExpr') and 'value' in node:
        return int(node['value'],0)
    if node.get('kind')=='DeclRefExpr':
        identifier=node.get('referencedDecl',{}).get('id')
        declaration=declarations.get(identifier,{})
        if identifier in seen or not declaration.get('constexpr') and 'const' not in canonical_type(declaration):
            raise ModObjectError('STATIC_GAME_CALL_OFFSET_REQUIRED')
        return constant_integer(declaration.get('inner',[{}])[-1],declarations,seen|{identifier})
    children=node.get('inner',())
    if node.get('kind') == 'SubstNonTypeTemplateParmExpr' and len(children) == 2 and children[0].get('kind') == 'NonTypeTemplateParmDecl':
        return constant_integer(children[1], declarations, seen)
    if len(children)==1 and node.get('kind') in ('ImplicitCastExpr','ParenExpr','CStyleCastExpr','CXXStaticCastExpr'):
        return constant_integer(children[0],declarations,seen)
    raise ModObjectError('STATIC_GAME_CALL_OFFSET_REQUIRED')


def record_layouts(output, namespace, *, names=None, namespace_parent="builtin"):
    """Select compiler-measured complete records; never infer host layout."""
    from .sr_mod_records import measured_record_layouts
    return measured_record_layouts(output, namespace, names=names, namespace_parent=namespace_parent)


def plan_builtin(source_bytes, root, source, layouts=None, abi_types=None):
    """Declare the entire supported cohort before generating a native object."""
    namespace = root.get('name', '')
    if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', namespace):
        raise ModObjectError('BUILTIN_NAMESPACE_REQUIRED')
    from .sr_mod_templates import executable_nodes, static_game_offsets
    all_nodes = list(executable_nodes(root))
    from .sr_mod_templates import code_value_resolver_edits
    code_value_edits, code_value_nodes = code_value_resolver_edits(all_nodes, source_bytes, source)
    all_nodes = [row for row in all_nodes if id(row) not in code_value_nodes]
    abi_types = abi_types or {}
    functions = {row['id']: row for row in all_nodes if (row.get('kind') == 'FunctionDecl' or
                 row.get('kind') == 'CXXMethodDecl' and row.get('storageClass') == 'static')
                 and any(child.get('kind') == 'CompoundStmt' for child in row.get('inner', ()))}
    hooks, edits, original_slots = [], [], set()
    pointer_wraps = []
    pointer_guards = pointer_fields = pointer_casts = 0
    native_pointer_casts = 0
    from .sr_mod_records import RecordIndex
    record_index = RecordIndex(root)
    declarations={row['id']:row for row in all_nodes if row.get('kind')=='VarDecl' and row.get('inner')}
    game_calls,call_casts,call_records=[],set(),set()
    code_addresses = list(code_value_edits)
    # ARMv7 hooks read their game caller with __builtin_return_address(0).
    for row in all_nodes:
        if row.get('kind') == 'CallExpr' and row.get('inner') and any(
                item.get('kind') == 'DeclRefExpr' and item.get('referencedDecl', {}).get('name') == '__builtin_return_address'
                for item in nodes(row['inner'][0])):
            begin, end = span(row, source)
            code_addresses.append((begin, end, b'reinterpret_cast<void*>(static_cast<std::uintptr_t>(sr_mod_hook_guest_return()))'))
    for row in all_nodes:
        if row.get('kind') not in ('CXXReinterpretCastExpr','CStyleCastExpr'): continue
        calls=[item for item in nodes(row) if item.get('kind')=='CXXMemberCallExpr'
               and item.get('inner',[{}])[0].get('name')=='resolve_built_in_game_function']
        from .sr_mod_templates import resolver_helper_call
        helper_call = None if calls or '(*' not in canonical_type(row).replace(' ', '') else \
            resolver_helper_call(row, all_nodes, declarations)
        if helper_call: calls = [helper_call[0]]
        if not calls: continue
        if calls and '(*' not in canonical_type(row).replace(' ', '') and row.get('castKind') == 'PointerToIntegral':
            # A game code address used as a value: its guest address.
            if len(calls) != 1 or len(calls[0].get('inner', ())) != 4:
                raise ModObjectError('DIRECT_TYPED_GAME_CALL_REQUIRED')
            begin, end = span(row, source)
            offset_begin, offset_end = span(calls[0]['inner'][3], source)
            code_addresses.append((begin, end, b'static_cast<' + canonical_type(row).encode() +
                                   b'>(sr_mod_game_code_address(static_cast<std::uint32_t>(' +
                                   source_bytes[offset_begin:offset_end] + b')))'))
            call_casts.add(row['id'])
            continue
        if len(calls)!=1 or len(calls[0].get('inner',()))!=4:
            raise ModObjectError('DIRECT_TYPED_GAME_CALL_REQUIRED')
        match=re.fullmatch(r'(.+?)\s*\(\*\)\((.*)\)',canonical_type(row))
        abi = abi_types.get(row['id'])
        result = abi['result'] if abi else match[1] if match else ''
        if not match or not supported_type(result,result=True):
            raise ModObjectError('UNSUPPORTED_GUEST_CALL_PROTOTYPE')
        arguments = abi['arguments'] if abi else [] if match[2]=='void' or not match[2] else [arg.strip() for arg in match[2].split(',')]
        erased,spans=[],[]
        for value in arguments:
            if supported_type(value):
                # Primitive pointers may address arrays. Without a separately
                # admitted span, only existing guest storage can pass through.
                erased.append(value); spans.append(0)
                continue
            name, _ = record_index.resolve(value, row)
            layout=(layouts or {}).get(name)
            if value.count('*')!=1 or '(' in value or not name or not layout:
                raise ModObjectError('UNSUPPORTED_GUEST_CALL_ARGUMENT '+value)
            call_records.add(name)
            erased.append('const void *' if value.startswith('const ') else 'void *')
            spans.append(layout['size'])
        offsets=helper_call[1] if helper_call else static_game_offsets(calls[0]['inner'][3],row,all_nodes,declarations)
        contract = dict(result=result,arguments=erased,pointer_bytes=spans)
        if abi:
            contract.update({key: abi[key] for key in ('source_width_policy', 'native_result', 'native_arguments') if key in abi})
        if erased != arguments:
            contract['abi_arguments'] = arguments
        if abi and (abi['result_handle'] or any(abi['argument_handles'])):
            contract.update(result_handle=abi['result_handle'], argument_handles=abi['argument_handles'])
        for offset in offsets:
            if not 0<offset<2**32: raise ModObjectError('DISTINCT_STATIC_GAME_CALL_TARGET_REQUIRED')
            candidate=dict(contract,offset=offset)
            previous=next((item for item in game_calls if item['offset']==offset),None)
            if previous is not None and previous!=candidate: raise ModObjectError('DISTINCT_STATIC_GAME_CALL_TARGET_REQUIRED')
            if previous is None: game_calls.append(candidate)
        call_casts.add(row['id'])
    # A game function address kept as an untyped value (compared with vtable
    # slots, stored as an identity) is the game code location in the window.
    from .sr_mod_templates import resolver_helper_call
    cast_nodes = {id(item) for cast in all_nodes if cast.get('id') in call_casts for item in nodes(cast)}
    from .sr_mod_templates import resolver_helper_members
    helper_members = resolver_helper_members(all_nodes)
    code_values = set()
    for row in all_nodes:
        if row.get('kind') not in ('CallExpr', 'CXXMemberCallExpr') or id(row) in cast_nodes or \
                '*' not in canonical_type(row) or id(row) in helper_members:
            continue
        if row['kind'] == 'CallExpr':
            helper_call = resolver_helper_call(dict(inner=[row]), all_nodes, declarations)
            if not helper_call:
                continue
            offset = helper_call[1][0]
        else:
            if row.get('inner', [{}])[0].get('name') != 'resolve_built_in_game_function' or len(row['inner']) != 4:
                continue
            offset = constant_integer(row['inner'][3], declarations)
            code_values.add(id(row))
        begin, end = span(row, source)
        # sizeof keeps the original call's operands referenced, unevaluated.
        code_addresses.append((begin, end, b'(static_cast<void>(sizeof(' + source_bytes[begin:end] +
                               b')), sr_mod_game_code_pointer(' + hex(offset).encode() + b'u))'))
    guest_values = set()
    patches = 0
    # A function address cast to an integer can only be an ARM32 code word
    # (a patch callout). It becomes a token for the function's typed ARM32
    # adapter; its parameters receive game values like a hook replacement's.
    callouts = []
    for row in all_nodes:
        if row.get('kind') not in ('CXXReinterpretCastExpr', 'CStyleCastExpr') or \
                row.get('castKind') != 'PointerToIntegral' or len(row.get('inner', ())) != 1:
            continue
        operand = row['inner'][0]
        while operand.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(operand.get('inner', ())) == 1:
            operand = operand['inner'][0]
        target = operand
        if target.get('kind') == 'UnaryOperator' and target.get('opcode') == '&':
            target = target['inner'][0]
        if target.get('kind') != 'DeclRefExpr' or target.get('referencedDecl', {}).get('kind') != 'FunctionDecl':
            continue
        function = functions.get(target['referencedDecl']['id'])
        if function is None:
            raise ModObjectError('CALLOUT_BODY_REQUIRED')
        arguments = [canonical_type(child) for child in function.get('inner', ()) if child.get('kind') == 'ParmVarDecl']
        parsed = re.fullmatch(r'([^()]+?)\s*\(([^()]*)\)', canonical_type(function))
        if '...' in canonical_type(function) or not parsed or \
                not supported_type(parsed[1].strip(), result=True) or not all(supported_type(arg) for arg in arguments):
            raise ModObjectError('UNSUPPORTED_CALLOUT_PROTOTYPE '+function['name'])
        begin, end = span(row, source)
        operand_begin, operand_end = span(operand, source)
        callouts.append((begin, end, b'sr_mod::patch_callout<' + source_bytes[operand_begin:operand_end] + b'>()'))
        guest_values.update(child['id'] for child in function.get('inner', ())
                            if child.get('kind') == 'ParmVarDecl' and '*' in canonical_type(child))
    for row in all_nodes:
        if row.get('kind') != 'CXXMemberCallExpr':
            continue
        children = row.get('inner', ())
        method = children[0].get('name', '')
        if method == 'patch_built_in_bytes':
            patches += 1
            continue
        if method=='resolve_built_in_game_function':
            from .sr_mod_templates import resolver_helper_members
            if id(row) in helper_members or id(row) in code_values:
                continue  # a pure resolver (typed casts admitted above) or a code value
            if not any(row is item for cast in all_nodes if cast.get('id') in call_casts for item in nodes(cast)):
                raise ModObjectError('DIRECT_TYPED_GAME_CALL_REQUIRED')
            continue
        if method not in HOOK_REGISTRATION_PAIRS:
            continue
        for replacement_argument, original_argument in hook_arguments(row, functions, all_nodes):
            replacement = one_reference(replacement_argument, 'FunctionDecl')
            original = one_reference(original_argument, 'VarDecl')
            # Process every actual caller through the same typed admission.
            hook = admit_hook(replacement, original, original_argument, functions, original_slots, abi_types)
            if method == 'hook_built_in_filter':
                hook['registration_method'] = method
            hooks.append(hook)
            function = functions[replacement['id']]
            parameters = [child for child in function.get('inner', ()) if child.get('kind') == 'ParmVarDecl']
            guest_values.update(child['id'] for child, kind in zip(parameters, hook.get('argument_handles', [None]*len(parameters)))
                                if not kind and '*' in canonical_type(child))
    from .sr_mod_hook_tables import original_slot_reference
    chain_hooks = {(hook['original'], hook.get('original_index')): hook for hook in hooks if hook.get('source_width_policy')}
    for hook in chain_hooks.values():
        hook['source_chain_abi_validated'] = True
    for row in all_nodes:
        if row.get('kind') not in ('CXXReinterpretCastExpr', 'CStyleCastExpr') or '(*' not in canonical_type(row).replace(' ', ''):
            continue
        references = [child.get('referencedDecl', {}) for child in nodes(row) if child.get('kind') == 'DeclRefExpr']
        if len(references) != 1 or not any(key[0] == references[0].get('name') for key in chain_hooks):
            continue
        reference = original_slot_reference(row, declarations)
        key = (reference['name'], reference.get('slot_index'))
        if key in chain_hooks:
            hook, chain = chain_hooks[key], abi_types.get(row.get('id'))
            expected = dict(result=hook['result'], arguments=hook['arguments'],
                result_handle=hook.get('result_handle'),
                argument_handles=hook.get('argument_handles', [None]*len(hook['arguments'])))
            hook['source_chain_abi_validated'] &= bool(chain) and all(chain.get(key) == value for key, value in expected.items())
    registrations=[row for row in all_nodes if row.get('kind')=='CXXMemberCallExpr'
                   and row.get('inner',[{}])[0].get('name')=='register_built_in']
    edits.extend(callouts)
    edits.extend(code_addresses)
    data_resolutions = sum(row.get('kind') == 'CXXMemberCallExpr' and
        row.get('inner', [{}])[0].get('name') == 'resolve_built_in_game_data' for row in all_nodes)
    # The declared cohort includes native helper units as well as hook owners.
    # Empty boundary sets need no adapters; all source/memory checks below still
    # apply. An existing boundary must retain its distinct typed contract.
    if len({row['symbol'] for row in hooks}) != len(hooks):
        raise ModObjectError('DISTINCT_TYPED_HOOKS_REQUIRED')
    # Trace source values from typed hook arguments and explicit framework data
    # resolution. Calls returning native allocations do not inherit provenance
    # merely because one of their arguments happens to be a game pointer.
    def is_guest(node):
        if node.get('kind') in ('CallExpr', 'CXXMemberCallExpr'):
            return node.get('inner', [{}])[0].get('name') == 'resolve_built_in_game_data'
        if node.get('kind') == 'DeclRefExpr':
            return node.get('referencedDecl', {}).get('id') in guest_values
        return any(is_guest(child) for child in node.get('inner', ()))
    guest_seeds = guest_values.copy()
    changed = True
    while changed:
        changed = False
        for row in all_nodes:
            if row.get('kind')=='CallExpr' and row.get('inner'):
                children=row['inner']
                references=[node['referencedDecl'] for node in nodes(children[0])
                    if node.get('kind')=='DeclRefExpr' and node.get('referencedDecl',{}).get('kind')=='FunctionDecl']
                target=functions.get(references[0]['id']) if len(references)==1 else None
                parameters=[node for node in target.get('inner',()) if node.get('kind')=='ParmVarDecl'] if target else []
                if target and len(parameters)==len(children)-1:
                    for parameter,argument in zip(parameters,children[1:]):
                        if parameter['id'] not in guest_values and is_guest(argument):
                            guest_values.add(parameter['id']); changed=True
            identifier, value = None, None
            if row.get('kind') == 'VarDecl' and row.get('inner'):
                identifier, value = row['id'], row['inner'][-1]
            elif row.get('kind') == 'BinaryOperator' and row.get('opcode') == '=':
                children = row.get('inner', ())
                if len(children) == 2 and children[0].get('kind') == 'DeclRefExpr':
                    identifier, value = children[0]['referencedDecl']['id'], children[1]
            if identifier and identifier not in guest_values and value and is_guest(value):
                guest_values.add(identifier); changed = True
    guest_records = {name:(record_index.records[tuple(name.split('::'))]['node'],layouts[name]) for name in call_records}
    from .sr_mod_provenance import native_address_origins, NATIVE
    address_origins = native_address_origins(root, guest_seeds, source_bytes=source_bytes, source=source)
    from .sr_mod_pointer_views import plan_pointer_views
    view_edits, view_casts, view_contract = plan_pointer_views(source_bytes, root, source, guest_seeds, abi_types)
    edits.extend(view_edits)
    # No blind binary inference: these casts expose the game memory/call shape.
    # Native record fields (e.g. FontState) are untouched; a game record cast
    # needs its own admitted 32-bit layout transformation.
    for row in all_nodes:
        if row.get('kind') not in ('CXXReinterpretCastExpr', 'CStyleCastExpr'):
            continue
        value = canonical_type(row)
        if row.get('id') in call_casts or row.get('id') in view_casts: continue
        if row.get('castKind') == 'IntegralToPointer':
            if len(row.get('inner', ())) != 1:
                raise ModObjectError('UNSUPPORTED_INTEGER_GAME_POINTER')
            if row.get('inner'):
                origins = address_origins(row['inner'][0])
                if 'narrowed_native' in origins:
                    raise ModObjectError('NATIVE_ADDRESS_TRUNCATED_BEFORE_POINTER_CONVERSION')
                if 'native' in origins and len(origins) > 1:
                    raise ModObjectError('MIXED_INTEGER_ADDRESS_ORIGINS')
                if origins == NATIVE:
                    native_pointer_casts += 1
                    continue
            if not row.get('inner') or not is_guest(row['inner'][0]):
                # By width: a 32-bit integer cannot hold a native address, so
                # it is a game address (ARM32 words, return addresses); a
                # pointer-width integer of unproven origin stays native.
                # The analysis targets ARM32 (uintptr_t is unsigned int there):
                # look through explicit widening and recover native-width
                # operands of address arithmetic before consulting the result.
                operand = integer_pointer_operand(row['inner'][0])
                width = canonical_type(operand).removeprefix('const ')
                if integer_pointer_native_width(operand):
                    continue
                if width not in GUEST_WIDTH_INTEGERS:
                    raise ModObjectError('UNSUPPORTED_INTEGER_GAME_POINTER')
            begin, end = span(row, source)
            arg_begin, arg_end = span(row['inner'][0], source)
            pointer_wraps.append((begin, end, arg_begin, arg_end, value))
            pointer_casts += 1
        if '(*' in value.replace(' ', ''):
            if native_entry_pointer(row):
                continue
            reference = original_slot_reference(row, declarations)
            if reference['id'] not in original_slots:
                begin, end = span(row, source)
                line = source_bytes.count(b'\n', 0, begin) + 1
                expression = ' '.join(source_bytes[begin:end].decode(errors='replace').split())[:160]
                raise ModObjectError(f'UNADAPTED_INDIRECT_GAME_CALL {source}:{line} {expression}')
        elif '*' in value and not supported_type(value):
            cast_abi = abi_types.get(row.get('id'), {})
            if (cast_abi.get('result') == 'void' and len(cast_abi.get('arguments', ())) == 1
                    and cast_abi.get('argument_handles') == [None]
                    and supported_type(cast_abi['arguments'][0])):
                continue
            if row.get('inner') and address_origins(row['inner'][0]) == NATIVE:
                continue
            # Bytes reinterpreted as a record are a game record unless proven
            # private (the same contract as pointer-slot views).
            if value.count('*') != 1 or not row.get('inner') or 'native' in address_origins(row['inner'][0]):
                raise ModObjectError('UNSUPPORTED_GAME_RECORD_LAYOUT '+value)
            name, record = record_index.resolve(value, row)
            if not record:
                raise ModObjectError('UNSUPPORTED_GAME_RECORD_LAYOUT '+value)
            layout = (layouts or {}).get(name)
            if not layout:
                raise ModObjectError('COMPILER_GAME_RECORD_LAYOUT_REQUIRED '+name)
            guest_records[name] = (record, layout)
    guest_field_ids=set()
    for name, (record, layout) in guest_records.items():
        fields = [row for row in record.get('inner', ()) if row.get('kind') == 'FieldDecl']
        if any(row.get('kind') in ('CXXConstructorDecl', 'CXXDestructorDecl', 'CXXMethodDecl')
               and not row.get('isImplicit') for row in record.get('inner', ())):
            raise ModObjectError('NONTRIVIAL_GAME_RECORD '+name)
        for field in fields:
            if field.get('isBitfield') or field.get('name') not in layout['fields']:
                raise ModObjectError('UNSUPPORTED_GAME_RECORD_FIELD '+name)
            value = canonical_type(field)
            if '*' not in value: continue
            pointee = value.rstrip(' *')
            if value.count('*') != 1 or '(' in value:
                raise ModObjectError('UNSUPPORTED_GAME_POINTER_FIELD '+name)
            begin, _ = span(field, source)
            location = field.get('loc', {})
            if 'offset' not in location or location['offset'] <= begin:
                raise ModObjectError('GAME_FIELD_SOURCE_RANGE_REQUIRED')
            edits.append((begin, location['offset'], ('sr_mod::GuestPointer<'+pointee+'> ').encode()))
            pointer_fields += 1
            guest_field_ids.add(field['id'])
    for row in all_nodes:
        if row.get('kind') not in ('CXXReinterpretCastExpr','CStyleCastExpr'): continue
        children=row.get('inner',())
        if len(children)!=1: continue
        argument=children[0]
        while argument.get('kind') in ('ImplicitCastExpr','ParenExpr') and len(argument.get('inner',()))==1:
            argument=argument['inner'][0]
        if argument.get('kind')=='MemberExpr' and argument.get('referencedMemberDecl') in guest_field_ids:
            begin,end=span(argument,source)
            edits.append((begin,end,source_bytes[begin:end]+b'.get()'))
    for row in all_nodes:
        if row.get('kind') != 'StaticAssertDecl':
            continue
        condition = row.get('inner', [{}])[0]
        sizes = [item for item in nodes(condition) if item.get('kind') == 'UnaryExprOrTypeTraitExpr'
                 and item.get('name') == 'sizeof' and item.get('argType', {}).get('qualType') == 'void *']
        if not sizes:
            continue
        children = condition.get('inner', ())
        literal = children[1] if len(children) == 2 else {}
        while literal.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(literal.get('inner', ())) == 1:
            literal = literal['inner'][0]
        width = (children[1].get('name') == 'sizeof' and
                 children[1].get('argType', {}).get('desugaredQualType') == 'unsigned int') if len(children) == 2 else False
        width = width or (literal.get('kind') == 'IntegerLiteral' and literal.get('value') == '4')
        if condition.get('kind') != 'BinaryOperator' or condition.get('opcode') != '==' \
                or len(children) != 2 or children[0] is not sizes[0] or not width:
            raise ModObjectError('UNSUPPORTED_NATIVE_POINTER_ASSERTION')
        begin, end = span(sizes[0], source)
        if not source_bytes[begin:end].startswith(b'sizeof('):
            raise ModObjectError('AST_SOURCE_RANGE_MISMATCH')
        edits.append((begin, end, b'sizeof(sr_mod::GuestAddress)'))
        pointer_guards += 1
    # `auto*` cannot deduce from a guest slot view: pointer declarations spell
    # their compiler-deduced type instead (the same type on ARMv7).
    retyped_declarations = set()
    for declaration in all_nodes:
        if declaration.get('kind') not in ('VarDecl', 'ParmVarDecl', 'FieldDecl', 'FunctionDecl'):
            continue
        name_offset = declaration.get('loc', {}).get('offset')
        begin_offset = declaration.get('range', {}).get('begin', {}).get('offset')
        if isinstance(name_offset, int) and isinstance(begin_offset, int) and any(
                begin_offset <= a < b <= name_offset and b'sr_mod::GuestPointer<' in data
                for a, b, data in edits):
            retyped_declarations.add(declaration.get('id'))
    for row in all_nodes:
        if row.get('kind') != 'VarDecl' or not row.get('inner') or '*' not in canonical_type(row) or \
                any(mark in canonical_type(row) for mark in '([<'):
            continue
        # Only the declaration prefix is edited. Its initializer may end in
        # a platform macro (EGL_NO_CONTEXT, nullptr aliases, ...), whose
        # spelling is correctly owned by a header rather than this source.
        # Do not require ownership of bytes outside the proposed edit.
        location = row.get('loc', {})
        name = location.get('offset')
        if not isinstance(name, int):
            continue
        prefix = dict(range=dict(begin=row.get('range', {}).get('begin', {}), end=location))
        begin, _ = span(prefix, source)
        if not begin < name or not re.search(rb'\bauto\b', source_bytes[begin:name]):
            continue
        # Unchanged initializers must retain native deduction: fixed-width
        # typedefs can resolve to different, ABI-equivalent LP64 spellings.
        # Only rewritten initializers need an explicit pointer conversion
        # from a generated guest-slot view.
        initializer = row['inner'][-1]
        try:
            init_begin, init_end = span(initializer, source)
        except ModObjectError:
            continue
        changed_dependency = any(child.get('referencedDecl', {}).get('id') in retyped_declarations or
                                 child.get('referencedMemberDecl') in retyped_declarations
                                 for child in nodes(initializer))
        if not changed_dependency and not any(init_begin <= a < b <= init_end for a, b, _ in edits):
            continue
        if any(a < name and begin < b for a, b, _ in edits):
            continue
        edits.append((begin, name, (canonical_type(row)+' ').encode()))
    # Pointer conversion wraps its operand after field/call rewrites have been
    # planned. Compose inside out, preserving each checked nested access and
    # evaluating the original operand once. Conflicting/crossing edits still
    # fail the same source-ownership gate below.
    for begin, end, arg_begin, arg_end, value in sorted(set(pointer_wraps), reverse=True):
        argument = source_bytes[arg_begin:arg_end]
        nested = {(a, b, data) for a, b, data in edits if arg_begin <= a < b <= arg_end}
        previous, applied = arg_end, None
        for a, b, data in sorted(nested, reverse=True):
            if b > previous:
                raise overlap_error(source_bytes, source, (a, b, data), applied)
            argument = argument[:a-arg_begin] + data + argument[b-arg_begin:]
            previous, applied = a, (a, b, data)
        edits[:] = [edit for edit in edits if edit not in nested]
        edits.append((begin, end, ('sr_mod::guest_pointer_cast<'+value+'>(').encode()+argument+b')'))
    # Order-independent, nonoverlapping edits; every original check still exists.
    transformed = source_bytes
    previous = len(source_bytes)
    # Concrete template instantiations share their original spelling. Equal
    # edits are one operation; differing edits to that spelling still reject.
    applied = None
    for begin, end, replacement in sorted(set(edits), reverse=True):
        if not 0 <= begin < end <= previous:
            raise overlap_error(source_bytes, source, (begin, end, replacement), applied)
        transformed = transformed[:begin] + replacement + transformed[end:]
        previous, applied = begin, (begin, end, replacement)
    checks = []
    for name, (record, layout) in guest_records.items():
        qualified = record_index.qualified_namespace+'::'+name
        checks += ['static_assert(sizeof('+qualified+') == '+str(layout['size'])+');',
                   'static_assert(alignof('+qualified+') == '+str(layout['alignment'])+');']
        checks += ['static_assert(offsetof('+qualified+', '+field+') == '+str(offset)+');'
                   for field, offset in layout['fields'].items()]
    transformed = b'#include "sr_mod_object_support.hpp"\n#include "sr_mod_guest_pointer.hpp"\n' + (b'#include "sr_mod_handle.hpp"\n' if view_contract.get('guest_handle_views') else b'') + (b'#include "sr_mod_call.hpp"\n' if view_contract['indirect_game_calls'] else b'') + (b'#include "sr_mod_abi.hpp"\n' if callouts else b'') + transformed
    transformed += ('\n'+'\n'.join(checks)+'\n').encode()
    plan = dict(schema='armport_native_mod_object_v1', source=source, namespace=namespace,
                abi='arm64-v8a', game_pointer_bytes=4, native_pointer_bytes=8,
                pointer_guards_retargeted=pointer_guards, guest_pointer_fields=pointer_fields,
                guest_pointer_casts=pointer_casts, proven_native_pointer_casts=native_pointer_casts, hooks=hooks,
                game_calls=game_calls,
                registration_only=bool(registrations) and not hooks and not game_calls,
                data_only=not hooks and not game_calls and not registrations,
                native_only=not hooks and not game_calls and not registrations and not data_resolutions,
                native_execution='guest_addressable_stack_heap_and_image_v1',
                automatic_borrowing=False,
                source_changes=False, patch_support=bool(patches), patch_callouts=len(callouts),
                guest_records={name: layout for name, (_, layout) in guest_records.items()})
    plan.update(view_contract)
    return plan, transformed


def companion_source(plan):
    prefix = 'sr_mod_object_'+plan.get('object_namespace', plan['namespace'])
    lines = ['#include "sr_mod_abi.hpp"', '#include "sr_mod_call.hpp"', '#include "modframework/runtime.h"']
    def codec(contract):
        kinds = [contract.get('result_handle'), *contract.get('argument_handles', ())]
        return 'sr_mod::ResourceCoreCodec<'+', '.join(kind or 'SR_HANDLE_INVALID' for kind in kinds)+'>'
    def cast_value(source, target, expression):
        # Android's int64_t pointee is long long on ARM32 and long on LP64.
        # Native ABI binding has already checked their identical 64-bit width
        # and qualifiers. C++ requires reinterpret_cast between those pointers.
        pattern = r'((?:const |volatile |const volatile )?)(unsigned long|long)(?: long)?\s*\*'
        left, right = re.fullmatch(pattern, source), re.fullmatch(pattern, target)
        alias = source != target and left and right and left.groups() == right.groups()
        return ('reinterpret_cast' if alias else 'static_cast')+'<'+target+'>('+expression+')'
    def bridge(name, result, arguments, target, target_result, target_arguments):
        if len(arguments) != len(target_arguments):
            raise ModObjectError('SOURCE_NATIVE_ABI_ARITY_MISMATCH')
        parameters = ', '.join(value+' a'+str(index) for index, value in enumerate(arguments))
        values = ', '.join(cast_value(source, value, 'a'+str(index))
                           for index, (source, value) in enumerate(zip(arguments, target_arguments)))
        return ['static '+result+' '+name+'('+parameters+') {',
                'return '+cast_value(target_result, result, target+'('+values+')')+';', '}']
    bridged_hooks = set()
    if any(row.get('result_handle') or any(row.get('argument_handles', ()))
           for row in [*plan['hooks'], *plan.get('game_calls', [])]):
        lines.append('#include "sr_mod_resource_abi.hpp"')
    for index, hook in enumerate(plan['hooks']):
        symbol = prefix+'_replacement_'+str(index)
        native_result = hook.get('native_result', hook['result'])
        native_arguments = hook.get('native_arguments', hook['arguments'])
        lines.append('extern "C" '+native_result+' '+symbol+'('+', '.join(native_arguments)+');')
        entry = symbol
        if (native_result, native_arguments) != (hook['result'], hook['arguments']):
            bridged_hooks.add(index)
            entry = symbol+'_guest'
            lines += bridge(entry, hook['result'], hook['arguments'], symbol, native_result, native_arguments)
        if hook.get('argument_handles') is not None:
            lines += ['struct Hook'+str(index)+'Tag {};', 'using Hook'+str(index)+' = sr_mod::NativeHook<&'+entry+', Hook'+str(index)+'Tag, '+codec(hook)+'>;']
        else:
            lines.append('using Hook'+str(index)+' = sr_mod::NativeHook<&'+entry+'>;')
        if index in bridged_hooks:
            lines += bridge(symbol+'_previous', native_result, native_arguments,
                            'Hook'+str(index)+'::previous', hook['result'], hook['arguments'])
    ordinary = [index for index, hook in enumerate(plan['hooks']) if
                hook.get('registration_method', 'hook_built_in_function') == 'hook_built_in_function']
    filters = [index for index, hook in enumerate(plan['hooks']) if
               hook.get('registration_method') == 'hook_built_in_filter']
    if ordinary:
        lines += ['extern "C" bool '+prefix+'_bind(modframework::Runtime* runtime, const char* owner,',
              'const char* library, uintptr_t offset, void* replacement, void** original) {',
              'if (!runtime || !original) return false;']
    for index in ordinary:
        lines += ['if (replacement == reinterpret_cast<void*>(&'+prefix+'_replacement_'+str(index)+')) {',
                  'if (!runtime->hook_built_in_function(owner, library, offset,',
                  'reinterpret_cast<void*>(&Hook'+str(index)+'::entry), &Hook'+str(index)+'::previous_raw)) return false;',
                  '*original = Hook'+str(index)+'::previous_raw ? reinterpret_cast<void*>(&'+
                  (prefix+'_replacement_'+str(index)+'_previous' if index in bridged_hooks else 'Hook'+str(index)+'::previous')+') : nullptr;',
                  'return true; }']
    if ordinary: lines += ['return false; }']
    if filters:
        lines += ['extern "C" bool '+prefix+'_bind_filter(modframework::Runtime* runtime, const char* owner,',
                  'const char* library, uintptr_t offset, void* direct, void** direct_original,',
                  'void* replacement, void** original) {',
                  'if (!runtime || !direct || !direct_original || !original) return false;']
        for index in filters:
            lines += ['if (replacement == reinterpret_cast<void*>(&'+prefix+'_replacement_'+str(index)+')) {',
                      'if (!runtime->hook_built_in_filter(owner, library, offset, direct, direct_original,',
                      'reinterpret_cast<void*>(&Hook'+str(index)+'::entry), &Hook'+str(index)+'::previous_raw)) return false;',
                      '*original = Hook'+str(index)+'::previous_raw ? reinterpret_cast<void*>(&'+
                      (prefix+'_replacement_'+str(index)+'_previous' if index in bridged_hooks else 'Hook'+str(index)+'::previous')+') : nullptr;',
                      'return true; }']
        lines += ['return false; }']
    calls=plan.get('game_calls',[])
    for index,call in enumerate(calls):
        name=prefix+'_call_'+str(index)
        resource = call.get('argument_handles') is not None
        lines += ['struct '+name+'_tag {};',
                  'using Call'+str(index)+' = sr_mod::'+('ResourceGuestCall' if resource else 'GuestCall')+'<'+call['result']+' (*)('+', '.join(call['arguments'])+'), '+name+'_tag'+
                  (', '+codec(call) if resource else '')+
                  ''.join(', '+str(size) for size in call['pointer_bytes'])+'>;']
        if (call.get('native_result',call['result']), call.get('native_arguments',call['arguments'])) != (call['result'],call['arguments']):
            lines += bridge(name+'_native', call.get('native_result',call['result']),
                            call.get('native_arguments',call['arguments']), 'Call'+str(index)+'::entry',
                            call['result'],call['arguments'])
    if calls:
        lines += ['extern "C" void* '+prefix+'_resolve(modframework::Runtime* runtime, const char* owner, const char* library, uintptr_t offset) {',
                  'if (!runtime) return nullptr;']
        for index,call in enumerate(calls):
            lines += ['if (offset == '+hex(call['offset'])+') {',
                      'uint32_t target = runtime->resolve_built_in_guest_call_target(owner, library, offset);',
                      'if (!target) return nullptr;',
                      'Call'+str(index)+'::target = target;',
                      'return reinterpret_cast<void*>(&'+(prefix+'_call_'+str(index)+'_native' if
                          (call.get('native_result',call['result']),call.get('native_arguments',call['arguments'])) !=
                          (call['result'],call['arguments']) else 'Call'+str(index)+'::entry')+'); }']
        lines += ['return nullptr; }']
    lines += [
              'extern "C" __attribute__((used, section(".armport.mod.compat"))) const char '+prefix+'_contract[] =',
              '"armport_native_mod_object_v1;'+plan['namespace']+';guest32;native64;typed-core;direct-storage;native-memory-v1";']
    return '\n'.join(lines)+'\n'


def object_routes(plan, symbols):
    """Return exact relocation-symbol rewrites; raw code stays native A64."""
    prefix = 'sr_mod_object_'+plan.get('object_namespace', plan['namespace'])
    # LP64 uintptr_t is unsigned long. An ILP32 or alternate method signature
    # cannot silently bind to this native wrapper.
    renames = []
    for method, suffix, wrapper in (
            ('hook_built_in_function', 'EPKcS2_mPvPS3_', '_bind'),
            ('hook_built_in_filter', 'EPKcS2_mPvPS3_S3_S4_', '_bind_filter')):
        methods = [name for name in symbols if name.startswith('_ZN12modframework7Runtime') and method in name]
        required = any(hook.get('registration_method', 'hook_built_in_function') == method for hook in plan['hooks'])
        if len(methods) != int(required) or methods and not methods[0].endswith(suffix):
            raise ModObjectError('NATIVE_FRAMEWORK_METHOD_CONTRACT')
        if methods:
            renames.append((methods[0], prefix+wrapper))
    for index, hook in enumerate(plan['hooks']):
        native_symbol = hook.get('native_symbol', hook['symbol'])
        if native_symbol not in symbols:
            raise ModObjectError('NATIVE_REPLACEMENT_SYMBOL_MISSING '+hook['name'])
        renames.append((native_symbol, prefix+'_replacement_'+str(index)))
    if plan.get('game_calls'):
        methods=[name for name in symbols if name.startswith('_ZN12modframework7Runtime') and 'resolve_built_in_game_function' in name]
        if len(methods)!=1 or not methods[0].endswith('EPKcS2_m'):
            raise ModObjectError('NATIVE_GAME_CALL_METHOD_CONTRACT')
        renames.append((methods[0],prefix+'_resolve'))
    # Explicit C allocations may escape through a game return value or field.
    # Keep them in guest-addressable storage. C++ private object allocations
    # retain the native operator-new ABI. The free adapter handles both realms.
    for name in ('malloc','calloc','free','realloc'):
        if name in symbols: renames.append((name,'sr_mod_'+name))
    return renames
