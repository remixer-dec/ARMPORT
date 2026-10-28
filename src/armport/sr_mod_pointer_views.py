"""Compiler-owned, recursive ILP32 pointer views for unchanged native mods.

Admission follows all pointer inputs, including helper callers and assignments.
Native/unknown inputs never acquire a guest view through one successful use.
"""
from collections import deque
import re

from .sr_mod_object import ModObjectError, DATA_SCALARS, canonical_type, nodes, span, supported_type

CASTS = {'CXXReinterpretCastExpr', 'CStyleCastExpr', 'CXXStaticCastExpr'}


def guest_like(found):
    """Pointer-slot reads of unknown origin are game memory by contract.

    Mods reinterpret bytes as pointer slots only for game records; private
    data uses typed C++. Only a proven native origin keeps native width, and
    a wrong guess aborts in the checked accessor instead of reading 8 bytes.
    """
    return 'native' not in found and bool(found & {'guest', 'unknown', 'source_bytes'})


def stored_type(value, *, readonly=False, record=None):
    """Represent each pointer level as a four-byte slot, preserving cv levels.

    `record(name)` admits a leaf record of scalars (one layout at both widths).
    """
    parts = value.split('*')
    base = parts[0].strip()
    plain = re.sub(r'\b(const|volatile)\b', '', base).strip()
    if plain not in DATA_SCALARS and not (record and record(plain)) or '(' in value or '[' in value:
        raise ModObjectError('UNSUPPORTED_GUEST_POINTER_LEAF '+value)
    result = base
    for qualifiers in parts[1:]:
        qualifiers = qualifiers.strip()
        if qualifiers not in ('', 'const', 'volatile', 'const volatile', 'volatile const'):
            raise ModObjectError('UNSUPPORTED_GUEST_POINTER_QUALIFIERS')
        if readonly and 'const' not in qualifiers.split(): qualifiers = ('const '+qualifiers).strip()
        result = (qualifiers+' ' if qualifiers else '')+'sr_mod::GuestPointer<'+result+'>'
    return result


def pointer_origins(rows, seeds, record_index=None, field_helpers=None, game_results=None):
    from .sr_mod_provenance import parameter_types, direct_function
    from .sr_mod_field_accessors import strip
    declarations = {row['id']: row for row in rows if row.get('id') and
                    row.get('kind') in ('VarDecl', 'ParmVarDecl', 'FunctionDecl', 'CXXMethodDecl', 'FieldDecl')}
    functions = {key: row for key, row in declarations.items() if row['kind'] in ('FunctionDecl', 'CXXMethodDecl')}
    def callable_reference(row):
        children = row.get('inner', ())
        reference = direct_function(children[0]) if children else None
        if row.get('kind') == 'CXXOperatorCallExpr' and children:
            callee = strip(children[0])
            candidate = callee.get('referencedDecl', {})
            if candidate.get('kind') == 'CXXMethodDecl' and candidate.get('id') in functions:
                return candidate
        return reference

    def call_arguments(row):
        # An operator call carries its closure object before explicit args.
        return row.get('inner', ())[2 if row.get('kind') == 'CXXOperatorCallExpr' else 1:]
    inputs, values = {}, {key: {'guest'} for key in seeds}
    returns = {}
    for key, function in functions.items():
        returns[key] = [node['inner'][0] for node in nodes(function)
                        if node.get('kind') == 'ReturnStmt' and node.get('inner')]
        if returns[key]:
            inputs.setdefault(key, []).extend(returns[key])
    trusted_references = set()
    record_fields = {}
    if record_index:
        for path, entry in record_index.records.items():
            if not entry['reason']:
                name = record_index.qualified_namespace+'::'+'::'.join(path)
                record_fields[name] = [n for n in entry['node'].get('inner', ()) if n.get('kind') == 'FieldDecl']
    hook_functions = {key for key, function in functions.items()
                      if any(node.get('id') in seeds for node in function.get('inner', ()))}
    for row in rows:
        children = row.get('inner', ())
        if row.get('kind') == 'VarDecl' and children:
            inputs.setdefault(row['id'], []).append(children[-1])
        if row.get('kind') == 'InitListExpr':
            name = canonical_type(row).removeprefix('const ')
            fields = record_fields.get(name, ())
            if len(fields) == len(children):
                for field, expression in zip(fields, children):
                    inputs.setdefault(field['id'], []).append(expression)
        if row.get('kind') == 'BinaryOperator' and row.get('opcode') == '=' and len(children) == 2:
            left = children[0]
            key = left.get('referencedDecl', {}).get('id') if left.get('kind') == 'DeclRefExpr' else left.get('referencedMemberDecl') if left.get('kind') == 'MemberExpr' else None
            if key in declarations:
                inputs.setdefault(key, []).append(children[1])
        if row.get('kind') in ('CallExpr', 'CXXOperatorCallExpr') and children:
            function_reference = callable_reference(row)
            refs = [function_reference] if function_reference else []
            target = functions.get(refs[0].get('id')) if len(refs) == 1 else None
            parameters = [node for node in target.get('inner', ()) if node.get('kind') == 'ParmVarDecl'] if target else []
            arguments = call_arguments(row)
            if target and len(parameters) == len(arguments):
                trusted_references.update(id(node) for node in nodes(children[0]) if node.get('kind') == 'DeclRefExpr')
                for parameter, argument in zip(parameters, arguments):
                    inputs.setdefault(parameter['id'], []).append(argument)
            signature = canonical_type(refs[0]) if len(refs) == 1 else canonical_type(children[0])
            parameter_text = parameter_types(signature)
            for index, argument in enumerate(arguments):
                if parameter_text is not None and index < len(parameter_text) and '&' not in parameter_text[index]: continue
                # Passing a reference to a pointed-to scalar does not expose
                # the base pointer variable itself (e.g. min(field<int>(p),n)).
                exposed = strip(argument)
                if exposed.get('kind') == 'UnaryOperator' and exposed.get('opcode') == '&':
                    exposed = strip(exposed.get('inner', [{}])[0])
                for node in (exposed,):
                    key = node.get('referencedDecl', {}).get('id') if node.get('kind') == 'DeclRefExpr' else node.get('referencedMemberDecl') if node.get('kind') == 'MemberExpr' else None
                    if key in declarations and declarations[key]['kind'] != 'FunctionDecl' and '*' in canonical_type(declarations[key]):
                        values.setdefault(key, set()).add('unknown')
        if row.get('kind') == 'UnaryOperator' and row.get('opcode') == '&':
            for node in (strip(children[0]),) if children else ():
                key = node.get('referencedDecl', {}).get('id') if node.get('kind') == 'DeclRefExpr' else node.get('referencedMemberDecl') if node.get('kind') == 'MemberExpr' else None
                if key in declarations and declarations[key]['kind'] != 'FunctionDecl' and '*' in canonical_type(declarations[key]):
                    values.setdefault(key, set()).add('unknown')
    for row in rows:
        if row.get('kind') == 'DeclRefExpr' and id(row) not in trusted_references:
            key = row.get('referencedDecl', {}).get('id')
            if key in functions and key not in hook_functions:
                for parameter in functions[key].get('inner', ()):
                    if parameter.get('kind') == 'ParmVarDecl' and '*' in canonical_type(parameter):
                        values.setdefault(parameter['id'], set()).add('unknown')

    def origins(node):
        kind, children = node.get('kind'), node.get('inner', ())
        if node.get('id') in (game_results or set()): return {'guest_data_callable'}
        if kind in ('CXXNullPtrLiteralExpr', 'GNUNullExpr') or node.get('castKind') == 'NullToPointer':
            return set()
        if kind == 'ImplicitValueInitExpr': return set()
        if kind == 'DeclRefExpr':
            key = node.get('referencedDecl', {}).get('id')
            if '[' in canonical_type(node):
                return {'source_bytes'} if re.fullmatch(r'(?:const )?(?:unsigned char|signed char|char)\s*\[\d+\]', canonical_type(node)) else {'native'}
            if '*' not in canonical_type(node): return set()
            return values.get(key, {'unknown'})
        if kind in ('CallExpr', 'CXXMemberCallExpr', 'CXXOperatorCallExpr'):
            if children and children[0].get('name') == 'resolve_built_in_game_data': return {'guest'}
            function_reference = callable_reference(node)
            refs = [function_reference] if function_reference else []
            key = refs[0].get('id') if len(refs) == 1 else None
            if kind == 'CXXMemberCallExpr' and children and children[0].get('kind') == 'MemberExpr':
                key = children[0].get('referencedMemberDecl')
            if key in (field_helpers or {}) and len(children) == 3:
                base = origins(children[1])
                # A field accessor reads game-layout bytes: its result is a
                # game value unless the base is proven private native storage.
                return base if 'native' in base else {'guest'}
            if key in returns and returns[key]: return values.get(key, set())
            if children:
                callee_origin = origins(children[0])
                if callee_origin == {'guest_data_callable'} and '*' in canonical_type(node): return {'guest'}
                callee = strip(children[0])
                pending_key = callee.get('referencedDecl', {}).get('id')
                if not callee_origin and pending_key in inputs: return set()
            return {'unknown'}
        if kind == 'ConditionalOperator' and len(children) == 3:
            return origins(children[1]) | origins(children[2])
        if kind == 'MemberExpr' and '[' in canonical_type(node):
            return {'source_bytes'} if re.fullmatch(r'(?:const )?(?:unsigned char|signed char|char)\s*\[\d+\]', canonical_type(node)) else {'native'}
        if kind == 'MemberExpr' and '*' in canonical_type(node):
            base = origins(children[0]) if children else set()
            return base if base == {'guest'} else values.get(node.get('referencedMemberDecl'), {'unknown'})
        if kind == 'UnaryOperator' and node.get('opcode') == '&':
            child = strip(children[0]) if children else {}
            if child.get('kind') == 'CallExpr' and child.get('inner'):
                callee = direct_function(child['inner'][0])
                if callee and callee.get('id') in (field_helpers or {}): return origins(child)
            return {'native'}
        # An integer (an index, an offset) carries no address provenance.
        if node.get('type') and not any(mark in canonical_type(node) for mark in '*[&'): return set()
        if children: return set().union(*(origins(child) for child in children))
        return {'unknown'} if '*' in canonical_type(node) else set()

    for key in inputs: values.setdefault(key, set())
    consumers = {}
    for key, expressions in inputs.items():
        for dependency in {node.get('referencedDecl', {}).get('id') if node.get('kind') == 'DeclRefExpr' else node.get('referencedMemberDecl')
                           for expression in expressions for node in nodes(expression) if node.get('kind') in ('DeclRefExpr', 'MemberExpr')}:
            consumers.setdefault(dependency, []).append(key)
    pending, queued = deque(inputs), set(inputs)
    while pending:
        key = pending.popleft(); queued.remove(key)
        previous = values[key].copy()
        values[key].update(set().union(*(origins(expression) for expression in inputs[key])))
        if values[key] != previous:
            for consumer in consumers.get(key, ()):
                if consumer not in queued: pending.append(consumer); queued.add(consumer)
    return origins, values


def plan_pointer_views(source_bytes, root, source, seeds, abi_types):
    from .sr_mod_field_accessors import field_accessors, virtual_accessors, strip
    from .sr_mod_provenance import direct_function
    from .sr_mod_records import RecordIndex
    from .sr_mod_templates import executable_nodes, data_resolver_arguments
    rows = list(executable_nodes(root))
    data_helpers = data_resolver_arguments(rows)
    record_index = RecordIndex(root) if root.get('name') else None
    accessors, accessor_casts = field_accessors(root)
    virtuals, virtual_bodies = virtual_accessors(root, accessors)
    game_results = {row['id'] for row in rows if row.get('id') in abi_types and
                    not abi_types[row['id']]['result_handle'] and '*' in abi_types[row['id']]['result'] and
                    row.get('kind') in CASTS and any(n.get('kind') == 'CXXMemberCallExpr' and n.get('inner', [{}])[0].get('name') == 'resolve_built_in_game_function' for n in nodes(row))}
    origins, values = pointer_origins(rows, seeds, record_index, {**accessors, **virtuals}, game_results)
    field_owners = {field['id']: entry['node'] for entry in record_index.records.values()
                    for field in entry['node'].get('inner', ()) if field.get('kind') == 'FieldDecl'} if record_index else {}
    # A native cache may hold a guest cursor, but changing its field type must
    # not silently change a native SDK record ABI or escape through raw bytes.
    changed_records = {record_index.qualified_namespace+'::'+'::'.join(path)
                       for path, entry in record_index.records.items()
                       if any(field.get('kind') == 'FieldDecl' and canonical_type(field).count('*') >= 2 and '(' not in canonical_type(field) and
                              'guest' in values.get(field.get('id'), set())
                              for field in entry['node'].get('inner', ()))} if record_index else set()
    owned_functions = {row['id'] for row in rows if row.get('kind') == 'FunctionDecl' and
                       any(child.get('kind') == 'CompoundStmt' for child in row.get('inner', ()))}
    allowed_addresses = set()

    def viewed_record(node):
        return canonical_type(node).removeprefix('const ').rstrip(' &*') in changed_records

    for row in rows:
        if row.get('kind') not in ('CallExpr', 'CXXMemberCallExpr', 'CXXConstructExpr'): continue
        children = row.get('inner', ())
        arguments = children[1:] if row.get('kind') != 'CXXConstructExpr' else children
        exposed = [arg for arg in arguments if any(viewed_record(node) for node in nodes(arg))]
        if not exposed: continue
        callee = direct_function(children[0]) if children and row.get('kind') == 'CallExpr' else None
        local = callee and callee.get('id') in owned_functions
        byte_compare = (callee and callee.get('id') not in owned_functions and callee.get('name') == 'memcmp' and
                        canonical_type(callee) in ('int (const void *, const void *, size_t)', 'int (const void *, const void *, unsigned int)') and
                        len(arguments) == 3 and arguments[2].get('kind') == 'UnaryExprOrTypeTraitExpr' and
                        arguments[2].get('name') == 'sizeof' and any(viewed_record(n) for n in nodes(arguments[2])))
        if not local and not byte_compare: raise ModObjectError('UNPROVED_NATIVE_VIEW_RECORD_BOUNDARY '+','.join(sorted(changed_records)))
        allowed_addresses.update(id(node) for arg in exposed for node in nodes(arg)
                                 if node.get('kind') == 'UnaryOperator' and node.get('opcode') == '&')
    for row in rows:
        if row.get('kind') == 'UnaryOperator' and row.get('opcode') == '&' and any(viewed_record(n) for n in nodes(row)) and id(row) not in allowed_addresses:
            raise ModObjectError('ESCAPING_NATIVE_VIEW_RECORD_ADDRESS')
    declarations = {row['id']: row for row in rows if row.get('kind') == 'VarDecl' and row.get('inner')}
    selected = [row for row in rows if row.get('kind') in CASTS and canonical_type(row).count('*') >= 2
                and row.get('id') not in accessor_casts and '(' not in canonical_type(row) and row.get('inner') and guest_like(origins(row['inner'][0]))]
    edits, handled, indirect = [], accessor_casts.copy(), []
    # A typed code-address load only reads every intervening pointer slot.
    # Qualify these views recursively, including read-only game vtables.
    code_reads = [span(row.get('inner', [{}])[0], source) for row in rows
                  if row.get('kind') in CASTS and '(*' in canonical_type(row).replace(' ', '') and
                  any(node.get('kind') == 'ArraySubscriptExpr' for node in nodes(row)) and
                  guest_like(origins(row.get('inner', [{}])[0]))]

    def put(node, replacement):
        begin, end = span(node, source)
        # Outer expression edits incorporate already planned inner edits.
        edits[:] = [edit for edit in edits if not begin <= edit[0] < edit[1] <= end]
        edits.append((begin, end, replacement))

    def render(node):
        begin, end = span(node, source)
        data = source_bytes[begin:end]
        for a, b, replacement in sorted(edits, reverse=True):
            if begin <= a < b <= end: data = data[:a-begin]+replacement+data[b-begin:]
        return data

    def pointer_size(node):
        return (node.get('kind') == 'UnaryExprOrTypeTraitExpr' and node.get('name') in ('sizeof', 'alignof') and
                ('*' in node.get('argType', {}).get('desugaredQualType', node.get('argType', {}).get('qualType', '')) or
                 len(node.get('inner', ())) == 1 and '*' in canonical_type(node['inner'][0])))

    def size_dependent(node, seen=frozenset()):
        if pointer_size(node): return True
        if node.get('kind') == 'DeclRefExpr':
            key = node.get('referencedDecl', {}).get('id')
            if key not in seen and key in declarations:
                return size_dependent(declarations[key]['inner'][-1], seen | {key})
        return any(size_dependent(child, seen) for child in node.get('inner', ()))

    def constant(node, seen=frozenset()):
        if node.get('kind') in ('IntegerLiteral', 'ConstantExpr') and 'value' in node: return int(node['value'], 0), size_dependent(node)
        if node.get('kind') == 'DeclRefExpr':
            key = node.get('referencedDecl', {}).get('id')
            decl = declarations.get(key, {})
            if key in seen or not decl.get('constexpr') and 'const' not in canonical_type(decl):
                raise ModObjectError('GUEST_INDEX_CONSTANT_REQUIRED')
            return constant(decl.get('inner', [{}])[-1], seen | {key})
        if pointer_size(node):
            return 4, True
        children = node.get('inner', ())
        if len(children) == 1 and node.get('kind') in ('ImplicitCastExpr', 'ParenExpr', 'CStyleCastExpr', 'CXXStaticCastExpr'):
            return constant(children[0], seen)
        if node.get('kind') == 'BinaryOperator' and len(children) == 2:
            left, changed_left = constant(children[0], seen); right, changed_right = constant(children[1], seen)
            operations = {'+': lambda: left+right, '-': lambda: left-right, '*': lambda: left*right,
                          '/': lambda: left//right, '%': lambda: left%right}
            if node.get('opcode') in operations and left >= 0 and right >= 0:
                try: value = operations[node['opcode']]()
                except ZeroDivisionError: raise ModObjectError('INVALID_GUEST_INDEX_CONSTANT') from None
                if not 0 <= value <= 0xffffffff: raise ModObjectError('INVALID_GUEST_INDEX_CONSTANT')
                return value, changed_left or changed_right
        raise ModObjectError('GUEST_INDEX_CONSTANT_REQUIRED')

    def sizes(expression):
        # Retarget only uses inside a proven game-address/slot expression.
        # Shared constants retain their native meaning at every other use.
        for node in nodes(expression):
            if node.get('kind') in ('UnaryExprOrTypeTraitExpr', 'DeclRefExpr'):
                begin, end = span(node, source)
                if any(a <= begin < end <= b for a, b, _ in edits): continue
            if pointer_size(node):
                put(node, node['name'].encode()+b'(sr_mod::GuestAddress)')
            elif node.get('kind') == 'DeclRefExpr' and '*' not in canonical_type(node):
                try: value, changed = constant(node)
                except ModObjectError:
                    if size_dependent(node): raise ModObjectError('UNSUPPORTED_GUEST_SIZE_EXPRESSION') from None
                    continue
                if changed:
                    # Retain the constant reference (and its native definition)
                    # while selecting its measured source-width value here.
                    begin, end = span(node, source)
                    put(node, b'(static_cast<void>('+source_bytes[begin:end]+b'), '+str(value).encode()+b')')

    def plain_record(value, row):
        # A record of scalars has one layout at both pointer widths.
        if '*' in value or '[' in value or not record_index: return False
        try: _, record = record_index.resolve(value, row)
        except ModObjectError: return False
        fields = [n for n in (record or {}).get('inner', ()) if n.get('kind') == 'FieldDecl']
        return bool(fields) and all(not n.get('isBitfield') and
            re.sub(r'\s*\[\d+\]$', '', canonical_type(n)).removeprefix('const ') in DATA_SCALARS for n in fields)

    from .sr_marshal import _HANDLE_ENUM
    handle_views = []
    accessor_calls = 0
    parents = {id(child): row for row in rows for child in row.get('inner', ())}
    def code_call(row, target):
        # A getter cannot escape as an untyped native pointer or be assigned
        # into a four-byte code slot. Admit only immediate typed invocation.
        parent = parents.get(id(row), {})
        while parent.get('kind') in ('ImplicitCastExpr', 'ParenExpr'):
            parent = parents.get(id(parent), {})
        if parent.get('kind') != 'CallExpr' or not parent.get('inner') or not any(n is row for n in nodes(parent['inner'][0])):
            raise ModObjectError('ESCAPING_GUEST_CODE_GETTER')
        abi = abi_types.get(row.get('id'))
        if not abi: raise ModObjectError('COMPILER_INDIRECT_GAME_ABI_REQUIRED')
        if not supported_type(abi['result'], result=True) or not all(supported_type(arg) for arg in abi['arguments']):
            raise ModObjectError('UNSUPPORTED_INDIRECT_GAME_ABI')
        if abi['result_handle'] or any(abi['argument_handles']): raise ModObjectError('UNSUPPORTED_INDIRECT_RESOURCE_ABI')
        signature = abi['result']+' (*)('+', '.join(abi['arguments'])+')'
        put(row, b'sr_mod::DynamicGuestCall<'+signature.encode()+b'>('+target+b')')
        indirect.append(dict(result=abi['result'], arguments=abi['arguments']))

    for row in reversed(rows):
        if row.get('kind') != 'CallExpr' or len(row.get('inner', ())) != 3: continue
        if id(row) in virtual_bodies: continue
        callee = direct_function(row['inner'][0])
        if not callee or callee.get('id') not in {**accessors, **virtuals}: continue
        base, offset = row['inner'][1:]
        found = origins(base)
        if found and found <= {'native'}: continue
        if 'native' in found: raise ModObjectError('MIXED_GUEST_FIELD_INPUTS')
        sizes(offset)
        if callee['id'] in virtuals:
            code_call(row, b'sr_mod::guest_field<const sr_mod::GuestAddress>(sr_mod::guest_field<void* const>('+render(base)+b', 0), '+render(offset)+b')')
            continue
        value = accessors[callee['id']]
        if '(*' in value.replace(' ', ''):
            code_call(row, b'sr_mod::guest_field<const sr_mod::GuestAddress>('+render(base)+b', '+render(offset)+b')')
            continue
        handle = re.fullmatch(r'(\w+)\s*\*\s*((?:const|volatile|\s)*)', value)
        if handle and handle[1] in _HANDLE_ENUM:
            cv = handle[2].strip()
            value = (cv+' ' if cv else '')+'sr_mod::GuestHandle<'+handle[1]+' *, '+_HANDLE_ENUM[handle[1]]+'>'
            handle_views.append(dict(handle=handle[1], kind=_HANDLE_ENUM[handle[1]]))
        elif not plain_record(value, row):
            stored_type(value, record=lambda leaf: plain_record(leaf, row))  # validates the leaf/cv shape
        put(row, b'sr_mod::guest_field<'+value.encode()+b'>('+render(base)+b', '+render(offset)+b')')
        accessor_calls += 1
    # A retyped slot view reinterpreted as another pointer is its storage's
    # window address (e.g. a {pointer, count} pair read as int[2]).
    retyped = {row['id'] for row in rows if row.get('kind') in ('VarDecl', 'ParmVarDecl', 'FieldDecl') and
               canonical_type(row).count('*') >= 2 and '(' not in canonical_type(row) and
               'guest' in values.get(row.get('id'), set())}
    for row in rows:
        if row.get('kind') not in CASTS or not row.get('inner') or '*' not in canonical_type(row): continue
        operand = strip(row['inner'][0])
        key = operand.get('referencedDecl', {}).get('id') if operand.get('kind') == 'DeclRefExpr' else \
            operand.get('referencedMemberDecl') if operand.get('kind') == 'MemberExpr' else None
        if key in retyped:
            put(operand, b'('+render(operand)+b').get()')
    for row in reversed(selected):
        argument = row['inner'][0]
        if not guest_like(origins(argument)): raise ModObjectError('MIXED_GUEST_POINTER_INPUTS')
        # Desugaring an opaque SDK handle can look exactly like void*. Without
        # a slot type-tree/resource contract, a named alias cannot grant data
        # pointer semantics. Primitive aliases have an explicit stable width.
        spelled = row.get('type', {}).get('qualType', '')
        spelled_leaf = re.sub(r'\b(const|volatile)\b', '', spelled.split('*')[0]).strip()
        handle = re.fullmatch(r'(\w+)\s*\*\s*(const)?\s*\*', spelled)
        if handle and handle[1] in _HANDLE_ENUM:
            # A platform object the game keeps (its looper, input queue):
            # the slot holds the game's handle token for it.
            sizes(argument)
            slot = ('const ' if handle[2] else '')+'sr_mod::GuestHandle<'+handle[1]+' *, '+_HANDLE_ENUM[handle[1]]+'>'
            put(row, b'sr_mod::guest_view_cast<'+slot.encode()+b'>('+render(argument)+b')')
            handled.add(row['id']); handle_views.append(row['id'])
            continue
        leaf = re.sub(r'\b(const|volatile)\b', '', canonical_type(row).split('*')[0]).strip()
        if spelled_leaf not in DATA_SCALARS and not plain_record(leaf, row):
            raise ModObjectError('COMPILER_GUEST_SLOT_ALIAS_REQUIRED '+spelled)
        sizes(argument)
        begin, end = span(row, source)
        slot = stored_type(canonical_type(row).rpartition('*')[0].strip(),
                           readonly=any(a <= begin < end <= b for a, b in code_reads),
                           record=lambda name: plain_record(name, row))
        put(row, b'sr_mod::guest_view_cast<'+slot.encode()+b'>('+render(argument)+b')')
        handled.add(row['id'])
    for row in rows:
        # Parameters too: a slot view passed on stays a view (a changed
        # exported signature fails to link, never silently).
        if row.get('kind') in ('VarDecl', 'ParmVarDecl') and canonical_type(row).count('*') >= 2 and '(' not in canonical_type(row) and 'guest' in values.get(row['id'], set()):
            if 'native' in values[row['id']]: raise ModObjectError('MIXED_GUEST_POINTER_INPUTS')
            begin, _ = span(row, source); end = row.get('loc', {}).get('offset')
            if end is None or end <= begin: raise ModObjectError('GUEST_DECLARATOR_RANGE_REQUIRED')
            replacement = stored_type(canonical_type(row), record=lambda name, row=row: plain_record(name, row))+' '
            edits.append((begin, end, replacement.encode()))
        # A reference bound to a game pointer slot (`auto*& slot = *view`).
        reference = re.fullmatch(r'(.+\*)\s*&', canonical_type(row))
        if row.get('kind') == 'VarDecl' and reference and '(' not in canonical_type(row) and row.get('inner') and \
                guest_like(values.get(row['id'], set())) and guest_like(origins(row['inner'][-1])):
            begin, _ = span(row, source); end = row.get('loc', {}).get('offset')
            if end is None or end <= begin: raise ModObjectError('GUEST_DECLARATOR_RANGE_REQUIRED')
            slot = stored_type(reference[1].strip(), record=lambda name, row=row: plain_record(name, row))
            edits.append((begin, end, (slot+'& ').encode()))
        if row.get('kind') == 'FieldDecl' and canonical_type(row).count('*') >= 2 and '(' not in canonical_type(row) and 'guest' in values.get(row.get('id'), set()):
            if 'native' in values[row['id']]: raise ModObjectError('MIXED_NATIVE_FIELD_INPUTS')
            if not field_owners.get(row['id'], {}).get('definitionData', {}).get('isPOD'):
                raise ModObjectError('NONTRIVIAL_NATIVE_GUEST_VIEW_RECORD')
            begin, _ = span(row, source); end = row.get('loc', {}).get('offset')
            if end is None or end <= begin: raise ModObjectError('GUEST_DECLARATOR_RANGE_REQUIRED')
            edits.append((begin, end, (stored_type(canonical_type(row), record=lambda name, row=row: plain_record(name, row))+' ').encode()))
        if row.get('kind') == 'FunctionDecl' and canonical_type(row).split('(')[0].count('*') >= 2 and 'guest' in values.get(row.get('id'), set()):
            if row['id'] in accessors: continue
            if 'native' in values[row['id']]: raise ModObjectError('MIXED_GUEST_RETURN_INPUTS')
            # Return types are not mangled: another unit would read the view
            # as a native pointer without a link error.
            if '_GLOBAL__N_' not in row.get('mangledName', '') and row.get('storageClass') != 'static':
                raise ModObjectError('EXPORTED_GUEST_VIEW_RETURN '+row.get('name', ''))
            value = canonical_type(row).split('(')[0].strip()
            if '&' in value: raise ModObjectError('UNSUPPORTED_GUEST_REFERENCE_RETURN')
            begin, _ = span(row, source); end = row.get('loc', {}).get('offset')
            if end is None or end <= begin: raise ModObjectError('GUEST_RETURN_RANGE_REQUIRED')
            edits.append((begin, end, (stored_type(value, record=lambda name, row=row: plain_record(name, row))+' ').encode()))
    for row in rows:
        if row.get('kind') == 'ArraySubscriptExpr' and len(row.get('inner', ())) == 2 and canonical_type(row['inner'][0]).count('*') >= 2 and guest_like(origins(row['inner'][0])):
            sizes(row['inner'][1])
        if row.get('kind') == 'CXXMemberCallExpr' and row.get('inner', [{}])[0].get('name') == 'resolve_built_in_game_data':
            for argument in row['inner'][1:]: sizes(argument)
        if row.get('kind') == 'CallExpr' and row.get('inner'):
            callee = direct_function(row['inner'][0])
            for index in data_helpers.get(callee.get('id'), ()) if callee else ():
                if index+1 >= len(row['inner']): raise ModObjectError('COMPLETE_GAME_DATA_HELPER_CALL_REQUIRED')
                sizes(row['inner'][index+1])
    for row in reversed(rows):
        if row.get('kind') not in CASTS or '(*' not in canonical_type(row).replace(' ', ''): continue
        argument = row.get('inner', [{}])[0]
        slots = [node for node in nodes(argument) if node.get('kind') == 'ArraySubscriptExpr' and
                 len(node.get('inner', ())) == 2 and canonical_type(node['inner'][0]).count('*') >= 2]
        if not slots or not guest_like(origins(argument)): continue
        if len(slots) != 1: raise ModObjectError('MIXED_GUEST_CODE_INPUTS')
        abi = abi_types.get(row.get('id'))
        if not abi: raise ModObjectError('COMPILER_INDIRECT_GAME_ABI_REQUIRED')
        if not supported_type(abi['result'], result=True) or not all(supported_type(arg) for arg in abi['arguments']):
            raise ModObjectError('UNSUPPORTED_INDIRECT_GAME_ABI')
        if abi['result_handle'] or any(abi['argument_handles']): raise ModObjectError('UNSUPPORTED_INDIRECT_RESOURCE_ABI')
        signature = abi['result']+' (*)('+', '.join(abi['arguments'])+')'
        spelled = row.get('type', {}).get('qualType', canonical_type(row)).replace('(anonymous namespace)::', '')
        put(row, b'(static_cast<void>(sizeof('+spelled.encode()+b')), sr_mod::DynamicGuestCall<'+signature.encode()+b'>(('+render(argument)+b').address))')
        handled.add(row['id']); indirect.append(dict(result=abi['result'], arguments=abi['arguments']))
    return edits, handled, dict(guest_pointer_views=len(selected), indirect_game_calls=indirect, guest_field_accessors=accessor_calls,
                                guest_handle_views=len(handle_views))
