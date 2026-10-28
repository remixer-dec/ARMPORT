"""Concrete compiler instantiations and statically closed resolver helpers."""
from .sr_mod_object import ModObjectError, nodes, constant_integer


def concrete_nodes(node):
    yield node
    for child in node.get('inner', ()):
        if node.get('kind') == 'ClassTemplateDecl' and child.get('kind') == 'CXXRecordDecl':
            continue
        if node.get('kind') == 'LambdaExpr' and child.get('kind') == 'CompoundStmt':
            continue  # Duplicate primary body; concrete operator() owns execution.
        if node.get('kind') == 'FunctionTemplateDecl' and child.get('kind') in ('FunctionDecl', 'CXXMethodDecl') and not any(
                item.get('kind') == 'TemplateArgument' for item in child.get('inner', ())):
            continue
        yield from concrete_nodes(child)


def executable_nodes(root):
    """Exclude closed, unreferenced anonymous-namespace function bodies.

    Exported functions, methods and global initializer references are roots.
    Any address reference retains a function; this does not infer dead paths
    inside a reachable body or change the original compilation source.
    """
    functions, roots, global_references, previous = {}, set(), set(), {}
    def index(node, internal=False, owner=None):
        internal = internal or node.get('kind') == 'NamespaceDecl' and not node.get('name')
        kind = node.get('kind')
        if kind in ('FunctionDecl', 'CXXMethodDecl', 'CXXConstructorDecl', 'CXXDestructorDecl') and node.get('previousDecl'):
            previous[node['id']] = node['previousDecl']
        if kind in ('FunctionDecl', 'CXXMethodDecl', 'CXXConstructorDecl', 'CXXDestructorDecl') and any(n.get('kind') == 'CompoundStmt' for n in node.get('inner', ())):
            owner = node.get('id')
            functions[owner] = node
            if not internal or kind != 'FunctionDecl': roots.add(owner)
        if owner is None and kind == 'DeclRefExpr' and node.get('referencedDecl', {}).get('kind') == 'FunctionDecl':
            global_references.add(node['referencedDecl']['id'])
        for child in node.get('inner', ()):
            if kind == 'ClassTemplateDecl' and child.get('kind') == 'CXXRecordDecl': continue
            if kind == 'LambdaExpr' and child.get('kind') == 'CompoundStmt': continue
            if kind == 'FunctionTemplateDecl' and child.get('kind') in ('FunctionDecl', 'CXXMethodDecl') and not any(n.get('kind') == 'TemplateArgument' for n in child.get('inner', ())): continue
            index(child, internal, owner)
    index(root)
    # References may name a forward declaration, including callback addresses
    # captured by template arguments. Resolve the compiler's redeclaration
    # chain to the body instead of silently treating that body as unreachable.
    canonical = {}
    def declaration(key):
        chain = []
        seen = set()
        while key in previous and key not in canonical:
            if key in seen: raise ModObjectError('CYCLIC_FUNCTION_REDECLARATION')
            seen.add(key); chain.append(key); key = previous[key]
        key = canonical.get(key, key)
        canonical.update((alias, key) for alias in chain)
        return key
    definitions = {}
    for key in functions:
        owner = declaration(key)
        if owner in definitions and definitions[owner] != key:
            raise ModObjectError('AMBIGUOUS_FUNCTION_DEFINITION')
        definitions[owner] = key
    pending = list(roots | global_references); reachable = set()
    while pending:
        key = pending.pop()
        key = definitions.get(declaration(key), key)
        if key in reachable: continue
        reachable.add(key)
        function = functions.get(key, {})
        pending.extend(n.get('referencedDecl', {}).get('id') for n in nodes(function)
                       if n.get('kind') == 'DeclRefExpr' and n.get('referencedDecl', {}).get('kind') == 'FunctionDecl')
    def emit(node):
        if node.get('id') in functions and node['id'] not in reachable: return
        yield node
        for child in node.get('inner', ()):
            if node.get('kind') == 'ClassTemplateDecl' and child.get('kind') == 'CXXRecordDecl': continue
            if node.get('kind') == 'LambdaExpr' and child.get('kind') == 'CompoundStmt': continue
            if node.get('kind') == 'FunctionTemplateDecl' and child.get('kind') in ('FunctionDecl', 'CXXMethodDecl') and not any(n.get('kind') == 'TemplateArgument' for n in child.get('inner', ())): continue
            yield from emit(child)
    yield from emit(root)


def static_game_offsets(expression, owner, rows, declarations):
    try:
        return [constant_integer(expression, declarations)]
    except ModObjectError:
        pass
    functions = [row for row in rows if row.get('kind') == 'FunctionDecl' and any(n is owner for n in nodes(row))]
    if len(functions) != 1: raise ModObjectError('STATIC_GAME_CALL_OFFSET_REQUIRED')
    function = functions[0]
    body = next((n for n in function.get('inner', ()) if n.get('kind') == 'CompoundStmt'), {})
    if len(body.get('inner', ())) != 1 or body['inner'][0].get('kind') != 'ReturnStmt':
        raise ModObjectError('PURE_GAME_RESOLVER_HELPER_REQUIRED')
    from .sr_mod_field_accessors import strip
    returned = strip(body['inner'][0].get('inner', [{}])[0])
    target = strip(owner.get('inner', [{}])[0])
    if returned is not owner or target.get('kind') != 'CXXMemberCallExpr' or target.get('inner', [{}])[0].get('name') != 'resolve_built_in_game_function':
        raise ModObjectError('PURE_GAME_RESOLVER_HELPER_REQUIRED')
    parameters = [n for n in function.get('inner', ()) if n.get('kind') == 'ParmVarDecl']
    callers, references = [], set()
    for row in rows:
        if row.get('kind') != 'CallExpr' or not row.get('inner'): continue
        refs = [n for n in nodes(row['inner'][0]) if n.get('kind') == 'DeclRefExpr' and
                n.get('referencedDecl', {}).get('id') == function['id']]
        if len(refs) != 1: continue
        references.add(id(refs[0]))
        if len(row['inner']) != len(parameters)+1: raise ModObjectError('COMPLETE_GAME_RESOLVER_CALL_REQUIRED')
        bindings = dict(declarations)
        for parameter, argument in zip(parameters, row['inner'][1:]):
            bindings[parameter['id']] = dict(constexpr=True, inner=[argument])
        callers.append(constant_integer(expression, bindings))
    if not callers or any(row.get('kind') == 'DeclRefExpr' and row.get('referencedDecl', {}).get('id') == function['id'] and id(row) not in references for row in rows):
        raise ModObjectError('ESCAPING_OR_UNUSED_GAME_RESOLVER_HELPER')
    return sorted(set(callers))


def data_resolver_arguments(rows):
    """Find pure SDK data wrappers and their forwarded offset/span parameters."""
    from .sr_mod_field_accessors import strip
    result = {}
    for function in rows:
        if function.get('kind') != 'FunctionDecl': continue
        parameters = [n for n in function.get('inner', ()) if n.get('kind') == 'ParmVarDecl']
        body = next((n for n in function.get('inner', ()) if n.get('kind') == 'CompoundStmt'), {})
        if len(body.get('inner', ())) != 1 or body['inner'][0].get('kind') != 'ReturnStmt': continue
        call = strip(body['inner'][0].get('inner', [{}])[0])
        if call.get('kind') != 'CXXMemberCallExpr' or len(call.get('inner', ())) != 5 or call['inner'][0].get('name') != 'resolve_built_in_game_data': continue
        indices = []
        for argument in call['inner'][3:]:
            reference = strip(argument).get('referencedDecl', {}).get('id')
            matches = [i for i, p in enumerate(parameters) if p.get('id') == reference]
            if len(matches) != 1: break
            indices.append(matches[0])
        if len(indices) == 2: result[function['id']] = indices
    return result


def resolver_helper_call(cast, rows, declarations):
    """Offsets of `cast(helper(args))` where helper is a pure game-function
    resolver: `return runtime.resolve_built_in_game_function(owner, lib, x)`.
    Returns (member call, offsets) or None."""
    from .sr_mod_field_accessors import strip
    from .sr_mod_object import constant_integer
    operand = strip(cast.get('inner', [{}])[0])
    arguments = operand.get('inner', [])[1:]
    if operand.get('kind') == 'CXXOperatorCallExpr' and len(operand.get('inner', ())) >= 2:
        arguments = operand['inner'][2:]  # a lambda: callee, object, arguments
    elif operand.get('kind') != 'CallExpr' or not operand.get('inner'):
        return None
    callee = strip(operand['inner'][0])
    if callee.get('kind') != 'DeclRefExpr' or callee.get('referencedDecl', {}).get('kind') not in ('FunctionDecl', 'CXXMethodDecl'):
        return None
    function = next((row for row in rows if row.get('kind') in ('FunctionDecl', 'CXXMethodDecl') and
                     row.get('id') == callee['referencedDecl']['id'] and
                     any(n.get('kind') == 'CompoundStmt' for n in row.get('inner', ()))), None)
    if function is None:
        return None
    body = next(n for n in function['inner'] if n.get('kind') == 'CompoundStmt')
    if len(body.get('inner', ())) != 1 or body['inner'][0].get('kind') != 'ReturnStmt':
        return None
    member = strip(body['inner'][0].get('inner', [{}])[0])
    if member.get('kind') != 'CXXMemberCallExpr' or len(member.get('inner', ())) != 4 or \
            member['inner'][0].get('name') != 'resolve_built_in_game_function':
        return None
    parameters = [n for n in function['inner'] if n.get('kind') == 'ParmVarDecl']
    if len(arguments) != len(parameters):
        return None
    bindings = dict(declarations)
    for parameter, argument in zip(parameters, arguments):
        bindings[parameter['id']] = dict(constexpr=True, inner=[argument])
    return member, [constant_integer(member['inner'][3], bindings)]


def resolver_helper_members(rows):
    """Member calls that are the whole body of a pure resolver helper."""
    from .sr_mod_field_accessors import strip
    result = set()
    for function in rows:
        # A lambda's body is dumped twice: in its call operator and in the
        # LambdaExpr itself.
        if function.get('kind') not in ('FunctionDecl', 'CXXMethodDecl', 'LambdaExpr'):
            continue
        body = next((n for n in function.get('inner', ()) if n.get('kind') == 'CompoundStmt'), None)
        if not body or len(body.get('inner', ())) != 1 or body['inner'][0].get('kind') != 'ReturnStmt':
            continue
        member = strip(body['inner'][0].get('inner', [{}])[0])
        if member.get('kind') == 'CXXMemberCallExpr' and member.get('inner', [{}])[0].get('name') == 'resolve_built_in_game_function':
            result.add(id(member))
    return result


def code_value_resolver_edits(rows, source_bytes, source):
    """Pure void-pointer resolvers used only as integer code identities.

    Rewrite their direct callers, preserving the argument expression once.
    A shared template can still have separately admitted callable instances.
    Escaped helpers, side effects, pointer dereferences and callable uses do
    not establish this contract and remain subject to ordinary admission.
    """
    from .sr_mod_field_accessors import strip
    from .sr_mod_object import canonical_type, span
    parents = {id(child): row for row in rows for child in row.get('inner', ())}
    edits, excluded = [], set()
    for function in rows:
        if function.get('kind') != 'FunctionDecl':
            continue
        body = next((n for n in function.get('inner', ()) if n.get('kind') == 'CompoundStmt'), {})
        statements = body.get('inner', ())
        if len(statements) != 1 or statements[0].get('kind') != 'ReturnStmt':
            continue
        returned = strip(statements[0].get('inner', [{}])[0])
        if (returned.get('kind') not in ('CXXReinterpretCastExpr', 'CStyleCastExpr')
                or canonical_type(returned).replace(' ', '') != 'void*'
                or len(returned.get('inner', ())) != 1):
            continue
        member = strip(returned['inner'][0])
        if (member.get('kind') != 'CXXMemberCallExpr' or len(member.get('inner', ())) != 4
                or member['inner'][0].get('name') != 'resolve_built_in_game_function'):
            continue
        owner, library = map(strip, member['inner'][1:3])
        if (owner.get('kind') not in ('DeclRefExpr', 'StringLiteral')
                or library.get('kind') != 'DeclRefExpr'):
            continue
        library_begin, library_end = span(library, source)
        library_text = b''.join(source_bytes[library_begin:library_end].split())
        if library_text not in (b'modframework::kGameLibrary', b'::modframework::kGameLibrary'):
            continue
        parameters = [n for n in function.get('inner', ()) if n.get('kind') == 'ParmVarDecl']
        offset = strip(member['inner'][3])
        indices = [i for i, p in enumerate(parameters)
                   if offset.get('referencedDecl', {}).get('id') == p.get('id')]
        if len(parameters) != 1 or indices != [0]:
            continue
        references = [n for n in rows if n.get('kind') == 'DeclRefExpr'
                      and n.get('referencedDecl', {}).get('id') == function.get('id')]
        pending = []
        for reference in references:
            callee = reference
            while parents.get(id(callee), {}).get('kind') in ('ImplicitCastExpr', 'ParenExpr'):
                callee = parents[id(callee)]
            call = parents.get(id(callee), {})
            if (call.get('kind') != 'CallExpr' or len(call.get('inner', ())) != 2
                    or call['inner'][0] is not callee):
                break
            use = call
            while parents.get(id(use), {}).get('kind') in ('ImplicitCastExpr', 'ParenExpr'):
                use = parents[id(use)]
            consumer = parents.get(id(use), {})
            if (consumer.get('kind') not in ('CXXReinterpretCastExpr', 'CStyleCastExpr')
                    or consumer.get('castKind') != 'PointerToIntegral'):
                break
            begin, end = span(call, source)
            arg_begin, arg_end = span(call['inner'][1], source)
            pending.append((begin, end,
                b'(static_cast<void>(sizeof(' + source_bytes[begin:end]
                + b')), sr_mod_game_code_pointer(static_cast<std::uint32_t>('
                + source_bytes[arg_begin:arg_end] + b')))'))
        else:
            if pending:
                edits.extend(pending)
                excluded.update(id(n) for n in nodes(function))
    return edits, excluded
