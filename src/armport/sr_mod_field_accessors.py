"""Recognize compiler-owned, pure template field accessors without names/PCs."""
from .sr_mod_object import canonical_type, nodes


def strip(node):
    while node.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(node.get('inner', ())) == 1:
        node = node['inner'][0]
    return node


def copy_read(statements, parameters, name):
    """`T value{}; memcpy(&value, (const u8*)base + offset, sizeof(value)); return value;`"""
    if [s.get('kind') for s in statements] != ['DeclStmt', 'CallExpr', 'ReturnStmt']: return False
    declared = statements[0].get('inner', [{}])
    if len(declared) != 1 or declared[0].get('kind') != 'VarDecl' or declared[0].get('type', {}).get('qualType') != name: return False
    value = declared[0]['id']
    call = statements[1].get('inner', ())
    if len(call) != 4 or strip(call[0]).get('referencedDecl', {}).get('name') != 'memcpy': return False
    target = strip(call[1])
    if target.get('kind') != 'UnaryOperator' or target.get('opcode') != '&' or \
            strip(target.get('inner', [{}])[0]).get('referencedDecl', {}).get('id') != value: return False
    addition = strip(call[2])
    if addition.get('kind') != 'BinaryOperator' or addition.get('opcode') != '+' or len(addition.get('inner', ())) != 2: return False
    base, offset = map(strip, addition['inner'])
    if base.get('kind') != 'CXXStaticCastExpr' or not canonical_type(base).rstrip(' *').endswith(('char', 'uint8_t')): return False
    base = strip(base.get('inner', [{}])[0])
    returned = strip(statements[2].get('inner', [{}])[0])
    return base.get('referencedDecl', {}).get('id') == parameters[0]['id'] and \
        offset.get('referencedDecl', {}).get('id') == parameters[1]['id'] and \
        returned.get('referencedDecl', {}).get('id') == value


def field_accessors(root):
    result, casts = {}, set()
    for template in nodes(root):
        if template.get('kind') != 'FunctionTemplateDecl': continue
        types = [n for n in template.get('inner', ()) if n.get('kind') == 'TemplateTypeParmDecl']
        functions = [n for n in template.get('inner', ()) if n.get('kind') == 'FunctionDecl']
        if len(types) != 1 or len(functions) < 2: continue
        primary = functions[0]
        parameters = [n for n in primary.get('inner', ()) if n.get('kind') == 'ParmVarDecl']
        body = next((n for n in primary.get('inner', ()) if n.get('kind') == 'CompoundStmt'), {})
        statements = body.get('inner', ())
        if len(parameters) != 2 or canonical_type(parameters[0]) not in ('void *', 'const void *') or canonical_type(parameters[1]) not in ('unsigned int', 'std::size_t'): continue
        name = types[0].get('name', '')
        if copy_read(statements, parameters, name) and canonical_type(primary).startswith(name+' ('):
            # field<T> by value through memcpy: the same typed storage read.
            for function in functions[1:]:
                arguments = [n for n in function.get('inner', ()) if n.get('kind') == 'TemplateArgument']
                if len(arguments) == 1 and arguments[0].get('type'):
                    result[function['id']] = canonical_type(arguments[0])
            casts.update(n['id'] for function in functions for n in nodes(function)
                         if n.get('kind') in ('CXXReinterpretCastExpr', 'CXXStaticCastExpr', 'CStyleCastExpr') and n.get('id'))
            continue
        if len(statements) != 1 or statements[0].get('kind') != 'ReturnStmt': continue
        expression = strip(statements[0].get('inner', [{}])[0])
        if expression.get('kind') != 'UnaryOperator' or expression.get('opcode') != '*': continue
        cast = strip(expression.get('inner', [{}])[0])
        # field<T>: *(T*)(base+offset) returning T&; or a pointer slot read
        # by value, *(T**)(base+offset) returning T* (a field<T*>).
        name = types[0].get('name', '')
        cast_type = canonical_type(cast)
        leaf = next((value for value in (name, 'const '+name, 'volatile '+name, 'const volatile '+name)
                     if cast_type in (value+' *', value+' **')), None)
        if cast.get('kind') != 'CXXReinterpretCastExpr' or leaf is None: continue
        slot_read = cast_type == leaf+' **'
        addition = strip(cast.get('inner', [{}])[0])
        if addition.get('kind') != 'BinaryOperator' or addition.get('opcode') != '+' or len(addition.get('inner', ())) != 2: continue
        base, offset = map(strip, addition['inner'])
        if base.get('kind') != 'CXXStaticCastExpr' or canonical_type(base) not in ('char *', 'const char *', 'unsigned char *', 'const unsigned char *', 'std::uint8_t *', 'const std::uint8_t *'): continue
        base = strip(base.get('inner', [{}])[0])
        if base.get('kind') == 'CXXConstCastExpr' and canonical_type(base) == 'void *' and canonical_type(parameters[0]) == 'const void *':
            base = strip(base.get('inner', [{}])[0])
        if base.get('referencedDecl', {}).get('id') != parameters[0]['id'] or offset.get('referencedDecl', {}).get('id') != parameters[1]['id']: continue
        if not canonical_type(primary).startswith(leaf+(' *(' if slot_read else ' &(')): continue
        for function in functions[1:]:
            arguments = [n for n in function.get('inner', ()) if n.get('kind') == 'TemplateArgument']
            if len(arguments) != 1 or not arguments[0].get('type'): continue
            value = canonical_type(arguments[0])+(' *' if slot_read else '')
            qualifiers = leaf.removesuffix(name).strip()
            result[function['id']] = value+(' '+qualifiers if qualifiers else '')
        # Original template bodies remain native and unmodified. Only proven
        # guest call sites route to the checked typed storage accessor.
        casts.update(n['id'] for function in functions for n in nodes(function)
                     if n.get('kind') in ('CXXReinterpretCastExpr', 'CXXStaticCastExpr', 'CStyleCastExpr') and n.get('id'))
    return result, casts


def virtual_accessors(root, accessors):
    """Prove pure, specialized vtable getters from two admitted field reads.

    The result is a code word, never an LP64 function pointer. Retain original
    bodies for native uses and route only proven guest call sites.
    """
    from .sr_mod_provenance import direct_function
    result, bodies = {}, set()
    for template in nodes(root):
        if template.get('kind') != 'FunctionTemplateDecl': continue
        for function in template.get('inner', ()):
            if function.get('kind') != 'FunctionDecl': continue
            types = [n for n in function.get('inner', ()) if n.get('kind') == 'TemplateArgument']
            parameters = [n for n in function.get('inner', ()) if n.get('kind') == 'ParmVarDecl']
            body = next((n for n in function.get('inner', ()) if n.get('kind') == 'CompoundStmt'), {})
            statements = body.get('inner', ())
            if len(types) != 1 or '(*' not in canonical_type(types[0]).replace(' ', '') or len(parameters) != 2: continue
            if len(statements) != 1 or statements[0].get('kind') != 'ReturnStmt': continue
            outer = strip(statements[0].get('inner', [{}])[0])
            if outer.get('kind') != 'CallExpr' or len(outer.get('inner', ())) != 3: continue
            code = direct_function(outer['inner'][0])
            if not code or accessors.get(code['id']) != canonical_type(types[0]): continue
            inner, offset = map(strip, outer['inner'][1:])
            if offset.get('referencedDecl', {}).get('id') != parameters[1]['id']: continue
            if inner.get('kind') != 'CallExpr' or len(inner.get('inner', ())) != 3: continue
            data = direct_function(inner['inner'][0])
            if not data or accessors.get(data['id']) != 'void *': continue
            base, slot = map(strip, inner['inner'][1:])
            if base.get('referencedDecl', {}).get('id') != parameters[0]['id'] or slot.get('kind') != 'IntegerLiteral' or int(slot.get('value', '-1'), 0) != 0: continue
            result[function['id']] = canonical_type(types[0])
            bodies.update(id(n) for n in nodes(body))
    return result, bodies
