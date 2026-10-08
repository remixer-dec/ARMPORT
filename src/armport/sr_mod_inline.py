"""Analyse transparent helpers from shared headers as unit-local helpers.

A built-in may reach the game through a small helper declared in a shared
header (`hook(...)`, `game_function(...)`, `field<T>(...)`): a function whose
body is one return statement forwarding to a framework call or a pointer
cast. Each pipeline rule (registration wrappers, resolver helpers, field
accessors) analyses the unit's own source only. Such a helper is copied into
the unit's compilation source with internal linkage and a unit-local name,
and the unit's calls use the copy, so the ordinary rules apply to it and no
shared inline copy can carry another unit's routing. The original files are
unchanged.
"""
import re

from .sr_mod_object import nodes

GAME_METHODS = {'resolve_built_in_game_function', 'resolve_built_in_game_data',
                'hook_built_in_function', 'patch_built_in_bytes', 'resolve_built_in_guest_call_target'}
CASTS = {'CXXReinterpretCastExpr', 'CStyleCastExpr'}
SUFFIX = '_sr_local'


def _strip(node):
    while node.get('kind') in ('ImplicitCastExpr', 'ExprWithCleanups') and len(node.get('inner', ())) == 1:
        node = node['inner'][0]
    return node


def _span(node):
    begin, end = node.get('range', {}).get('begin', {}), node.get('range', {}).get('end', {})
    if any('offset' not in item or 'spellingLoc' in item or 'expansionLoc' in item for item in (begin, end)):
        return None
    return begin['offset'], end['offset'] + end['tokLen']


def _transparent(function):
    body = next((row for row in function.get('inner', ()) if row.get('kind') == 'CompoundStmt'), None)
    if not body or len(body.get('inner', ())) != 1 or body['inner'][0].get('kind') != 'ReturnStmt' or \
            not body['inner'][0].get('inner'):
        return False
    for row in nodes(body['inner'][0]):
        if row.get('kind') == 'CXXMemberCallExpr' and row.get('inner', [{}])[0].get('name') in GAME_METHODS:
            return True
        if row.get('kind') in CASTS and '*' in row.get('type', {}).get('qualType', ''):
            return True
    return False


def _inline_function(function):
    """A header function with a body: inline by ODR. Copies would split a
    function-local static, so those stay shared and native."""
    body = next((row for row in function.get('inner', ()) if row.get('kind') == 'CompoundStmt'), None)
    return body is not None and not any(row.get('kind') == 'VarDecl' and row.get('storageClass') == 'static'
                                        for row in nodes(body))


def _platform_handles(function):
    """Helpers reading platform handles (EGLDisplay, ALooper...) stay on the
    shared-header handle slot path (sr_mod_headers)."""
    from .sr_marshal import _HANDLE_ENUM
    return any(re.search(r'\b' + name + r'\b', row.get('type', {}).get('qualType', ''))
               for row in nodes(function) for name in _HANDLE_ENUM)


def helpers(roots, unit_file):
    """{callable id: (name, header, definition span, namespace, node)} for header helpers.

    Transparent templates (field<T>) and every inline header function: game
    memory read inside a shared helper is routed per unit, like the unit's own.
    """
    result = {}
    for root in roots:
        header = root.get('loc', {}).get('file', '')
        if root.get('kind') != 'NamespaceDecl' or not header.endswith('.h') or header == unit_file:
            continue
        for row in nodes(root):
            if row.get('kind') == 'FunctionTemplateDecl':
                functions = [item for item in row.get('inner', ()) if item.get('kind') == 'FunctionDecl']
                if functions and _span(row) and _transparent(functions[0]) and not _platform_handles(row):
                    for item in functions:
                        result[item['id']] = (row['name'], header, _span(row), root['name'], row)
            elif row.get('kind') == 'FunctionDecl' and row['id'] not in result and _span(row) and \
                    not any(child.get('kind') == 'TemplateArgument' for child in row.get('inner', ())) and \
                    (_transparent(row) or _inline_function(row)) and not _platform_handles(row):
                result[row['id']] = (row['name'], header, _span(row), root['name'], row)
    return result


def _called(node, found):
    return [found[row['referencedDecl']['id']] for row in nodes(node) if row.get('kind') == 'DeclRefExpr'
            and row.get('referencedDecl', {}).get('id') in found]


def expand(roots, unit_root, unit_file, unit_bytes, read_header):
    """Return the unit source with header helpers localized.

    The helpers the unit calls and, transitively, those they call are copied
    once, callees first, each calling the others' copies.
    """
    found = helpers(roots, unit_file)
    edits, copies = [], {}
    for call in nodes(unit_root):
        if call.get('kind') != 'CallExpr' or not call.get('inner'):
            continue
        callee = _strip(call['inner'][0])
        helper = found.get(callee.get('referencedDecl', {}).get('id')) if callee.get('kind') == 'DeclRefExpr' else None
        location = _span(callee) if helper else None
        if location is None:
            continue
        name = helper[0]
        text = unit_bytes[location[0]:location[1]]
        renamed, count = re.subn(rb'(?:[A-Za-z_]\w*::)*\b' + re.escape(name.encode()) + rb'\b',
                                 (name + SUFFIX).encode(), text, count=1)
        if count:
            edits.append((location[0], location[1], renamed))
            copies[(helper[1], helper[2])] = helper
    if not edits:
        return unit_bytes, 0
    match = re.search(rb'namespace\s+builtin::' + re.escape(unit_root['name'].encode()) + rb'\s*\{', unit_bytes)
    if not match:
        return unit_bytes, 0
    result = unit_bytes
    for begin, end, value in sorted(set(edits), reverse=True):
        result = result[:begin] + value + result[end:]
    ordered, visiting = [], set()
    def visit(helper):
        key = (helper[1], helper[2])
        if key in visiting or any((item[1], item[2]) == key for item in ordered):
            return
        visiting.add(key)
        for callee in _called(helper[4], found):
            visit(callee)
        ordered.append(helper)
    for helper in sorted(copies.values(), key=lambda item: (item[1], item[2])):
        visit(helper)
    names = sorted({helper[0] for helper in ordered}, key=len, reverse=True)
    pattern = re.compile(rb'(?:[A-Za-z_]\w*::)*\b(' + b'|'.join(re.escape(name.encode()) for name in names) + rb')\b(?=\s*[(<])')
    definitions, namespaces = [], set()
    for helper in ordered:
        marker = b'// sr-local copy: ' + helper[0].encode() + b'\n'
        if marker in unit_bytes:
            continue
        namespaces.add(helper[3])
        definition = read_header(helper[1])[helper[2][0]:helper[2][1]]
        definitions.append(marker + pattern.sub(lambda m: m[1] + SUFFIX.encode(), definition))
    if not definitions:
        return result, len(edits)
    # Copies see their header namespace's names, as the original bodies do.
    usings = b''.join(b'using namespace ::builtin::' + name.encode() + b';\n'
                      for name in sorted(namespaces) if name != unit_root['name'])
    block = b'\nnamespace {\n' + usings + b'\n'.join(definitions) + b'\n}  // namespace\n'
    return result[:match.end()] + block + result[match.end():], len(edits)
