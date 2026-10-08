"""Compiler-derived guest pointer/handle slots in shared mod headers.

Only storage reached from admitted game callback parameters or explicit game
data resolution changes width. Native private storage retains its LP64 ABI.
"""
import re

from .sr_mod_object import ModObjectError, canonical_type, nodes, span
from .sr_marshal import _HANDLE_ENUM


def guest_parameters(roots, hooks):
    all_nodes = [node for root in roots for node in nodes(root)]
    functions = {node['id']: node for node in all_nodes
                 if node.get('kind') == 'FunctionDecl' and
                 any(child.get('kind') == 'CompoundStmt' for child in node.get('inner', ()))}
    hook_symbols = {hook['symbol']: hook for hook in hooks}
    guest = {parameter['id'] for function in functions.values()
             if function.get('mangledName') in hook_symbols
             for parameter, kind in zip(
                 [row for row in function.get('inner', ()) if row.get('kind') == 'ParmVarDecl'],
                 hook_symbols[function['mangledName']].get('argument_handles',
                     [None]*sum(row.get('kind') == 'ParmVarDecl' for row in function.get('inner', ()))))
             if not kind and '*' in canonical_type(parameter)}

    def derived(node):
        if node.get('kind') == 'DeclRefExpr':
            return node.get('referencedDecl', {}).get('id') in guest
        if node.get('kind') in ('CallExpr', 'CXXMemberCallExpr'):
            return node.get('inner', [{}])[0].get('name') == 'resolve_built_in_game_data'
        return any(derived(child) for child in node.get('inner', ()))

    changed = True
    while changed:
        changed = False
        for node in all_nodes:
            additions = []
            if node.get('kind') == 'CallExpr' and node.get('inner'):
                references = [row.get('referencedDecl', {}) for row in nodes(node['inner'][0])
                              if row.get('kind') == 'DeclRefExpr' and
                              row.get('referencedDecl', {}).get('kind') == 'FunctionDecl']
                target = functions.get(references[0].get('id')) if len(references) == 1 else None
                parameters = [row for row in target.get('inner', ()) if row.get('kind') == 'ParmVarDecl'] if target else []
                if target and len(parameters) == len(node['inner'])-1:
                    additions += [parameter['id'] for parameter, argument in zip(parameters, node['inner'][1:])
                                  if '*' in canonical_type(parameter) and derived(argument)]
            if node.get('kind') == 'VarDecl' and node.get('inner') and derived(node['inner'][-1]):
                additions.append(node['id'])
            if node.get('kind') == 'BinaryOperator' and node.get('opcode') == '=':
                children = node.get('inner', ())
                if len(children) == 2 and children[0].get('kind') == 'DeclRefExpr' and derived(children[1]):
                    additions.append(children[0]['referencedDecl']['id'])
            for identifier in additions:
                if identifier not in guest:
                    guest.add(identifier); changed = True
    return derived


def slot_type(node):
    spelling = ' '.join(node.get('type', {}).get('qualType', '').split())
    match = re.fullmatch(r'(\w+)\s*\*', spelling)
    if match and match[1] in _HANDLE_ENUM:
        return 'sr_mod::GuestHandle<'+match[1]+', '+_HANDLE_ENUM[match[1]]+'>', match[1]
    value = canonical_type(node)
    # Pointer slots need one explicit pointer pointee. Function pointers,
    # deeper pointer graphs, and unqualified aggregates require another contract.
    match = re.fullmatch(r'((?:const )?(?:void|char|unsigned char|signed char|int|unsigned int|float|double))\s*\*\s*\*', value)
    if match:
        return 'sr_mod::GuestPointer<'+match[1]+'>', match[1]+' *'
    return None


def plan_header_slots(roots, hooks, sources):
    derived = guest_parameters(roots, hooks)
    views, contracts = {}, []
    owned = {}
    for root in roots:
        filename = root.get('loc', {}).get('file')
        if filename in sources:
            owned.setdefault(filename, []).append(root)
    for filename, declarations in sorted(owned.items()):
        root = dict(inner=declarations)
        source = sources[filename]
        edits, converted = [], {}
        for node in nodes(root):
            if node.get('kind') not in ('CXXReinterpretCastExpr', 'CStyleCastExpr'):
                continue
            children = node.get('inner', ())
            if len(children) != 1 or not derived(children[0]):
                continue
            slot = slot_type(node)
            if not slot:
                if canonical_type(node).count('*') >= 2:
                    raise ModObjectError('UNSUPPORTED_HEADER_GUEST_POINTER_SLOT '+filename)
                continue
            begin, end = span(node, filename)
            arg_begin, arg_end = span(children[0], filename)
            edits.append((begin, end, ('sr_mod::guest_slot_cast<'+slot[0]+'>(').encode()+source[arg_begin:arg_end]+b')'))
            converted[node.get('id', str(begin))] = slot
        if not edits:
            continue
        for function in nodes(root):
            if function.get('kind') != 'FunctionDecl' or '&' not in canonical_type(function).split('(')[0]:
                continue
            returns = [node for node in nodes(function) if node.get('kind') == 'ReturnStmt']
            slots = []
            touched = any(node.get('id', '') in converted for node in nodes(function))
            for statement in returns:
                matches = [converted[node.get('id', '')] for node in nodes(statement)
                           if node.get('id', '') in converted]
                if len(matches) != 1:
                    if touched:
                        raise ModObjectError('UNIFORM_GUEST_SLOT_REFERENCE_RETURN_REQUIRED '+filename)
                    slots = []; break
                slots.append(matches[0])
            if not slots:
                continue
            if len(set(slots)) != 1:
                raise ModObjectError('UNIFORM_GUEST_SLOT_REFERENCE_RETURN_REQUIRED '+filename)
            begin, _ = span(function, filename)
            name_offset = function.get('loc', {}).get('offset')
            if not isinstance(name_offset, int) or name_offset <= begin:
                raise ModObjectError('HEADER_RETURN_SOURCE_RANGE_REQUIRED')
            prefix = source[begin:name_offset].decode()
            rewritten, count = re.subn(re.escape(slots[0][1])+r'\s*&\s*$', slots[0][0]+'& ', prefix)
            if count != 1:
                raise ModObjectError('DIRECT_GUEST_SLOT_REFERENCE_RETURN_REQUIRED '+filename)
            edits.append((begin, name_offset, rewritten.encode()))
        previous, transformed = len(source), source
        for begin, end, replacement in sorted(edits, reverse=True):
            if not 0 <= begin < end <= previous:
                raise ModObjectError('HEADER_COMPATIBILITY_EDITS_OVERLAP')
            transformed = transformed[:begin]+replacement+transformed[end:]
            previous = begin
        if filename in views:
            raise ModObjectError('UNIQUE_HEADER_COMPATIBILITY_OWNER_REQUIRED')
        views[filename] = b'#include "sr_mod_guest_pointer.hpp"\n#include "sr_mod_handle.hpp"\n'+transformed
        contracts.append(dict(header=filename, slots=len(converted), edits=len(edits)))
    return views, contracts
