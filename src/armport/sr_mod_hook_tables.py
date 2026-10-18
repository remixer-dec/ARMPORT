"""Resolve immutable registration tables without changing their runtime source.

Every possible callback and original slot is recovered from the same closed
compiler environment. Unknown values and mutable tables remain errors.
"""
import re

from .sr_mod_object import ModObjectError, canonical_type, constant_integer, nodes, one_reference
from .sr_mod_patch_declarations import closed_compiler_bindings


def original_slot_reference(expression, declarations):
    """Identify one scalar slot or one compiler-constant array element."""
    value = expression
    while value.get('kind') in ('ImplicitCastExpr', 'ParenExpr', 'CXXReinterpretCastExpr', 'CStyleCastExpr') and \
            len(value.get('inner', ())) == 1:
        value = value['inner'][0]
    if value.get('kind') != 'ArraySubscriptExpr':
        return one_reference(expression, 'VarDecl')
    base, index = value['inner']
    while base.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(base.get('inner', ())) == 1:
        base = base['inner'][0]
    reference = base.get('referencedDecl', {})
    extent = re.fullmatch(r'void \*\[(\d+)\]', canonical_type(reference))
    if base.get('kind') != 'DeclRefExpr' or reference.get('kind') != 'VarDecl' or not extent:
        raise ModObjectError('BOUNDED_HOOK_ORIGINAL_ARRAY_SLOT_REQUIRED')
    number = constant_integer(index, declarations)
    if not 0 <= number < int(extent[1]):
        raise ModObjectError('BOUNDED_HOOK_ORIGINAL_ARRAY_SLOT_REQUIRED')
    return dict(reference, id=reference['id']+'['+str(number)+']', type={'qualType': 'void *'},
                base_id=reference['id'], slot_index=number)


def resolve_hook_arguments(pairs, root):
    bindings = None
    result = []
    for replacement, original, site in pairs:
        callbacks = [n for n in nodes(replacement) if n.get('kind') == 'DeclRefExpr'
                     and n.get('referencedDecl', {}).get('kind') in ('FunctionDecl', 'CXXMethodDecl')]
        slots = [n for n in nodes(original) if n.get('kind') == 'DeclRefExpr'
                 and n.get('referencedDecl', {}).get('kind') == 'VarDecl']
        if len(callbacks) == 1 and len(slots) == 1 and canonical_type(slots[0]['referencedDecl']) == 'void *':
            result.append((replacement, original))
            continue
        if bindings is None:
            bindings = closed_compiler_bindings(root, capture_hooks=True)
        evaluate, contexts = bindings['evaluate'], bindings['contexts']
        environments = contexts(site)
        if not environments:
            raise ModObjectError('NONEMPTY_CLOSED_HOOK_CONTEXT_REQUIRED')
        for environment in environments:
            callback = evaluate(replacement, environment).value
            slot = evaluate(original, environment).value
            if not isinstance(callback, dict) or 'hook_callback' not in callback or \
                    not isinstance(slot, dict) or 'hook_original' not in slot:
                raise ModObjectError('CLOSED_TYPED_HOOK_PAIR_REQUIRED')
            result.append((callback['hook_callback'], slot['hook_original']))
    return result
