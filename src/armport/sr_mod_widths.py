"""Fail-closed admission of source-width scalars in LP64 callback bodies.

Boundary adapters preserve forwarding, but cannot restore 32-bit arithmetic,
storage, or sizeof in an unchanged native body. These need separate source views.
"""
from .sr_mod_object import ModObjectError, canonical_type, nodes


def validate_width_call(contract, native, cast, parents):
    """A boundary cannot undo widened arithmetic before a native game call."""
    changes = {('int', 'long'), ('unsigned int', 'unsigned long')}
    if (contract['result'], native['result']) in changes:
        raise ModObjectError('SOURCE_WIDTH_CALL_RESULT_VIEW_REQUIRED')
    selected = [index for index, (source, target) in enumerate(zip(contract['arguments'], native['arguments']))
                if (source, target) in changes]
    if not selected:
        return
    current = cast
    parent = parents.get(id(current), {})
    while parent.get('kind') in ('ParenExpr', 'ImplicitCastExpr'):
        current, parent = parent, parents.get(id(parent), {})
    children = parent.get('inner', ())
    if parent.get('kind') != 'CallExpr' or not children or children[0] is not current:
        raise ModObjectError('SOURCE_WIDTH_DIRECT_CALL_REQUIRED')
    for index in selected:
        if index+1 >= len(children):
            raise ModObjectError('SOURCE_WIDTH_CALL_ARGUMENT_REQUIRED')
        argument = children[index+1]
        while argument.get('kind') in ('ParenExpr', 'ImplicitCastExpr') and len(argument.get('inner', ())) == 1:
            argument = argument['inner'][0]
        if canonical_type(argument) not in {'bool', 'char', 'signed char', 'unsigned char', 'short',
                'unsigned short', 'int', 'unsigned int'}:
            raise ModObjectError('SOURCE_WIDTH_CALL_BODY_VIEW_REQUIRED')


def validate_width_forwarding(contract, function, native, signatures, *, original_identifier=None):
    changes = {('int', 'long'), ('unsigned int', 'unsigned long')}
    if (contract['result'], native['result']) in changes:
        raise ModObjectError('SOURCE_WIDTH_RESULT_BODY_REQUIRED '+function['name'])
    parameters = [row for row in function.get('inner', ()) if row.get('kind') == 'ParmVarDecl']
    selected = {row['id'] for row, source, target in zip(parameters, contract['arguments'], native['arguments'])
                if (source, target) in changes}
    if any((source, target) in changes for source, target in zip(contract['arguments'], native['arguments'])) and len(parameters) != len(contract['arguments']):
        raise ModObjectError('SOURCE_WIDTH_PARAMETER_DECLARATIONS_REQUIRED '+function['name'])
    if not selected:
        return
    if contract.get('source_chain_abi_validated') is not True:
        # LP64 may collapse two different ARM32 typedefs to the same native
        # unsigned long. Matching native prototypes alone is not source proof.
        raise ModObjectError('SOURCE_WIDTH_ORIGINAL_CHAIN_ABI_REQUIRED '+function['name'])
    parents = {id(child): row for row in nodes(function) for child in row.get('inner', ())}
    for row in nodes(function):
        if row.get('kind') != 'DeclRefExpr' or row.get('referencedDecl', {}).get('id') not in selected:
            continue
        current = row
        parent = parents.get(id(current), {})
        while parent.get('kind') == 'ParenExpr' or (parent.get('kind') == 'ImplicitCastExpr' and
                                                  parent.get('castKind') == 'LValueToRValue'):
            current, parent = parent, parents.get(id(parent), {})
        children = parent.get('inner', ())
        if parent.get('kind') != 'CallExpr' or current not in children[1:]:
            raise ModObjectError('SOURCE_WIDTH_BODY_VIEW_REQUIRED '+function['name'])
        callee = children[0]
        while callee.get('kind') in ('ParenExpr', 'ImplicitCastExpr') and len(callee.get('inner', ())) == 1:
            callee = callee['inner'][0]
        abi = signatures.get(callee.get('id'))
        slots = [item.get('referencedDecl', {}) for item in nodes(callee) if item.get('kind') == 'DeclRefExpr']
        if not abi or abi != native or len(slots) != 1 or slots[0].get('name') != contract['original']:
            raise ModObjectError('SOURCE_WIDTH_CHAIN_ABI_REQUIRED '+function['name'])
        if original_identifier is not None and slots[0].get('id') != original_identifier:
            raise ModObjectError('SOURCE_WIDTH_CHAIN_DECLARATION_REQUIRED '+function['name'])
        position = next(index for index, child in enumerate(children[1:]) if child is current)
        parameter = next(index for index, item in enumerate(parameters) if item['id'] == row['referencedDecl']['id'])
        if position != parameter:
            raise ModObjectError('SOURCE_WIDTH_CHAIN_POSITION_REQUIRED '+function['name'])
