"""Queries over the ARM32 Clang AST shared by the mod construction modules."""

from __future__ import annotations


class ModObjectError(ValueError):
    pass


def nodes(node):
    yield node
    for child in node.get('inner', ()):
        yield from nodes(child)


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


def strip_casts(node):
    """The operand as written: implicit conversions and parentheses removed."""
    while node.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(node.get('inner', ())) == 1:
        node = node['inner'][0]
    return node


def supported_type(value, *, result=False):
    value = ' '.join(value.split())
    if '*' in value:
        if value.count('*') != 1 or '(' in value:
            return False
        value = value.replace('*', '').replace('const', '').replace('volatile', '').strip()
        return value in DATA_SCALARS
    return value in SCALARS and (result or value != 'void')


def one_reference(node, kind):
    refs = [row['referencedDecl'] for row in nodes(node)
            if row.get('kind') == 'DeclRefExpr' and row.get('referencedDecl', {}).get('kind') in
            (('FunctionDecl', 'CXXMethodDecl') if kind == 'FunctionDecl' else (kind,))]
    if len(refs) != 1:
        raise ModObjectError('DIRECT_'+kind.upper()+'_REFERENCE_REQUIRED')
    return refs[0]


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
