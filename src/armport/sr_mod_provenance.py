"""Fail-closed native address provenance for unchanged native mod sources.

Guest storage, private native storage and unknown values are distinct facts.
Every call and assignment contributes; one native caller cannot qualify a
parameter also supplied by an unknown or guest caller. Platform unwind APIs
supply native contexts/PCs under their declared SDK ABI, never by mod name.
"""
from .sr_mod_object import canonical_type, nodes
from collections import deque
import re

NATIVE = frozenset({'native'})
UNKNOWN = frozenset({'unknown'})
GUEST = frozenset({'guest'})
WINDOW_BASE = frozenset({'window_base'})
NARROWED_NATIVE = frozenset({'narrowed_native'})


def direct_function(expression):
    while expression.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(expression.get('inner', ())) == 1:
        expression = expression['inner'][0]
    if expression.get('kind') == 'UnaryOperator' and expression.get('opcode') == '&' and len(expression.get('inner', ())) == 1:
        return direct_function(expression['inner'][0])
    reference = expression.get('referencedDecl', {})
    return reference if expression.get('kind') == 'DeclRefExpr' and reference.get('kind') == 'FunctionDecl' else None


def native_width(node):
    spelling = node.get('type', {}).get('qualType', '').replace('const ', '').strip()
    return '*' in spelling or spelling in {
        'uintptr_t', 'std::uintptr_t', 'intptr_t', 'std::intptr_t',
        'size_t', 'std::size_t', 'uint64_t', 'std::uint64_t', 'int64_t', 'std::int64_t',
        '_Unwind_Word', '_Unwind_Ptr', 'long', 'long long', 'unsigned long', 'unsigned long long'}


def parameter_types(prototype):
    import re
    pointer = re.fullmatch(r'(.+?)\s*\(\*\)\((.*)\)', prototype)
    if pointer: prototype = pointer[1]+' ('+pointer[2]+')'
    _, separator, body = prototype.partition('(')
    if not separator:
        return None
    result, begin, parentheses, angles = [], 0, 0, 0
    for index, character in enumerate(body):
        if character == ')' and not parentheses:
            result.append(body[begin:index].strip())
            return result
        if character == '(':
            parentheses += 1
        elif character == ')':
            parentheses -= 1
        elif character == '<':
            angles += 1
        elif character == '>':
            angles -= 1
        elif character == ',' and not parentheses and not angles:
            result.append(body[begin:index].strip()); begin = index+1
    return None


def native_address_origins(root, guest_values, *, source_bytes=None, source=None):
    rows = list(nodes(root))
    declarations = {row['id']: row for row in rows
                    if row.get('id') and row.get('kind') in ('VarDecl', 'ParmVarDecl', 'FunctionDecl')}
    functions = {key: row for key, row in declarations.items()
                 if row['kind'] == 'FunctionDecl' and
                 any(child.get('kind') == 'CompoundStmt' for child in row.get('inner', ()))}
    values = {key: set(GUEST) for key in guest_values}
    inputs = {}
    trusted_references = set()

    def storage_native_width(node, seen=frozenset()):
        if native_width(node):
            return True
        # ARM32's AST has already deduced auto as unsigned int. The same
        # initializer can deduce uintptr_t/size_t as 64 bits in the native view.
        if source_bytes is not None and node.get('kind') == 'VarDecl':
            begin = node.get('range', {}).get('begin', {})
            location = node.get('loc', {})
            if (all('offset' in part and 'spellingLoc' not in part and
                    'expansionLoc' not in part and part.get('file', source) == source
                    for part in (begin, location)) and begin['offset'] < location['offset']):
                prefix = source_bytes[begin['offset']:location['offset']]
                prefix = re.sub(rb'/\*.*?\*/|//[^\n]*', b' ', prefix, flags=re.S)
                if re.search(rb'\bauto\b', prefix) and node.get('inner') and node.get('id') not in seen:
                    return deduced_native_width(node['inner'][-1], seen | {node.get('id')})
        return False

    def deduced_native_width(node, seen):
        if native_width(node):
            return True
        children = node.get('inner', ())
        kind = node.get('kind')
        if kind == 'DeclRefExpr':
            return storage_native_width(declarations.get(node.get('referencedDecl', {}).get('id'), {}), seen)
        if kind in ('ImplicitCastExpr', 'ParenExpr') and len(children) == 1 and node.get('castKind') != 'IntegralCast':
            return deduced_native_width(children[0], seen)
        if kind == 'BinaryOperator' and node.get('opcode') in ('+', '-', '*', '/', '%', '&', '|', '^'):
            return any(deduced_native_width(child, seen) for child in children)
        if kind == 'ConditionalOperator' and len(children) == 3:
            return any(deduced_native_width(child, seen) for child in children[1:])
        return False

    def platform(call, name, prototype):
        if call.get('kind') != 'CallExpr' or not call.get('inner'):
            return False
        reference = direct_function(call['inner'][0])
        # An owned declaration/definition cannot impersonate the SDK service.
        return bool(reference and reference.get('id') not in declarations and
                    reference.get('name') == name and
                    canonical_type(reference).replace('struct ', '') == prototype)

    def origins(node):
        kind = node.get('kind')
        children = node.get('inner', ())
        if kind == 'DeclRefExpr':
            return frozenset(values.get(node.get('referencedDecl', {}).get('id'), UNKNOWN))
        if kind == 'CXXMemberCallExpr' and len(children) == 1:
            member = children[0]
            receiver = member.get('inner', ())
            if member.get('kind') == 'MemberExpr' and member.get('name') == 'game_memory_base' and \
                    len(receiver) == 1 and canonical_type(receiver[0]).removeprefix('const ') == 'modframework::Runtime':
                # This frozen framework API returns a native window base even
                # though its ARM32 compiler spelling is unsigned int.
                return WINDOW_BASE
        if kind == 'BinaryOperator' and node.get('opcode') in ('+', '-') and len(children) == 2:
            facts = [origins(child) for child in children]
            if any(fact & NARROWED_NATIVE for fact in facts):
                return NARROWED_NATIVE
            integers = {'bool', 'char', 'signed char', 'unsigned char', 'short', 'unsigned short',
                        'int', 'unsigned int', 'long', 'unsigned long', 'long long', 'unsigned long long'}
            for index in ((0, 1) if node['opcode'] == '+' else (0,)):
                if (facts[index] in (NATIVE, WINDOW_BASE) and
                        not facts[1-index] & (NATIVE | WINDOW_BASE) and
                        canonical_type(children[1-index]).removeprefix('const ') in integers):
                    return NATIVE  # Already rebased: never decode the sum again.
            if not all(facts):
                return frozenset()  # Pending address dependencies, not unknown.
        if kind == 'UnaryOperator' and node.get('opcode') == '&' and len(children) == 1:
            reference = children[0].get('referencedDecl', {})
            declaration = declarations.get(reference.get('id'))
            if declaration and declaration['kind'] == 'VarDecl' and '&' not in canonical_type(declaration):
                return NATIVE  # Address of owned storage, not the value in it.
            return UNKNOWN
        if kind == 'CallExpr':
            if len(children) == 2 and platform(node, '_Unwind_GetIP', '_Unwind_Word (_Unwind_Context *)'):
                context_origins = origins(children[1])
                # Empty facts are pending dependencies, not unknown inputs.
                # Adding UNKNOWN here would permanently reject a valid helper
                # merely because its definition precedes its native caller.
                if not context_origins:
                    return context_origins
                return NATIVE if context_origins == NATIVE else UNKNOWN
            return UNKNOWN  # Native allocations do not inherit argument origins.
        if kind in ('ImplicitCastExpr', 'ParenExpr', 'CXXStaticCastExpr', 'CXXReinterpretCastExpr',
                    'CStyleCastExpr', 'CXXFunctionalCastExpr', 'CXXConstCastExpr') and len(children) == 1:
            if node.get('castKind') == 'PointerToIntegral':
                # Guest-backed C++ pointers have already been decoded. Their
                # pointer-width integer representation is a native address,
                # regardless of the storage they point into.
                return NATIVE if native_width(node) else NARROWED_NATIVE
            result = origins(children[0])
            narrowing = kind not in ('ImplicitCastExpr', 'ParenExpr') or node.get('castKind') == 'IntegralCast'
            if narrowing and result in (NATIVE, WINDOW_BASE) and not native_width(node):
                return NARROWED_NATIVE
            return result
        if kind == 'ConditionalOperator' and len(children) == 3:
            return origins(children[1]) | origins(children[2])
        return UNKNOWN

    for row in rows:
        if row.get('kind') == 'CallExpr' and row.get('inner'):
            children = row['inner']
            reference = direct_function(children[0])
            target = functions.get(reference.get('id')) if reference else None
            if target:
                parameters = [child for child in target['inner'] if child.get('kind') == 'ParmVarDecl']
                if len(parameters) == len(children)-1:
                    trusted_references.update(id(child) for child in nodes(children[0]) if child.get('kind') == 'DeclRefExpr')
                    for parameter, argument in zip(parameters, children[1:]):
                        inputs.setdefault(parameter['id'], []).append(argument)
            # Passing an address value by mutable reference can overwrite its
            # origin without a direct assignment appearing in this caller.
            prototype = canonical_type(reference) if reference else ''
            parameters_text = parameter_types(prototype)
            for index, argument in enumerate(children[1:]):
                if parameters_text is not None and (index >= len(parameters_text) or '&' not in parameters_text[index]):
                    continue
                # Const references are conservatively excluded too: a separate
                # read-only contract is required before retaining the fact.
                for expression in nodes(argument):
                    declaration = declarations.get(expression.get('referencedDecl', {}).get('id'))
                    if declaration and declaration['kind'] in ('VarDecl', 'ParmVarDecl') and storage_native_width(declaration):
                        values.setdefault(declaration['id'], set()).update(UNKNOWN)
            if len(children) == 3 and platform(row, '_Unwind_Backtrace', '_Unwind_Reason_Code (_Unwind_Trace_Fn, void *)'):
                callback = direct_function(children[1])
                target = functions.get(callback.get('id')) if callback else None
                if target and canonical_type(target).replace('struct ', '') == '_Unwind_Reason_Code (_Unwind_Context *, void *)':
                    parameters = [child for child in target['inner'] if child.get('kind') == 'ParmVarDecl']
                    if len(parameters) == 2:
                        trusted_references.update(id(child) for child in nodes(children[1]) if child.get('kind') == 'DeclRefExpr')
                        values.setdefault(parameters[0]['id'], set()).update(NATIVE)
                        inputs.setdefault(parameters[1]['id'], []).append(children[2])
        if row.get('kind') in ('CXXMemberCallExpr', 'CXXOperatorCallExpr'):
            # Member/operator prototypes outside the extracted direct-call
            # boundary cannot establish that a supplied value is read-only.
            for argument in row.get('inner', ())[1:]:
                for expression in nodes(argument):
                    declaration = declarations.get(expression.get('referencedDecl', {}).get('id'))
                    if declaration and declaration['kind'] in ('VarDecl', 'ParmVarDecl') and storage_native_width(declaration):
                        values.setdefault(declaration['id'], set()).update(UNKNOWN)
        if row.get('kind') == 'VarDecl' and row.get('inner'):
            initial = row['inner'][-1]
            while initial.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(initial.get('inner', ())) == 1:
                initial = initial['inner'][0]
            # Zero initialization does not introduce an unknown address source.
            # Later assignments still contribute independently and may taint it.
            initial_zero = storage_native_width(row) and initial.get('kind') == 'IntegerLiteral' and initial.get('value') == '0'
            inputs.setdefault(row['id'], []).extend([] if initial_zero else [row['inner'][-1]])
        if row.get('kind') == 'BinaryOperator' and row.get('opcode') == '=':
            children = row.get('inner', ())
            if len(children) == 2 and children[0].get('kind') == 'DeclRefExpr':
                inputs.setdefault(children[0]['referencedDecl']['id'], []).append(children[1])
        if (row.get('kind') == 'CompoundAssignOperator' or
                row.get('kind') == 'UnaryOperator' and row.get('opcode') in ('++', '--', '&')):
            children = row.get('inner', ())
            reference = children[0].get('referencedDecl', {}) if children else {}
            declaration = declarations.get(reference.get('id'))
            if declaration and storage_native_width(declaration):
                # Address-exposed values and unmodelled mutations cannot retain
                # a proof based only on their earlier initializer.
                values.setdefault(declaration['id'], set()).update(UNKNOWN)
    # Any escaping function address leaves an additional unknown caller.
    for row in rows:
        if row.get('kind') == 'DeclRefExpr' and id(row) not in trusted_references:
            function = functions.get(row.get('referencedDecl', {}).get('id'))
            if function:
                for parameter in function['inner']:
                    if parameter.get('kind') == 'ParmVarDecl':
                        values.setdefault(parameter['id'], set()).update(UNKNOWN)
    for key in inputs:
        values.setdefault(key, set())
    # Build dependency edges once. Revisit only consumers of a changed value,
    # in declaration/input order rather than repeatedly scanning the AST.
    consumers = {}
    for key, expressions in inputs.items():
        dependencies = {row.get('referencedDecl', {}).get('id')
                        for expression in expressions for row in nodes(expression)
                        if row.get('kind') == 'DeclRefExpr'}
        for dependency in dependencies:
            consumers.setdefault(dependency, []).append(key)
    pending = deque(inputs)
    queued = set(inputs)
    while pending:
        key = pending.popleft(); queued.remove(key)
        result = set().union(*(origins(expression) for expression in inputs[key]))
        if result & (NATIVE | WINDOW_BASE) and not storage_native_width(declarations.get(key, {})):
            result.difference_update(NATIVE | WINDOW_BASE); result.update(NARROWED_NATIVE)
        previous = len(values[key]); values[key].update(result)
        if len(values[key]) != previous:
            for consumer in consumers.get(key, ()):
                if consumer not in queued:
                    pending.append(consumer); queued.add(consumer)
    def address_origins(node):
        found = origins(node)
        return (found - WINDOW_BASE) | NATIVE if found & WINDOW_BASE else found
    return address_origins
