"""Compiler-owned public SDK requests assembled before their first use.

Only direct, single-assignment fields in the same lexical block are admitted.
Aliases, conditional writes, reuse after mutation and escaped services reject.
This is shared request-shape admission, not game ABI or patch qualification.
"""
from .sr_mod_object import ModObjectError, canonical_type


def unwrap(value):
    while value.get('kind') in ('ImplicitCastExpr', 'ParenExpr') and len(value.get('inner', ())) == 1:
        value = value['inner'][0]
    return value


class PublicRequests:
    def __init__(self, rows, declarations, parents, *, service, record, fields, label):
        self.rows, self.declarations, self.parents = rows, declarations, parents
        self.service, self.record, self.fields, self.label = service, record, fields, label

    def fail(self, reason):
        raise ModObjectError(reason.replace('PATCH', self.label))

    def service_call(self, row):
        if row.get('kind') != 'CallExpr' or len(row.get('inner', ())) != 3:
            return False
        target = unwrap(row['inner'][0])
        if target.get('kind') != 'MemberExpr' or target.get('name') != self.service:
            return False
        receiver = target.get('inner', ())
        field = self.declarations.get(target.get('referencedMemberDecl'), {})
        record = self.parents.get(id(field), {})
        if len(receiver) != 1 or canonical_type(receiver[0]).replace('const ', '').strip(' &*').removeprefix('struct ') != 'mf_api_v1' or \
                field.get('kind') != 'FieldDecl' or record.get('name') != 'mf_api_v1' or not record.get('completeDefinition'):
            self.fail('PUBLIC_PATCH_SDK_RECEIVER_REQUIRED')
        return True

    def ancestors(self, row):
        while id(row) in self.parents:
            row = self.parents[id(row)]
            yield row

    def request(self, row):
        argument = unwrap(row['inner'][2])
        if argument.get('kind') != 'UnaryOperator' or argument.get('opcode') != '&':
            self.fail('DIRECT_PUBLIC_PATCH_REQUEST_REQUIRED')
        reference = unwrap(argument.get('inner', [{}])[0])
        declaration = self.declarations.get(reference.get('referencedDecl', {}).get('id'), {})
        if reference.get('kind') != 'DeclRefExpr' or declaration.get('kind') != 'VarDecl' or \
                canonical_type(declaration).replace('const ', '').removeprefix('struct ') != self.record:
            self.fail('PUBLIC_PATCH_RECORD_REQUIRED')
        block = next((n for n in self.ancestors(declaration) if n.get('kind') == 'CompoundStmt'), None)
        if 'const' not in canonical_type(declaration) and block is None:
            self.fail('IMMUTABLE_PUBLIC_PATCH_REQUEST_REQUIRED')
        records = [n for n in self.rows if n.get('kind') in ('RecordDecl', 'CXXRecordDecl')
                   and n.get('completeDefinition') and n.get('name') == self.record]
        initializer = unwrap(declaration.get('inner', [{}])[-1])
        if len(records) != 1 or initializer.get('kind') != 'InitListExpr':
            self.fail('COMPLETE_PUBLIC_PATCH_INITIALIZER_REQUIRED')
        fields = [n for n in records[0].get('inner', ()) if n.get('kind') == 'FieldDecl']
        values = initializer.get('inner', ())
        if [field.get('name') for field in fields] != self.fields or len(values) != len(fields):
            self.fail('PUBLIC_PATCH_RECORD_CONTRACT_REQUIRED')
        result = dict(zip(self.fields, values))
        field_names = {field['id']: field['name'] for field in fields}
        positions = {id(n): index for index, n in enumerate(block.get('inner', ()))} if block else {}

        def position(node):
            while id(node) not in positions and id(node) in self.parents:
                node = self.parents[id(node)]
            return positions.get(id(node))

        consumed = position(row)
        declared = position(declaration)
        assigned = set()
        for use in self.rows:
            if use.get('kind') != 'DeclRefExpr' or use.get('referencedDecl', {}).get('id') != declaration['id']:
                continue
            current = use
            while id(current) in self.parents and self.parents[id(current)].get('kind') in ('ImplicitCastExpr', 'ParenExpr'):
                current = self.parents[id(current)]
            owner = self.parents.get(id(current), {})
            if owner.get('kind') == 'UnaryExprOrTypeTraitExpr' and owner.get('name') == 'sizeof':
                continue
            if owner.get('kind') == 'MemberExpr' and owner.get('referencedMemberDecl') in field_names:
                assignment = self.parents.get(id(owner), {})
                name = field_names[owner['referencedMemberDecl']]
                index = positions.get(id(assignment))
                children = assignment.get('inner', ())
                if assignment.get('kind') != 'BinaryOperator' or assignment.get('opcode') != '=' or \
                        len(children) != 2 or unwrap(children[0]) is not owner or index is None or \
                        declared is None or consumed is None or not declared < index < consumed or name in assigned:
                    self.fail('IMMUTABLE_PUBLIC_PATCH_REQUEST_REQUIRED')
                assigned.add(name)
                result[name] = children[1]
                continue
            if owner.get('kind') == 'UnaryOperator' and owner.get('opcode') == '&':
                current = owner
                while id(current) in self.parents and self.parents[id(current)].get('kind') in ('ImplicitCastExpr', 'ParenExpr'):
                    current = self.parents[id(current)]
                caller = self.parents.get(id(current), {})
                if self.service_call(caller) and caller['inner'][2] is current and \
                        (not assigned or position(caller) is not None and position(caller) >= consumed):
                    continue
            self.fail('IMMUTABLE_PUBLIC_PATCH_REQUEST_REQUIRED')
        return result

    def validate_services(self):
        for member in self.rows:
            if member.get('kind') != 'MemberExpr' or member.get('name') != self.service:
                continue
            receiver = member.get('inner', ())
            if len(receiver) != 1 or canonical_type(receiver[0]).replace('const ', '').strip(' &*').removeprefix('struct ') != 'mf_api_v1':
                continue
            current = member
            while id(current) in self.parents and self.parents[id(current)].get('kind') in ('ImplicitCastExpr', 'ParenExpr'):
                current = self.parents[id(current)]
            caller = self.parents.get(id(current), {})
            if not self.service_call(caller) or caller['inner'][0] is not current:
                self.fail('DIRECT_PUBLIC_PATCH_SERVICE_REQUIRED')
