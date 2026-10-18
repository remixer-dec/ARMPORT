"""Compiler-owned record names and legal, selective layout probes.

Private, local and dependent records are never guessed into namespace-level
names. Their ordinary source uses may measure layouts; external probes only
force complete types that are actually accessible from namespace scope.
"""
import re
from .sr_mod_object import ModObjectError

RECORD = 'CXXRecordDecl'
FUNCTIONS = {'FunctionDecl', 'CXXMethodDecl', 'CXXConstructorDecl', 'CXXDestructorDecl', 'CXXConversionDecl'}
DEPENDENT = {'ClassTemplateDecl', 'ClassTemplateSpecializationDecl', 'ClassTemplatePartialSpecializationDecl', 'FunctionTemplateDecl'}


class RecordIndex:
    def __init__(self, root):
        self.namespace = root['name']
        parent = root.get('armport_namespace_parent', 'builtin')
        self.qualified_namespace = (parent+'::' if parent else '')+self.namespace
        self.records, self.contexts, self.excluded = {}, {}, {}
        rows, parents, access, identifiers = [], {}, {}, {}

        def collect(row, parent=None, visibility='public'):
            rows.append(row)
            parents[id(row)] = parent
            access[id(row)] = row.get('access', visibility)
            if row.get('id'):
                identifiers[row['id']] = row
            visibility = 'private' if row.get('kind') == RECORD and row.get('tagUsed') == 'class' else 'public'
            for child in row.get('inner', ()):
                if child.get('kind') == 'AccessSpecDecl':
                    visibility = child['access']
                collect(child, row, visibility)
        collect(root)
        active = set()

        def context(row):
            if row is None or row is root:
                return (), True, None
            key = id(row)
            if key in self.contexts:
                return self.contexts[key]
            if key in active:
                raise ModObjectError('CYCLIC_COMPILER_RECORD_OWNER')
            active.add(key)
            owner = parents[key]
            if row.get('parentDeclContextId'):
                owner = identifiers.get(row['parentDeclContextId'])
                if owner is None and row.get('kind') in FUNCTIONS:
                    # An out-of-line method of a record declared in a shared
                    # header: whatever it contains is local to it anyway.
                    owner = parents[key]
                if owner is None:
                    raise ModObjectError('COMPILER_RECORD_OWNER_REQUIRED')
            path, accessible, reason = context(owner)
            kind, name = row.get('kind'), row.get('name')
            if kind in DEPENDENT:
                path += ('@dependent:'+str(key),)
                reason = 'DEPENDENT_RECORD'
            elif kind in FUNCTIONS or kind == 'CompoundStmt':
                path += ('@local:'+str(key),)
                reason = reason or 'LOCAL_RECORD'
            elif kind == 'NamespaceDecl' and name:
                path += (name,)
            elif kind == RECORD and not row.get('isImplicit'):
                if name:
                    path += (name,)
                else:
                    path += ('@anonymous:'+str(key),)
                    reason = reason or 'ANONYMOUS_RECORD'
                declaration = identifiers.get(row.get('previousDecl'), row)
                member_access = access[id(declaration)]
                accessible &= member_access == 'public'
            value = path, accessible, reason
            self.contexts[key] = value
            active.remove(key)
            return value

        for row in rows:
            context(row)
            if row.get('kind') != RECORD or row.get('isImplicit') or not row.get('completeDefinition'):
                continue
            path, accessible, reason = self.contexts[id(row)]
            if reason or not row.get('name'):
                category = reason or 'ANONYMOUS_RECORD'
                self.excluded[category] = self.excluded.get(category, 0)+1
            if path in self.records:
                raise ModObjectError('AMBIGUOUS_COMPILER_RECORD_IDENTITY')
            self.records[path] = dict(node=row, accessible=accessible, reason=reason)

    def probes(self):
        return [f'static_assert(sizeof({self.qualified_namespace}::{"::".join(path)}) > 0);'
                for path, entry in sorted(self.records.items()) if not entry['reason'] and entry['accessible']]

    def resolve(self, value, row):
        name = value.replace('const ', '').replace('volatile ', '').rstrip(' *')
        name = name.removeprefix('struct ').removeprefix('class ')
        prefix = self.qualified_namespace+'::'
        if name.startswith(prefix):
            candidates = [tuple(name[len(prefix):].split('::'))]
        else:
            scope = self.contexts.get(id(row), ((), True, None))[0]
            candidates = [scope[:length]+tuple(name.split('::')) for length in range(len(scope), -1, -1)]
        for path in candidates:
            entry = self.records.get(path)
            if entry:
                if entry['reason'] or not entry['accessible']:
                    raise ModObjectError('UNSUPPORTED_GAME_RECORD_SCOPE '+(entry['reason'] or 'PRIVATE_RECORD'))
                return '::'.join(path), entry['node']
        return None, None

    def layout_names(self):
        return {'::'.join(path) for path, entry in self.records.items() if not entry['reason']}


def measured_record_layouts(output, namespace, *, names=None, namespace_parent="builtin"):
    """Keep complete qualified identities and direct fields in compiler output."""
    result = {}
    qualified = (namespace_parent+'::' if namespace_parent else '')+namespace
    identifier = r'[A-Za-z_][A-Za-z_0-9]*(?:::[A-Za-z_][A-Za-z_0-9]*)*'
    for block in output.split('*** Dumping AST Record Layout'):
        match = re.search(r'^\s*0 \| (?:struct|class) '+re.escape(qualified)+
                          r'::('+identifier+r')\s*$', block.replace('(anonymous namespace)::', ''), re.M)
        size = re.search(r'\[sizeof=(\d+), dsize=\d+, align=(\d+),', block)
        if not match or not size or names is not None and match[1] not in names:
            continue
        if match[1] in result:
            raise ModObjectError('AMBIGUOUS_COMPILER_RECORD_LAYOUT '+match[1])
        fields = {}
        for offset, declaration in re.findall(r'^\s*(\d+) \|   (\S[^\n]*)$', block, re.M):
            name = re.search(r'\b(\w+)$', declaration)
            if name:
                if name[1] in fields:
                    raise ModObjectError('AMBIGUOUS_COMPILER_RECORD_FIELD '+match[1])
                fields[name[1]] = int(offset)
        result[match[1]] = dict(size=int(size[1]), alignment=int(size[2]), fields=fields)
    return result
