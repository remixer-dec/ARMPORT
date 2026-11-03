"""Extract explicitly declared constant patch-record arrays from compiler ASTs.

This covers record buffers even when their application uses a transactional
loop. It makes no claim that every API call or dynamic patch was extracted.
"""
import re

from armport.sr_mod_object import ModObjectError, canonical_type
from armport.sr_mod_patch_declarations import closed_compiler_bindings


def extract_record_buffers(root, contract):
    required = {'record', 'offset', 'expected', 'replacement', 'size'}
    if set(contract) != required or any(not isinstance(v, str) or not v for v in contract.values()):
        raise ModObjectError('EXPLICIT_PATCH_RECORD_CONTRACT_REQUIRED')
    bindings = closed_compiler_bindings(root)
    records = [row for row in bindings['rows'] if row.get('kind') == 'CXXRecordDecl'
               and row.get('completeDefinition') and row.get('name') == contract['record']]
    if len(records) != 1:
        raise ModObjectError('UNIQUE_SOURCE_PATCH_RECORD_REQUIRED')
    fields = {row['name']: row['id'] for row in records[0].get('inner', ())
              if row.get('kind') == 'FieldDecl'}
    if set(fields) != {contract[key] for key in required - {'record'}}:
        raise ModObjectError('COMPLETE_SOURCE_PATCH_RECORD_FIELDS_REQUIRED')
    pattern = re.compile(r'(?:const )?(?:.*::)?'+re.escape(contract['record'])+r'\s*\[(\d+)\]$')
    arrays = [row for row in bindings['rows'] if row.get('kind') == 'VarDecl'
              and row.get('constexpr') and pattern.fullmatch(canonical_type(row))]
    if not arrays:
        raise ModObjectError('CONSTEXPR_SOURCE_PATCH_ARRAY_REQUIRED')
    patches = {}
    for declaration in arrays:
        extent = int(pattern.fullmatch(canonical_type(declaration))[1])
        if not 0 < extent <= 256 or not declaration.get('inner'):
            raise ModObjectError('BOUNDED_SOURCE_PATCH_RECORD_ARRAY_REQUIRED')
        values = bindings['evaluate'](declaration['inner'][-1], {}).value
        if not isinstance(values, list) or len(values) != extent:
            raise ModObjectError('COMPLETE_SOURCE_PATCH_RECORD_ARRAY_REQUIRED')
        for value in values:
            members = value.value
            if not isinstance(members, dict) or set(members) != set(fields.values()):
                raise ModObjectError('COMPLETE_SOURCE_PATCH_RECORD_REQUIRED')
            def member(role):
                return members[fields[contract[role]]]
            rva, size = member('offset').value, member('size').value
            before, after = bindings['pack'](member('expected')), bindings['pack'](member('replacement'))
            if (type(rva) is not int or not 0 <= rva < 2**32 or type(size) is not int
                    or not 0 < size <= 65536 or len(before) < size or len(after) < size
                    or any(type(byte) is not int for byte in before[:size])):
                raise ModObjectError('COMPLETE_BOUNDED_SOURCE_PATCH_RECORD_BUFFERS_REQUIRED')
            patch = dict(rva=rva, expected=bytes(before[:size]).hex(), replacement=after[:size])
            if patches.setdefault(rva, patch) != patch:
                raise ModObjectError('AMBIGUOUS_SOURCE_PATCH_RECORD_REPLACEMENT')
    return [patches[rva] for rva in sorted(patches)]
