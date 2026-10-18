"""Clone private assembly labels without rebinding external branch targets."""
import re

_TOKEN = re.compile(r'(?<![A-Za-z0-9_.$])\.L[A-Za-z0-9_.$]+')
_DEFINITION = re.compile(r'(\.L[A-Za-z0-9_.$]+):')


def clone_private_labels(lines, suffix):
    """Return a fresh local scope, or reject labels without a private name.

    Only labels defined within this fragment are renamed. Branches leaving
    the fragment retain their original destinations. Numeric and public
    label definitions cannot safely be duplicated by this lowering.
    """
    labels = {}
    for line in lines:
        code = line.partition('//')[0].strip()
        if not code.endswith(':'):
            continue
        definition = _DEFINITION.fullmatch(code)
        if definition is None or definition[1] in labels:
            return None
        labels[definition[1]] = definition[1] + suffix
    return tuple(_TOKEN.sub(lambda match: labels.get(match[0], match[0]), line)
                 for line in lines)
