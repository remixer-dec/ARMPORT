"""Display-only ARM family classification shared with the local-file dashboard.

The packaged rule table defines known bases and qualifiers. Unknown spellings
stay intact; these rollups never affect translation admission or cache identity.
"""

import json
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def _family_rules() -> tuple[dict, dict[str, str]]:
    rules = json.loads(
        Path(__file__).with_name("webui").joinpath("opcode-families.json").read_text()
    )
    aliases = {}
    for family in rules["families"]:
        bases = [family]
        if family in rules["flag_setting_families"]:
            bases.append(family + "s")
        for base in bases:
            for condition in ["", *rules["conditions"]]:
                aliases[base + condition] = family
    # A real opcode takes precedence over a coincidental suffix spelling.
    aliases.update((family, family) for family in rules["families"])
    return rules, aliases


def arm_mnemonic_family(mnemonic: str | None) -> str:
    rules, aliases = _family_rules()
    original = str(mnemonic or "").strip().lower()
    parts = original.split(".")
    if len(parts) > 1 and parts[-1] in rules["width_qualifiers"]:
        parts.pop()
    family = aliases.get(parts[0])
    if family is None:
        return original
    qualifiers = parts[1:]
    if qualifiers and (
        not family.startswith("v") or len(qualifiers) > 2
        or any(value not in rules["type_qualifiers"] for value in qualifiers)
    ):
        return original
    return family
