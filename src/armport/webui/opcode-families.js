"use strict";

// Both clients interpret the same packaged ARM family/qualifier rule table.
globalThis.createArmMnemonicClassifier = function (rules) {
  const aliases = new Map();
  for (const family of rules.families) {
    const bases = [family];
    if (rules.flag_setting_families.includes(family)) bases.push(`${family}s`);
    for (const base of bases) {
      for (const condition of ["", ...rules.conditions]) aliases.set(base + condition, family);
    }
  }
  for (const family of rules.families) aliases.set(family, family);
  return function (mnemonic) {
    const original = String(mnemonic || "").trim().toLowerCase();
    const parts = original.split(".");
    if (parts.length > 1 && rules.width_qualifiers.includes(parts.at(-1))) parts.pop();
    const family = aliases.get(parts[0]);
    if (!family) return original;
    const qualifiers = parts.slice(1);
    if (qualifiers.length && (!family.startsWith("v") || qualifiers.length > 2
      || qualifiers.some((value) => !rules.type_qualifiers.includes(value)))) return original;
    return family;
  };
};
