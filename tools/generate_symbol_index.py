#!/usr/bin/env python3
"""Regenerate project-symbol-index.txt from the git-tracked source files.

Covers Python, C/C++ (sources and headers), assembly and Kotlin. Extraction is
deliberately lightweight (ast for Python, line patterns for the rest) so the
index stays a fast navigation aid, not a parser. Vendored `reference/` trees
and test trees (tests, test, androidTest) are skipped.
"""

import ast
import os
import re
import subprocess
import tokenize
import warnings
from pathlib import Path

PY_KINDS = {ast.ClassDef: "C", ast.FunctionDef: "F", ast.AsyncFunctionDef: "A"}
C_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
HEADER_EXTENSIONS = {".h", ".hh", ".hpp", ".hxx"}
ASM_EXTENSIONS = {".s", ".asm"}
SKIPPED_PARTS = {"reference", "tests", "test", "androidTest"}

C_KEYWORDS = {"if", "while", "for", "switch", "catch", "return", "sizeof", "else", "do", "defined"}
C_TYPE = re.compile(
    r"^[ \t]*(?:typedef[ \t]+)?(?:struct|class|union|enum(?:[ \t]+class)?)[ \t]+(\w+)[ \t]*(?::[^;{]*)?\{",
    re.M)
C_PARAMS = r"\((?:[^;{}()]|\([^()]*\))*\)"
C_TAIL = r"(?:\s*(?:const|noexcept|override|final|volatile))*"
C_DEFINITION = re.compile(
    rf"^[ \t]*(?!(?:typedef|return|else|using|throw|delete|new|goto|case)\b)(?:extern[ \t]+\"C\"[ \t]+)?"
    rf"(?:[\w:<>,*&~ \t]+?[ \t*&])?(~?[A-Za-z_]\w*(?:::~?\w+)*)[ \t]*{C_PARAMS}{C_TAIL}(?:\s*:(?!:)[^;{{}}]*)?\s*\{{",
    re.M)
C_PROTOTYPE = re.compile(
    rf"^(?!(?:typedef|return|else|using|throw|delete|new|goto|case)\b)(?:extern[ \t]+\"C\"[ \t]+)?"
    rf"[A-Za-z_][\w:<>,*&~ \t]*?[ \t*&](~?[A-Za-z_]\w*(?:::~?\w+)*)[ \t]*{C_PARAMS}{C_TAIL}\s*;",
    re.M)

ASM_LABEL = re.compile(r"^([A-Za-z_][\w$.]*):", re.M)
ASM_GLOBAL = re.compile(r"^[ \t]*\.(?:globl|global)[ \t]+([A-Za-z_][\w$.]*)", re.M)
ASM_TYPE = re.compile(r"^[ \t]*\.type[ \t]+([A-Za-z_][\w$.]*)[ \t]*,[ \t]*[@%]function", re.M)
ASM_MACRO = re.compile(r"^[ \t]*\.macro[ \t]+(\w+)", re.M)

KT_MODIFIERS = (r"(?:(?:public|private|protected|internal|data|sealed|enum|abstract|open|inner|annotation|"
                r"value|fun|companion|override|suspend|inline|operator|infix|tailrec|external|final|const)\s+)*")
KT_TYPE = re.compile(rf"^([ \t]*){KT_MODIFIERS}(class|interface|object)\b[ \t]*(\w+)?", re.M)
KT_FUN = re.compile(rf"^([ \t]*){KT_MODIFIERS}fun\s+(?:<[^>]+>\s*)?(?:[\w<>?,. ]+\.)?(\w+)\s*\(", re.M)


class Definitions(ast.NodeVisitor):
    def __init__(self):
        self.scope = []
        self.symbols = []

    def visit_definition(self, node):
        self.scope.append(node.name)
        self.symbols.append((node.lineno, node.col_offset,
                             f"{PY_KINDS[type(node)]}@{node.lineno} {'.'.join(self.scope)}"))
        self.generic_visit(node)
        self.scope.pop()

    visit_ClassDef = visit_FunctionDef = visit_AsyncFunctionDef = visit_definition


def blank_comments(text):
    def keep_lines(match):
        return re.sub(r"[^\n]", " ", match.group())

    text = re.sub(r"/\*.*?\*/", keep_lines, text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def python_symbols(path, relative):
    with tokenize.open(path) as source, warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source.read(), filename=relative)
    definitions = Definitions()
    definitions.visit(tree)
    return [symbol for _, _, symbol in sorted(definitions.symbols)]


def c_symbols(path, relative):
    text = blank_comments(path.read_text(encoding="utf-8", errors="replace"))
    found = {}
    for match in C_TYPE.finditer(text):
        found[match.start(1)] = f"C@{line_of(text, match.start(1))} {match.group(1)}"
    for match in C_DEFINITION.finditer(text):
        name = match.group(1)
        if name.split("::")[-1] not in C_KEYWORDS:
            found[match.start(1)] = f"F@{line_of(text, match.start(1))} {name}"
    if path.suffix.lower() in HEADER_EXTENSIONS:
        for match in C_PROTOTYPE.finditer(text):
            name = match.group(1)
            if name.split("::")[-1] not in C_KEYWORDS:
                found.setdefault(match.start(1), f"P@{line_of(text, match.start(1))} {name}")
    return [found[offset] for offset in sorted(found)]


def asm_symbols(path, relative):
    text = path.read_text(encoding="utf-8", errors="replace")
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.S)
    exported = set(ASM_GLOBAL.findall(text)) | set(ASM_TYPE.findall(text))
    found = []
    for match in ASM_LABEL.finditer(text):
        name = match.group(1)
        if name.startswith((".L", "$")):
            continue
        found.append((match.start(1), f"{'F' if name in exported else 'L'}@{line_of(text, match.start(1))} {name}"))
    for match in ASM_MACRO.finditer(text):
        found.append((match.start(1), f"M@{line_of(text, match.start(1))} {match.group(1)}"))
    return [symbol for _, symbol in sorted(found)]


def kotlin_symbols(path, relative):
    text = blank_comments(path.read_text(encoding="utf-8", errors="replace"))
    declarations = []
    for match in KT_TYPE.finditer(text):
        name = match.group(3) or ("Companion" if "companion" in match.group(0) else None)
        if name:
            declarations.append((match.start(), len(match.group(1).expandtabs(4)), "C", name, False))
    for match in KT_FUN.finditer(text):
        declarations.append((match.start(2), len(match.group(1).expandtabs(4)), "F", match.group(2), True))
    stack, found = [], []
    for offset, indent, kind, name, is_function in sorted(declarations):
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if not any(entry[2] for entry in stack):
            qualified = ".".join([entry[1] for entry in stack] + [name])
            found.append(f"{kind}@{line_of(text, offset)} {qualified}")
        stack.append((indent, name, is_function))
    return found


def extractor(path):
    suffix = path.suffix.lower()
    if suffix == ".py":
        return python_symbols
    if suffix in C_EXTENSIONS:
        return c_symbols
    if suffix in ASM_EXTENSIONS:
        return asm_symbols
    if suffix == ".kt":
        return kotlin_symbols
    return None


def main():
    root = Path(__file__).resolve().parents[1]
    rows = [
        "# Source definition index (Python, C/C++, assembly, Kotlin)",
        "# format: relative/path<TAB>kind@line qualified.name; ...",
        "# kinds: C=class/struct/enum/object, F=function (asm: global or typed label), A=async function,",
        "#        P=header prototype, L=asm local label, M=asm macro",
    ]
    header_rows = len(rows)
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=root, check=True,
                             capture_output=True, text=True).stdout.split("\0")
    skipped = []
    for relative in sorted(name for name in tracked if name):
        path = root / relative
        extract = extractor(path)
        if extract is None or SKIPPED_PARTS & set(Path(relative).parts) or not path.is_file():
            continue
        try:
            symbols = "; ".join(extract(path, relative))
        except SyntaxError:
            skipped.append(relative)
            continue
        rows.append(f"{relative}\t{symbols or '-'}")
    output = root / "project-symbol-index.txt"
    temporary = output.with_suffix(".txt.tmp")
    try:
        temporary.write_text("\n".join(rows) + "\n", encoding="utf-8")
        os.replace(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"indexed {len(rows) - header_rows} files; skipped {len(skipped)} with syntax errors")
    for relative in skipped:
        print(f"  skipped: {relative}")


if __name__ == "__main__":
    main()
