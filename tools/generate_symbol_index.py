#!/usr/bin/env python3
"""Regenerate project-symbol-index.txt from every Python file in the repository."""

import ast
import os
import tokenize
from pathlib import Path


KINDS = {ast.ClassDef: "C", ast.FunctionDef: "F", ast.AsyncFunctionDef: "A"}


class Definitions(ast.NodeVisitor):
    def __init__(self):
        self.scope = []
        self.symbols = []

    def visit_definition(self, node):
        self.scope.append(node.name)
        self.symbols.append((node.lineno, node.col_offset,
                             f"{KINDS[type(node)]}@{node.lineno} {'.'.join(self.scope)}"))
        self.generic_visit(node)
        self.scope.pop()

    visit_ClassDef = visit_FunctionDef = visit_AsyncFunctionDef = visit_definition


def main():
    root = Path(__file__).resolve().parents[1]
    rows = [
        "# Python definition index",
        "# format: relative/path.py<TAB>kind@line qualified.name; ...",
        "# kinds: C=class, F=function, A=async function",
    ]
    paths = sorted(root.rglob("*.py"), key=lambda path: path.relative_to(root).as_posix())
    for path in paths:
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        with tokenize.open(path) as source:
            tree = ast.parse(source.read(), filename=relative)
        definitions = Definitions()
        definitions.visit(tree)
        symbols = "; ".join(symbol for _, _, symbol in sorted(definitions.symbols))
        rows.append(f"{relative}\t{symbols or '-'}")
    output = root / "project-symbol-index.txt"
    temporary = output.with_suffix(".txt.tmp")
    try:
        temporary.write_text("\n".join(rows) + "\n", encoding="utf-8")
        os.replace(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
