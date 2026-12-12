"""Offline, aggregate-only measurements of Python source structure."""

from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path
import stat
import tokenize


_SKIP = {".git", ".venv", "venv", "__pycache__", "build", "dist", "node_modules",
         "site-packages", ".tox", ".nox"}


class _Decisions(ast.NodeVisitor):
    """Count decisions in one function body, stopping at nested scopes."""

    def __init__(self):
        self.score = 1

    def generic_visit(self, node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        if isinstance(node, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler)):
            self.score += 1
        elif isinstance(node, ast.BoolOp):
            self.score += len(node.values) - 1
        elif isinstance(node, ast.comprehension):
            self.score += 1 + len(node.ifs)
        elif isinstance(node, ast.match_case):
            # A final unguarded capture or wildcard is a fallback.
            fallback = isinstance(node.pattern, ast.MatchAs) and node.pattern.pattern is None
            self.score += int(not fallback) + int(node.guard is not None)
        super().generic_visit(node)


def complexity(function: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    counter = _Decisions()
    for statement in function.body:
        counter.visit(statement)
    return counter.score


def _linked(path: Path) -> bool:
    # Windows junctions are not necessarily symlinks.
    return path.is_symlink() or bool(
        getattr(path.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _sources(root: Path):
    if _linked(root):
        raise ValueError("Choose a regular Python file or directory.")
    if root.is_file() and root.suffix == ".py":
        yield root
        return
    if not root.is_dir():
        raise ValueError("Expected a .py file or directory.")

    def fail(error):
        raise error

    for folder, children, names in os.walk(root, onerror=fail):
        base = Path(folder)
        children[:] = [d for d in children if d not in _SKIP and not _linked(base / d)]
        for name in names:
            path = base / name
            if path.suffix == ".py" and not _linked(path) and path.is_file():
                yield path


def measure(root: Path) -> dict:
    """Parse without imports or execution. Keep no identifiers, paths or source text."""
    files = skipped = lines = classes = documented = annotated = 0
    scores = []
    for path in _sources(root):
        try:
            with tokenize.open(path) as stream:
                text = stream.read()
            tree = ast.parse(text)
            functions = [node for node in ast.walk(tree)
                         if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
            local_scores = [complexity(fn) for fn in functions]
        except (SyntaxError, ValueError, OSError, RecursionError, LookupError):
            skipped += 1
            continue
        scores.extend(local_scores)
        files += 1
        lines += len(text.splitlines())
        classes += sum(isinstance(n, ast.ClassDef) for n in ast.walk(tree))
        documented += sum(bool((ast.get_docstring(fn, clean=False) or "").strip()) for fn in functions)
        annotated += sum(fn.returns is not None for fn in functions)

    if not files:
        raise ValueError(f"No Python files could be parsed ({skipped} skipped).")
    scores.sort()
    bins = [0] * 4
    for score in scores:
        bins[(score > 5) + (score > 10) + (score > 20)] += 1
    return {
        "schema": "python-maintainability/1",
        "files": files, "skipped": skipped, "lines": lines, "classes": classes,
        "functions": len(scores), "documented": documented, "annotated": annotated,
        "p90": scores[(9 * len(scores) - 1) // 10] if scores else None,
        "distribution": bins,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="Python source folder or file")
    parser.add_argument("-o", "--output", type=Path, help="Write a new JSON summary")
    args = parser.parse_args()
    try:
        report = json.dumps(measure(args.path), indent=2)
        if args.output:
            with args.output.open("x", encoding="utf-8") as stream:
                print(report, file=stream)
        else:
            print(report)
    except (ValueError, OSError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
