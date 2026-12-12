"""Regression tests independent of engines, stored projects and provider settings."""
import ast
import json

import pytest

from tools.maintainability import complexity, measure
from tools.research_snapshot import OUTPUT, ROOT, experiments


def test_structural_measurements_are_aggregate_only(tmp_path):
    (tmp_path / "private.py").write_text(
        'raise RuntimeError("Never execute")\n'
        'class Private:\n'
        '    async def outer(self, n: int) -> int:\n'
        '        """Example."""\n'
        '        def inner():\n'
        '            return [a for a in range(n) if a and a > 2]\n'
        '        return len(inner()) if n else 0\n',
        encoding="utf-8",
    )
    (tmp_path / "broken.py").write_text("def missing(:\n", encoding="utf-8")
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "generated.py").write_text("pass", encoding="utf-8")
    result = measure(tmp_path)
    assert result == {
        "schema": "python-maintainability/1", "files": 1, "skipped": 1, "lines": 7,
        "classes": 1, "functions": 2, "documented": 1, "annotated": 1,
        "p90": 4, "distribution": [2, 0, 0, 0],
    }
    assert "private" not in json.dumps(result).lower()


def test_empty_and_invalid_inputs(tmp_path):
    with pytest.raises(ValueError, match="No Python"):
        measure(tmp_path)
    source = tmp_path / "constants.py"
    source.write_bytes(b"# coding: latin-1\nname = 'caf\xe9'")
    result = measure(source)
    assert result["p90"] is None and result["functions"] == 0 and result["lines"] == 2
    source.write_bytes(b"\xff")
    with pytest.raises(ValueError, match="1 skipped"):
        measure(source)


def test_count_nested_definitions_once():
    tree = ast.parse("""
def parent(value):
    def child():
        if value or value is None:
            return True
    class Inner:
        def method(self):
            if value:
                return
    x = lambda y: 1 if y else 2
    if value and child():
        return True
""")
    assert [complexity(f) for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)] == [3, 3, 2]


def test_guards_fallback_and_handlers():
    tree = ast.parse("""
def handle(value):
    try:
        match value:
            case 0:
                return True
            case n if n > 0:
                return False
            case _:
                return None
    except TypeError:
        return None
""")
    assert complexity(tree.body[0]) == 4


def test_bucket_boundaries_and_nearest_rank(tmp_path):
    code = []
    for i, value in enumerate([1, 5, 6, 10, 11, 20, 21, 27, 28, 50]):
        code.append(f"def f{i}():\n    pass\n" + "    if True: pass\n" * (value - 1))
    (tmp_path / "sample.py").write_text("".join(code), encoding="utf-8")
    result = measure(tmp_path)
    assert result["distribution"] == [2, 2, 2, 4]
    assert result["p90"] == 28


def test_presentation_matches_archived_counts():
    rows = experiments(ROOT / "evaluation")
    assert rows == json.loads(OUTPUT.read_bytes())["experiments"]
    assert len(rows) == 8
    assert all(set(row) == {"dataset", "source", "version", "cohort", "revision",
                            "tp", "fp", "fn", "tn"} for row in rows)
    assert {r["dataset"] for r in rows if r["tn"] is None} == {"Web", "Flutter"}
    assert {r["dataset"] for r in rows if r["version"] is None} == {"Web"}
    assert all(r["version"] == "1.3.0" for r in rows if r["cohort"] == "held_out")


@pytest.mark.parametrize("problem", ["negative", "boolean", "total", "subset", "revision"])
def test_inconsistent_archived_counts_are_rejected(tmp_path, problem):
    source = ROOT / "evaluation"
    file = "owasp_benchmark.json"
    report = json.loads((source / file).read_bytes())
    project = report["projects"][0]
    if problem in ("negative", "boolean"):
        project["configs"]["default"]["summary"]["fp"] = -1 if problem == "negative" else False
    elif problem == "total":
        project["cases"] += 1
    elif problem == "subset":
        project["halves"]["held_out"]["default"]["tp"] += 1
    else:
        project["commit"] = "123abcd"
    baseline = "owasp_benchmark_baseline.json"
    (tmp_path / baseline).write_bytes((source / baseline).read_bytes())
    (tmp_path / file).write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError):
        experiments(tmp_path)
