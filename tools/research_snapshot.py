"""Build the presentation from saved totals and the project's own Python source."""

import argparse
import json
from pathlib import Path
import re

from .maintainability import measure


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "web/src/pages/research/snapshot.json"
KEYS = ("tp", "fp", "fn", "tn")


def _counts(row, *, internal=False):
    result = {k: row[k] for k in (KEYS[:3] if internal else KEYS)}
    if any(type(v) is not int or v < 0 for v in result.values()):
        raise ValueError("Expected non-negative integer counts")
    if internal:
        result["tn"] = None  # Safe items were not exhaustively labelled.
    return result


def _version(text):
    if not re.fullmatch(r"\d+\.\d+\.\d+", text):
        raise ValueError("Unexpected version")
    return text


def _check_total(expected, rows):
    if any(sum(row[k] for row in rows) != expected[k] for k in KEYS):
        raise ValueError("Inconsistent benchmark totals")


def experiments(folder: Path):
    """Allow-list aggregate fields. Never bundle case records or individual results."""
    populations = {}
    records = []
    for filename in ("owasp_benchmark.json", "owasp_benchmark_baseline.json"):
        data = json.loads((folder / filename).read_bytes())
        for project in data["projects"]:
            dataset = {"BenchmarkJava": "Java", "BenchmarkPython": "Python"}[project["name"]]
            revision = project["commit"].split()[0]
            if not re.fullmatch("[a-f0-9]{7,40}", revision):
                raise ValueError("Unexpected revision")
            config = project["configs"]["default"]
            counts = _counts(config["summary"])
            _check_total(counts, [_counts(row) for row in config["rows"]])
            if sum(counts.values()) != project["cases"]:
                raise ValueError("Unexpected case count")
            population = (revision, project["expected"], project["cases"], counts["tp"] + counts["fn"])
            if populations.setdefault(dataset, population) != population:
                raise ValueError("Cannot compare different test populations")
            meta = dict(dataset=dataset, version=_version(data["tool_version"]),
                        revision=revision, source=filename)
            records.append(dict(**meta, cohort="all", **counts))
            if "halves" in project:
                halves = project["halves"]
                held = _counts(halves["held_out"]["default"])
                _check_total(counts, [_counts(halves["development"]["default"]), held])
                records.append(dict(**meta, cohort="held_out", **held))

    for dataset, filename in (("Flutter", "flutter_results.json"), ("Web", "results.json")):
        source = json.loads((folder / filename).read_bytes())
        flutter = dataset == "Flutter"
        rows = source["samples"]["configs"] if flutter else source
        [main] = [row for row in rows if row["name"] == "All static engines"]
        counts = _counts(main, internal=True)
        if flutter and counts["tp"] + counts["fn"] != source["samples"]["truth"]["weaknesses"]:
            raise ValueError("Unexpected sample size")
        records.append(dict(dataset=dataset, cohort="internal", source=filename,
                            version=_version(source["version"]) if flutter else None,
                            revision=None, **counts))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if the saved snapshot is stale")
    args = parser.parse_args()
    data = {"experiments": experiments(ROOT / "evaluation"), "quality": measure(ROOT / "sca")}
    if data["quality"]["skipped"]:
        parser.error("Some files could not be parsed. The snapshot was not updated.")
    if args.check:
        if not OUTPUT.exists() or json.loads(OUTPUT.read_bytes()) != data:
            parser.error("Stale snapshot. Run python -m tools.research_snapshot")
        return
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
