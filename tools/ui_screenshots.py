"""Screenshots of the web interface for the documentation (docs/images/ui-*.png).

    python -m sca ui --no-browser                # in another terminal
    python tools/ui_screenshots.py --results h1 --app h2 --keys h3

Takes each page with a headless Chrome or Edge (a temporary profile, the local server only)
in English and in Arabic. The scan ids name saved scans of the running server: a project
scan (results), an app scan (app facts) and a scan with keys (APIs and keys).
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from build_diagrams import browser  # noqa: E402

OUT = ROOT / "docs" / "images"
# names the documents already use, made from the pages above
ALIASES = {"ui-rule-edit.png": "ui-rules.png", "ui-arabic.png": "findings.ar.png",
           "ui-arabic-rules.png": "ui-rules.ar.png", "ui-arabic-guide.png": "ui-guide.ar.png",
           "ui-arabic-diagrams.png": "ui-guide-diagrams.ar.png", "candidate.png": "learning.png"}


def pages(results: str, app: str, keys: str, rule: str, sample: str):
    return [
        ("ui-scan", "scan", "target=" + sample),
        ("dashboard", "results/%s" % results, ""),
        ("findings", "results/%s/findings" % results, ""),
        ("ui-keys", "results/%s/apis" % keys, ""),
        ("ui-app", "results/%s/app" % app, ""),
        ("ui-rules", "rules/%s" % rule, ""),
        ("ui-rule-new", "rules/new", ""),
        ("ui-auditor", "ai/auditor", ""),
        ("learning", "ai/learning", ""),
        ("ui-settings", "ai/provider", ""),
        ("ui-history", "history", ""),
        ("ui-guide", "guide/quick-start", ""),
        ("ui-guide-diagrams", "guide/diagrams", ""),
    ]


def shoot(chrome: str, url: str, png: Path, width: int, height: int) -> None:
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run([chrome, "--headless=new", "--disable-gpu", "--no-first-run",
                        "--hide-scrollbars", "--user-data-dir=" + profile,
                        "--window-size=%d,%d" % (width, height), "--virtual-time-budget=8000",
                        "--force-device-scale-factor=1", "--screenshot=" + str(png), url],
                       check=True, capture_output=True, timeout=120)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--server", default="http://127.0.0.1:8765")
    parser.add_argument("--results", required=True, help="a project scan, e.g. h1")
    parser.add_argument("--app", required=True, help="an app scan, e.g. h2")
    parser.add_argument("--keys", required=True, help="a scan with keys, e.g. h3")
    parser.add_argument("--rule", default="PHP-LARAVEL-SQLI-001")
    parser.add_argument("--sample", default=str(ROOT / "samples" / "vulnerable_app"))
    parser.add_argument("--theme", default="light")
    parser.add_argument("--size", default="1440x900")
    args = parser.parse_args()
    chrome = browser()
    if not chrome:
        print("No Chrome or Edge found (set SCA_CHROME).")
        return 1
    width, height = (int(n) for n in args.size.split("x"))
    for name, route, extra in pages(args.results, args.app, args.keys, args.rule, args.sample):
        for lang, suffix in (("en", ""), ("ar", ".ar")):
            query = "lang=%s&theme=%s" % (lang, args.theme) + ("&" + extra if extra else "")
            url = "%s/?%s#/%s" % (args.server.rstrip("/"), query, route)
            target = OUT / ("%s%s.png" % (name, suffix))
            shoot(chrome, url, target, width, height)
            print("wrote", target.relative_to(ROOT))
    # the rule editor with its live-tested examples needs a taller page
    url = "%s/?lang=en&theme=%s#/rules/%s" % (args.server.rstrip("/"), args.theme, args.rule)
    shoot(chrome, url, OUT / "ui-rule-try.png", width, 2200)
    for alias, source in ALIASES.items():
        (OUT / alias).write_bytes((OUT / source).read_bytes())
        print("wrote", (OUT / alias).relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
