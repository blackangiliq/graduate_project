"""Tests for sca/stack.py: recognising the stacks of a project folder or app file."""
import json
from pathlib import Path

from sca.pipeline import ScanOptions, run_scan
from sca.stack import detect


def write(root: Path, files: dict) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def ids(result):
    return [s["id"] for s in result["stacks"]]


def test_node_frameworks_from_package_json(tmp_path):
    root = write(tmp_path / "web", {
        "package.json": json.dumps({"dependencies": {"next": "14", "react": "18"},
                                    "devDependencies": {"express": "4"}}),
        "next.config.js": "module.exports = {}\n",
        "app/page.tsx": "export default function Page() { return null }\n",
        "node_modules/x/package.json": json.dumps({"dependencies": {"vue": "3"}}),
    })
    result = detect(str(root))
    assert result["kind"] == "folder"
    assert ids(result) == ["nextjs", "express", "react", "nodejs"]   # node_modules skipped
    nextjs = next(s for s in result["stacks"] if s["id"] == "nextjs")
    assert nextjs["evidence"] == ["next.config.js", "package.json"] and nextjs["category"] == "web"
    assert result["languages"] == {"typescript": 1, "javascript": 1}


def test_laravel_python_and_android(tmp_path):
    root = write(tmp_path / "mixed", {
        "api/composer.json": json.dumps({"require": {"laravel/framework": "^11.0"}}),
        "api/artisan": "#!/usr/bin/env php\n",
        "ml/requirements.txt": "Django==5.0\nrequests\nfastapi>=0.1\n",
        "mobile/app/build.gradle.kts": 'plugins { id("com.android.application")\n'
                                       'id("org.jetbrains.kotlin.android") }\n',
        "mobile/app/src/main/AndroidManifest.xml": "<manifest/>\n",
        "mobile/app/src/main/kotlin/Main.kt": "fun main() {}\n",
    })
    result = detect(str(root))
    assert set(ids(result)) == {"android", "kotlin", "laravel", "php", "django", "fastapi",
                                "python"}
    assert ids(result).index("android") < ids(result).index("laravel")    # mobile first
    assert "api/composer.json" in result["manifests"]


def test_flutter_app_files_and_small_projects(tmp_path):
    root = write(tmp_path / "f", {"pubspec.yaml": "name: a\ndependencies:\n  flutter:\n"
                                                  "    sdk: flutter\n",
                                  "lib/main.dart": "void main() {}\n"})
    assert ids(detect(str(root))) == ["flutter"]
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    assert detect(str(apk)) == {"kind": "app", "stacks": [
        {"id": "android-app", "name": "Android app package", "category": "mobile",
         "evidence": ["app.apk"]}], "languages": {}, "manifests": [], "files": 1,
        "truncated": False}
    assert detect(str(tmp_path / "missing"))["kind"] == "missing"
    small = write(tmp_path / "s", {"a.py": "x = 1\n", "b.js": "x\n"})
    assert ids(detect(str(small))) == ["javascript", "python"]       # small: one file counts
    big = write(tmp_path / "b", dict({"p%d.php" % n: "<?php\n" for n in range(20)},
                                     **{"tool.py": "x = 1\n"}))
    assert ids(detect(str(big))) == ["php"]                           # one stray script


def test_broken_manifests_and_scan_result(tmp_path):
    root = write(tmp_path / "p", {"package.json": "{not json", "composer.json": "[]",
                                  "server.js": "const a = 1\n"})
    result = detect(str(root))
    assert ids(result) == ["javascript"] and result["manifests"] == []
    scan = run_scan(str(root), ScanOptions(save=False, use_ml=False, use_feedback=False,
                                           use_semgrep=False, use_gitleaks=False))
    assert scan.stack["stacks"][0]["id"] == "javascript"
    assert scan.to_dict()["stack"] == scan.stack
    assert any(str(step).startswith("Recognised: JavaScript") for step in scan.steps)
