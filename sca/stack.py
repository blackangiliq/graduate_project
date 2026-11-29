"""Recognises what a project folder or app file holds before it is scanned.

    detect(path) -> {"kind": "folder" | "app" | "file", "stacks": [...], "languages": {...},
                     "manifests": [...], "files": n, "truncated": bool}

A stack is a technology the platform analyses: Node.js, Express, Next.js, React, Vue,
NestJS, Python, Django, Flask, FastAPI, PHP, Laravel, Java, Spring, Android (Java or
Kotlin), Kotlin, Flutter, an Android app package (APK, AAB ...). Each comes with the files
that show it ("evidence"), so the user sees why it was recognised.

Only file names and the small manifest files are read (package.json, composer.json,
requirements.txt, pyproject.toml, build.gradle, pubspec.yaml ...): detection is fast even
on a large project, and it never runs anything from the folder.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .walker import LANG_BY_EXT, LANG_BY_NAME, SKIP_DIRS

MAX_FILES = 50_000          # file names looked at; the rest is counted as "truncated"
MAX_DEPTH = 8               # folder depth for manifests
MAX_MANIFEST_BYTES = 512_000
MIN_FILES = 3               # files of a language that name its stack without a manifest
APP_SUFFIXES = (".apk", ".aab", ".apks", ".xapk", ".apkm")

# (id, display name, category); the order is the order the stacks are shown in
STACKS: Tuple[Tuple[str, str, str], ...] = (
    ("android-app", "Android app package", "mobile"),
    ("flutter", "Flutter", "mobile"),
    ("android", "Android", "mobile"),
    ("kotlin", "Kotlin", "mobile"),
    ("react-native", "React Native", "mobile"),
    ("nextjs", "Next.js", "web"),
    ("express", "Express", "web"),
    ("nestjs", "NestJS", "web"),
    ("fastify", "Fastify", "web"),
    ("react", "React", "web"),
    ("vue", "Vue", "web"),
    ("nodejs", "Node.js", "web"),
    ("javascript", "JavaScript / TypeScript", "web"),
    ("laravel", "Laravel", "web"),
    ("php", "PHP", "web"),
    ("django", "Django", "web"),
    ("flask", "Flask", "web"),
    ("fastapi", "FastAPI", "web"),
    ("python", "Python", "web"),
    ("spring", "Spring", "web"),
    ("java", "Java", "web"),
)
NAMES = {stack_id: name for stack_id, name, _ in STACKS}
CATEGORY = {stack_id: category for stack_id, _, category in STACKS}
ORDER = {stack_id: index for index, (stack_id, _, _) in enumerate(STACKS)}

NODE_PACKAGES = {"next": "nextjs", "express": "express", "@nestjs/core": "nestjs",
                 "fastify": "fastify", "react": "react", "vue": "vue", "nuxt": "vue",
                 "react-native": "react-native", "expo": "react-native"}
PYTHON_PACKAGES = {"django": "django", "flask": "flask", "fastapi": "fastapi"}
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9_.\-]+)")
_PYPROJECT_DEP = re.compile(r"""["']?\b(django|flask|fastapi)\b""", re.IGNORECASE)
_ANDROID_PLUGIN = re.compile(r"com\.android\.(application|library)|com\.android\.tools\.build")
_KOTLIN_PLUGIN = re.compile(r"kotlin[-(\"' ]+android|org\.jetbrains\.kotlin|kotlin\(\s*\"android\"")
_SPRING = re.compile(r"org\.springframework|spring-boot")


def detect(path: str) -> Dict[str, Any]:
    """What the target holds. A missing path gives {"kind": "missing"}."""
    root = Path(path).expanduser()
    if not root.exists():
        return {"kind": "missing", "stacks": [], "languages": {}, "manifests": [], "files": 0,
                "truncated": False}
    if root.is_file():
        return _file(root)
    return _Folder(root).run()


def _file(path: Path) -> Dict[str, Any]:
    name = path.name.lower()
    if name.endswith(APP_SUFFIXES):
        stacks = [_stack("android-app", [path.name])]
        return {"kind": "app", "stacks": stacks, "languages": {}, "manifests": [],
                "files": 1, "truncated": False}
    language = LANG_BY_NAME.get(name) or LANG_BY_EXT.get(path.suffix.lower())
    return {"kind": "file", "stacks": [], "languages": {language: 1} if language else {},
            "manifests": [], "files": 1, "truncated": False}


def _stack(stack_id: str, evidence: Iterable[str]) -> Dict[str, Any]:
    return {"id": stack_id, "name": NAMES[stack_id], "category": CATEGORY[stack_id],
            "evidence": sorted(set(evidence))[:5]}


class _Folder:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.evidence: Dict[str, List[str]] = {}
        self.languages: Dict[str, int] = {}
        self.manifests: List[str] = []
        self.files = 0
        self.truncated = False

    def found(self, stack_id: str, rel: str) -> None:
        self.evidence.setdefault(stack_id, []).append(rel)

    def run(self) -> Dict[str, Any]:
        for directory, folders, names in os.walk(self.root):
            here = Path(directory)
            depth = len(here.relative_to(self.root).parts)
            folders[:] = sorted(f for f in folders if f.lower() not in SKIP_DIRS
                                and not f.startswith(".") or f in (".github",))
            if depth >= MAX_DEPTH:
                folders[:] = []
            for name in sorted(names):
                self.files += 1
                if self.files > MAX_FILES:
                    self.truncated = True
                    break
                rel = (here / name).relative_to(self.root).as_posix()
                self.file(here / name, rel, name)
            if self.truncated:
                break
        self.from_languages()
        stacks = [_stack(stack_id, evidence) for stack_id, evidence in self.evidence.items()]
        stacks.sort(key=lambda s: ORDER[s["id"]])
        return {"kind": "folder", "stacks": stacks,
                "languages": dict(sorted(self.languages.items(), key=lambda kv: -kv[1])),
                "manifests": self.manifests[:50], "files": self.files,
                "truncated": self.truncated}

    def file(self, path: Path, rel: str, name: str) -> None:
        lowered = name.lower()
        if lowered.endswith(APP_SUFFIXES):
            self.found("android-app", rel)
            return
        language = LANG_BY_NAME.get(lowered) or LANG_BY_EXT.get(path.suffix.lower())
        if language and language not in ("config", "data", "html"):
            self.languages[language] = self.languages.get(language, 0) + 1
        if lowered == "package.json":
            self.manifest(rel, self.package_json(path, rel))
        elif lowered == "composer.json":
            self.manifest(rel, self.composer_json(path, rel))
        elif lowered == "artisan":
            self.found("laravel", rel)
        elif lowered in ("requirements.txt", "requirements-dev.txt", "pipfile", "setup.py",
                         "setup.cfg", "pyproject.toml"):
            self.manifest(rel, self.python_manifest(path, rel, lowered))
        elif lowered == "manage.py":
            self.found("django", rel)
        elif lowered in ("build.gradle", "build.gradle.kts"):
            self.manifest(rel, self.gradle(path, rel))
        elif lowered == "androidmanifest.xml":
            self.found("android", rel)
        elif lowered == "pubspec.yaml":
            self.manifest(rel, self.pubspec(path, rel))
        elif re.fullmatch(r"next\.config\.(js|mjs|cjs|ts)", lowered):
            self.found("nextjs", rel)
        elif lowered in ("pom.xml",):
            self.manifest(rel, self.maven(path, rel))

    def manifest(self, rel: str, read: bool) -> None:
        if read:
            self.manifests.append(rel)

    def read(self, path: Path) -> Optional[str]:
        try:
            if path.stat().st_size > MAX_MANIFEST_BYTES:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def package_json(self, path: Path, rel: str) -> bool:
        text = self.read(path)
        try:
            data = json.loads(text) if text else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            return False
        self.found("nodejs", rel)
        names = set()
        for key in ("dependencies", "devDependencies", "peerDependencies"):
            section = data.get(key)
            if isinstance(section, dict):
                names.update(str(n) for n in section)
        for package, stack_id in NODE_PACKAGES.items():
            if package in names:
                self.found(stack_id, rel)
        return True

    def composer_json(self, path: Path, rel: str) -> bool:
        text = self.read(path)
        try:
            data = json.loads(text) if text else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            return False
        self.found("php", rel)
        require = {}
        for key in ("require", "require-dev"):
            if isinstance(data.get(key), dict):
                require.update(data[key])
        if "laravel/framework" in require or "laravel/lumen-framework" in require:
            self.found("laravel", rel)
        return True

    def python_manifest(self, path: Path, rel: str, name: str) -> bool:
        text = self.read(path)
        if text is None:
            return False
        self.found("python", rel)
        if name.startswith("requirements") or name == "pipfile":
            for line in text.splitlines():
                match = _REQUIREMENT.match(line)
                stack_id = PYTHON_PACKAGES.get(match.group(1).lower()) if match else None
                if stack_id:
                    self.found(stack_id, rel)
        else:
            for match in _PYPROJECT_DEP.finditer(text):
                self.found(PYTHON_PACKAGES[match.group(1).lower()], rel)
        return True

    def gradle(self, path: Path, rel: str) -> bool:
        text = self.read(path)
        if text is None:
            return False
        if _ANDROID_PLUGIN.search(text):
            self.found("android", rel)
        if _KOTLIN_PLUGIN.search(text):          # not a .kts file alone (Gradle's own DSL)
            self.found("kotlin", rel)
        if _SPRING.search(text):
            self.found("spring", rel)
        return True

    def maven(self, path: Path, rel: str) -> bool:
        text = self.read(path)
        if text is None:
            return False
        self.found("java", rel)
        if _SPRING.search(text):
            self.found("spring", rel)
        return True

    def pubspec(self, path: Path, rel: str) -> bool:
        text = self.read(path)
        if text is None:
            return False
        if re.search(r"(?m)^\s*flutter\s*:", text):
            self.found("flutter", rel)
        return True

    def from_languages(self) -> None:
        """Stacks that the source files show even without a manifest (MIN_FILES or more
        files of the language, so that a stray script does not name a stack)."""
        least = 1 if sum(self.languages.values()) < 10 else MIN_FILES   # a small project
        def add(stack_id: str, count: int, what: str) -> None:
            if count >= least and stack_id not in self.evidence:
                self.found(stack_id, "%d %s files" % (count, what))
        for stack_id, language in (("kotlin", "kotlin"), ("python", "python"), ("php", "php"),
                                   ("java", "java")):
            add(stack_id, self.languages.get(language, 0), language)
        if "nodejs" not in self.evidence:
            add("javascript", self.languages.get("javascript", 0)
                + self.languages.get("typescript", 0), "JavaScript/TypeScript")
        if "flutter" not in self.evidence:
            add("flutter", self.languages.get("dart", 0), "dart")
