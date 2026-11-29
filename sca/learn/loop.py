"""The learning loop.

    scan with the static engines
        |
    LLM deep scan finds a vulnerability that no rule reported  ---->  propose a NEW RULE
    LLM (or the reviewer) says a rule's finding is false       ---->  propose an EXCLUSION
        |
    automatic validation (validate.py); on failure the reasons are sent back to the
    model once so it can correct itself
        |
    candidate waits as "pending"  -->  human approves  -->  learned/rules.yaml
        |
    the next scan finds the same weakness statically: fast, offline, without the LLM

`bootstrap` fills gaps without a project: for a language and weakness that have no rule,
the model writes one from its own knowledge. Such rules have weaker evidence and are
labelled as bootstrap candidates.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from ..ai import llm as llm_module
from ..cwe import canonical
from ..engines import rules_engine, secrets
from ..flutter import APP_SUFFIXES, load_app
from ..flutter.context import ORIGIN_DECODED, ORIGIN_DECOMPILED, ORIGIN_RECOVERED, RULES_ORIGINS
from ..models import Finding, ScanResult
from ..splitinput import is_packaged_zip, scan_root
from ..storage import Storage
from ..walker import CODE_LANGUAGES, RULE_LANGUAGE, SourceFile, walk_project
from . import propose, store, validate

ProgressFn = Callable[[str, float], None]
ATTEMPTS = 2                 # one proposal + one self-correction
FP_CONFIDENCE = 0.8          # LLM confidence needed to learn an exclusion from its verdict

WEB_CWES = ["CWE-89", "CWE-78", "CWE-79", "CWE-95", "CWE-22", "CWE-502", "CWE-327",
            "CWE-338", "CWE-295", "CWE-601", "CWE-918"]
# Android code (Java and Kotlin) also gets the platform weaknesses: WebView, intents, storage
ANDROID_CWES = WEB_CWES + ["CWE-926", "CWE-749", "CWE-312", "CWE-532", "CWE-319"]
BOOTSTRAP_CWES = {"java": ANDROID_CWES, "kotlin": ANDROID_CWES}
# the files of an app package that rules can be learned from and checked against: decoded
# text, recovered Dart source and decompiled Java (not strings dumps or summaries)
APP_ORIGINS = (ORIGIN_DECODED, ORIGIN_RECOVERED, ORIGIN_DECOMPILED)


def load_files(target: str, apk_tools: bool = False) -> List[SourceFile]:
    """Read the project again and mask its secrets (needed to learn after a scan). For an
    app package: its decoded, recovered and decompiled files (apk_tools as in the scan, so
    that jadx's earlier output is found again)."""
    path = Path(target).expanduser()
    with scan_root(path) as root:
        if root.is_file() and (root.suffix.lower() in APP_SUFFIXES or
                               root.suffix.lower() == ".zip" and is_packaged_zip(root)):
            files = [sf for sf in load_app(root, use_tools=apk_tools).files
                     if sf.origin in APP_ORIGINS]
        else:
            files = list(walk_project(str(root)))
    secrets.scan(files)
    return files


def _exists(storage: Storage, candidate: Dict[str, Any]) -> bool:
    """True if an equal candidate is already pending or approved."""
    fingerprint = (candidate.get("evidence") or {}).get("fingerprint")
    for other in storage.list_candidates():
        if other["status"] not in ("pending", "approved"):
            continue
        if other["id"] == candidate["id"]:
            return True
        if fingerprint and other.get("kind") == candidate.get("kind") and \
                (other.get("evidence") or {}).get("fingerprint") == fingerprint:
            return True
    return False


def _propose_and_validate(make: Callable[[Optional[Dict[str, Any]]], Dict[str, Any]],
                          files: Optional[List[SourceFile]], storage: Storage
                          ) -> Optional[Dict[str, Any]]:
    """Ask for a candidate, validate it, and give the model one chance to correct it."""
    candidate: Optional[Dict[str, Any]] = None
    for _ in range(ATTEMPTS):
        candidate = make(candidate)
        candidate["validation"] = validate.validate(candidate, files, storage)
        if candidate["validation"]["passed"]:
            break
    assert candidate is not None
    candidate["status"] = "pending" if candidate["validation"]["passed"] else "rejected_auto"
    if candidate["status"] == "pending" and _exists(storage, candidate):
        return None
    earlier = storage.get_candidate(candidate["id"])
    if earlier and earlier.get("status") in ("approved", "rejected"):
        return None                         # a human decided about this rule already
    storage.save_candidate(candidate)
    return candidate


def learn_from_scan(result: ScanResult, files: List[SourceFile], client: Any, storage: Storage,
                    max_candidates: int = 20, progress: Optional[ProgressFn] = None
                    ) -> List[Dict[str, Any]]:
    """Turn what the LLM taught us in this scan into rule candidates."""
    progress = progress or (lambda message, fraction: None)
    # rules never read strings dumps, summaries or placeholders of an app, so a candidate is
    # neither learned from nor checked against them
    files = [sf for sf in files if sf.origin in RULES_ORIGINS]
    by_rel = {sf.rel: sf for sf in files}
    regex_rules = {r.id: r for r in rules_engine.load_rules()}
    done = {(c.get("evidence") or {}).get("fingerprint") for c in storage.list_candidates()
            if c["status"] in ("pending", "approved")}

    # 1. vulnerabilities found only by the LLM and confirmed by its second pass -> new rule
    new_rule_targets = [
        f for f in result.findings
        if f.engines == ["llm"] and f.status == "open" and f.ai_verdict == "true_positive"
        and f.file in by_rel and f.fingerprint not in done]
    # 2. findings of a regex rule judged false by the LLM or the reviewer -> exclusion
    exclusion_targets = []
    for finding in result.findings:
        false_positive = finding.user_verdict == "false_positive" or (
            finding.ai_verdict == "false_positive"
            and (finding.ai_confidence or 0) >= FP_CONFIDENCE
            and finding.user_verdict != "true_positive")
        rule = next((regex_rules[r] for r in finding.rule_ids if r in regex_rules), None)
        if false_positive and rule is not None and finding.fingerprint not in done:
            exclusion_targets.append((finding, rule))

    jobs: List[Callable[[Optional[Dict[str, Any]]], Dict[str, Any]]] = []
    for finding in new_rule_targets:
        jobs.append(lambda prev, f=finding: propose.propose_rule(client, f, by_rel[f.file], prev))
    for finding, rule in exclusion_targets:
        jobs.append(lambda prev, f=finding, r=rule:
                    propose.propose_exclude(client, f, r, by_rel.get(f.file), prev))
    jobs = jobs[:max_candidates]

    created: List[Dict[str, Any]] = []
    errors = 0
    for index, job in enumerate(jobs):
        progress("Learning %d/%d" % (index + 1, len(jobs)), index / max(1, len(jobs)))
        try:
            candidate = _propose_and_validate(job, files, storage)
        except llm_module.LLMError:
            errors += 1
            if errors >= 3:
                break
            continue
        if candidate is not None:
            created.append(candidate)
    progress("Done", 1.0)
    return created


def learn_from_feedback(client: Any, storage: Storage, max_candidates: int = 20
                        ) -> List[Dict[str, Any]]:
    """Propose exclusions for the false positives the reviewer has dismissed so far."""
    regex_rules = {r.id: r for r in rules_engine.load_rules()}
    done = {(c.get("evidence") or {}).get("fingerprint") for c in storage.list_candidates()
            if c["status"] in ("pending", "approved")}
    created: List[Dict[str, Any]] = []
    for row in storage.feedback_rows():
        if len(created) >= max_candidates:
            break
        if row["verdict"] != "fp" or row["fingerprint"] in done:
            continue
        rule = next((regex_rules[r] for r in row["rule_ids"] if r in regex_rules), None)
        if rule is None:
            continue
        finding = Finding(rule_id=rule.id, title=row.get("title") or rule.title,
                          file=row.get("file") or "", line=1, cwe=row.get("cwe") or rule.cwe,
                          snippet=row.get("snippet") or "", context=row.get("snippet") or "",
                          language=row.get("language") or "", user_verdict="false_positive")
        try:
            candidate = _propose_and_validate(
                lambda prev, f=finding, r=rule: propose.propose_exclude(client, f, r, None, prev),
                None, storage)
        except llm_module.LLMError:
            break
        if candidate is not None:
            # keep the reviewer's fingerprint so the same row is not proposed twice
            candidate["evidence"]["fingerprint"] = row["fingerprint"]
            storage.save_candidate(candidate)
            created.append(candidate)
    return created


def coverage_matrix() -> Dict[str, Dict[str, int]]:
    """language -> {CWE: number of active rules}. Python also has the AST engine. A rule
    that names its files (CI scripts, firestore.rules ...) covers those files, not the
    language, so it is not counted."""
    matrix: Dict[str, Dict[str, int]] = {language: {} for language in CODE_LANGUAGES}
    for rule in rules_engine.load_rules():
        if rule.files:
            continue
        for language in CODE_LANGUAGES:
            if {language, RULE_LANGUAGE.get(language, language)} & set(rule.languages):
                cwe = canonical(rule.cwe)
                matrix[language][cwe] = matrix[language].get(cwe, 0) + 1
    return matrix


def coverage_gaps(language: str, cwes: Optional[Sequence[str]] = None) -> List[str]:
    """The weaknesses that have no rule for this language yet."""
    if language == "python" and not cwes:
        return []            # Python is analysed by the AST engine, not by pattern rules
    wanted = [canonical(c) for c in (cwes or BOOTSTRAP_CWES.get(language, WEB_CWES))]
    covered = coverage_matrix().get(language, {})
    return [cwe for cwe in wanted if cwe and not covered.get(cwe)]


def bootstrap(client: Any, storage: Storage, language: str,
              cwes: Optional[Sequence[str]] = None, progress: Optional[ProgressFn] = None
              ) -> List[Dict[str, Any]]:
    """Ask the model for rules that fill the coverage gaps of one language."""
    progress = progress or (lambda message, fraction: None)
    if language not in CODE_LANGUAGES:
        raise ValueError("Unknown language: %s" % language)
    gaps = coverage_gaps(language, cwes)
    created: List[Dict[str, Any]] = []
    errors = 0
    for index, cwe in enumerate(gaps):
        progress("Bootstrap %s %s (%d/%d)" % (language, cwe, index + 1, len(gaps)),
                 index / max(1, len(gaps)))
        try:
            candidate = _propose_and_validate(
                lambda prev, c=cwe: propose.propose_bootstrap_rule(client, language, c, prev),
                None, storage)
        except llm_module.LLMError:
            errors += 1
            if errors >= 3:
                break
            continue
        if candidate is not None:
            created.append(candidate)
    progress("Done", 1.0)
    return created


def all_gaps(languages: Optional[Sequence[str]] = None,
             cwes: Optional[Sequence[str]] = None) -> Dict[str, List[str]]:
    """language -> weaknesses without a rule, for every language that has a gap."""
    out: Dict[str, List[str]] = {}
    for language in languages or CODE_LANGUAGES:
        gaps = coverage_gaps(language, cwes)
        if gaps:
            out[language] = gaps
    return out


def bootstrap_all(client: Any, storage: Storage, languages: Optional[Sequence[str]] = None,
                  cwes: Optional[Sequence[str]] = None, progress: Optional[ProgressFn] = None
                  ) -> List[Dict[str, Any]]:
    """Fill the coverage gaps of every language (or of the given ones) in one run."""
    created: List[Dict[str, Any]] = []
    for language in all_gaps(languages, cwes):
        created += bootstrap(client, storage, language, cwes, progress)
    return created


def learn_until_stable(target: str, client: Any, storage: Storage, scan: Callable[[], Any],
                       rounds: int = 3, approve: bool = False, max_candidates: int = 20,
                       progress: Optional[ProgressFn] = None) -> List[Dict[str, Any]]:
    """Repeat "deep scan -> learn" until a round teaches nothing new (or ``rounds`` is
    reached). ``scan`` runs one deep scan and returns (result, files).

    After each round the validated rules must become active before the next round can find
    anything new: with ``approve`` they are activated automatically (only rules learned from
    real code qualify), otherwise the loop stops after the first round and waits for the
    reviewer."""
    report: List[Dict[str, Any]] = []
    for number in range(1, max(1, rounds) + 1):
        result, files = scan()
        created = learn_from_scan(result, files, client, storage, max_candidates, progress)
        pending = [c for c in created if c["status"] == "pending"]
        approved = auto_approve(storage, created) if approve else []
        report.append({"round": number, "created": created, "pending": len(pending),
                       "approved": approved, "llm": result.ai.get("llm", "")})
        if not approved:
            break     # nothing new became active, so another round would find the same
    return report


def auto_approve(storage: Storage, candidates: List[Dict[str, Any]]) -> List[str]:
    """Approve validated candidates without a human. Only scan-derived rules qualify: they
    have real evidence. Bootstrap rules and exclusions always wait for a person."""
    approved = []
    for candidate in candidates:
        if candidate["status"] == "pending" and candidate.get("kind") == "rule" \
                and candidate.get("origin") == "scan":
            store.approve(storage, candidate["id"])
            approved.append(candidate["id"])
    return approved
