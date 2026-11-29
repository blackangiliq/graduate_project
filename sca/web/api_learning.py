"""The Learning tab of the JSON API: candidates waiting for approval, learned rules, the
rule track record, coverage, and the three learning jobs (from a scan, to fill coverage
gaps, from the reviewer's false positives)."""
from __future__ import annotations

from typing import Any, Dict, List

from .api_scans import start_job
from .jobs import Job
from .routes import Request, bad_request, need, not_found, route


def _client(state):
    from ..ai.providers import make_client
    return make_client(state.ai_config())


def _counted(created: List[Dict[str, Any]]) -> Dict[str, Any]:
    ok = sum(1 for c in created if c.get("status") == "pending")
    return {"created": len(created), "pending": ok, "rejected": len(created) - ok,
            "candidates": [{"id": c.get("id"), "status": c.get("status"),
                            "kind": c.get("kind"), "title": c.get("title", "")}
                           for c in created]}


def _progress(job: Job):
    def progress(message: Any, fraction: float) -> None:
        job.check()
        job.set_progress(fraction)
        job.event("step", str(message))
    return progress


@route("GET", "/api/learning", local=True)
def learning(request: Request) -> Dict[str, Any]:
    from ..engines.rules_engine import load_rules
    from ..learn import feedback, loop, store
    storage = request.state.storage()
    rules = load_rules()
    confidences = {r.id: r.confidence for r in rules}
    stats = storage.rule_stats()
    quarantined = sorted(feedback.quarantined_rules(stats, confidences))
    pending = storage.list_candidates("pending")
    learned = store.read_learned()
    reviews = storage.feedback_rows()
    return {
        "pending": pending,
        "rejected": storage.list_candidates("rejected_auto")[:15],
        "learned": learned,
        "coverage": loop.coverage_matrix(),
        "gaps": loop.all_gaps(),
        "stats": [{"rule": rule_id, "tp": s["tp"], "fp": s["fp"],
                   "confidence": confidences.get(rule_id, 0.6),
                   "adjusted": round(feedback.adjusted_confidence(
                       confidences.get(rule_id, 0.6), s["tp"], s["fp"]), 2),
                   "quarantined": rule_id in quarantined}
                  for rule_id, s in sorted(stats.items(), key=lambda kv: -kv[1]["fp"])],
        "quarantined": quarantined,
        "feedback": reviews,
        "metrics": {"active_rules": len(rules), "learned": len(learned),
                    "pending": len(pending), "reviews": len(reviews),
                    "quarantined": len(quarantined)},
    }


@route("POST", "/api/learning/from-scan", local=True)
def learn_from_scan(request: Request) -> Dict[str, Any]:
    from ..learn import loop
    state = request.state
    sid = need(request.json(), "sid", str, required=True)
    entry = state.results.get(sid)

    def work(job: Job) -> Dict[str, Any]:
        job.event("step", "Reading the project again")
        files = state.results.files(entry, lambda: loop.load_files(
            entry.result.target, bool(entry.options.get("apk_tools"))))
        job.check()
        job.event("step", "Proposing and validating rules")
        created = loop.learn_from_scan(entry.result, files, _client(state), state.storage(),
                                       progress=_progress(job))
        return _counted(created)

    return {"job": start_job(request, "learn", work).id}


@route("POST", "/api/learning/bootstrap", local=True)
def learn_bootstrap(request: Request) -> Dict[str, Any]:
    from ..learn import loop
    from ..walker import CODE_LANGUAGES
    state = request.state
    data = request.json()
    languages = data.get("languages", "all")
    cwes = data.get("cwes")
    if languages != "all" and (not isinstance(languages, list)
                               or any(l not in CODE_LANGUAGES for l in languages)):
        raise bad_request("languages: \"all\" or a list of %s" % ", ".join(CODE_LANGUAGES))
    if cwes is not None and (not isinstance(cwes, list)
                             or not all(isinstance(c, str) for c in cwes)):
        raise bad_request("cwes: a list of CWE ids or null")

    def work(job: Job) -> Dict[str, Any]:
        job.event("step", "Asking the model for rules")
        created = loop.bootstrap_all(_client(state), state.storage(),
                                     None if languages == "all" else languages, cwes,
                                     progress=_progress(job))
        return _counted(created)

    return {"job": start_job(request, "bootstrap", work).id}


@route("POST", "/api/learning/from-feedback", local=True)
def learn_from_feedback(request: Request) -> Dict[str, Any]:
    from ..learn import loop
    state = request.state

    def work(job: Job) -> Dict[str, Any]:
        job.event("step", "Proposing and validating exclusions")
        return _counted(loop.learn_from_feedback(_client(state), state.storage()))

    return {"job": start_job(request, "learn", work).id}


@route("POST", "/api/learning/<cid>/approve", local=True)
def approve(request: Request) -> Dict[str, Any]:
    from ..learn import store
    try:
        candidate = store.approve(request.state.storage(), request.params["cid"])
    except KeyError as exc:
        raise not_found(str(exc).strip("'\""))
    except ValueError as exc:
        raise bad_request(str(exc))
    return {"ok": True, "id": candidate.get("id"), "status": "approved"}


@route("POST", "/api/learning/<cid>/reject", local=True)
def reject(request: Request) -> Dict[str, Any]:
    from ..learn import store
    try:
        store.reject(request.state.storage(), request.params["cid"])
    except KeyError as exc:
        raise not_found(str(exc).strip("'\""))
    return {"ok": True, "id": request.params["cid"], "status": "rejected"}


@route("DELETE", "/api/learning/learned/<rule_id>", local=True, body="none")
def remove_learned(request: Request) -> Dict[str, Any]:
    from ..learn import store
    if not store.remove_learned_rule(request.params["rule_id"]):
        raise not_found("No learned rule %s" % request.params["rule_id"])
    return {"ok": True}
