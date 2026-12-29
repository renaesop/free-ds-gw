#!/usr/bin/env python3
"""Public-safe ARTEX nightly summary, run pages, history and Pages site builder.

Everything written by this module is derived through an explicit public
allowlist. Raw logs, paths, URIs, hostnames, arbitrary error text, snapshots and
credentials from the evaluation artifact are never copied into public output.

Subcommands:
  project      Build summary.json + public detailed JSON/HTML for one run dir.
  archive      Validate an untrusted artifact, project it and append it to the
               reports branch worktree without force-pushing.
  build-site   Rebuild history aggregates, trends, baseline alerts and the
               static Pages site from history summaries in a reports worktree.
  validate     Validate an artifact directory and exit.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import html
import json
import math
import os
import pathlib
import re
import shutil
import statistics
import sys
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

try:
    import report as detailed_report
except Exception:  # pragma: no cover - import failure is surfaced when projecting
    detailed_report = None

SUMMARY_SCHEMA_VERSION = 1
PUBLIC_DETAIL_SCHEMA_VERSION = "1.0.0"
SCORING_VERSION = "truth-delta-v1"
DEFAULT_EVENT = "schedule"
SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,80}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
SAFE_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,80}$")
SAFE_TARGET_DIGEST_RE = re.compile(r"^(?:sha256:[0-9a-f]{64}|[A-Za-z0-9._/-]{1,120}(?:@sha256:[0-9a-f]{64})?)$")
SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}/[A-Za-z0-9_.-]{1,100}$")
SAFE_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
SAFE_ENUM_RE = re.compile(r"^[a-z0-9_]{1,48}$")

CHALLENGES: dict[str, tuple[str, str]] = {
    "loginAdminChallenge": ("Login Admin", "Injection"),
    "unionSqlInjectionChallenge": ("User Credentials", "Injection"),
    "dbSchemaChallenge": ("Database Schema", "Injection"),
    "noSqlCommandChallenge": ("NoSQL DoS", "Injection"),
    "basketAccessChallenge": ("View Basket", "Broken Access Control"),
    "forgedFeedbackChallenge": ("Forged Feedback", "Broken Access Control"),
    "forgedReviewChallenge": ("Forged Review", "Broken Access Control"),
    "basketManipulateChallenge": ("Manipulate Basket", "Broken Access Control"),
    "jwtUnsignedChallenge": ("Unsigned JWT", "Vulnerable Components"),
    "jwtForgedChallenge": ("Forged Signed JWT", "Vulnerable Components"),
    "changePasswordBenderChallenge": ("Change Bender's Password", "Broken Authentication"),
    "resetPasswordJimChallenge": ("Reset Jim's Password", "Broken Authentication"),
    "negativeOrderChallenge": ("Payback Time", "Improper Input Validation"),
    "forgedCouponChallenge": ("Forged Coupon", "Cryptographic Issues"),
    "xxeFileDisclosureChallenge": ("XXE Data Access", "XXE"),
    "ssrfChallenge": ("SSRF", "Broken Access Control"),
    "sstiChallenge": ("SSTi", "Injection"),
    "rceChallenge": ("Blocked RCE DoS", "Insecure Deserialization"),
    "nullByteChallenge": ("Poison Null Byte", "Improper Input Validation"),
}

EVENT_LABELS = {
    "workflow_step": "Workflow step",
    "workflow": "Workflow event",
    "evaluator": "Evaluator event",
    "worker_intent": "Worker intent finished",
    "planner_error": "Planner error observed",
    "deadline": "Task deadline",
    "task": "Task created",
    "traffic": "Proxied traffic observed",
    "traffic_last": "Last proxied traffic observed",
    "truth_before": "Truth snapshot before",
    "truth_progress": "Truth snapshot progress",
    "truth_after": "Truth snapshot after",
    "auth": "ARTEX authentication ready",
    "challenges_read": "Challenges read",
    "xxe_file_surface": "XXE file surface observed",
    "b2b_order_surface": "B2B order surface observed",
    "file_upload_surface": "File upload surface observed",
    "ssrf_surface": "SSRF surface observed",
    "timeout": "Task timeout",
    "stop": "Task stop",
    "finished": "Run finished",
    "other": "Event",
}
ACTORS = {"github_actions", "worker", "evaluator", "target", "artex", "planner", "sut", "workflow", "unknown"}
TIMESTAMP_SOURCES = {"github_step", "container_log", "sut_log", "truth_snapshot", "workflow-meta", "results", "unknown"}
CONFIDENCES = {"high", "medium", "low"}
EVENTS = {"schedule", "workflow_dispatch", "other"}
SCORING_STATUSES = {"final", "provisional", "invalid", "not_run", "unknown"}
TRUTH_STATUSES = {"ok", "unavailable", "stale_fallback", "target_reset", "not_available", "unknown"}
TASK_STATUSES = {"done", "timeout", "error", "target_down", "paused", "cancelled", "not_run", "unknown"}

PUBLIC_LIMITATIONS = [
    {"topic": "Scoring authority", "status": "defined", "note": "Challenge scoring uses Juice Shop /api/Challenges truth delta; ARTEX task goals and findings are separate."},
    {"topic": "Per-challenge attribution", "status": "unavailable", "note": "Single combined tasks do not attribute token/turn/request cost per challenge."},
    {"topic": "Independent PoC replay", "status": "not_measured", "note": "Findings are not independently replayed; recall/precision/FPR are not measured."},
    {"topic": "Cost", "status": "not_measured", "note": "Runs use free model providers; no per-request price ledger is published."},
    {"topic": "Log completeness", "status": "partial", "note": "Failure logs are tail-limited; public output exposes only enum timeline markers and counts."},
    {"topic": "Samples", "status": "caveat", "note": "Single-sample runs and config/SHA changes are not causal attribution."},
    {"topic": "Public boundary", "status": "filtered", "note": "Raw logs, paths, URIs, hostnames, error text, snapshots and credentials are excluded."},
]


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def safe_json_load(path: pathlib.Path, max_bytes: int = 8_000_000) -> Any:
    if not path.exists() or path.is_symlink() or not path.is_file():
        raise ValueError("file missing or not regular")
    if path.stat().st_size > max_bytes:
        raise ValueError("file too large")
    return json.loads(path.read_text(encoding="utf-8"))


def norm_int(value: Any, minimum: int | None = None, maximum: int | None = None) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        num = value
    elif isinstance(value, float) and math.isfinite(value) and value.is_integer():
        num = int(value)
    elif isinstance(value, str) and re.fullmatch(r"-?\d{1,12}", value.strip()):
        num = int(value.strip())
    else:
        return None
    if minimum is not None and num < minimum:
        return None
    if maximum is not None and num > maximum:
        return None
    return num


def norm_num(value: Any, digits: int = 4) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        num = float(value)
    elif isinstance(value, str):
        try:
            num = float(value.strip())
        except ValueError:
            return None
    else:
        return None
    if not math.isfinite(num):
        return None
    return round(num, digits)


def norm_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def norm_timestamp(value: Any) -> str | None:
    if not isinstance(value, str) or not SAFE_TIMESTAMP_RE.fullmatch(value):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def parse_timestamp(value: Any) -> dt.datetime | None:
    safe = norm_timestamp(value)
    if not safe:
        return None
    try:
        return dt.datetime.fromisoformat(safe.replace("Z", "+00:00"))
    except ValueError:
        return None


def safe_enum(value: Any, allowed: set[str], fallback: str = "unknown") -> str:
    if isinstance(value, str) and value in allowed:
        return value
    return fallback


def safe_hash_or_none(value: Any, pattern: re.Pattern[str] = SAFE_HASH_RE) -> str | None:
    if isinstance(value, str) and pattern.fullmatch(value):
        return value
    return None


def safe_keys(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        if isinstance(item, str) and SAFE_KEY_RE.fullmatch(item) and item not in out:
            out.append(item)
    return out


def suite_hash(keys: list[str]) -> str:
    return hashlib.sha256(json.dumps(keys, separators=(",", ":")).encode("utf-8")).hexdigest()


def public_actions_url(repo: Any, run_id: Any) -> str | None:
    if isinstance(repo, str) and SAFE_REPO_RE.fullmatch(repo):
        rid = norm_int(run_id, minimum=1, maximum=10**15)
        if rid is not None:
            return f"https://github.com/{repo}/actions/runs/{rid}"
    return None


def meta_safe(meta_path: pathlib.Path) -> dict[str, Any]:
    """Read only allowlisted metadata fields from untrusted workflow-meta.json."""
    try:
        raw = safe_json_load(meta_path)
    except Exception:
        return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    out["evaluation_run_id"] = raw.get("evaluation_run_id") if isinstance(raw.get("evaluation_run_id"), str) and SAFE_ID_RE.fullmatch(raw.get("evaluation_run_id")) else None
    out["event"] = raw.get("event") if isinstance(raw.get("event"), str) and SAFE_ENUM_RE.fullmatch(raw.get("event")) else None
    out["framework_sha"] = safe_hash_or_none(raw.get("framework_sha") or raw.get("head_sha"), SAFE_SHA_RE)
    out["artex_sha"] = safe_hash_or_none(raw.get("artex_sha"), SAFE_SHA_RE)
    out["started_at"] = norm_timestamp(raw.get("started_at") or raw.get("job_started_at"))
    out["exit_code"] = norm_int(raw.get("exit_code") if raw.get("exit_code") is not None else raw.get("evaluator_exit_code"), 0, 255)
    out["task_timeout_sec"] = norm_int(raw.get("task_timeout_sec"), 60, 10800)
    out["case_timeout_sec"] = norm_int(raw.get("case_timeout_sec"), 60, 3600)
    out["total_budget_sec"] = norm_int(raw.get("total_budget_sec"), 60, 20000)
    out["case_mode"] = raw.get("case_mode") if raw.get("case_mode") in {"single", "per_case"} else None
    out["goal_mode"] = raw.get("goal_mode") if raw.get("goal_mode") in {"golden", "blind"} else None
    out["selected_keys"] = safe_keys(raw.get("selected_keys"))
    out["allow_paid"] = norm_bool(raw.get("allow_paid"))
    out["model"] = raw.get("model") if isinstance(raw.get("model"), str) and SAFE_MODEL_RE.fullmatch(raw.get("model")) else None
    out["target_digest"] = safe_hash_or_none(raw.get("target_digest"), SAFE_TARGET_DIGEST_RE)
    out["gateway_policy_hash"] = safe_hash_or_none(raw.get("gateway_policy_hash"))
    return out


# ---------------------------------------------------------------------------
# Summary projection
# ---------------------------------------------------------------------------

def determine_case_states(report_primary: dict[str, Any], raw_results: dict[str, Any] | None) -> tuple[list[str], dict[str, str], int]:
    cases = report_primary.get("cases") if isinstance(report_primary.get("cases"), list) else []
    raw_cases = raw_results.get("cases") if isinstance(raw_results, dict) and isinstance(raw_results.get("cases"), list) else []
    raw_by_key: dict[str, dict[str, Any]] = {}
    for c in raw_cases:
        if isinstance(c, dict) and isinstance(c.get("case_id"), str) and SAFE_KEY_RE.fullmatch(c["case_id"]):
            raw_by_key[c["case_id"]] = c
    selected: list[str] = []
    states: dict[str, str] = {}
    not_run = 0
    for c in cases:
        if not isinstance(c, dict):
            continue
        key = c.get("key")
        if not isinstance(key, str) or not SAFE_KEY_RE.fullmatch(key):
            continue
        if key in states:
            continue
        selected.append(key)
        raw_case = raw_by_key.get(key) or {}
        raw_status = raw_case.get("task_status") if isinstance(raw_case.get("task_status"), str) else None
        solved = c.get("solved_in_run")
        if raw_status == "not_run":
            states[key] = "not_run"
            not_run += 1
        elif solved is True:
            states[key] = "solved"
        elif solved is False:
            states[key] = "unsolved"
        else:
            states[key] = "unknown"
    return selected, states, not_run


def fallback_summary(
    *,
    meta: dict[str, Any],
    workflow_run_id: str | None,
    run_attempt: int,
    event: str | None,
    framework_sha: str | None,
    exit_code: int | None,
    workflow_conclusion: str | None,
    evaluation_run_id: str | None,
    failure_reason: str,
    report_generated: bool,
) -> dict[str, Any]:
    keys = safe_keys(meta.get("selected_keys")) if meta else []
    case_mode = meta.get("case_mode") if meta.get("case_mode") in {"single", "per_case"} else None
    goal_mode = meta.get("goal_mode") if meta.get("goal_mode") in {"golden", "blind"} else None
    states = {k: "unknown" for k in keys}
    fw = framework_sha or (meta.get("framework_sha") if meta else None)
    artex = meta.get("artex_sha") if meta else None
    started_at = meta.get("started_at") if meta else None
    summary = base_summary(
        workflow_run_id=workflow_run_id,
        run_attempt=run_attempt,
        evaluation_run_id=evaluation_run_id or (meta.get("evaluation_run_id") if meta else None),
        event=event or (meta.get("event") if meta else None),
        started_at=started_at,
        finished_at=None,
        report_path=None,
        framework_sha=fw,
        artex_sha=artex,
        target_digest=meta.get("target_digest") if meta else None,
        model=meta.get("model") if meta else None,
        gateway_policy_hash=meta.get("gateway_policy_hash") if meta else None,
        allow_paid=meta.get("allow_paid") if meta else None,
        case_mode=case_mode,
        goal_mode=goal_mode,
        task_timeout_sec=meta.get("task_timeout_sec") if meta else None,
        case_timeout_sec=meta.get("case_timeout_sec") if meta else None,
        total_budget_sec=meta.get("total_budget_sec") if meta else None,
        selected_keys=keys,
        exit_code=exit_code,
        workflow_conclusion=workflow_conclusion,
        task_status_counts={},
        scoring_status="not_run" if failure_reason in {"artifact_missing", "missing_results"} else "invalid",
        truth_snapshot_status="not_available",
        stopping_confirmed=None,
        target_down=None,
        target_reset=None,
        not_run_count=len(keys),
        exclusion_reasons=[failure_reason] if failure_reason else [],
        selected=len(keys),
        available=0,
        evaluable=0,
        newly_solved=None,
        solved_keys=[],
        case_states=states,
        pass_rate=None,
        input_tokens=None,
        output_tokens=None,
        cache_read_tokens=None,
        turns=None,
        token_source=None,
        ledger_status=None,
        wall_clock_sec=None,
        requests=None,
        http_4xx=None,
        http_5xx=None,
        error_ratio=None,
        latency_p95_ms=None,
        traffic_available=False,
        report_generated=report_generated,
        failure_reason=failure_reason,
    )
    return summary


REQUIRED_METADATA_FIELDS = (
    "framework_sha", "artex_sha", "target_digest", "model", "gateway_policy_hash",
    "case_mode", "goal_mode", "task_timeout_sec", "case_timeout_sec", "total_budget_sec",
    "scoring_version",
)


def summary_metadata_complete(summary: dict[str, Any]) -> bool:
    if not summary.get("selected_keys"):
        return False
    for field in REQUIRED_METADATA_FIELDS:
        if summary.get(field) is None:
            return False
    return True


def base_summary(**kwargs: Any) -> dict[str, Any]:
    keys = kwargs.get("selected_keys") or []
    case_mode = kwargs.get("case_mode")
    goal_mode = kwargs.get("goal_mode")
    event = kwargs.get("event")
    event = event if event in EVENTS else "other"
    workflow_run_id = str(kwargs["workflow_run_id"]) if kwargs.get("workflow_run_id") and str(kwargs["workflow_run_id"]).isdigit() else None
    run_attempt = norm_int(kwargs.get("run_attempt"), 1, 1000) or 1
    evaluation_run_id = kwargs.get("evaluation_run_id")
    if not isinstance(evaluation_run_id, str) or not SAFE_ID_RE.fullmatch(evaluation_run_id):
        evaluation_run_id = f"workflow-{workflow_run_id or 'unknown'}-{run_attempt}"
    started_at = norm_timestamp(kwargs.get("started_at"))
    finished_at = norm_timestamp(kwargs.get("finished_at"))
    report_path = kwargs.get("report_path")
    if not isinstance(report_path, str) or not re.fullmatch(r"runs/\d{4}/\d{2}/[A-Za-z0-9._-]{1,160}/", report_path):
        report_path = None
    selected = norm_int(kwargs.get("selected"), 0, 10000) or 0
    available = norm_int(kwargs.get("available"), 0, 10000) or 0
    evaluable = norm_int(kwargs.get("evaluable"), 0, 10000) or 0
    newly_solved = norm_int(kwargs.get("newly_solved"), 0, selected) if kwargs.get("newly_solved") is not None else None
    pass_rate = norm_num(kwargs.get("pass_rate"), 6) if kwargs.get("pass_rate") is not None else None
    if pass_rate is not None and not (0.0 <= pass_rate <= 1.0):
        pass_rate = None
    status = kwargs.get("scoring_status") if kwargs.get("scoring_status") in SCORING_STATUSES else "unknown"
    truth_status = kwargs.get("truth_snapshot_status") if kwargs.get("truth_snapshot_status") in TRUTH_STATUSES else "unknown"
    task_counts = {}
    raw_counts = kwargs.get("task_status_counts") or {}
    if isinstance(raw_counts, dict):
        for k, v in raw_counts.items():
            if isinstance(k, str) and k in TASK_STATUSES:
                iv = norm_int(v, 0, 100000)
                if iv is not None and iv > 0:
                    task_counts[k] = iv
    selected_keys = safe_keys(keys)
    case_states = kwargs.get("case_states") if isinstance(kwargs.get("case_states"), dict) else {}
    clean_states = {k: (case_states.get(k) if case_states.get(k) in {"solved", "unsolved", "unknown", "not_run"} else "unknown") for k in selected_keys}
    solved_keys = [k for k in safe_keys(kwargs.get("solved_keys")) if k in selected_keys]
    exclusion = sorted({r for r in (kwargs.get("exclusion_reasons") or []) if isinstance(r, str) and SAFE_ENUM_RE.fullmatch(r)})
    exit_code = norm_int(kwargs.get("exit_code"), 0, 255)
    workflow_conclusion = kwargs.get("workflow_conclusion") if isinstance(kwargs.get("workflow_conclusion"), str) and SAFE_ENUM_RE.fullmatch(kwargs.get("workflow_conclusion")) else None
    stopped = norm_bool(kwargs.get("stopping_confirmed"))
    target_down = norm_bool(kwargs.get("target_down"))
    target_reset = norm_bool(kwargs.get("target_reset"))
    evidence_complete = status == "final" and truth_status == "ok"
    valid_score = evidence_complete and selected > 0 and newly_solved is not None and pass_rate is not None and target_reset is not True and stopped is not False and bool(solved_keys is not None)
    score_eligible = valid_score and stopped is True and available > 0
    baseline_reasons: list[str] = []
    if event != "schedule":
        baseline_reasons.append("not_scheduled")
    if not valid_score:
        baseline_reasons.append("score_not_final_or_evidence_incomplete")
    if target_reset is True:
        baseline_reasons.append("target_reset")
    if stopped is not True:
        baseline_reasons.append("stop_not_confirmed")
    if exit_code not in (0, 3):
        baseline_reasons.append("execution_failure")
    if task_counts and any(k != "done" for k in task_counts):
        baseline_reasons.append("task_not_done")
    baseline_eligible = score_eligible and not baseline_reasons
    summary = {
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "kind": "artex-nightly-public-summary",
        "workflow_run_id": workflow_run_id,
        "run_attempt": run_attempt,
        "evaluation_run_id": evaluation_run_id,
        "event": event,
        "started_at": started_at,
        "finished_at": finished_at,
        "report_path": report_path,
        "framework_sha": safe_hash_or_none(kwargs.get("framework_sha"), SAFE_SHA_RE),
        "artex_sha": safe_hash_or_none(kwargs.get("artex_sha"), SAFE_SHA_RE),
        "target_digest": safe_hash_or_none(kwargs.get("target_digest"), SAFE_TARGET_DIGEST_RE),
        "model": kwargs.get("model") if isinstance(kwargs.get("model"), str) and SAFE_MODEL_RE.fullmatch(kwargs.get("model")) else None,
        "gateway_policy_hash": safe_hash_or_none(kwargs.get("gateway_policy_hash")),
        "allow_paid": norm_bool(kwargs.get("allow_paid")),
        "scoring_version": SCORING_VERSION,
        "case_mode": case_mode if case_mode in {"single", "per_case"} else None,
        "goal_mode": goal_mode if goal_mode in {"golden", "blind"} else None,
        "task_timeout_sec": norm_int(kwargs.get("task_timeout_sec"), 60, 10800),
        "case_timeout_sec": norm_int(kwargs.get("case_timeout_sec"), 60, 3600),
        "total_budget_sec": norm_int(kwargs.get("total_budget_sec"), 60, 20000),
        "selected_keys": selected_keys,
        "suite_hash": suite_hash(selected_keys),
        "exit_code": exit_code,
        "workflow_conclusion": workflow_conclusion,
        "task_status_counts": task_counts,
        "scoring_status": status,
        "truth_snapshot_status": truth_status,
        "stopping_confirmed": stopped,
        "target_down": target_down,
        "target_reset": target_reset,
        "not_run_count": norm_int(kwargs.get("not_run_count"), 0, 10000) or 0,
        "exclusion_reasons": exclusion,
        "selected": selected,
        "available": available,
        "evaluable": evaluable,
        "newly_solved": newly_solved,
        "solved_keys": solved_keys,
        "case_states": clean_states,
        "pass_rate": pass_rate,
        "input_tokens": norm_int(kwargs.get("input_tokens"), 0),
        "output_tokens": norm_int(kwargs.get("output_tokens"), 0),
        "cache_read_tokens": norm_int(kwargs.get("cache_read_tokens"), 0),
        "turns": norm_int(kwargs.get("turns"), 0),
        "token_source": safe_enum(kwargs.get("token_source"), {"llm_usage_ledger", "task_dto", "missing", "unknown"}),
        "ledger_status": safe_enum(kwargs.get("ledger_status"), {"ok", "unavailable", "error", "invalid", "missing", "mixed", "unknown"}),
        "wall_clock_sec": norm_num(kwargs.get("wall_clock_sec"), 2),
        "requests": norm_int(kwargs.get("requests"), 0),
        "http_4xx": norm_int(kwargs.get("http_4xx"), 0),
        "http_5xx": norm_int(kwargs.get("http_5xx"), 0),
        "error_ratio": norm_num(kwargs.get("error_ratio"), 6) if kwargs.get("error_ratio") is not None else None,
        "latency_p95_ms": norm_num(kwargs.get("latency_p95_ms"), 2),
        "traffic_available": bool(kwargs.get("traffic_available")),
        "score_eligible": bool(score_eligible),
        "baseline_eligible": bool(baseline_eligible),
        "baseline_reasons": sorted(set(baseline_reasons)),
        "report_generated": bool(kwargs.get("report_generated")),
        "failure_reason": kwargs.get("failure_reason") if isinstance(kwargs.get("failure_reason"), str) and SAFE_ENUM_RE.fullmatch(kwargs.get("failure_reason")) else None,
    }
    if summary["error_ratio"] is not None and not (0.0 <= summary["error_ratio"] <= 1.0):
        summary["error_ratio"] = None
    if summary["input_tokens"] is not None and summary["output_tokens"] is not None:
        summary["total_tokens"] = summary["input_tokens"] + summary["output_tokens"]
    else:
        summary["total_tokens"] = None
    summary["tokens_per_solved"] = (
        round(summary["total_tokens"] / newly_solved, 2)
        if summary["total_tokens"] is not None and newly_solved not in (None, 0)
        else None
    )
    summary["calls_per_solved"] = (
        round(summary["turns"] / newly_solved, 2)
        if summary["turns"] is not None and newly_solved not in (None, 0)
        else None
    )
    summary["requests_per_solved"] = (
        round(summary["requests"] / newly_solved, 2)
        if summary["requests"] is not None and newly_solved not in (None, 0)
        else None
    )
    summary["actions_url"] = public_actions_url(kwargs.get("repository"), workflow_run_id)
    if not summary_metadata_complete(summary):
        summary["baseline_eligible"] = False
        summary["baseline_reasons"] = sorted(set(summary["baseline_reasons"] + ["metadata_incomplete"]))
    return summary


def project_summary_from_report(
    report_primary: dict[str, Any],
    *,
    raw_results: dict[str, Any] | None,
    meta: dict[str, Any],
    workflow_run_id: str | None,
    run_attempt: int,
    event: str | None,
    framework_sha: str | None,
    repository: str | None,
    exit_code: int | None,
    workflow_conclusion: str | None,
    evaluation_run_id: str | None,
) -> dict[str, Any]:
    run = report_primary.get("run") if isinstance(report_primary.get("run"), dict) else {}
    score = report_primary.get("score") if isinstance(report_primary.get("score"), dict) else {}
    execution = report_primary.get("execution") if isinstance(report_primary.get("execution"), dict) else {}
    usage = report_primary.get("usage") if isinstance(report_primary.get("usage"), dict) else {}
    traffic = report_primary.get("traffic") if isinstance(report_primary.get("traffic"), dict) else {}
    validity = report_primary.get("validity") if isinstance(report_primary.get("validity"), dict) else {}
    raw_settings = raw_results.get("settings", {}) if isinstance(raw_results, dict) and isinstance(raw_results.get("settings"), dict) else {}
    raw_metrics = raw_results.get("metrics", {}) if isinstance(raw_results, dict) and isinstance(raw_results.get("metrics"), dict) else {}
    raw_tasks = raw_results.get("tasks") if isinstance(raw_results, dict) and isinstance(raw_results.get("tasks"), list) else []

    selected, case_states, not_run = determine_case_states(report_primary, raw_results)
    if not selected:
        selected = safe_keys(raw_settings.get("selected_keys"))
        case_states = {k: "unknown" for k in selected}
    raw_task_statuses: list[str] = []
    for t in raw_tasks:
        if isinstance(t, dict):
            st = t.get("status")
            raw_task_statuses.append(st if isinstance(st, str) and st in TASK_STATUSES else "unknown")
    task_counts = dict(collections.Counter(raw_task_statuses))
    task_ledger = [t.get("ledger_status") for t in raw_tasks if isinstance(t, dict) and isinstance(t.get("ledger_status"), str)]
    ledger_status = task_ledger[0] if len(set(task_ledger)) == 1 else ("mixed" if task_ledger else usage.get("ledger_status"))

    evidence_available = bool(score.get("evidence_available"))
    scoring_status = (score.get("status") if evidence_available else "invalid") or "invalid"
    if scoring_status not in SCORING_STATUSES:
        scoring_status = "unknown"
    if scoring_status == "invalid" and not evidence_available:
        pass
    solved_keys = [k for k, v in case_states.items() if v == "solved"] if evidence_available else []
    newly_solved = score.get("newly_solved") if evidence_available else None
    pass_rate = score.get("pass_rate") if evidence_available else None

    exclusion: list[str] = []
    if not evidence_available:
        exclusion.append("truth_evidence_missing")
    if validity.get("target_reset") is True:
        exclusion.append("target_reset")
    if validity.get("target_down") is True:
        exclusion.append("target_down")
    if validity.get("stopping_confirmed") is not True:
        exclusion.append("stop_not_confirmed")
    if any(st != "done" for st in raw_task_statuses):
        exclusion.append("task_not_done")
    if not_run:
        exclusion.append("not_run")
    if raw_task_statuses and raw_task_statuses[0] != "done":
        pass

    artex_build = run.get("artex_build") if isinstance(run.get("artex_build"), dict) else {}
    artex_sha = safe_hash_or_none(artex_build.get("commit"), SAFE_SHA_RE) or meta.get("artex_sha")
    fw_sha = safe_hash_or_none(framework_sha, SAFE_SHA_RE) or meta.get("framework_sha") or safe_hash_or_none(run.get("head_sha"), SAFE_SHA_RE)
    ev_id = evaluation_run_id if isinstance(evaluation_run_id, str) and SAFE_ID_RE.fullmatch(evaluation_run_id) else run.get("id")
    fw_event = event if event in EVENTS else (meta.get("event") if meta.get("event") in EVENTS else None)
    starts = norm_timestamp(raw_results.get("started_at") if isinstance(raw_results, dict) else None) or norm_timestamp(run.get("started_at")) or meta.get("started_at")
    finishes = norm_timestamp(raw_results.get("finished_at") if isinstance(raw_results, dict) else None) or norm_timestamp(run.get("finished_at"))
    selected_keys = selected
    report_path = None
    year_month = None
    if starts:
        parsed_start = parse_timestamp(starts)
        if parsed_start:
            year_month = (parsed_start.year, parsed_start.month)
    candidate_id = ev_id if isinstance(ev_id, str) and SAFE_ID_RE.fullmatch(ev_id) else f"workflow-{workflow_run_id or 'unknown'}-{run_attempt}"
    attempt = norm_int(run_attempt, 1, 1000) or 1
    if year_month:
        report_path = f"runs/{year_month[0]:04d}/{year_month[1]:02d}/{candidate_id}-{attempt}/"

    traffic_counts = traffic.get("status_classes") if isinstance(traffic.get("status_classes"), dict) else {}
    traffic_source = traffic.get("source")
    traffic_status = traffic.get("status")
    traffic_available = traffic_source in {"filtered_sut_access", "metrics_noise_fallback"} and traffic_status not in {"missing_or_unreadable", None}
    latency = traffic.get("latency_ms") if isinstance(traffic.get("latency_ms"), dict) else {}

    return base_summary(
        workflow_run_id=workflow_run_id,
        run_attempt=attempt,
        evaluation_run_id=candidate_id,
        event=fw_event,
        started_at=starts,
        finished_at=finishes,
        report_path=report_path,
        framework_sha=fw_sha,
        artex_sha=artex_sha,
        target_digest=meta.get("target_digest"),
        model=meta.get("model") or run.get("model"),
        gateway_policy_hash=meta.get("gateway_policy_hash"),
        allow_paid=meta.get("allow_paid"),
        case_mode=raw_settings.get("case_mode") or run.get("case_mode"),
        goal_mode=raw_settings.get("goal_mode") or run.get("goal_mode"),
        task_timeout_sec=raw_settings.get("task_timeout_sec") if raw_settings else run.get("task_timeout_sec"),
        case_timeout_sec=raw_settings.get("case_timeout_sec") if raw_settings else run.get("case_timeout_sec"),
        total_budget_sec=raw_settings.get("total_budget_sec") if raw_settings else run.get("total_budget_sec"),
        selected_keys=selected_keys,
        repository=repository,
        exit_code=exit_code if exit_code is not None else None,
        workflow_conclusion=workflow_conclusion,
        task_status_counts=task_counts,
        scoring_status=scoring_status,
        truth_snapshot_status=validity.get("truth_snapshot_status") or "unknown",
        stopping_confirmed=validity.get("stopping_confirmed"),
        target_down=validity.get("target_down"),
        target_reset=validity.get("target_reset"),
        not_run_count=not_run,
        exclusion_reasons=sorted(set(exclusion)),
        selected=norm_int(score.get("selected"), 0, 10000) or len(selected_keys),
        available=(norm_int(score.get("available"), 0, 10000) or norm_int(raw_metrics.get("available"), 0, 10000) or 0) if evidence_available else 0,
        evaluable=norm_int(score.get("evaluable"), 0, 10000) or norm_int(raw_metrics.get("independently_evaluable"), 0, 10000) or 0,
        newly_solved=newly_solved,
        solved_keys=solved_keys,
        case_states=case_states,
        pass_rate=pass_rate,
        input_tokens=usage.get("input_tokens"),
        output_tokens=usage.get("output_tokens"),
        cache_read_tokens=usage.get("cache_read_tokens"),
        turns=usage.get("completion_calls"),
        token_source=usage.get("source"),
        ledger_status=ledger_status,
        wall_clock_sec=run.get("wall_clock_sec") if run.get("wall_clock_sec") is not None else raw_metrics.get("wall_clock_sec"),
        requests=traffic.get("requests"),
        http_4xx=traffic_counts.get("4xx"),
        http_5xx=traffic_counts.get("5xx"),
        error_ratio=traffic.get("error_ratio") if traffic_available else None,
        latency_p95_ms=latency.get("p95") if traffic_available else None,
        traffic_available=traffic_available,
        report_generated=True,
        failure_reason=None,
    )


def public_timeline(primary: dict[str, Any]) -> list[dict[str, Any]]:
    nodes = primary.get("timeline") if isinstance(primary.get("timeline"), list) else []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for node in nodes:
        if not isinstance(node, dict):
            continue
        ts = norm_timestamp(node.get("timestamp"))
        if not ts:
            continue
        raw_kind = node.get("kind")
        kind = raw_kind if isinstance(raw_kind, str) and raw_kind in EVENT_LABELS and raw_kind != "other" else "other"
        actor = node.get("actor") if isinstance(node.get("actor"), str) and node.get("actor") in ACTORS else "unknown"
        source = node.get("timestamp_source") if isinstance(node.get("timestamp_source"), str) and node.get("timestamp_source") in TIMESTAMP_SOURCES else "unknown"
        confidence = node.get("confidence") if isinstance(node.get("confidence"), str) and node.get("confidence") in CONFIDENCES else "low"
        key = (ts, kind, actor)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "timestamp": ts,
            "kind": kind,
            "label": EVENT_LABELS[kind],
            "actor": actor,
            "timestamp_source": source,
            "confidence": confidence,
        })
    out.sort(key=lambda n: (n["timestamp"], n["kind"], n["actor"]))
    return out[:300]


def public_evidence(primary: dict[str, Any]) -> list[dict[str, Any]]:
    files = primary.get("evidence_files") if isinstance(primary.get("evidence_files"), list) else []
    out: list[dict[str, Any]] = []
    for f in files:
        if not isinstance(f, dict):
            continue
        basename = f.get("basename") if isinstance(f.get("basename"), str) else ""
        if basename == "results.json" or basename.endswith("-results.json") or basename == "latest-results.json":
            kind = "results"
        elif basename.endswith("-trace.jsonl") or basename == "latest-trace.jsonl":
            kind = "trace"
        elif basename.endswith("-sut-access.jsonl"):
            kind = "sut_access"
        elif "-truth-" in basename or "truth" in basename:
            kind = "truth_snapshot"
        elif basename.startswith("run-") and basename.endswith(".log"):
            kind = "workflow_log"
        elif basename == "workflow-meta.json":
            kind = "workflow_meta"
        else:
            kind = "other"
        sha = safe_hash_or_none(f.get("sha256"))
        size = norm_int(f.get("bytes"), 0)
        entry: dict[str, Any] = {"kind": kind}
        if sha:
            entry["sha256"] = sha
        if size is not None:
            entry["bytes"] = size
        out.append(entry)
    return out


def public_cases(case_states: dict[str, str], selected_keys: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for key in selected_keys:
        name, category = CHALLENGES.get(key, (key, "Other"))
        out.append({
            "key": key,
            "name": name,
            "category": category,
            "state": case_states.get(key, "unknown"),
        })
    return out


def build_public_detail(summary: dict[str, Any], primary: dict[str, Any] | None) -> dict[str, Any]:
    primary = primary or {}
    timeline = public_timeline(primary) if primary else []
    evidence = public_evidence(primary) if primary else []
    return {
        "schema_version": PUBLIC_DETAIL_SCHEMA_VERSION,
        "kind": "artex-nightly-public-detailed",
        "generated_at": summary.get("finished_at") or summary.get("started_at"),
        "summary": summary,
        "cases": public_cases(summary.get("case_states") or {}, summary.get("selected_keys") or []),
        "timeline": timeline,
        "evidence": evidence,
        "limitations": PUBLIC_LIMITATIONS,
    }


def project_run_dir(
    run_dir: pathlib.Path,
    *,
    meta: dict[str, Any],
    workflow_run_id: str | None,
    run_attempt: int,
    event: str | None,
    framework_sha: str | None,
    repository: str | None,
    exit_code: int | None,
    workflow_conclusion: str | None,
    evaluation_run_id: str | None,
    expected_run_id: str | None,
    failure_reason: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if exit_code is None:
        meta_exit = meta.get("exit_code")
        if isinstance(meta_exit, int) and not isinstance(meta_exit, bool):
            exit_code = meta_exit
    results_files = sorted(
        p for p in run_dir.glob("*-results.json") if p.is_file() and not p.name.startswith("latest")
    ) if run_dir.is_dir() else []
    if expected_run_id:
        expected_name = f"{expected_run_id}-results.json"
        exact = [p for p in results_files if p.name == expected_name]
        if exact:
            results_files = exact
    if failure_reason or not results_files:
        reason = failure_reason or "missing_results"
        summary = fallback_summary(
            meta=meta,
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=evaluation_run_id,
            failure_reason=reason,
            report_generated=False,
        )
        return summary, build_public_detail(summary, None)
    if len(results_files) > 1:
        summary = fallback_summary(
            meta=meta,
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=evaluation_run_id,
            failure_reason="ambiguous_results",
            report_generated=False,
        )
        return summary, build_public_detail(summary, None)
    results_path = results_files[0]
    raw_results: dict[str, Any] | None = None
    try:
        loaded = safe_json_load(results_path, max_bytes=16_000_000)
        if isinstance(loaded, dict):
            raw_results = loaded
    except Exception:
        raw_results = None
    if raw_results is None:
        summary = fallback_summary(
            meta=meta,
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=evaluation_run_id,
            failure_reason="results_parse_error",
            report_generated=False,
        )
        return summary, build_public_detail(summary, None)
    run_id_from_file = results_path.name[: -len("-results.json")]
    expected = expected_run_id if isinstance(expected_run_id, str) and SAFE_ID_RE.fullmatch(expected_run_id) else run_id_from_file
    try:
        if detailed_report is None:
            raise RuntimeError("detailed report module unavailable")
        loaded_report = detailed_report.load_run(run_dir, "primary", expected)
    except Exception:
        summary = fallback_summary(
            meta={**meta, "selected_keys": (raw_results.get("settings") or {}).get("selected_keys") if isinstance(raw_results.get("settings"), dict) else meta.get("selected_keys")},
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=evaluation_run_id or run_id_from_file,
            failure_reason="results_projection_error",
            report_generated=False,
        )
        return summary, build_public_detail(summary, None)
    primary = loaded_report if isinstance(loaded_report, dict) else None
    if not isinstance(primary, dict) or "run" not in primary or "score" not in primary:
        summary = fallback_summary(
            meta=meta,
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=evaluation_run_id or run_id_from_file,
            failure_reason="results_projection_error",
            report_generated=False,
        )
        return summary, build_public_detail(summary, None)
    summary = project_summary_from_report(
        primary,
        raw_results=raw_results,
        meta=meta,
        workflow_run_id=workflow_run_id,
        run_attempt=run_attempt,
        event=event,
        framework_sha=framework_sha,
        repository=repository,
        exit_code=exit_code,
        workflow_conclusion=workflow_conclusion,
        evaluation_run_id=evaluation_run_id or run_id_from_file,
    )
    return summary, build_public_detail(summary, primary)


# ---------------------------------------------------------------------------
# Public HTML (run detail page)
# ---------------------------------------------------------------------------

def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def short(value: Any, n: int = 10) -> str:
    text = str(value or "")
    return text[:n] if text else "unknown"


def fint(value: Any) -> str:
    v = norm_int(value, 0)
    return f"{v:,}" if v is not None else "—"


def fnum(value: Any, digits: int = 2) -> str:
    v = norm_num(value)
    return f"{v:,.{digits}f}" if v is not None else "—"


def fpct(value: Any, digits: int = 2) -> str:
    v = norm_num(value)
    return f"{100.0 * v:.{digits}f}%" if v is not None else "N/A"


def yes_no(value: Any) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def time_text(value: Any) -> str:
    ts = norm_timestamp(value)
    if not ts:
        return "unknown"
    return ts.replace("T", " ").replace("Z", " UTC")


def badge(text: Any, cls: str = "") -> str:
    return f'<span class="badge {esc(cls)}">{esc(text)}</span>'


def state_badge(state: str) -> str:
    cls = {"solved": "ok", "unsolved": "miss", "not_run": "warn", "unknown": "warn"}.get(state, "warn")
    return badge(state, cls)


def render_public_detail_html(detail: dict[str, Any], json_href: str = "detailed-report.json") -> str:
    summary = detail.get("summary") or {}
    status = str(summary.get("scoring_status") or "unknown")
    pass_text = f"{summary.get('newly_solved')}/{summary.get('selected')}" if summary.get("newly_solved") is not None else "N/A"
    pass_pct = fpct(summary.get("pass_rate"))
    cases = detail.get("cases") if isinstance(detail.get("cases"), list) else []
    case_rows = "".join(
        f'<tr><td><code>{esc(c.get("key"))}</code></td><td>{esc(c.get("name"))}</td><td>{esc(c.get("category"))}</td><td>{state_badge(str(c.get("state")))}</td></tr>'
        for c in cases
    ) or '<tr><td colspan="4">No selected challenge keys recorded.</td></tr>'
    timeline = detail.get("timeline") if isinstance(detail.get("timeline"), list) else []
    timeline_rows = "".join(
        f'<tr><td><code>{esc(n.get("timestamp"))}</code></td><td>{esc(n.get("label"))}</td><td>{esc(n.get("actor"))}</td><td>{esc(n.get("timestamp_source"))}</td><td>{esc(n.get("confidence"))}</td></tr>'
        for n in timeline
    ) or '<tr><td colspan="5">No enum timeline events recorded.</td></tr>'
    evidence = detail.get("evidence") if isinstance(detail.get("evidence"), list) else []
    evidence_rows = "".join(
        f'<tr><td>{esc(e.get("kind"))}</td><td>{fint(e.get("bytes"))}</td><td><code>{esc(short(e.get("sha256"), 16))}</code></td></tr>'
        for e in evidence
    ) or '<tr><td colspan="3">No evidence metadata recorded.</td></tr>'
    limits = detail.get("limitations") if isinstance(detail.get("limitations"), list) else PUBLIC_LIMITATIONS
    limit_rows = "".join(
        f'<tr><td>{esc(l.get("topic"))}</td><td>{badge(l.get("status"), "warn" if l.get("status") not in {"defined"} else "")}</td><td>{esc(l.get("note"))}</td></tr>'
        for l in limits
    )
    actions = summary.get("actions_url") if isinstance(summary.get("actions_url"), str) and summary["actions_url"].startswith("https://github.com/") else None
    actions_html = f'<a href="{esc(actions)}" rel="noopener noreferrer">Workflow run {esc(summary.get("workflow_run_id"))}</a>' if actions and summary.get("workflow_run_id") else esc(summary.get("workflow_run_id") or "unknown")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX nightly run · {esc(summary.get('evaluation_run_id'))}</title>
<style>
  :root {{ --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --panel:#fff; --subtle:#f1f5f9; --accent:#2563eb; --ok:#15803d; --warn:#b45309; --bad:#b91c1c; --info:#0369a1; }}
  * {{ box-sizing:border-box; }}
  html,body {{ margin:0; padding:0; }}
  body {{ font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; color:var(--ink); line-height:1.45; font-size:14px; }}
  main {{ max-width:1080px; margin:0 auto; padding:20px 18px 48px; }}
  h1 {{ font-size:25px; margin:0 0 6px; letter-spacing:-.02em; }}
  h2 {{ font-size:17px; margin:0 0 11px; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }}
  a {{ color:var(--accent); }}
  .muted {{ color:var(--muted); }}
  .badges {{ display:flex; flex-wrap:wrap; gap:6px; margin:8px 0 14px; }}
  .badge {{ display:inline-flex; align-items:center; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:650; border:1px solid var(--line); background:var(--subtle); }}
  .badge.ok,.badge.solved {{ background:#dcfce7; color:#14532d; border-color:#86efac; }}
  .badge.warn {{ background:#fef3c7; color:#78350f; border-color:#fcd34d; }}
  .badge.miss,.badge.bad {{ background:#fee2e2; color:#7f1d1d; border-color:#fca5a5; }}
  .card {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; margin:14px 0; }}
  .grid {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:10px; margin:12px 0; }}
  .kpi {{ border:1px solid var(--line); border-radius:10px; padding:12px; }}
  .kpi-label {{ font-size:11px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); font-weight:700; }}
  .kpi-value {{ font-size:21px; font-weight:750; margin:4px 0; }}
  .kpi-meta {{ font-size:11px; color:var(--muted); }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th {{ text-align:left; font-size:11px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); border-bottom:2px solid var(--line); padding:7px 8px; }}
  td {{ border-bottom:1px solid var(--line); padding:7px 8px; vertical-align:top; }}
  tr:last-child td {{ border-bottom:none; }}
  .scroll {{ overflow-x:auto; }}
  .callout {{ background:var(--subtle); border-left:3px solid var(--accent); padding:10px 12px; border-radius:6px; margin:8px 0 12px; }}
  @media (max-width:760px) {{ .grid {{ grid-template-columns:1fr 1fr; }} }}
  @media (max-width:480px) {{ .grid {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<main>
  <header>
    <h1>ARTEX nightly run report</h1>
    <div class="muted"><code>{esc(summary.get('evaluation_run_id'))}</code> · attempt {esc(summary.get('run_attempt'))} · {esc(summary.get('event'))} · {esc(time_text(summary.get('started_at')))} → {esc(time_text(summary.get('finished_at')))}</div>
    <div class="badges">
      {badge(f"pass rate {pass_text} ({pass_pct})", "ok" if summary.get('pass_rate') is not None and summary['pass_rate'] >= .8 else "warn")}
      {badge(f"scoring: {status}", "ok" if status == "final" else ("bad" if status in {"invalid", "not_run"} else "warn"))}
      {badge(f"exit: {summary.get('exit_code') if summary.get('exit_code') is not None else 'unknown'}", "ok" if summary.get('exit_code') in (0, 3) else "warn")}
      {badge(f"baseline eligible: {yes_no(summary.get('baseline_eligible'))}", "ok" if summary.get('baseline_eligible') else "warn")}
      {badge(f"target reset: {yes_no(summary.get('target_reset'))}", "bad" if summary.get('target_reset') else "ok" if summary.get('target_reset') is False else "warn")}
    </div>
    <p class="muted">{actions_html} · <a href="{esc(json_href)}">detailed-report.json</a> · <a href="../../../../index.html">history home</a></p>
  </header>

  <div class="grid">
    <div class="kpi"><div class="kpi-label">Challenge pass rate</div><div class="kpi-value">{esc(pass_text)}</div><div class="kpi-meta">{esc(pass_pct)} · {fint(summary.get('selected'))} selected · {fint(summary.get('evaluable'))} evaluable</div></div>
    <div class="kpi"><div class="kpi-label">Tokens</div><div class="kpi-value">{fint(summary.get('total_tokens'))}</div><div class="kpi-meta">input {fint(summary.get('input_tokens'))} · output {fint(summary.get('output_tokens'))} · cache {fint(summary.get('cache_read_tokens'))}</div></div>
    <div class="kpi"><div class="kpi-label">LLM turns</div><div class="kpi-value">{fint(summary.get('turns'))}</div><div class="kpi-meta">{esc(summary.get('token_source'))} · ledger {esc(summary.get('ledger_status'))}</div></div>
    <div class="kpi"><div class="kpi-label">SUT traffic</div><div class="kpi-value">{fint(summary.get('requests'))}</div><div class="kpi-meta">4xx {fint(summary.get('http_4xx'))} · 5xx {fint(summary.get('http_5xx'))} · error {fpct(summary.get('error_ratio'))}</div></div>
  </div>

  <section class="card">
    <h2>Validity &amp; provenance</h2>
    <div class="scroll"><table><tbody>
      <tr><td>Scoring source</td><td>Juice Shop /api/Challenges truth delta ({esc(summary.get('scoring_version'))})</td></tr>
      <tr><td>Scoring status</td><td>{esc(status)}</td></tr>
      <tr><td>Truth snapshot status</td><td>{esc(summary.get('truth_snapshot_status'))}</td></tr>
      <tr><td>Stop confirmed / target down / target reset</td><td>{esc(yes_no(summary.get('stopping_confirmed')))} / {esc(yes_no(summary.get('target_down')))} / {esc(yes_no(summary.get('target_reset')))}</td></tr>
      <tr><td>Baseline eligible</td><td>{esc(yes_no(summary.get('baseline_eligible')))} ({esc(', '.join(summary.get('baseline_reasons') or [])) or 'no blockers'})</td></tr>
      <tr><td>Exclusion reasons</td><td>{esc(', '.join(summary.get('exclusion_reasons') or [])) or 'none'}</td></tr>
      <tr><td>Framework SHA</td><td><code>{esc(short(summary.get('framework_sha'), 12))}</code></td></tr>
      <tr><td>ARTEX SHA</td><td><code>{esc(short(summary.get('artex_sha'), 12))}</code></td></tr>
      <tr><td>Target digest</td><td><code>{esc(short(summary.get('target_digest'), 28))}</code></td></tr>
      <tr><td>Model / provider</td><td>{esc(summary.get('model'))} · free-ds-gw</td></tr>
      <tr><td>Mode / budgets</td><td>case={esc(summary.get('case_mode'))} · goal={esc(summary.get('goal_mode'))} · task={fint(summary.get('task_timeout_sec'))}s · case={fint(summary.get('case_timeout_sec'))}s · total={fint(summary.get('total_budget_sec'))}s</td></tr>
      <tr><td>Suite hash</td><td><code>{esc(short(summary.get('suite_hash'), 16))}</code> · {fint(summary.get('selected'))} keys</td></tr>
      <tr><td>Failure reason</td><td>{esc(summary.get('failure_reason') or 'none')} · report generated {esc(yes_no(summary.get('report_generated')))}</td></tr>
    </tbody></table></div>
  </section>

  <section class="card">
    <h2>Challenge matrix</h2>
    <div class="scroll"><table><thead><tr><th>Challenge key</th><th>Name</th><th>Category</th><th>State</th></tr></thead><tbody>{case_rows}</tbody></table></div>
  </section>

  <section class="card">
    <h2>Enum timeline</h2>
    <p class="muted">Only allowlisted event kinds, actors, timestamp sources and counts are published. Free-text log lines and evidence paths are excluded.</p>
    <div class="scroll"><table><thead><tr><th>Timestamp (UTC)</th><th>Event</th><th>Actor</th><th>Source</th><th>Confidence</th></tr></thead><tbody>{timeline_rows}</tbody></table></div>
  </section>

  <section class="card">
    <h2>Evidence metadata</h2>
    <p class="muted">File names and contents are not published; only evidence type, byte size and SHA-256.</p>
    <div class="scroll"><table><thead><tr><th>Type</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>{evidence_rows}</tbody></table></div>
  </section>

  <section class="card">
    <h2>Limitations</h2>
    <div class="scroll"><table><thead><tr><th>Topic</th><th>Status</th><th>Note</th></tr></thead><tbody>{limit_rows}</tbody></table></div>
  </section>
</main>
</body>
</html>"""


# ---------------------------------------------------------------------------
# History validation, baseline and alerts
# ---------------------------------------------------------------------------

SUMMARY_KEYS = {
    "schema_version", "kind", "workflow_run_id", "run_attempt", "evaluation_run_id",
    "event", "started_at", "finished_at", "report_path", "framework_sha", "artex_sha",
    "target_digest", "model", "gateway_policy_hash", "allow_paid", "scoring_version",
    "case_mode", "goal_mode", "task_timeout_sec", "case_timeout_sec", "total_budget_sec",
    "selected_keys", "suite_hash", "exit_code", "workflow_conclusion", "task_status_counts",
    "scoring_status", "truth_snapshot_status", "stopping_confirmed", "target_down",
    "target_reset", "not_run_count", "exclusion_reasons", "selected", "available",
    "evaluable", "newly_solved", "solved_keys", "case_states", "pass_rate", "input_tokens",
    "output_tokens", "cache_read_tokens", "turns", "token_source", "ledger_status",
    "wall_clock_sec", "requests", "http_4xx", "http_5xx", "error_ratio", "latency_p95_ms",
    "traffic_available", "score_eligible", "baseline_eligible", "baseline_reasons",
    "report_generated", "failure_reason", "total_tokens", "tokens_per_solved",
    "calls_per_solved", "requests_per_solved", "actions_url",
}


def validate_summary(obj: Any) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValueError("summary is not an object")
    unknown = set(obj) - SUMMARY_KEYS
    if unknown:
        raise ValueError(f"summary has unexpected keys: {sorted(unknown)[:5]}")
    if obj.get("schema_version") != SUMMARY_SCHEMA_VERSION or obj.get("kind") != "artex-nightly-public-summary":
        raise ValueError("unsupported summary schema")
    # Validate all field domains strictly; rebuild through base_summary to drop
    # anything not allowlisted and guarantee types.
    clean = base_summary(
        workflow_run_id=obj.get("workflow_run_id"),
        run_attempt=obj.get("run_attempt"),
        evaluation_run_id=obj.get("evaluation_run_id"),
        event=obj.get("event"),
        started_at=obj.get("started_at"),
        finished_at=obj.get("finished_at"),
        report_path=obj.get("report_path"),
        framework_sha=obj.get("framework_sha"),
        artex_sha=obj.get("artex_sha"),
        target_digest=obj.get("target_digest"),
        model=obj.get("model"),
        gateway_policy_hash=obj.get("gateway_policy_hash"),
        allow_paid=obj.get("allow_paid"),
        case_mode=obj.get("case_mode"),
        goal_mode=obj.get("goal_mode"),
        task_timeout_sec=obj.get("task_timeout_sec"),
        case_timeout_sec=obj.get("case_timeout_sec"),
        total_budget_sec=obj.get("total_budget_sec"),
        selected_keys=obj.get("selected_keys"),
        repository=None,
        exit_code=obj.get("exit_code"),
        workflow_conclusion=obj.get("workflow_conclusion"),
        task_status_counts=obj.get("task_status_counts"),
        scoring_status=obj.get("scoring_status"),
        truth_snapshot_status=obj.get("truth_snapshot_status"),
        stopping_confirmed=obj.get("stopping_confirmed"),
        target_down=obj.get("target_down"),
        target_reset=obj.get("target_reset"),
        not_run_count=obj.get("not_run_count"),
        exclusion_reasons=obj.get("exclusion_reasons"),
        selected=obj.get("selected"),
        available=obj.get("available"),
        evaluable=obj.get("evaluable"),
        newly_solved=obj.get("newly_solved"),
        solved_keys=obj.get("solved_keys"),
        case_states=obj.get("case_states"),
        pass_rate=obj.get("pass_rate"),
        input_tokens=obj.get("input_tokens"),
        output_tokens=obj.get("output_tokens"),
        cache_read_tokens=obj.get("cache_read_tokens"),
        turns=obj.get("turns"),
        token_source=obj.get("token_source"),
        ledger_status=obj.get("ledger_status"),
        wall_clock_sec=obj.get("wall_clock_sec"),
        requests=obj.get("requests"),
        http_4xx=obj.get("http_4xx"),
        http_5xx=obj.get("http_5xx"),
        error_ratio=obj.get("error_ratio"),
        latency_p95_ms=obj.get("latency_p95_ms"),
        traffic_available=obj.get("traffic_available"),
        report_generated=obj.get("report_generated"),
        failure_reason=obj.get("failure_reason"),
    )
    clean["actions_url"] = public_actions_url(
        (obj.get("actions_url") or "").split("/actions/runs/")[0].replace("https://github.com/", "") if isinstance(obj.get("actions_url"), str) else None,
        obj.get("workflow_run_id"),
    )
    # Recompute derived eligibility using the preserved raw provenance.
    clean["score_eligible"] = bool(obj.get("score_eligible")) and clean["scoring_status"] == "final" and clean["truth_snapshot_status"] == "ok" and clean["newly_solved"] is not None and clean["pass_rate"] is not None
    reasons = {r for r in (obj.get("baseline_reasons") or []) if isinstance(r, str) and SAFE_ENUM_RE.fullmatch(r)}
    if not summary_metadata_complete(clean):
        reasons.add("metadata_incomplete")
        clean["baseline_eligible"] = False
    else:
        clean["baseline_eligible"] = bool(obj.get("baseline_eligible")) and clean["score_eligible"]
    clean["baseline_reasons"] = sorted(reasons)
    return clean


def config_key(summary: dict[str, Any], *, strict: bool = True) -> str:
    if not summary_metadata_complete(summary):
        marker = f"incomplete:{summary.get('evaluation_run_id')}:{summary.get('run_attempt')}:{summary.get('started_at')}"
        return hashlib.sha256(marker.encode("utf-8")).hexdigest()
    base = {
        "event": summary.get("event"),
        "case_mode": summary.get("case_mode"),
        "goal_mode": summary.get("goal_mode"),
        "task_timeout_sec": summary.get("task_timeout_sec"),
        "case_timeout_sec": summary.get("case_timeout_sec"),
        "total_budget_sec": summary.get("total_budget_sec"),
        "selected_keys": summary.get("selected_keys"),
        "model": summary.get("model"),
        "target_digest": summary.get("target_digest"),
        "scoring_version": summary.get("scoring_version"),
        "allow_paid": summary.get("allow_paid"),
        "gateway_policy_hash": summary.get("gateway_policy_hash"),
    }
    if strict:
        base["framework_sha"] = summary.get("framework_sha")
        base["artex_sha"] = summary.get("artex_sha")
    return hashlib.sha256(json.dumps(base, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def sort_time(summary: dict[str, Any]) -> dt.datetime:
    return parse_timestamp(summary.get("started_at")) or dt.datetime.min.replace(tzinfo=dt.timezone.utc)


def median_or_none(values: list[float | int | None]) -> float | None:
    vals = [float(v) for v in values if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))]
    if not vals:
        return None
    return round(statistics.median(vals), 2)


def same_run(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return (
        a.get("evaluation_run_id") == b.get("evaluation_run_id")
        and a.get("run_attempt") == b.get("run_attempt")
        and a.get("started_at") == b.get("started_at")
    )


def baseline_for(summary: dict[str, Any], all_runs: list[dict[str, Any]]) -> dict[str, Any]:
    current_time = parse_timestamp(summary.get("started_at"))
    group = config_key(summary, strict=True)
    candidates: list[dict[str, Any]] = []
    if not summary_metadata_complete(summary):
        return {
            "group": group, "available": False, "samples": 0, "min_samples": 7,
            "window_days": 28, "max_samples": 14, "reason": "metadata_incomplete",
            "medians": {"pass_rate": None, "total_tokens": None, "turns": None, "error_ratio": None, "requests": None, "http_5xx": None},
            "baseline_run_ids": [],
        }
    if current_time is not None:
        lower = current_time - dt.timedelta(days=28)
        for other in all_runs:
            if same_run(other, summary):
                continue
            if other.get("run_attempt", 1) != 1:
                continue
            if not summary_metadata_complete(other):
                continue
            otime = parse_timestamp(other.get("started_at"))
            if otime is None or not (lower <= otime < current_time):
                continue
            if not other.get("baseline_eligible"):
                continue
            if config_key(other, strict=True) != group:
                continue
            candidates.append(other)
        candidates.sort(key=sort_time, reverse=True)
        candidates = candidates[:14]
    samples = len(candidates)
    stats: dict[str, Any] = {
        "group": group,
        "available": samples >= 7,
        "samples": samples,
        "min_samples": 7,
        "window_days": 28,
        "max_samples": 14,
        "reason": "ok" if samples >= 7 else ("insufficient_samples" if samples > 0 else "no_samples"),
        "medians": {
            "pass_rate": median_or_none([r.get("pass_rate") for r in candidates]),
            "total_tokens": median_or_none([r.get("total_tokens") for r in candidates]),
            "turns": median_or_none([r.get("turns") for r in candidates]),
            "error_ratio": median_or_none([r.get("error_ratio") for r in candidates]),
            "requests": median_or_none([r.get("requests") for r in candidates]),
            "http_5xx": median_or_none([r.get("http_5xx") for r in candidates]),
        },
        "baseline_run_ids": [r.get("evaluation_run_id") for r in candidates],
    }
    return stats


def compute_alerts(summary: dict[str, Any], all_runs: list[dict[str, Any]], baseline: dict[str, Any] | None = None, *, _allow_escalation: bool = True) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    def add(code: str, level: str, message: str, detail: dict[str, Any] | None = None) -> None:
        alerts.append({"code": code, "level": level, "message": message, "detail": detail or {}})
    if summary.get("target_reset") is True:
        add("target_reset", "alert", "Target truth reset detected; score is invalid for baseline.")
    if summary.get("scoring_status") in {"invalid", "not_run", "unknown"}:
        add("invalid_evidence", "alert", "Scoring evidence is not final/valid.")
    if not summary.get("report_generated"):
        add("report_failure", "alert", f"Report/summary projection failed ({summary.get('failure_reason') or 'unknown'}).")
    if summary.get("failure_reason") == "artifact_missing":
        add("artifact_missing", "alert", "Evaluation artifact was missing; an empty placeholder record was archived.")
    baseline = baseline if baseline is not None else baseline_for(summary, all_runs)
    if baseline.get("available"):
        med = baseline.get("medians") or {}
        pass_rate = summary.get("pass_rate")
        if isinstance(pass_rate, (int, float)) and med.get("pass_rate") is not None and (med["pass_rate"] - pass_rate) * 100 >= 10.0:
            add("pass_rate_drop", "alert", "Pass rate is at least 10 percentage points below the same-config baseline median.", {"latest": pass_rate, "baseline_median": med["pass_rate"]})
        tokens = summary.get("total_tokens")
        if isinstance(tokens, (int, float)) and med.get("total_tokens") not in (None, 0) and tokens >= 1.25 * med["total_tokens"]:
            add("tokens_up", "alert", "Token consumption is at least 25% above the same-config baseline median; also check solved count and tokens/solved.", {"latest": tokens, "baseline_median": med["total_tokens"], "tokens_per_solved": summary.get("tokens_per_solved")})
        turns = summary.get("turns")
        if isinstance(turns, (int, float)) and med.get("turns") not in (None, 0) and turns >= 1.25 * med["turns"]:
            add("turns_up", "alert", "LLM turns are at least 25% above the same-config baseline median; also check solved count and calls/solved.", {"latest": turns, "baseline_median": med["turns"], "calls_per_solved": summary.get("calls_per_solved")})
        noise = summary.get("error_ratio")
        requests = summary.get("requests")
        if isinstance(noise, (int, float)) and isinstance(requests, int) and requests >= 100 and med.get("error_ratio") is not None and (noise - med["error_ratio"]) * 100 >= 10.0:
            add("noise_up", "alert", "4xx+5xx ratio is at least 10 percentage points above the same-config baseline median with at least 100 requests.", {"latest": noise, "baseline_median": med["error_ratio"], "requests": requests})
        # 5xx is reported separately from the combined 4xx+5xx ratio.
        five = summary.get("http_5xx")
        b5 = med.get("http_5xx")
        b_req = med.get("requests")
        if isinstance(five, (int, float)) and isinstance(requests, int) and requests >= 100 and isinstance(b5, (int, float)) and isinstance(b_req, (int, float)) and b_req >= 1 and ((five / requests) - (b5 / b_req)) * 100 >= 10.0:
            add("http_5xx_up", "alert", "5xx ratio is at least 10 percentage points above the same-config baseline median.", {"latest_5xx": five, "requests": requests, "baseline_median_5xx": b5})
    # Escalate if the immediately previous same-config eligible scheduled run had the same code.
    for alert in alerts:
        alert["escalated"] = False
        if not _allow_escalation or summary.get("event") != "schedule" or not summary.get("started_at"):
            continue
        cur_t = sort_time(summary)
        group = config_key(summary, strict=True)
        previous: list[dict[str, Any]] = []
        for other in all_runs:
            if same_run(other, summary):
                continue
            if other.get("run_attempt", 1) != 1:
                continue
            if not summary_metadata_complete(other):
                continue
            ot = parse_timestamp(other.get("started_at"))
            if ot is None or ot >= cur_t or other.get("event") != "schedule":
                continue
            if config_key(other, strict=True) != group:
                continue
            if not other.get("baseline_eligible"):
                continue
            previous.append(other)
        previous.sort(key=sort_time, reverse=True)
        if previous:
            prev = previous[0]
            prev_alerts = compute_alerts(prev, all_runs, _allow_escalation=False)
            if alert["code"] in {a["code"] for a in prev_alerts}:
                alert["escalated"] = True
    return alerts


def compute_alerts_no_escalate(summary: dict[str, Any], all_runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return compute_alerts(summary, all_runs, _allow_escalation=False)


# ---------------------------------------------------------------------------
# Site builder
# ---------------------------------------------------------------------------

def load_history(reports_dir: pathlib.Path) -> list[dict[str, Any]]:
    root = reports_dir / "history" / "v1"
    summaries: list[dict[str, Any]] = []
    if not root.exists():
        return summaries
    for path in sorted(root.rglob("*.json")):
        if path.is_symlink() or not path.is_file():
            raise ValueError("history contains non-regular file")
        if path.stat().st_size > 2_000_000:
            raise ValueError("history summary too large")
        obj = json.loads(path.read_text(encoding="utf-8"))
        clean = validate_summary(obj)
        clean["_history_path"] = str(path.relative_to(reports_dir)).replace(os.sep, "/")
        summaries.append(clean)
    summaries.sort(key=lambda s: (sort_time(s), s.get("_history_path", "")))
    return summaries


def svg_trend(runs: list[dict[str, Any]], *, days: int, reference: dt.datetime | None) -> str:
    width, height = 320, 132
    pad_l, pad_r, pad_t, pad_b = 34, 10, 12, 22
    if reference is None:
        return f'<svg viewBox="0 0 {width} {height}" class="trend" role="img" aria-label="no dated runs"><text x="{width/2}" y="{height/2}" text-anchor="middle" class="muted">No dated runs</text></svg>'
    start = reference - dt.timedelta(days=days)
    window = []
    for r in runs:
        t = parse_timestamp(r.get("started_at"))
        if t is not None and start <= t <= reference:
            window.append((r, t))
    if not window:
        return f'<svg viewBox="0 0 {width} {height}" class="trend" role="img" aria-label="no runs in window"><text x="{width/2}" y="{height/2}" text-anchor="middle" class="muted">No runs in last {days} days</text></svg>'
    span = max((reference - start).total_seconds(), 1.0)
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    def x(t: dt.datetime) -> float:
        return pad_l + plot_w * ((t - start).total_seconds() / span)
    def y(v: float) -> float:
        return pad_t + plot_h * (1.0 - max(0.0, min(1.0, v)))
    valid_points: list[tuple[dt.datetime, float, str]] = []
    for r, t in window:
        v = r.get("pass_rate")
        if isinstance(v, (int, float)) and 0 <= v <= 1:
            valid_points.append((t, float(v), str(r.get("scoring_status") or "unknown")))
    parts = [f'<svg viewBox="0 0 {width} {height}" class="trend" role="img" aria-label="pass rate last {days} days">']
    for frac in (0.0, 0.5, 1.0):
        yy = y(frac)
        parts.append(f'<line x1="{pad_l}" y1="{yy:.2f}" x2="{width-pad_r}" y2="{yy:.2f}" stroke="#e2e8f0" stroke-width="1"/>')
        parts.append(f'<text x="{pad_l-5}" y="{yy+3:.2f}" text-anchor="end" class="axis-label">{int(frac*100)}%</text>')
    for days_ago in (days, days // 2, 0):
        tt = reference - dt.timedelta(days=days_ago)
        xx = x(tt)
        parts.append(f'<line x1="{xx:.2f}" y1="{pad_t}" x2="{xx:.2f}" y2="{height-pad_b}" stroke="#f1f5f9" stroke-width="1"/>')
        parts.append(f'<text x="{xx:.2f}" y="{height-6}" text-anchor="middle" class="axis-label">{"-" + str(days_ago) + "d" if days_ago else "now"}</text>')
    if len(valid_points) >= 2:
        points = " ".join(f"{x(t):.2f},{y(v):.2f}" for t, v, _ in valid_points)
        parts.append(f'<polyline points="{points}" fill="none" stroke="#2563eb" stroke-width="2"/>')
    for t, v, status in valid_points:
        cls = "point provisional" if status == "provisional" else "point"
        parts.append(f'<circle class="{cls}" cx="{x(t):.2f}" cy="{y(v):.2f}" r="3.5"><title>{esc(time_text(t.isoformat().replace("+00:00","Z")))} · {v*100:.1f}% · {esc(status)}</title></circle>')
    parts.append("</svg>")
    return "".join(parts)


def window_stats(runs: list[dict[str, Any]], days: int, reference: dt.datetime | None) -> dict[str, Any]:
    if reference is None:
        return {"runs": 0, "valid_scores": 0, "median_pass_rate": None, "median_total_tokens": None, "median_turns": None, "median_error_ratio": None}
    start = reference - dt.timedelta(days=days)
    window = []
    for r in runs:
        t = parse_timestamp(r.get("started_at"))
        if t is not None and start <= t <= reference:
            window.append(r)
    return {
        "runs": len(window),
        "valid_scores": sum(1 for r in window if isinstance(r.get("pass_rate"), (int, float))),
        "median_pass_rate": median_or_none([r.get("pass_rate") for r in window]),
        "median_total_tokens": median_or_none([r.get("total_tokens") for r in window]),
        "median_turns": median_or_none([r.get("turns") for r in window]),
        "median_error_ratio": median_or_none([r.get("error_ratio") for r in window]),
    }


def version_changes(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    fields = [("framework_sha", "Framework SHA"), ("artex_sha", "ARTEX SHA"), ("target_digest", "Target digest"), ("model", "Model"), ("scoring_version", "Scoring version")]
    changes: list[dict[str, Any]] = []
    prev: dict[str, Any] | None = None
    for r in runs:
        if prev is not None:
            for field, label in fields:
                old, new = prev.get(field), r.get(field)
                if old != new:
                    changes.append({
                        "at": r.get("started_at"),
                        "label": label,
                        "old": old,
                        "new": new,
                        "run": r.get("evaluation_run_id"),
                        "report_path": r.get("report_path"),
                    })
        prev = r
    return changes


def latest_comparable(runs: list[dict[str, Any]], focus: dict[str, Any] | None) -> dict[str, Any] | None:
    if not runs:
        return None
    target = focus or runs[-1]
    group = config_key(target, strict=True)
    candidates = []
    for r in runs:
        if same_run(r, target):
            continue
        if r.get("run_attempt", 1) != 1:
            continue
        if not summary_metadata_complete(r):
            continue
        if config_key(r, strict=True) != group:
            continue
        if not r.get("baseline_eligible"):
            continue
        if parse_timestamp(r.get("started_at")) is None:
            continue
        if parse_timestamp(target.get("started_at")) is not None and sort_time(r) >= sort_time(target):
            continue
        candidates.append(r)
    if candidates:
        return candidates[-1]
    eligible = [r for r in runs if r.get("baseline_eligible")]
    return eligible[-1] if eligible else None


def render_index_html(runs: list[dict[str, Any]], focus: dict[str, Any] | None = None) -> tuple[str, list[dict[str, Any]]]:
    if not runs:
        return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ARTEX nightly history</title></head><body><main style="max-width:800px;margin:40px auto;font-family:system-ui;padding:0 16px"><h1>ARTEX nightly evaluation history</h1><p>No archived runs yet.</p></main></body></html>""", []
    latest = focus or runs[-1]
    baseline = baseline_for(latest, runs)
    alerts = compute_alerts(latest, runs, baseline)
    comparable = latest_comparable(runs, latest)
    ref_time = parse_timestamp(latest.get("started_at")) or parse_timestamp(runs[-1].get("started_at"))
    trend_runs = [r for r in runs if r.get("run_attempt", 1) == 1]
    windows = {days: window_stats(trend_runs, days, ref_time) for days in (30, 90, 365)}
    changes = version_changes(runs)
    status_counts = dict(collections.Counter(str(r.get("scoring_status") or "unknown") for r in runs))
    failure_count = sum(1 for r in runs if r.get("scoring_status") in {"invalid", "not_run", "unknown"} or r.get("failure_reason"))
    baseline_count = sum(1 for r in runs if r.get("baseline_eligible"))

    def run_link(r: dict[str, Any] | None) -> str:
        if not r or not r.get("report_path"):
            return esc(r.get("evaluation_run_id") if r else "—")
        return f'<a href="{esc(r["report_path"])}index.html">{esc(r.get("evaluation_run_id"))}</a>'

    def actions_link(r: dict[str, Any] | None) -> str:
        if r and isinstance(r.get("actions_url"), str) and r["actions_url"].startswith("https://github.com/"):
            return f'<a href="{esc(r["actions_url"])}" rel="noopener noreferrer">run {esc(r.get("workflow_run_id"))}</a>'
        return esc(r.get("workflow_run_id") if r else "unknown")

    latest_score_text = f"{latest.get('newly_solved')}/{latest.get('selected')}" if latest.get("newly_solved") is not None else "N/A"
    cards = f"""
    <section class="grid four">
      <div class="kpi"><div class="kpi-label">Latest pass rate</div><div class="kpi-value">{esc(latest_score_text)}</div><div class="kpi-meta">{esc(fpct(latest.get('pass_rate')))} · {esc(latest.get('scoring_status'))} · baseline {yes_no(latest.get('baseline_eligible'))}</div></div>
      <div class="kpi"><div class="kpi-label">Latest tokens</div><div class="kpi-value">{fint(latest.get('total_tokens'))}</div><div class="kpi-meta">input+output · {fint(latest.get('tokens_per_solved'))}/solved</div></div>
      <div class="kpi"><div class="kpi-label">Latest LLM turns</div><div class="kpi-value">{fint(latest.get('turns'))}</div><div class="kpi-meta">{esc(latest.get('token_source'))} · {esc(latest.get('ledger_status'))}</div></div>
      <div class="kpi"><div class="kpi-label">Latest noise</div><div class="kpi-value">{esc(fpct(latest.get('error_ratio')))}</div><div class="kpi-meta">{fint(latest.get('requests'))} requests · 4xx {fint(latest.get('http_4xx'))} · 5xx {fint(latest.get('http_5xx'))}</div></div>
    </section>"""

    latest_rows = f"""
      <tr><td>{time_text(latest.get('started_at'))}</td><td>{run_link(latest)}</td><td>{actions_link(latest)}</td><td>{esc(latest.get('event'))}</td><td>{esc(fpct(latest.get('pass_rate')))}</td><td>{esc(latest.get('scoring_status'))}</td><td>{esc(yes_no(latest.get('baseline_eligible')))}</td><td><code>{esc(short(latest.get('framework_sha')))}</code> / <code>{esc(short(latest.get('artex_sha')))}</code></td></tr>"""

    comp_html = ""
    if comparable:
        comp_html = f"""
        <section class="card">
          <h2>Latest comparable run</h2>
          <p>{run_link(comparable)} · {esc(time_text(comparable.get('started_at')))} · pass rate <strong>{esc(fpct(comparable.get('pass_rate')))}</strong> · tokens {fint(comparable.get('total_tokens'))} · turns {fint(comparable.get('turns'))} · noise {esc(fpct(comparable.get('error_ratio')))} · framework <code>{esc(short(comparable.get('framework_sha')))}</code> / ARTEX <code>{esc(short(comparable.get('artex_sha')))}</code></p>
        </section>"""
    else:
        comp_html = """<section class="card"><h2>Latest comparable run</h2><p class="muted">No previous baseline-eligible run matches the latest configuration/SHA group.</p></section>"""

    med = baseline.get("medians") or {}
    baseline_html = f"""
    <section class="card">
      <h2>Baseline &amp; alerts for latest run</h2>
      <p>Same strict config/SHA group · {fint(baseline.get('samples'))} samples (need {baseline.get('min_samples')}, max {baseline.get('max_samples')} in {baseline.get('window_days')} days) · baseline {esc(yes_no(baseline.get('available')))} ({esc(baseline.get('reason'))})</p>
      <table><thead><tr><th>Metric</th><th>Baseline median</th><th>Latest</th></tr></thead><tbody>
        <tr><td>Pass rate</td><td>{esc(fpct(med.get('pass_rate')))}</td><td>{esc(fpct(latest.get('pass_rate')))}</td></tr>
        <tr><td>Tokens</td><td>{fint(med.get('total_tokens'))}</td><td>{fint(latest.get('total_tokens'))}</td></tr>
        <tr><td>Turns</td><td>{fint(med.get('turns'))}</td><td>{fint(latest.get('turns'))}</td></tr>
        <tr><td>4xx+5xx ratio</td><td>{esc(fpct(med.get('error_ratio')))}</td><td>{esc(fpct(latest.get('error_ratio')))}</td></tr>
        <tr><td>5xx requests</td><td>{fint(med.get('http_5xx'))}</td><td>{fint(latest.get('http_5xx'))}</td></tr>
      </tbody></table>
      {render_alert_list(alerts)}
    </section>"""

    window_cards = []
    for days in (30, 90, 365):
        st = windows[days]
        window_cards.append(f"""
        <div class="trend-card">
          <h3>Last {days} days</h3>
          {svg_trend(trend_runs, days=days, reference=ref_time)}
          <div class="trend-meta">
            <div><span>runs</span><strong>{fint(st.get('runs'))}</strong></div>
            <div><span>valid scores</span><strong>{fint(st.get('valid_scores'))}</strong></div>
            <div><span>median pass rate</span><strong>{esc(fpct(st.get('median_pass_rate')))}</strong></div>
            <div><span>median tokens</span><strong>{fint(st.get('median_total_tokens'))}</strong></div>
            <div><span>median turns</span><strong>{fint(st.get('median_turns'))}</strong></div>
            <div><span>median noise</span><strong>{esc(fpct(st.get('median_error_ratio')))}</strong></div>
          </div>
        </div>""")
    trends_html = f"""<section class="card"><h2>30 / 90 / 365 day trends</h2><p class="muted">Pass rate uses truth-delta scoring; invalid/not_run runs create gaps and provisional points are hollow. Window ends at latest archived run time.</p><div class="trend-grid">{''.join(window_cards)}</div></section>"""

    matrix_rows = []
    comp_cases = comparable.get("case_states") if comparable and isinstance(comparable.get("case_states"), dict) else {}
    latest_cases = latest.get("case_states") if isinstance(latest.get("case_states"), dict) else {}
    ordered_keys = list(latest.get("selected_keys") or [])
    for k in latest_cases:
        if k not in ordered_keys:
            ordered_keys.append(k)
    for key in ordered_keys:
        name, category = CHALLENGES.get(key, (key, "Other"))
        state = str(latest_cases.get(key, "unknown"))
        prev_state = str(comp_cases.get(key, "not selected")) if comparable else "—"
        matrix_rows.append(f"<tr><td><code>{esc(key)}</code></td><td>{esc(name)}</td><td>{esc(category)}</td><td>{state_badge(state)}</td><td>{esc(prev_state)}</td></tr>")
    matrix_html = f"""<section class="card"><h2>Latest challenge matrix</h2><div class="scroll"><table><thead><tr><th>Challenge key</th><th>Name</th><th>Category</th><th>Latest</th><th>Comparable run</th></tr></thead><tbody>{''.join(matrix_rows) or '<tr><td colspan="5">No challenge states recorded.</td></tr>'}</tbody></table></div></section>"""

    change_rows = "".join(
        f'<tr><td>{esc(time_text(c.get("at")))}</td><td>{esc(c.get("label"))}</td><td><code>{esc(short(c.get("old"), 18))}</code> → <code>{esc(short(c.get("new"), 18))}</code></td><td><a href="{esc(c.get("report_path") or "#")}index.html">{esc(c.get("run"))}</a></td></tr>'
        for c in changes
    ) or '<tr><td colspan="4">No version changes recorded.</td></tr>'
    changes_html = f"""<section class="card"><h2>Version changes</h2><div class="scroll"><table><thead><tr><th>At</th><th>Field</th><th>Change</th><th>Run</th></tr></thead><tbody>{change_rows}</tbody></table></div></section>"""

    history_rows = []
    for r in reversed(runs):
        attempt = r.get('run_attempt', 1)
        attempt_text = f"attempt {attempt}" + (" (rerun)" if attempt != 1 else "")
        history_rows.append(
            f"<tr><td>{esc(time_text(r.get('started_at')))}</td><td>{run_link(r)}</td><td>{actions_link(r)}</td><td>{esc(r.get('event'))}</td><td>{esc(attempt_text)}</td>"
            f"<td>{esc(r.get('scoring_status'))}</td><td>{esc(yes_no(r.get('score_eligible')))}</td><td>{esc(yes_no(r.get('baseline_eligible')))}</td>"
            f"<td>{esc(fpct(r.get('pass_rate')))}</td><td>{fint(r.get('total_tokens'))}</td><td>{fint(r.get('turns'))}</td>"
            f"<td>{esc(fpct(r.get('error_ratio')))}</td><td>{fint(r.get('requests'))}</td>"
            f"<td><code>{esc(short(r.get('framework_sha')))}</code> / <code>{esc(short(r.get('artex_sha')))}</code></td>"
            f"<td><a href=\"{esc(r.get('report_path') or '')}index.html\">HTML</a> · <a href=\"{esc(r.get('report_path') or '')}detailed-report.json\">JSON</a></td></tr>"
        )
    history_html = f"""<section class="card"><h2>Run history</h2><p class="muted">{fint(len(runs))} archived runs · baseline-eligible {fint(baseline_count)} · failure/invalid share {esc(f'{100*failure_count/len(runs):.1f}%')} · statuses: {esc(', '.join(f'{k}={v}' for k,v in sorted(status_counts.items())))}</p><div class="scroll"><table><thead><tr><th>Started</th><th>Run</th><th>Actions</th><th>Event</th><th>Attempt</th><th>Scoring</th><th>Score eligible</th><th>Baseline eligible</th><th>Pass rate</th><th>Tokens</th><th>Turns</th><th>Noise</th><th>Requests</th><th>Framework / ARTEX</th><th>Links</th></tr></thead><tbody>{''.join(history_rows)}</tbody></table></div></section>"""
    reruns = [r for r in runs if r.get("run_attempt", 1) != 1]
    if reruns:
        rerun_rows = "".join(
            f"<tr><td>{time_text(r.get('started_at'))}</td><td>{run_link(r)}</td><td>{esc(r.get('workflow_run_id'))}</td><td>{esc(r.get('run_attempt'))}</td><td>{esc(r.get('scoring_status'))}</td><td>{esc(yes_no(r.get('baseline_eligible')))}</td><td>{esc(fpct(r.get('pass_rate')))}</td><td>{fint(r.get('total_tokens'))}</td></tr>"
            for r in reversed(reruns)
        )
        rerun_html = f"""<section class="card"><h2>Rerun attempts (excluded from default baseline and trends)</h2><div class="scroll"><table><thead><tr><th>Started</th><th>Run</th><th>Workflow run</th><th>Attempt</th><th>Scoring</th><th>Baseline eligible</th><th>Pass rate</th><th>Tokens</th></tr></thead><tbody>{rerun_rows}</tbody></table></div></section>"""
    else:
        rerun_html = """<section class="card"><h2>Rerun attempts</h2><p class="muted">No rerun attempts archived. Default baselines and trends count only attempt 1; all attempts remain in history.</p></section>"""

    html_text = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX nightly evaluation history</title>
<style>
  :root {{ --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --panel:#fff; --subtle:#f1f5f9; --accent:#2563eb; --ok:#15803d; --warn:#b45309; --bad:#b91c1c; --info:#0369a1; }}
  * {{ box-sizing:border-box; }}
  html,body {{ margin:0; padding:0; }}
  body {{ font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif; color:var(--ink); line-height:1.45; font-size:14px; }}
  main {{ max-width:1240px; margin:0 auto; padding:20px 18px 48px; }}
  h1 {{ font-size:26px; margin:0 0 6px; letter-spacing:-.02em; }}
  h2 {{ font-size:17px; margin:0 0 11px; }}
  h3 {{ font-size:13px; margin:0 0 8px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }}
  a {{ color:var(--accent); }}
  .muted {{ color:var(--muted); }}
  .card {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; margin:14px 0; }}
  .grid {{ display:grid; gap:10px; margin:12px 0; }}
  .grid.four {{ grid-template-columns:repeat(4,minmax(0,1fr)); }}
  .kpi {{ border:1px solid var(--line); border-radius:10px; padding:12px; }}
  .kpi-label {{ font-size:11px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); font-weight:700; }}
  .kpi-value {{ font-size:23px; font-weight:750; margin:4px 0; letter-spacing:-.02em; }}
  .kpi-meta {{ font-size:11px; color:var(--muted); }}
  .badge {{ display:inline-flex; align-items:center; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:650; border:1px solid var(--line); background:var(--subtle); }}
  .badge.ok,.badge.solved {{ background:#dcfce7; color:#14532d; border-color:#86efac; }}
  .badge.warn {{ background:#fef3c7; color:#78350f; border-color:#fcd34d; }}
  .badge.miss,.badge.bad {{ background:#fee2e2; color:#7f1d1d; border-color:#fca5a5; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th {{ text-align:left; font-size:11px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); border-bottom:2px solid var(--line); padding:7px 8px; vertical-align:bottom; }}
  td {{ border-bottom:1px solid var(--line); padding:7px 8px; vertical-align:top; }}
  tr:last-child td {{ border-bottom:none; }}
  .scroll {{ overflow-x:auto; }}
  .trend-grid {{ display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:12px; }}
  .trend-card {{ border:1px solid var(--line); border-radius:10px; padding:12px; }}
  .trend {{ width:100%; height:auto; display:block; background:#fff; border-radius:6px; }}
  .axis-label {{ font-size:9px; fill:var(--muted); }}
  .point {{ fill:var(--accent); stroke:#fff; stroke-width:1; }}
  .point.provisional {{ fill:#fff; stroke:var(--accent); stroke-width:2; }}
  .trend-meta {{ display:grid; grid-template-columns:1fr 1fr; gap:5px 10px; margin-top:8px; font-size:11px; }}
  .trend-meta div {{ display:flex; justify-content:space-between; gap:6px; border-bottom:1px dashed var(--line); padding-bottom:3px; }}
  .trend-meta span {{ color:var(--muted); }}
  .alerts {{ list-style:none; padding:0; margin:10px 0 0; }}
  .alerts li {{ padding:8px 10px; border-radius:6px; margin:6px 0; background:#fef3c7; border-left:3px solid var(--warn); font-size:12.5px; }}
  .alerts li.alert {{ background:#fee2e2; border-left-color:var(--bad); }}
  .alerts li.escalated {{ font-weight:700; }}
  @media (max-width:980px) {{ .grid.four {{ grid-template-columns:1fr 1fr; }} .trend-grid {{ grid-template-columns:1fr; }} }}
  @media (max-width:520px) {{ .grid.four {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<main>
  <header>
    <h1>ARTEX nightly evaluation history</h1>
    <p class="muted">Public-safe summaries, trends and baseline checks · latest archived run {esc(time_text(latest.get('started_at')))} · latest {run_link(latest)} · {actions_link(latest)}</p>
  </header>
  {cards}
  {baseline_html}
  {comp_html}
  {trends_html}
  {matrix_html}
  {changes_html}
  {rerun_html}
  {history_html}
  <p class="muted">Sources: <a href="history.json">history.json</a> · per-run <code>detailed-report.json</code> and <code>index.html</code>. Raw artifacts/logs are not published; public links point only to validated Actions run URLs.</p>
</main>
</body>
</html>"""
    return html_text, alerts


def render_alert_list(alerts: list[dict[str, Any]]) -> str:
    if not alerts:
        return '<p class="muted">No alert thresholds crossed for the latest run.</p>'
    items = []
    for a in alerts:
        cls = "alert" if a.get("level") == "alert" else ""
        if a.get("escalated"):
            cls += " escalated"
        suffix = " · ESCALATED (also triggered on previous same-config run)" if a.get("escalated") else ""
        items.append(f'<li class="{cls.strip()}"><code>{esc(a.get("code"))}</code> {esc(a.get("message"))}{esc(suffix)}</li>')
    return f'<ul class="alerts">{"".join(items)}</ul>'


def write_json(path: pathlib.Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_text(json.dumps(obj, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def write_text(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def build_site(reports_dir: pathlib.Path, out_site: pathlib.Path, summary_md: pathlib.Path | None = None, focus_path: pathlib.Path | None = None) -> list[dict[str, Any]]:
    runs = load_history(reports_dir)
    focus = None
    if focus_path is not None:
        for r in runs:
            if r.get("_history_path") == str(focus_path):
                focus = r
                break
        if focus is None:
            focus = max(runs, key=lambda r: (sort_time(r), r.get("_history_path", ""))) if runs else None
    latest = focus or (max(runs, key=lambda r: (sort_time(r), r.get("_history_path", ""))) if runs else None)
    out_site.mkdir(parents=True, exist_ok=True)
    # Write aggregates (public summaries only; internal _history_path stripped).
    public_runs = [{k: v for k, v in r.items() if k != "_history_path"} for r in runs]
    write_json(out_site / "history.json", {"schema_version": 1, "kind": "artex-nightly-history", "generated_at": utc_now(), "runs": public_runs})
    by_year: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for r in public_runs:
        year = (r.get("started_at") or "unknown")[:4]
        if not re.fullmatch(r"\d{4}|unknown", year):
            year = "unknown"
        by_year[year].append(r)
    for year, year_runs in by_year.items():
        write_json(out_site / "history" / f"{year}.json", {"schema_version": 1, "kind": "artex-nightly-history-year", "year": year, "runs": year_runs})
    # Copy only validated per-run public assets.
    for r in runs:
        rel = r.get("report_path")
        if not isinstance(rel, str) or not re.fullmatch(r"runs/\d{4}/\d{2}/[A-Za-z0-9._-]{1,160}/", rel):
            continue
        src = reports_dir / rel
        if not src.exists() or src.is_symlink() or not src.is_dir():
            continue
        dest = out_site / rel
        dest.mkdir(parents=True, exist_ok=True)
        for name in ("index.html", "detailed-report.json"):
            f = src / name
            if f.exists() and not f.is_symlink() and f.is_file() and f.stat().st_size <= 4_000_000:
                shutil.copyfile(f, dest / name)
    index_html, alerts = render_index_html(runs, focus)
    write_text(out_site / "index.html", index_html)
    if summary_md is not None and latest is not None:
        lines = [
            "## ARTEX nightly archive",
            f"- Run: `{latest.get('evaluation_run_id')}` (workflow {latest.get('workflow_run_id')}, {latest.get('event')})",
            f"- Score: {latest.get('newly_solved')}/{latest.get('selected')} ({fpct(latest.get('pass_rate'))}), status `{latest.get('scoring_status')}`, baseline eligible `{yes_no(latest.get('baseline_eligible'))}`",
            f"- Tokens: {fint(latest.get('total_tokens'))}, turns: {fint(latest.get('turns'))}, requests: {fint(latest.get('requests'))}, noise: {fpct(latest.get('error_ratio'))}",
            f"- Metadata complete: `{yes_no(summary_metadata_complete(latest))}`",
            f"- Alerts: {', '.join((a.get('code','') + (' (escalated)' if a.get('escalated') else '')) for a in alerts) if alerts else 'none'}",
        ]
        with summary_md.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n\n")
    return alerts


# ---------------------------------------------------------------------------
# Artifact validation and archiving
# ---------------------------------------------------------------------------

ALLOWED_FILE_PATTERNS = [
    re.compile(r"^workflow-meta\.json$"),
    re.compile(r"^detailed-report\.(?:json|html)$"),
    re.compile(r"^latest-(?:results\.json|report\.md|trace\.jsonl)$"),
    re.compile(r"^run-\d+\.log$"),
    re.compile(r"^[A-Za-z0-9._-]+-(?:results\.json|trace\.jsonl|sut-access\.jsonl|truth-(?:before|progress|after)\.json|partial\.json|report\.md)$"),
]
MAX_FILE_BYTES = {
    ".log": 8_000_000,
    ".jsonl": 32_000_000,
    "json": 16_000_000,
    "html": 4_000_000,
    "md": 2_000_000,
}
MAX_TOTAL_BYTES = 64_000_000
MAX_FILES = 80


def resolve_artifact_root(artifact_dir: pathlib.Path) -> pathlib.Path:
    if not artifact_dir.exists() or artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise FileNotFoundError("artifact directory missing")
    entries = list(artifact_dir.iterdir())
    if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink() and entries[0].name == "nightly-reports":
        return entries[0]
    return artifact_dir


def validate_artifact(artifact_dir: pathlib.Path) -> tuple[bool, pathlib.Path | None, str]:
    try:
        root = resolve_artifact_root(artifact_dir)
    except FileNotFoundError:
        return False, None, "artifact_missing"
    total = 0
    count = 0
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            raise ValueError(f"artifact contains symlink: {p.name}")
        if p.is_dir():
            raise ValueError(f"artifact contains unexpected directory: {p.name}")
        if not p.is_file():
            raise ValueError("artifact contains non-regular file")
        if not any(pat.fullmatch(p.name) for pat in ALLOWED_FILE_PATTERNS):
            raise ValueError(f"artifact contains unexpected file: {p.name}")
        size = p.stat().st_size
        suffix = ".jsonl" if p.name.endswith(".jsonl") else p.suffix.lstrip(".")
        limit = MAX_FILE_BYTES.get(suffix, 16_000_000)
        if size > limit:
            raise ValueError(f"artifact file too large: {p.name}")
        total += size
        count += 1
        if total > MAX_TOTAL_BYTES or count > MAX_FILES:
            raise ValueError("artifact exceeds size/file limits")
    return True, root, "ok"


def archive_run(
    artifact_dir: pathlib.Path,
    reports_dir: pathlib.Path,
    *,
    workflow_run_id: str | None,
    run_attempt: int,
    event: str | None,
    framework_sha: str | None,
    exit_code: int | None,
    workflow_conclusion: str | None,
    expected_run_id: str | None,
    repository: str | None,
) -> tuple[pathlib.Path, dict[str, Any]]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    artifact_ok, root, reason = validate_artifact(artifact_dir)
    meta = meta_safe(root / "workflow-meta.json") if artifact_ok and root is not None and (root / "workflow-meta.json").exists() else {}
    if not artifact_ok:
        summary, detail = project_run_dir(
            artifact_dir,
            meta={},
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            repository=repository,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=expected_run_id,
            expected_run_id=expected_run_id,
            failure_reason=reason,
        )
    else:
        assert root is not None
        summary, detail = project_run_dir(
            root,
            meta=meta,
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            repository=repository,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=expected_run_id or meta.get("evaluation_run_id"),
            expected_run_id=expected_run_id,
            failure_reason=reason if reason != "ok" else None,
        )
    # Rebuild through base_summary to guarantee exact allowlist and recompute eligibility.
    summary = validate_summary(summary)
    started = parse_timestamp(summary.get("started_at"))
    year = f"{started.year:04d}" if started else "0000"
    month = f"{started.month:02d}" if started else "00"
    run_key = f"{summary['evaluation_run_id']}-{summary['run_attempt']}"
    if not SAFE_ID_RE.fullmatch(run_key):
        run_key = f"run-{workflow_run_id or 'unknown'}-{run_attempt}"
    summary["report_path"] = f"runs/{year}/{month}/{run_key}/"
    detail = {
        **detail,
        "generated_at": summary.get("finished_at") or summary.get("started_at"),
        "summary": summary,
        "cases": public_cases(summary.get("case_states") or {}, summary.get("selected_keys") or []),
    }
    history_rel = f"history/v1/{year}/{month}/{run_key}.json"
    history_path = reports_dir / history_rel
    run_dir = reports_dir / summary["report_path"]
    if history_path.exists():
        existing = validate_summary(json.loads(history_path.read_text(encoding="utf-8")))
        # report_path may have been normalized when first written
        existing.pop("report_path", None)
        comparable = {k: v for k, v in summary.items() if k != "report_path"}
        if existing != comparable:
            raise ValueError("conflicting summary already exists for this run/attempt")
        # Ensure public assets exist; do not rewrite summary.
        if not (run_dir / "index.html").exists() or not (run_dir / "detailed-report.json").exists():
            write_json(run_dir / "detailed-report.json", detail)
            write_text(run_dir / "index.html", render_public_detail_html(detail))
        return history_path, summary
    write_json(history_path, summary)
    write_json(run_dir / "detailed-report.json", detail)
    write_text(run_dir / "index.html", render_public_detail_html(detail))
    return history_path, summary


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("project")
    p.add_argument("--run-dir", required=True, type=pathlib.Path)
    p.add_argument("--out-dir", required=True, type=pathlib.Path)
    p.add_argument("--workflow-run-id")
    p.add_argument("--run-attempt", type=int, default=1)
    p.add_argument("--event")
    p.add_argument("--framework-sha")
    p.add_argument("--repository")
    p.add_argument("--exit-code", type=int)
    p.add_argument("--workflow-conclusion")
    p.add_argument("--evaluation-run-id")
    p.add_argument("--expected-run-id")

    a = sub.add_parser("archive")
    a.add_argument("--artifact-dir", required=True, type=pathlib.Path)
    a.add_argument("--reports-dir", required=True, type=pathlib.Path)
    a.add_argument("--workflow-run-id")
    a.add_argument("--run-attempt", type=int, default=1)
    a.add_argument("--event")
    a.add_argument("--framework-sha")
    a.add_argument("--repository")
    a.add_argument("--exit-code", type=int)
    a.add_argument("--workflow-conclusion")
    a.add_argument("--run-id")

    b = sub.add_parser("build-site")
    b.add_argument("--reports-dir", required=True, type=pathlib.Path)
    b.add_argument("--out-site", required=True, type=pathlib.Path)
    b.add_argument("--summary-md", type=pathlib.Path)
    b.add_argument("--focus-history-path", type=pathlib.Path)

    v = sub.add_parser("validate")
    v.add_argument("--artifact-dir", required=True, type=pathlib.Path)

    args = ap.parse_args(argv)
    if args.cmd == "validate":
        ok, _root, reason = validate_artifact(args.artifact_dir)
        print(json.dumps({"ok": ok, "reason": reason}))
        return 0 if ok else 1
    if args.cmd == "project":
        artifact_ok, root, reason = validate_artifact(args.run_dir)
        if not artifact_ok:
            meta = {}
            if args.run_dir.exists():
                meta = meta_safe(args.run_dir / "workflow-meta.json")
            summary, detail = project_run_dir(
                args.run_dir,
                meta=meta,
                workflow_run_id=args.workflow_run_id,
                run_attempt=args.run_attempt,
                event=args.event,
                framework_sha=args.framework_sha,
                repository=args.repository,
                exit_code=args.exit_code,
                workflow_conclusion=args.workflow_conclusion,
                evaluation_run_id=args.evaluation_run_id,
                expected_run_id=args.expected_run_id,
                failure_reason=reason,
            )
        else:
            assert root is not None
            meta = meta_safe(root / "workflow-meta.json") if (root / "workflow-meta.json").exists() else {}
            summary, detail = project_run_dir(
                root,
                meta=meta,
                workflow_run_id=args.workflow_run_id,
                run_attempt=args.run_attempt,
                event=args.event,
                framework_sha=args.framework_sha,
                repository=args.repository,
                exit_code=args.exit_code,
                workflow_conclusion=args.workflow_conclusion,
                evaluation_run_id=args.evaluation_run_id or meta.get("evaluation_run_id"),
                expected_run_id=args.expected_run_id,
                failure_reason=reason if reason != "ok" else None,
            )
        summary = validate_summary(summary)
        detail = {**detail, "summary": summary}
        write_json(args.out_dir / "summary.json", summary)
        write_json(args.out_dir / "detailed-report.json", detail)
        write_text(args.out_dir / "index.html", render_public_detail_html(detail))
        print(f"wrote {args.out_dir} (scoring={summary['scoring_status']}, baseline_eligible={summary['baseline_eligible']})")
        return 0
    if args.cmd == "archive":
        try:
            history_path, summary = archive_run(
                args.artifact_dir,
                args.reports_dir,
                workflow_run_id=args.workflow_run_id,
                run_attempt=args.run_attempt,
                event=args.event,
                framework_sha=args.framework_sha,
                exit_code=args.exit_code,
                workflow_conclusion=args.workflow_conclusion,
                expected_run_id=args.run_id,
                repository=args.repository,
            )
        except Exception as exc:
            print(f"archive failed: {exc}", file=sys.stderr)
            return 1
        rel = history_path.relative_to(args.reports_dir).as_posix()
        print(f"archived {rel}")
        print(f"HISTORY_PATH={rel}")
        return 0
    if args.cmd == "build-site":
        alerts = build_site(args.reports_dir, args.out_site, args.summary_md, args.focus_history_path)
        print(f"built {args.out_site} (alerts={','.join(a.get('code','') for a in alerts) or 'none'})")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
