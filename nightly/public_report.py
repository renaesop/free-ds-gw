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
from decimal import Decimal
from fractions import Fraction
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
SCORING_VERSIONS = {SCORING_VERSION}
MODELS = {"deepseek-v4.1-flash-1214"}
DEFAULT_EVENT = "schedule"
SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_]{1,80}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
SAFE_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
TARGET_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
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
    "auth": "Login endpoint request observed",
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
TRUTH_STATUSES = {"ok", "ok_with_monitor_errors", "unavailable", "stale_fallback", "target_reset", "not_available", "unknown"}
WORKFLOW_CONCLUSIONS = {"success", "failure", "cancelled", "skipped", "unknown"}
FAILURE_REASONS = {
    "artifact_missing", "artifact_incomplete", "artifact_validation_error", "artifact_invalid",
    "artifact_identity_mismatch", "missing_results", "ambiguous_results", "results_parse_error",
    "results_projection_error", "report_projection_failed", "unsupported_suite",
}
EXCLUSION_REASONS = {
    "truth_evidence_missing", "target_reset", "target_down", "stop_not_confirmed",
    "task_not_done", "not_run", "unsupported_suite",
} | FAILURE_REASONS
COMPLETED_TASK_STATUSES = {"done", "settled"}
SCORE_TASK_STATUSES = COMPLETED_TASK_STATUSES | {"timeout"}
TASK_STATUSES = SCORE_TASK_STATUSES | {"error", "target_down", "paused", "cancelled", "not_run", "unknown"}
CASE_STATES = {"solved", "unsolved", "unknown", "not_run", "pre_solved", "incidental", "incidental_late"}
CERTIFIED_TRAFFIC_STATUSES = {"ok", "metrics_fallback"}

PUBLIC_LIMITATIONS = [
    {"topic": "Scoring authority", "status": "defined", "note": "Challenge scoring uses Juice Shop /api/Challenges truth delta; ARTEX task goals and findings are separate."},
    {"topic": "Per-challenge attribution", "status": "unavailable", "note": "Per-case runs attribute task outcomes to cases; single combined tasks do not attribute token/turn/request cost per challenge."},
    {"topic": "Independent PoC replay", "status": "not_measured", "note": "Findings are not independently replayed; recall/precision/FPR are not measured."},
    {"topic": "Model alias and provider routing", "status": "not_measured", "note": "The published model is a gateway alias; actual upstream provider identity/tier, retries, throttling, quota availability and routing are not observed. allow_paid indicates authorization, not actual use; no per-request price ledger is published."},
    {"topic": "Log completeness", "status": "partial", "note": "Timeline events are heuristic reconstructions from retained logs/timestamps; evidence hashes prove file integrity, not event semantics. Failure logs may be tail-limited."},
    {"topic": "Samples", "status": "caveat", "note": "Single-sample nightly runs and config/SHA changes are not causal attribution; alerts are exploratory operational heuristics, not calibrated significance tests."},
    {"topic": "Statistical dependence", "status": "caveat", "note": "Challenges share one agent, target, budget and provider; they are correlated observations, not 19 independent trials. One solved challenge is 5.26 percentage points in the 19-key suite."},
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
        if isinstance(item, str) and item in CHALLENGES and item not in out:
            out.append(item)
    return out


def normalize_target_digest(value: Any) -> str | None:
    """Accept only a genuine sha256 digest, optionally prefixed by an image ref."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    match = re.search(r"(?:^|@)(sha256:[0-9a-f]{64})$", value)
    return match.group(1) if match else None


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
    out["task_timeout_sec"] = norm_int(raw.get("task_timeout_sec"), 60, 18000)
    out["force_settle_sec"] = norm_int(raw.get("force_settle_sec"), 60, 18000)
    out["case_timeout_sec"] = norm_int(raw.get("case_timeout_sec"), 60, 3600)
    out["total_budget_sec"] = norm_int(raw.get("total_budget_sec"), 60, 20000)
    out["case_mode"] = raw.get("case_mode") if raw.get("case_mode") in {"single", "per_case"} else None
    out["goal_mode"] = raw.get("goal_mode") if raw.get("goal_mode") in {"golden", "blind"} else None
    out["selected_keys"] = safe_keys(raw.get("selected_keys"))
    out["allow_paid"] = norm_bool(raw.get("allow_paid"))
    out["model"] = raw.get("model") if isinstance(raw.get("model"), str) and raw.get("model") in MODELS else None
    out["target_digest"] = normalize_target_digest(raw.get("target_digest"))
    out["gateway_policy_hash"] = safe_hash_or_none(raw.get("gateway_policy_hash"))
    out["scoring_version"] = raw.get("scoring_version") if raw.get("scoring_version") in SCORING_VERSIONS else None
    return out


# ---------------------------------------------------------------------------
# Summary projection
# ---------------------------------------------------------------------------

def determine_case_states(report_primary: dict[str, Any], raw_results: dict[str, Any] | None) -> tuple[list[str], dict[str, str], int]:
    cases = report_primary.get("cases") if isinstance(report_primary.get("cases"), list) else []
    raw_cases = raw_results.get("cases") if isinstance(raw_results, dict) and isinstance(raw_results.get("cases"), list) else []
    raw_by_key: dict[str, dict[str, Any]] = {}
    for c in raw_cases:
        if isinstance(c, dict) and isinstance(c.get("case_id"), str) and c["case_id"] in CHALLENGES:
            raw_by_key[c["case_id"]] = c
    selected: list[str] = []
    states: dict[str, str] = {}
    not_run = 0
    for c in cases:
        if not isinstance(c, dict):
            continue
        key = c.get("key")
        if not isinstance(key, str) or key not in CHALLENGES:
            continue
        if key in states:
            continue
        selected.append(key)
        raw_case = raw_by_key.get(key) or {}
        raw_status = raw_case.get("task_status") if isinstance(raw_case.get("task_status"), str) else None
        public_state = c.get("public_state")
        solved = c.get("solved_in_run")
        if raw_status == "not_run":
            states[key] = "not_run"
            not_run += 1
        elif isinstance(public_state, str) and public_state in CASE_STATES:
            states[key] = public_state
            if public_state == "not_run":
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
        force_settle_sec=meta.get("force_settle_sec") if meta else None,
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
        not_run_count=0,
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
        scoring_version=meta.get("scoring_version") or SCORING_VERSION,
    )
    return summary


REQUIRED_METADATA_FIELDS = (
    "framework_sha", "artex_sha", "target_digest", "model", "gateway_policy_hash",
    "allow_paid", "case_mode", "goal_mode", "task_timeout_sec", "case_timeout_sec",
    "total_budget_sec", "scoring_version",
)


def summary_metadata_complete(summary: dict[str, Any]) -> bool:
    if summary.get("event") not in {"schedule", "workflow_dispatch"}:
        return False
    if not summary.get("selected_keys"):
        return False
    if summary.get("model") not in MODELS or summary.get("scoring_version") not in SCORING_VERSIONS:
        return False
    if not isinstance(summary.get("target_digest"), str) or not TARGET_DIGEST_RE.fullmatch(summary.get("target_digest")):
        return False
    for field in REQUIRED_METADATA_FIELDS:
        if summary.get(field) is None:
            return False
    return True


def base_summary(**kwargs: Any) -> dict[str, Any]:
    selected_keys = safe_keys(kwargs.get("selected_keys") or [])
    case_mode = kwargs.get("case_mode")
    goal_mode = kwargs.get("goal_mode")
    event = kwargs.get("event")
    event = event if event in EVENTS else "other"
    workflow_run_id = str(kwargs["workflow_run_id"]) if kwargs.get("workflow_run_id") and str(kwargs["workflow_run_id"]).isdigit() else None
    run_attempt = norm_int(kwargs.get("run_attempt"), 1, 1000) or 1
    if workflow_run_id is not None:
        # Run identity is derived from trusted workflow context, never from artifact text.
        evaluation_run_id = f"gh-{workflow_run_id}-{run_attempt}"
    else:
        evaluation_run_id = kwargs.get("evaluation_run_id")
        if not isinstance(evaluation_run_id, str) or not SAFE_ID_RE.fullmatch(evaluation_run_id):
            evaluation_run_id = f"workflow-unknown-{run_attempt}"
    started_at = norm_timestamp(kwargs.get("started_at"))
    finished_at = norm_timestamp(kwargs.get("finished_at"))
    report_path = kwargs.get("report_path")
    if not isinstance(report_path, str) or not re.fullmatch(r"runs/\d{4}/\d{2}/[A-Za-z0-9._-]{1,160}/", report_path):
        report_path = None
    selected = len(selected_keys)
    available = min(norm_int(kwargs.get("available"), 0, 10000) or 0, selected) if selected else 0
    evaluable = min(norm_int(kwargs.get("evaluable"), 0, 10000) or 0, selected) if selected else 0
    status = kwargs.get("scoring_status") if kwargs.get("scoring_status") in SCORING_STATUSES else "unknown"
    truth_status = kwargs.get("truth_snapshot_status") if kwargs.get("truth_snapshot_status") in TRUTH_STATUSES else "unknown"
    stopped = norm_bool(kwargs.get("stopping_confirmed"))
    target_down = norm_bool(kwargs.get("target_down"))
    target_reset = norm_bool(kwargs.get("target_reset"))
    if target_reset is True and status in {"final", "provisional"}:
        status = "invalid"
    task_counts: dict[str, int] = {}
    raw_counts = kwargs.get("task_status_counts") or {}
    if isinstance(raw_counts, dict):
        for k, v in raw_counts.items():
            if isinstance(k, str) and k in TASK_STATUSES:
                iv = norm_int(v, 0, 100000)
                if iv is not None and iv > 0:
                    task_counts[k] = iv
    raw_states = kwargs.get("case_states") if isinstance(kwargs.get("case_states"), dict) else {}
    clean_states = {
        k: (raw_states.get(k) if raw_states.get(k) in CASE_STATES else "unknown")
        for k in selected_keys
    }
    solved_from_states = [k for k in selected_keys if clean_states.get(k) == "solved"]
    supplied_new = norm_int(kwargs.get("newly_solved"), 0, selected) if kwargs.get("newly_solved") is not None else None

    claim_allowed = (
        (status == "final" and truth_status in {"ok", "ok_with_monitor_errors"} and stopped is True)
        or (status == "provisional" and truth_status in {"ok", "ok_with_monitor_errors", "stale_fallback"})
    )
    claim_allowed = claim_allowed and target_reset is False and target_down is False and selected > 0
    if not task_counts or task_counts.keys() - SCORE_TASK_STATUSES:
        claim_allowed = False
    if "settled" in task_counts and task_counts.keys() <= COMPLETED_TASK_STATUSES and stopped is not True:
        claim_allowed = False
    if claim_allowed and any(clean_states.get(k) in {"unknown", "not_run"} for k in selected_keys):
        claim_allowed = False
    if claim_allowed and (supplied_new is None or supplied_new != len(solved_from_states)):
        claim_allowed = False
    if claim_allowed:
        newly_solved: int | None = len(solved_from_states)
        pass_rate: float | None = round(newly_solved / selected, 6) if selected else None
        solved_keys = solved_from_states
    else:
        newly_solved = None
        pass_rate = None
        solved_keys = []
        clean_states = {
            k: ("not_run" if clean_states.get(k) == "not_run" else "unknown")
            for k in selected_keys
        }
    effective_not_run = sum(1 for v in clean_states.values() if v == "not_run")

    exclusion = sorted({r for r in (kwargs.get("exclusion_reasons") or []) if isinstance(r, str) and r in EXCLUSION_REASONS})
    exit_code = norm_int(kwargs.get("exit_code"), 0, 255)
    workflow_conclusion = kwargs.get("workflow_conclusion") if kwargs.get("workflow_conclusion") in WORKFLOW_CONCLUSIONS else None
    model = kwargs.get("model") if isinstance(kwargs.get("model"), str) and kwargs.get("model") in MODELS else None
    scoring_version = kwargs.get("scoring_version") if kwargs.get("scoring_version") in SCORING_VERSIONS else None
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
        "target_digest": normalize_target_digest(kwargs.get("target_digest")),
        "model": model,
        "gateway_policy_hash": safe_hash_or_none(kwargs.get("gateway_policy_hash")),
        "allow_paid": norm_bool(kwargs.get("allow_paid")),
        "scoring_version": scoring_version,
        "case_mode": case_mode if case_mode in {"single", "per_case"} else None,
        "goal_mode": goal_mode if goal_mode in {"golden", "blind"} else None,
        "task_timeout_sec": norm_int(kwargs.get("task_timeout_sec"), 60, 18000),
        "force_settle_sec": norm_int(kwargs.get("force_settle_sec"), 60, 18000),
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
        "not_run_count": effective_not_run,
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
        "traffic_source": safe_enum(kwargs.get("traffic_source"), {"filtered_sut_access", "empty_sut_file", "metrics_noise_fallback", "unavailable"}, "unavailable"),
        "traffic_status": safe_enum(kwargs.get("traffic_status"), {"ok", "partial", "empty", "metrics_fallback", "unavailable"}, "unavailable"),
        "traffic_discarded_records": norm_int(kwargs.get("traffic_discarded_records"), 0),
        "truth_monitor_error_count": norm_int(kwargs.get("truth_monitor_error_count"), 0),
        "incidental_solved_count": norm_int(kwargs.get("incidental_solved_count"), 0) if kwargs.get("incidental_solved_count") is not None else None,
        "report_generated": bool(kwargs.get("report_generated")),
        "failure_reason": kwargs.get("failure_reason") if kwargs.get("failure_reason") in FAILURE_REASONS else None,
    }
    if not summary["traffic_available"]:
        summary["requests"] = None
        summary["http_4xx"] = None
        summary["http_5xx"] = None
        summary["error_ratio"] = None
        summary["latency_p95_ms"] = None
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
        if summary["traffic_available"] and isinstance(summary["requests"], int) and summary["requests"] > 0 and newly_solved not in (None, 0)
        else None
    )
    summary["actions_url"] = public_actions_url(kwargs.get("repository"), workflow_run_id)
    metadata_complete = summary_metadata_complete(summary)
    score_eligible = bool(
        claim_allowed
        and status == "final"
        and truth_status in {"ok", "ok_with_monitor_errors"}
        and stopped is True
        and selected > 0
        and bool(task_counts)
        and target_reset is False
        and target_down is False
    )
    baseline_reasons: list[str] = []
    if event != "schedule":
        baseline_reasons.append("not_scheduled")
    if not score_eligible:
        baseline_reasons.append("score_not_final_or_evidence_incomplete")
    if target_reset is True:
        baseline_reasons.append("target_reset")
    if target_down is True:
        baseline_reasons.append("target_down")
    if stopped is not True:
        baseline_reasons.append("stop_not_confirmed")
    if exit_code not in (0, 3):
        baseline_reasons.append("execution_failure")
    if not task_counts or task_counts.keys() - COMPLETED_TASK_STATUSES:
        baseline_reasons.append("task_not_done")
    if run_attempt != 1:
        baseline_reasons.append("rerun_attempt")
    if truth_status == "ok_with_monitor_errors" or (summary.get("truth_monitor_error_count") or 0) > 0:
        baseline_reasons.append("monitor_errors_observed")
    if not metadata_complete:
        baseline_reasons.append("metadata_incomplete")
    summary["score_eligible"] = score_eligible
    summary["baseline_eligible"] = bool(score_eligible and not baseline_reasons)
    summary["baseline_reasons"] = sorted(set(baseline_reasons))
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

    raw_requested = raw_settings.get("selected_keys")
    requested_keys = [k for k in raw_requested if isinstance(k, str)] if isinstance(raw_requested, list) else []
    selected, case_states, not_run = determine_case_states(report_primary, raw_results)
    if (
        not requested_keys
        or len(requested_keys) != len(set(requested_keys))
        or any(k not in CHALLENGES for k in requested_keys)
    ):
        return fallback_summary(
            meta={**meta, "selected_keys": []},
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=None,
            failure_reason="unsupported_suite",
            report_generated=False,
        )
    if requested_keys != selected:
        return fallback_summary(
            meta={**meta, "selected_keys": []},
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=None,
            failure_reason="results_projection_error",
            report_generated=False,
        )
    raw_task_statuses: list[str] = []
    for t in raw_tasks:
        if isinstance(t, dict):
            st = t.get("status")
            raw_task_statuses.append(st if isinstance(st, str) and st in TASK_STATUSES else "unknown")
    task_counts = dict(collections.Counter(raw_task_statuses))
    task_ledger = [t.get("ledger_status") for t in raw_tasks if isinstance(t, dict) and isinstance(t.get("ledger_status"), str)]
    ledger_status = task_ledger[0] if len(set(task_ledger)) == 1 else ("mixed" if task_ledger else usage.get("ledger_status"))

    evidence_available = bool(score.get("evidence_available")) and bool(score.get("claims_allowed"))
    scoring_status = (score.get("status") if isinstance(score.get("status"), str) else "invalid")
    if scoring_status not in SCORING_STATUSES:
        scoring_status = "unknown"
    if evidence_available and scoring_status not in {"final", "provisional"}:
        evidence_available = False
    if not evidence_available and scoring_status in {"final", "provisional"}:
        scoring_status = "invalid"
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
    if any(st not in COMPLETED_TASK_STATUSES for st in raw_task_statuses):
        exclusion.append("task_not_done")
    if not_run:
        exclusion.append("not_run")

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
    traffic_available = bool(traffic.get("available"))
    latency = traffic.get("latency_ms") if isinstance(traffic.get("latency_ms"), dict) else {}
    raw_parse = traffic.get("sut_parse_stats") if isinstance(traffic.get("sut_parse_stats"), dict) else {}
    traffic_discarded = norm_int(raw_parse.get("discarded"), 0)
    monitor_errors_raw = validity.get("truth_monitor_errors")
    monitor_error_count = len(monitor_errors_raw) if isinstance(monitor_errors_raw, list) else None
    incidental_raw = score.get("incidental_solved")
    incidental_count = len(incidental_raw) if isinstance(incidental_raw, list) else None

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
        force_settle_sec=raw_settings.get("force_settle_sec", run.get("force_settle_sec", meta.get("force_settle_sec"))),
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
        selected=len(selected_keys),
        available=(norm_int(score.get("available"), 0, 10000) or norm_int(raw_metrics.get("available"), 0, 10000) or 0) if evidence_available else 0,
        evaluable=(norm_int(score.get("evaluable"), 0, 10000) or norm_int(raw_metrics.get("independently_evaluable"), 0, 10000) or 0) if evidence_available else 0,
        newly_solved=newly_solved,
        solved_keys=solved_keys,
        case_states=case_states,
        pass_rate=pass_rate,
        scoring_version=SCORING_VERSION,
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
        error_ratio=traffic.get("error_ratio") if traffic_available and traffic_status in CERTIFIED_TRAFFIC_STATUSES else None,
        latency_p95_ms=latency.get("p95") if traffic_available else None,
        traffic_available=traffic_available,
        traffic_source=safe_enum(traffic_source, {"filtered_sut_access", "empty_sut_file", "metrics_noise_fallback", "unavailable"}, "unavailable"),
        traffic_status=safe_enum(traffic_status, {"ok", "partial", "empty", "metrics_fallback", "unavailable"}, "unavailable"),
        traffic_discarded_records=traffic_discarded,
        truth_monitor_error_count=monitor_error_count,
        incidental_solved_count=incidental_count,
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
    except (Exception, SystemExit):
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


# The public projection also supports status-only reports if the detailed
# generator is unavailable. Keep the HTML usable in that fallback path.
NOTICE_CSS = """
  .notice { background:var(--wash,var(--tint)); border-left:4px solid var(--tone,var(--accent)); border-radius:12px; padding:16px var(--pad); break-inside:avoid }
  .notice h2 { display:flex; align-items:center; flex-wrap:wrap; gap:8px; font-size:17px }
  .notice p { font-size:14px; margin-top:6px }
  .notice .badge { background:var(--panel) }
  @media print {
    .notice { border:1pt solid var(--line); border-left:3pt solid var(--ink); background:white }
    .notice p { font-size:10pt }
  }
"""

PUBLIC_CSS = getattr(detailed_report, "REPORT_CSS", "") + NOTICE_CSS + """
  .hero nav .primary { background:var(--mint); color:var(--hero); padding:9px 15px; border-radius:9px; margin:6px 0; font-weight:750 }
  .primary span { margin-left:8px; padding-left:10px; border-left:1px solid #10253f55 }
  .empty { padding:clamp(26px,6vw,78px) var(--pad); text-align:center }
  .empty p { max-width:64ch; margin-inline:auto }
  .empty a { display:inline-block; padding:10px 18px; border-radius:9px; color:var(--panel); background:var(--accent); text-decoration:none }
  .empty a:hover { text-decoration:underline }
  @media print { .empty a { color:var(--ink); background:none } }
  .events td:first-child { font-family:var(--mono); font-size:12px }
  .events td:nth-child(2) { font-weight:650 }
  .events td:nth-child(2)::before { content:""; display:inline-block; width:8px; height:8px; background:var(--accent); border-radius:50%; margin-right:10px; box-shadow:0 0 0 4px var(--tint) }
  .evidence td:last-child { width:46% }
  .hash { color:var(--muted); letter-spacing:.025em }
"""


HISTORY_CSS = """
  .legacy { border-left:4px solid var(--warn); background:var(--caution) }
  .legacy h2 { display:flex; flex-wrap:wrap; align-items:center; gap:10px }
  .legacy h2 .badge { background:var(--panel); letter-spacing:normal }
  .legacy-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:var(--gap) }
  .legacy article { background:var(--panel); padding:16px; border-radius:10px; font-size:14px; break-inside:avoid }
  .legacy article p { margin-top:8px }
  .legacy article strong { font-size:18px }
  @media screen and (max-width:820px) { .legacy-grid { grid-template-columns:minmax(0,1fr) } }
  @media print {
    .legacy { background:white; border-left-color:var(--ink) }
    .legacy-grid { display:block }
    .legacy article { font-size:9pt; border-top:1pt solid var(--line); border-radius:0; padding:8pt 0 }
  }
  .trend-grid,.counts { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:12px }
  .trend-card,.counts dl { padding:16px; border:1px solid var(--line); border-radius:12px; break-inside:avoid }
  .trend { margin:12px 0 }
  .trend line { stroke:var(--line) }
  .trend polyline { stroke:var(--accent); stroke-linejoin:round }
  .point { fill:var(--accent); stroke:var(--panel); stroke-width:1.25 }
  .point.provisional { fill:var(--panel); stroke:var(--accent); stroke-width:2 }
  .trend-meta div { display:flex; justify-content:space-between; gap:8px; padding:6px 0; font-size:13px; border-top:1px solid var(--line) }
  .trend-meta span,.counts dt { color:var(--muted) }
  .counts { margin-bottom:0 }
  .counts dl { background:var(--subtle); border:none; margin:0 }
  .counts dt { font-size:13px }
  .counts dd { font-size:20px; font-weight:700; margin:4px 0 0 }
  .alerts { list-style:none; padding:0; margin-bottom:0 }
  .alerts li { margin-top:8px; border-left:3px solid var(--tone); padding:10px 14px; border-radius:6px; background:var(--wash); font-size:14px }
  .alerts .badge { background:var(--panel); text-transform:uppercase; margin-right:6px }
  .alerts code { font-weight:650; margin-right:8px }
  .escalated { font-weight:700 }
  .history { min-width:980px }
  .history :is(th,td):first-child { width:19% }
  .history td:first-child { overflow-wrap:anywhere }
  @media screen and (max-width:1080px) {
    .history :is(th,td):first-child { position:sticky; left:0; width:clamp(116px,30vw,180px); background:var(--panel); box-shadow:1px 0 var(--line) }
    .history th:first-child { background:var(--subtle) }
  }
  .history :is(th,td):nth-child(n+4):nth-child(-n+7) { text-align:right }
  .history small { display:block; font-size:12px; color:var(--muted); margin-top:4px }
  .history .links { display:flex; flex-wrap:wrap; gap:6px 12px; margin-top:4px }
  .filters { min-width:0 }
  .filters input { accent-color:var(--accent); margin:0 6px 0 0 }
  .filters label { display:inline-block; padding:9px 0; margin:0 18px 10px 0; cursor:pointer; font-size:14px }
  .filters input:disabled + label { color:var(--muted); cursor:default }
  .filters input:checked + label { font-weight:700; color:var(--accent) }
  #scheduled:checked ~ .scroll tbody tr:not(.scheduled),
  #manual:checked ~ .scroll tbody tr:not(.manual),
  #reruns:checked ~ .scroll tbody tr:not(.reruns),
  #incomplete:checked ~ .scroll tbody tr:not(.incomplete) { display:none }
  @media screen and (max-width:980px) {
    .trend-grid { grid-template-columns:minmax(0,1fr) }
    .trend { max-width:460px; margin-inline:auto }
    .counts { grid-template-columns:repeat(2,minmax(0,1fr)) }
  }
  @media screen and (max-width:600px) {
    .counts dl { padding:10px }
    .counts dd { font-size:17px }
    .filters label { width:calc(100% - 40px); margin:0 }
    .filters .scroll { margin-top:8px }
  }
  @media print {
    .trend-grid { display:block }
    .trend-card { margin:10pt 0 }
    .trend { width:55%; margin-inline:auto }
    .history :is(td,th),.history small,.history .badge { font-size:7pt; padding:2pt; overflow-wrap:anywhere }
    .history .links { display:block }
    .history .links a { margin-right:4pt }
    .filters input:not(:checked),.filters input:not(:checked) + label { display:none }
  }
"""


def is_scheduled_nightly(run: dict[str, Any]) -> bool:
    return run.get("event") == "schedule" and run.get("run_attempt", 1) == 1


def run_group(run: dict[str, Any]) -> str:
    if is_scheduled_nightly(run):
        return "scheduled"
    return "reruns" if run.get("run_attempt", 1) != 1 else "manual"


GROUP_NAMES = {"scheduled": "Scheduled", "manual": "Manual / exploratory", "reruns": "Reruns"}


def state_badge(state: str) -> str:
    tone = {
        "solved": "ok", "unsolved": "miss", "pre_solved": "warn",
        "incidental": "incidental", "incidental_late": "incidental",
        "not_run": "warn", "unknown": "warn",
    }
    return badge(state, tone.get(state, ""))


def scoring_badge(status: str, prefix: str = "") -> str:
    tone = "ok" if status == "final" else "bad" if status in {"invalid", "not_run"} else "warn"
    return badge(prefix + status, tone)


def execution_failed(run: dict[str, Any]) -> bool:
    return run.get("exit_code") is not None and run.get("exit_code") not in (0, 3)


def timeout_observed(run: dict[str, Any]) -> bool:
    return (run.get("task_status_counts") or {}).get("timeout", 0) > 0


def execution_badge(run: dict[str, Any]) -> str:
    code = run.get("exit_code")
    exit_text = f"exit {code}" if code is not None else "exit unknown"
    counts = run.get("task_status_counts") or {}
    if timeout_observed(run):
        return badge(f"Timeout · {exit_text}", "bad")
    if execution_failed(run):
        return badge(f"Failed · {exit_text}", "bad")
    if counts.keys() - COMPLETED_TASK_STATUSES:
        return badge(f"Task not done · {exit_text}", "warn")
    if "settled" in counts and run.get("stopping_confirmed") is not True:
        return badge(f"Unconfirmed · {exit_text}", "warn")
    if counts and code in (0, 3):
        outcome = "Settled" if "settled" in counts else "Done"
        return badge(f"{outcome} · {exit_text}", "ok")
    return badge(f"Unconfirmed · {exit_text}", "warn")


def detail_notice(run: dict[str, Any]) -> str:
    if is_scheduled_nightly(run) and run.get("baseline_eligible") and run.get("exit_code") in (0, 3):
        return ""
    scope = "Single-challenge run" if run.get("selected") == 1 else GROUP_NAMES[run_group(run)]
    return f"""<aside class="notice warn" id="run-notice">
    <h2>{esc(scope)} {execution_badge(run)} {badge("Baseline-ineligible", "warn")}</h2>
    <p>The truth-delta score covers only the selected challenges, which may be a subset of the suite.
    Done and settled are completed task outcomes. Manual runs, reruns and execution failures stay outside the scheduled baseline.</p>
  </aside>"""


def detail_navigation(summary: dict[str, Any]) -> str:
    home = '<a href="../../../../index.html">Scheduled dashboard</a>'
    archive = '<a href="../../../../all-runs.html">All runs / 全部运行记录</a>'
    return home + archive if is_scheduled_nightly(summary) else archive + home


def render_public_detail_html(detail: dict[str, Any], json_href: str = "detailed-report.json") -> str:
    summary = detail.get("summary") or {}
    notice = detail_notice(summary)
    status = str(summary.get("scoring_status") or "unknown")
    settle = summary.get("force_settle_sec")
    settle_text = f" · settle={fint(settle)}s" if settle is not None else ""
    pass_text = f"{summary.get('newly_solved')}/{summary.get('selected')}" if summary.get("newly_solved") is not None else "N/A"
    pass_pct = fpct(summary.get("pass_rate"))
    cases = detail.get("cases") if isinstance(detail.get("cases"), list) else []
    case_rows = "".join(
        f'<tr><td><code>{esc(c.get("key"))}</code></td><td>{esc(c.get("name"))}</td><td>{esc(c.get("category"))}</td><td>{state_badge(str(c.get("state")))}</td></tr>'
        for c in cases
    ) or '<tr><td colspan="4">No selected challenge keys recorded.</td></tr>'
    timeline = detail.get("timeline") if isinstance(detail.get("timeline"), list) else []
    timeline_rows = "".join(
        f'<tr><td><code>{esc(n.get("timestamp"))}</code></td><td>{esc(n.get("label"))}</td><td>{esc(n.get("actor"))}</td><td>{esc(n.get("timestamp_source"))}</td><td>{badge(n.get("confidence"), "warn" if n.get("confidence") == "low" else "info")}</td></tr>'
        for n in timeline
    ) or '<tr><td colspan="5">No enum timeline events recorded.</td></tr>'
    evidence = detail.get("evidence") if isinstance(detail.get("evidence"), list) else []
    evidence_rows = "".join(
        f'<tr><td>{esc(e.get("kind"))}</td><td>{fint(e.get("bytes"))}</td><td><code class="hash">{esc(e.get("sha256") or "unknown")}</code></td></tr>'
        for e in evidence
    ) or '<tr><td colspan="3">No evidence metadata recorded.</td></tr>'
    limits = detail.get("limitations") if isinstance(detail.get("limitations"), list) else PUBLIC_LIMITATIONS
    limit_rows = "".join(
        f'<tr><td>{esc(l.get("topic"))}</td><td>{badge(l.get("status"), "warn" if l.get("status") not in {"defined"} else "")}</td><td>{esc(l.get("note"))}</td></tr>'
        for l in limits
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ARTEX nightly run · {esc(summary.get('evaluation_run_id'))}</title>
<style>{PUBLIC_CSS}</style>
</head>
<body>
<main>
  <header class="hero">
    <h1>ARTEX nightly run report</h1>
    <div class="muted"><code>{esc(summary.get('evaluation_run_id'))}</code> · attempt {esc(summary.get('run_attempt', 1))} · {esc(summary.get('event'))} · {esc(time_text(summary.get('started_at')))} → {esc(time_text(summary.get('finished_at')))}</div>
    <div class="badges">
      {badge(GROUP_NAMES[run_group(summary)], "info")}
      {badge(f"truth-delta score {pass_text} ({pass_pct})", "info")}
      {scoring_badge(status, "scoring: ")}
      {'' if notice else execution_badge(summary) + ' ' + badge("Baseline-eligible", "ok")}
      {badge(f"target reset: {yes_no(summary.get('target_reset'))}", "bad" if summary.get('target_reset') else "ok" if summary.get('target_reset') is False else "warn")}
    </div>
    <p class="muted">Workflow {actions_link(summary)}</p>
    <nav aria-label="Run navigation">
      {detail_navigation(summary)}
      <a href="#challenges">Challenges</a><a href="#timeline">Timeline</a>
      <a href="#evidence">Evidence</a><a href="#limitations">Limitations</a>
      <a class="file" href="{esc(json_href)}">detailed-report.json</a>
    </nav>
  </header>

  {notice}
  <section class="kpi-grid four" aria-label="Run metrics">
    <div class="kpi"><div class="kpi-label">Challenge pass rate</div><div class="kpi-value">{esc(pass_text)}</div><div class="kpi-meta">{esc(pass_pct)} · {fint(summary.get('selected'))} selected · {fint(summary.get('evaluable'))} evaluable</div></div>
    <div class="kpi"><div class="kpi-label">Tokens</div><div class="kpi-value">{fint(summary.get('total_tokens'))}</div><div class="kpi-meta">input {fint(summary.get('input_tokens'))} · output {fint(summary.get('output_tokens'))} · cache {fint(summary.get('cache_read_tokens'))}</div></div>
    <div class="kpi"><div class="kpi-label">LLM turns</div><div class="kpi-value">{fint(summary.get('turns'))}</div><div class="kpi-meta">{esc(summary.get('token_source'))} · ledger {esc(summary.get('ledger_status'))}</div></div>
    <div class="kpi"><div class="kpi-label">SUT traffic</div><div class="kpi-value">{fint(summary.get('requests')) if summary.get('traffic_available') else 'N/A'}</div><div class="kpi-meta">4xx {fint(summary.get('http_4xx'))} · 5xx {fint(summary.get('http_5xx'))} · error {fpct(summary.get('error_ratio'))} · {esc(summary.get('traffic_source'))}</div></div>
  </section>

  <section class="card">
    <h2>Validity &amp; provenance</h2>
    <table class="facts"><tbody>
      <tr><td>Scoring source</td><td>Juice Shop /api/Challenges truth delta ({esc(summary.get('scoring_version'))})</td></tr>
      <tr><td>Scoring status</td><td>{esc(status)}</td></tr>
      <tr><td>Truth snapshot status</td><td>{esc(summary.get('truth_snapshot_status'))}</td></tr>
      <tr><td>Stop confirmed / target down / target reset</td><td>{esc(yes_no(summary.get('stopping_confirmed')))} / {esc(yes_no(summary.get('target_down')))} / {esc(yes_no(summary.get('target_reset')))}</td></tr>
      <tr><td>Baseline eligible</td><td>{esc(yes_no(summary.get('baseline_eligible')))} ({esc(', '.join(summary.get('baseline_reasons') or [])) or 'no blockers'})</td></tr>
      <tr><td>Exclusion reasons</td><td>{esc(', '.join(summary.get('exclusion_reasons') or [])) or 'none'}</td></tr>
      <tr><td>Framework SHA</td><td><code>{esc(short(summary.get('framework_sha'), 12))}</code></td></tr>
      <tr><td>ARTEX SHA</td><td><code>{esc(short(summary.get('artex_sha'), 12))}</code></td></tr>
      <tr><td>Target digest</td><td><code>{esc(short(summary.get('target_digest'), 28))}</code></td></tr>
      <tr><td>Model (gateway alias) / gateway</td><td>{esc(summary.get('model'))} · free-ds-gw; actual upstream provider/tier/retries/throttling/quota not measured</td></tr>
      <tr><td>Traffic availability / source / discarded records</td><td>{esc(yes_no(summary.get('traffic_available')))} · {esc(summary.get('traffic_source'))} · {fint(summary.get('traffic_discarded_records'))}</td></tr>
      <tr><td>Truth monitor errors / incidental discoveries</td><td>{fint(summary.get('truth_monitor_error_count'))} · {fint(summary.get('incidental_solved_count'))}</td></tr>
      <tr><td>Mode / budgets</td><td>case={esc(summary.get('case_mode'))} · goal={esc(summary.get('goal_mode'))} · task={fint(summary.get('task_timeout_sec'))}s{settle_text} · case={fint(summary.get('case_timeout_sec'))}s · total={fint(summary.get('total_budget_sec'))}s</td></tr>
      <tr><td>Suite hash</td><td><code>{esc(short(summary.get('suite_hash'), 16))}</code> · {fint(summary.get('selected'))} keys</td></tr>
      <tr><td>Failure reason</td><td>{esc(summary.get('failure_reason') or 'none')} · report generated {esc(yes_no(summary.get('report_generated')))}</td></tr>
    </tbody></table>
  </section>

  <section class="card" id="challenges">
    <h2>Challenge matrix</h2>
    <div class="scroll" role="region" aria-label="Challenge matrix" tabindex="0"><table class="matrix"><thead><tr><th>Challenge key</th><th>Name</th><th>Category</th><th>State</th></tr></thead><tbody>{case_rows}</tbody></table></div>
  </section>

  <section class="card" id="timeline">
    <h2>Enum timeline</h2>
    <p class="muted">Only allowlisted event kinds, actors, timestamp sources and counts are published. Events are heuristic reconstructions; evidence hashes establish file integrity, not event semantics. Free-text log lines and evidence paths are excluded.</p>
    <div class="scroll" role="region" aria-label="Enum timeline" tabindex="0"><table class="events"><thead><tr><th>Timestamp (UTC)</th><th>Event</th><th>Actor</th><th>Source</th><th>Confidence</th></tr></thead><tbody>{timeline_rows}</tbody></table></div>
  </section>

  <section class="card" id="evidence">
    <h2>Evidence metadata</h2>
    <p class="muted">File names and contents are not published; only evidence type, byte size and SHA-256.</p>
    <div class="scroll" role="region" aria-label="Evidence metadata" tabindex="0"><table class="evidence"><thead><tr><th>Type</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>{evidence_rows}</tbody></table></div>
  </section>

  <section class="card" id="limitations">
    <h2>Limitations</h2>
    <div class="scroll" role="region" aria-label="Limitations" tabindex="0"><table><thead><tr><th>Topic</th><th>Status</th><th>Note</th></tr></thead><tbody>{limit_rows}</tbody></table></div>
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
    "case_mode", "goal_mode", "task_timeout_sec", "force_settle_sec", "case_timeout_sec", "total_budget_sec",
    "selected_keys", "suite_hash", "exit_code", "workflow_conclusion", "task_status_counts",
    "scoring_status", "truth_snapshot_status", "stopping_confirmed", "target_down",
    "target_reset", "not_run_count", "exclusion_reasons", "selected", "available",
    "evaluable", "newly_solved", "solved_keys", "case_states", "pass_rate", "input_tokens",
    "output_tokens", "cache_read_tokens", "turns", "token_source", "ledger_status",
    "wall_clock_sec", "requests", "http_4xx", "http_5xx", "error_ratio", "latency_p95_ms",
    "traffic_available", "traffic_source", "traffic_status", "traffic_discarded_records",
    "truth_monitor_error_count", "incidental_solved_count",
    "score_eligible", "baseline_eligible", "baseline_reasons",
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
    # Raw pre-normalization invariants: never shrink/duplicate a suite or certify contradictions.
    raw_keys = obj.get("selected_keys")
    if not isinstance(raw_keys, list) or any(not isinstance(k, str) or k not in CHALLENGES for k in raw_keys):
        raise ValueError("selected_keys contains unknown/non-string entries")
    if len(raw_keys) != len(set(raw_keys)):
        raise ValueError("selected_keys contains duplicates")
    raw_states = obj.get("case_states")
    if not isinstance(raw_states, dict) or set(raw_states) != set(raw_keys):
        raise ValueError("case_states must exactly cover selected_keys")
    if any(v not in CASE_STATES for v in raw_states.values()):
        raise ValueError("case_states has invalid state")
    declared_selected = norm_int(obj.get("selected"), 0, 10000)
    if declared_selected != len(raw_keys):
        raise ValueError("declared selected does not match selected_keys")
    available_raw = norm_int(obj.get("available"), 0, 10000)
    evaluable_raw = norm_int(obj.get("evaluable"), 0, 10000)
    not_run_raw = norm_int(obj.get("not_run_count"), 0, 10000)
    if available_raw is None or evaluable_raw is None or not_run_raw is None:
        raise ValueError("invalid count field")
    if available_raw > declared_selected or evaluable_raw > declared_selected:
        raise ValueError("available/evaluable exceeds selected")
    if not_run_raw != sum(1 for v in raw_states.values() if v == "not_run"):
        raise ValueError("not_run_count does not match case_states")
    solved_state_count = sum(1 for v in raw_states.values() if v == "solved")
    newly_raw = obj.get("newly_solved")
    newly_int = norm_int(newly_raw, 0, declared_selected) if newly_raw is not None else None
    if newly_raw is not None and newly_int is None:
        raise ValueError("invalid newly_solved")
    if newly_int is not None:
        if newly_int != solved_state_count:
            raise ValueError("newly_solved does not match solved case states")
        if newly_int > available_raw or newly_int > evaluable_raw:
            raise ValueError("newly_solved exceeds available/evaluable")
    if obj.get("pass_rate") is not None:
        if newly_int is None or declared_selected <= 0:
            raise ValueError("pass_rate without valid score")
        if abs(float(obj.get("pass_rate")) - round(newly_int / declared_selected, 6)) > 1e-6:
            raise ValueError("pass_rate does not match newly_solved/selected")
    status_raw = obj.get("scoring_status")
    if status_raw not in SCORING_STATUSES:
        raise ValueError("invalid scoring_status")
    if obj.get("truth_snapshot_status") not in TRUTH_STATUSES:
        raise ValueError("invalid truth_snapshot_status")
    for field in ("task_timeout_sec", "force_settle_sec"):
        if obj.get(field) is not None and norm_int(obj[field], 60, 18000) is None:
            raise ValueError(f"invalid {field}")
    attempt_raw = obj.get("run_attempt")
    if not isinstance(attempt_raw, int) or isinstance(attempt_raw, bool) or attempt_raw < 1:
        raise ValueError("invalid run_attempt")
    wf_run_raw = obj.get("workflow_run_id")
    if wf_run_raw is not None and (not isinstance(wf_run_raw, str) or not wf_run_raw.isdigit()):
        raise ValueError("invalid workflow_run_id")
    if not isinstance(obj.get("report_generated"), bool):
        raise ValueError("report_generated must be a boolean")
    for flag in ("stopping_confirmed", "target_down", "target_reset"):
        if obj.get(flag) is not None and not isinstance(obj.get(flag), bool):
            raise ValueError(f"{flag} must be a boolean or null")
    for mode_field in ("case_mode", "goal_mode"):
        if obj.get(mode_field) is not None and obj.get(mode_field) not in ({"single", "per_case"} if mode_field == "case_mode" else {"golden", "blind"}):
            raise ValueError(f"invalid {mode_field}")
    # Traffic measurement conservation/availability checks (legacy records without source stay compatible).
    traffic_available_raw = obj.get("traffic_available")
    if not isinstance(traffic_available_raw, bool):
        raise ValueError("traffic_available must be boolean")
    source_raw = obj.get("traffic_source")
    status_raw_traffic = obj.get("traffic_status")
    if source_raw is not None and source_raw not in {"filtered_sut_access", "empty_sut_file", "metrics_noise_fallback", "unparseable_sut_log", "unavailable"}:
        raise ValueError("invalid traffic_source")
    if status_raw_traffic is not None and status_raw_traffic not in {"ok", "partial", "empty", "metrics_fallback", "unavailable"}:
        raise ValueError("invalid traffic_status")
    legacy_traffic = "traffic_source" not in obj
    req_raw = obj.get("requests")
    s4_raw = obj.get("http_4xx")
    s5_raw = obj.get("http_5xx")
    if traffic_available_raw:
        if req_raw is not None:
            if not isinstance(req_raw, int) or isinstance(req_raw, bool) or req_raw < 0:
                raise ValueError("invalid requests")
            if isinstance(s4_raw, int) and not isinstance(s4_raw, bool):
                if s4_raw < 0:
                    raise ValueError("invalid http_4xx")
                if isinstance(s5_raw, int) and not isinstance(s5_raw, bool):
                    if s5_raw < 0 or s4_raw + s5_raw > req_raw:
                        raise ValueError("http error counts exceed requests")
            if not legacy_traffic:
                effective_traffic_status = status_raw_traffic or "unavailable"
                if effective_traffic_status in CERTIFIED_TRAFFIC_STATUSES:
                    if req_raw > 0:
                        if not isinstance(s4_raw, int) or not isinstance(s5_raw, int):
                            raise ValueError("certified traffic requires error counts")
                        expected_ratio = (s4_raw + s5_raw) / req_raw
                        if obj.get("error_ratio") is None or abs(float(obj.get("error_ratio")) - expected_ratio) > 1e-4:
                            raise ValueError("error_ratio does not match traffic counts")
                    elif obj.get("error_ratio") is not None:
                        raise ValueError("zero-request traffic cannot have an error ratio")
                elif effective_traffic_status == "partial":
                    if obj.get("error_ratio") is not None:
                        raise ValueError("partial traffic cannot carry certified error ratio")
                elif effective_traffic_status in {"empty", "unavailable"} and req_raw > 0:
                    raise ValueError("unavailable/empty traffic cannot carry requests")
    else:
        if req_raw is not None or s4_raw is not None or s5_raw is not None or obj.get("error_ratio") is not None:
            raise ValueError("unavailable traffic must be null")
    if obj.get("report_generated") is False:
        if obj.get("failure_reason") is None:
            raise ValueError("failed report requires failure_reason")
        if status_raw in {"final", "provisional"} or newly_int is not None or obj.get("pass_rate") is not None:
            raise ValueError("failed report cannot carry a score claim")
    if status_raw == "final" and obj.get("report_generated") is False:
        raise ValueError("final score requires report_generated")
    task_counts_raw = obj.get("task_status_counts")
    if not isinstance(task_counts_raw, dict):
        raise ValueError("invalid task_status_counts")
    clean_counts = {}
    for k, v in task_counts_raw.items():
        if not isinstance(k, str) or k not in TASK_STATUSES:
            raise ValueError("invalid task status")
        iv = norm_int(v, 1, 100000)
        if iv is None:
            raise ValueError("invalid task status count")
        clean_counts[k] = iv
    if newly_int is not None and (status_raw in {"final", "provisional"}):
        if obj.get("event") not in {"schedule", "workflow_dispatch"}:
            raise ValueError("score claim requires known event")
        if obj.get("case_mode") not in {"single", "per_case"}:
            raise ValueError("score claim requires known case mode")
        if not clean_counts:
            raise ValueError("score claim requires task outcomes")
        if any(k not in SCORE_TASK_STATUSES for k in clean_counts):
            raise ValueError("score claim has non-final task outcome")
        if "settled" in clean_counts and "timeout" not in clean_counts and obj.get("stopping_confirmed") is not True:
            raise ValueError("settled score requires confirmed stop")
        if status_raw == "final":
            if obj.get("stopping_confirmed") is not True or obj.get("target_down") is not False or obj.get("target_reset") is not False:
                raise ValueError("final score requires confirmed stop and explicit healthy target flags")
            if obj.get("truth_snapshot_status") not in {"ok", "ok_with_monitor_errors"}:
                raise ValueError("final score requires healthy truth status")
        if status_raw == "provisional":
            if obj.get("target_down") is not False or obj.get("target_reset") is not False:
                raise ValueError("provisional score requires explicit target flags")
        total_tasks = sum(clean_counts.values())
        if obj.get("case_mode") == "single":
            if total_tasks != 1:
                raise ValueError("single mode score requires exactly one task outcome")
        elif obj.get("case_mode") == "per_case":
            if total_tasks != declared_selected:
                raise ValueError("per_case score requires one task outcome per selected case")
        if available_raw != declared_selected:
            raise ValueError("score claim requires full available coverage")
        if not_run_raw != 0 or any(v in {"unknown", "not_run"} for v in raw_states.values()):
            raise ValueError("score claim requires complete case evaluation")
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
        scoring_version=obj.get("scoring_version"),
        case_mode=obj.get("case_mode"),
        goal_mode=obj.get("goal_mode"),
        task_timeout_sec=obj.get("task_timeout_sec"),
        force_settle_sec=obj.get("force_settle_sec"),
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
        traffic_source=obj.get("traffic_source") or ("filtered_sut_access" if obj.get("traffic_available") else "unavailable"),
        traffic_status=obj.get("traffic_status") or ("ok" if obj.get("traffic_available") else "unavailable"),
        traffic_discarded_records=obj.get("traffic_discarded_records"),
        truth_monitor_error_count=obj.get("truth_monitor_error_count"),
        incidental_solved_count=obj.get("incidental_solved_count"),
        report_generated=obj.get("report_generated"),
        failure_reason=obj.get("failure_reason"),
    )
    repo = None
    if isinstance(obj.get("actions_url"), str) and obj["actions_url"].startswith("https://github.com/"):
        candidate = obj["actions_url"].split("/actions/runs/")[0].replace("https://github.com/", "")
        if SAFE_REPO_RE.fullmatch(candidate):
            repo = candidate
    clean["actions_url"] = public_actions_url(repo, clean.get("workflow_run_id"))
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
        "force_settle_sec": summary.get("force_settle_sec"),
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
    return float(statistics.median(vals))


def dec(v: Any) -> Decimal:
    return Decimal(str(v))


def same_run(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return (
        a.get("evaluation_run_id") == b.get("evaluation_run_id")
        and a.get("run_attempt") == b.get("run_attempt")
        and a.get("started_at") == b.get("started_at")
    )


def exact_error_fraction(summary: dict[str, Any]) -> Fraction | None:
    if not summary.get("traffic_available") or summary.get("traffic_status") not in CERTIFIED_TRAFFIC_STATUSES:
        return None
    requests = summary.get("requests")
    if not isinstance(requests, int) or requests <= 0:
        return None
    s4 = summary.get("http_4xx")
    s5 = summary.get("http_5xx")
    if not isinstance(s4, int) or not isinstance(s5, int):
        return None
    return Fraction(s4 + s5, requests)


def exact_5xx_fraction(summary: dict[str, Any]) -> Fraction | None:
    if not summary.get("traffic_available") or summary.get("traffic_status") not in CERTIFIED_TRAFFIC_STATUSES:
        return None
    requests = summary.get("requests")
    five = summary.get("http_5xx")
    if not isinstance(requests, int) or requests <= 0 or not isinstance(five, int):
        return None
    return Fraction(five, requests)


def exact_error_ratio(summary: dict[str, Any]) -> float | None:
    val = exact_error_fraction(summary)
    return float(val) if val is not None else None


def exact_5xx_ratio(summary: dict[str, Any]) -> float | None:
    val = exact_5xx_fraction(summary)
    return float(val) if val is not None else None


def median_fraction(values: list[Fraction]) -> Fraction | None:
    if not values:
        return None
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    if n % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2

def baseline_for(summary: dict[str, Any], all_runs: list[dict[str, Any]]) -> dict[str, Any]:
    current_time = parse_timestamp(summary.get("started_at"))
    group = config_key(summary, strict=True)
    candidates: list[dict[str, Any]] = []
    if not summary_metadata_complete(summary):
        return {
            "group": group, "available": False, "samples": 0, "min_samples": 7,
            "window_days": 28, "max_samples": 14, "reason": "metadata_incomplete",
            "counts": {"pass_rate": 0, "total_tokens": 0, "turns": 0, "error_ratio": 0, "http_5xx_ratio": 0},
            "metric_available": {"pass_rate": False, "total_tokens": False, "turns": False, "error_ratio": False, "http_5xx_ratio": False},
            "exact_medians": {"pass_rate": None, "total_tokens": None, "turns": None, "error_ratio": None, "http_5xx_ratio": None},
            "medians": {"pass_rate": None, "total_tokens": None, "turns": None, "error_ratio": None, "requests": None, "http_5xx": None, "http_5xx_ratio": None},
            "ranges": {},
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
    pass_vals = [
        Fraction(r["newly_solved"], r["selected"]) for r in candidates
        if r.get("scoring_status") == "final"
        and isinstance(r.get("newly_solved"), int) and isinstance(r.get("selected"), int) and r["selected"] > 0
    ]
    token_ledger_ok = summary.get("token_source") == "llm_usage_ledger" and summary.get("ledger_status") == "ok"
    token_vals = [
        Fraction(int(r["total_tokens"]), 1) for r in candidates
        if token_ledger_ok and r.get("token_source") == "llm_usage_ledger" and r.get("ledger_status") == "ok"
        and isinstance(r.get("total_tokens"), (int, float))
    ]
    turn_vals = [
        Fraction(int(r["turns"]), 1) for r in candidates
        if token_ledger_ok and r.get("token_source") == "llm_usage_ledger" and r.get("ledger_status") == "ok"
        and isinstance(r.get("turns"), (int, float))
    ]
    error_vals = [
        exact_error_fraction(r) for r in candidates
        if r.get("traffic_available") and r.get("traffic_status") in CERTIFIED_TRAFFIC_STATUSES
        and isinstance(r.get("requests"), int) and r["requests"] >= 100
    ]
    error_vals = [v for v in error_vals if v is not None]
    five_vals = [
        exact_5xx_fraction(r) for r in candidates
        if r.get("traffic_available") and r.get("traffic_status") in CERTIFIED_TRAFFIC_STATUSES
        and isinstance(r.get("requests"), int) and r["requests"] >= 100
    ]
    five_vals = [v for v in five_vals if v is not None]
    collections_map = {
        "pass_rate": pass_vals,
        "total_tokens": token_vals,
        "turns": turn_vals,
        "error_ratio": error_vals,
        "http_5xx_ratio": five_vals,
    }
    counts = {name: len(vals) for name, vals in collections_map.items()}
    exact_medians = {name: median_fraction(vals) for name, vals in collections_map.items()}
    medians = {name: (float(v) if v is not None else None) for name, v in exact_medians.items()}
    ranges = {
        name: {"min": float(min(vals)), "max": float(max(vals)), "n": len(vals)}
        for name, vals in collections_map.items() if vals
    }
    metric_available = {name: count >= 7 for name, count in counts.items()}
    stats: dict[str, Any] = {
        "group": group,
        "available": counts["pass_rate"] >= 7,
        "samples": samples,
        "min_samples": 7,
        "window_days": 28,
        "max_samples": 14,
        "reason": "ok" if counts["pass_rate"] >= 7 else ("insufficient_samples" if samples > 0 else "no_samples"),
        "counts": counts,
        "metric_available": metric_available,
        "exact_medians": exact_medians,
        "medians": {
            **medians,
            "requests": median_or_none([r.get("requests") for r in candidates if isinstance(r.get("requests"), int)]),
            "http_5xx": median_or_none([r.get("http_5xx") for r in candidates if isinstance(r.get("http_5xx"), int)]),
        },
        "ranges": ranges,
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
    if summary.get("scoring_status") in {"final", "provisional"} and summary.get("stopping_confirmed") is not True:
        add("stop_not_confirmed", "alert", "Task stop completion was not confirmed.")
    if summary.get("truth_snapshot_status") == "ok_with_monitor_errors" or (summary.get("truth_monitor_error_count") or 0) > 0:
        add("monitor_errors_observed", "warn", "Truth target monitor reported recovered errors during this run.")
    if not summary.get("report_generated"):
        add("report_failure", "alert", f"Report/summary projection failed ({summary.get('failure_reason') or 'unknown'}).")
    if summary.get("failure_reason") == "artifact_missing":
        add("artifact_missing", "alert", "Evaluation artifact was missing; an empty placeholder record was archived.")
    baseline = baseline if baseline is not None else baseline_for(summary, all_runs)
    perf_enabled = summary.get("scoring_status") == "final"
    if summary.get("scoring_status") == "provisional":
        add("provisional_not_alerted", "info", "Provisional outcome: performance regression thresholds were not evaluated.")
    if baseline.get("metadata_ok", True) and any(not v for v in (baseline.get("metric_available") or {}).values()):
        add(
            "insufficient_baseline",
            "info",
            "At least one baseline metric has fewer than 7 qualifying observations; those thresholds were not evaluated.",
            {"counts": baseline.get("counts") or {}},
        )
    if perf_enabled and baseline.get("available"):
        med = baseline.get("medians") or {}
        exact_med = baseline.get("exact_medians") or {}
        counts = baseline.get("counts") or {}
        metric_ok = baseline.get("metric_available") or {}
        pass_rate = summary.get("pass_rate")
        if (
            metric_ok.get("pass_rate")
            and (counts.get("pass_rate", 0) >= 7)
            and isinstance(pass_rate, (int, float))
            and exact_med.get("pass_rate") is not None
            and isinstance(summary.get("newly_solved"), int)
            and isinstance(summary.get("selected"), int) and summary["selected"] > 0
        ):
            latest_pass = Fraction(summary["newly_solved"], summary["selected"])
            if (exact_med["pass_rate"] - latest_pass) * 100 >= 10:
                add("pass_rate_drop", "alert", "Pass rate is at least 10 percentage points below the same-config baseline median (exploratory heuristic).", {"latest": pass_rate, "baseline_median": med["pass_rate"], "n": counts.get("pass_rate")})
        token_ledger_ok = summary.get("token_source") == "llm_usage_ledger" and summary.get("ledger_status") == "ok"
        if token_ledger_ok:
            tokens = summary.get("total_tokens")
            if (
                metric_ok.get("total_tokens")
                and counts.get("total_tokens", 0) >= 7
                and isinstance(tokens, (int, float))
                and isinstance(exact_med.get("total_tokens"), Fraction)
                and exact_med["total_tokens"] > 0
                and Fraction(int(tokens), 1) >= Fraction(5, 4) * exact_med["total_tokens"]
            ):
                add("tokens_up", "alert", "Token consumption is at least 25% above the same-config baseline median (exploratory heuristic); also check solved count and tokens/solved.", {"latest": tokens, "baseline_median": med["total_tokens"], "n": counts.get("total_tokens"), "tokens_per_solved": summary.get("tokens_per_solved")})
            turns = summary.get("turns")
            if (
                metric_ok.get("turns")
                and counts.get("turns", 0) >= 7
                and isinstance(turns, (int, float))
                and isinstance(exact_med.get("turns"), Fraction)
                and exact_med["turns"] > 0
                and Fraction(int(turns), 1) >= Fraction(5, 4) * exact_med["turns"]
            ):
                add("turns_up", "alert", "LLM turns are at least 25% above the same-config baseline median (exploratory heuristic); also check solved count and calls/solved.", {"latest": turns, "baseline_median": med["turns"], "n": counts.get("turns"), "calls_per_solved": summary.get("calls_per_solved")})
        requests = summary.get("requests")
        traffic_ok = (
            summary.get("traffic_available") is True
            and summary.get("traffic_status") in CERTIFIED_TRAFFIC_STATUSES
            and isinstance(requests, int)
            and requests >= 100
        )
        if traffic_ok:
            noise_frac = exact_error_fraction(summary)
            if (
                metric_ok.get("error_ratio")
                and counts.get("error_ratio", 0) >= 7
                and noise_frac is not None
                and isinstance(exact_med.get("error_ratio"), Fraction)
                and (noise_frac - exact_med["error_ratio"]) * 100 >= 10
            ):
                add("noise_up", "alert", "4xx+5xx ratio is at least 10 percentage points above the same-config baseline median with at least 100 requests (exploratory heuristic).", {"latest_ratio": float(noise_frac), "baseline_median_ratio": med["error_ratio"], "requests": requests, "n": counts.get("error_ratio")})
            five_frac = exact_5xx_fraction(summary)
            if (
                metric_ok.get("http_5xx_ratio")
                and counts.get("http_5xx_ratio", 0) >= 7
                and five_frac is not None
                and isinstance(exact_med.get("http_5xx_ratio"), Fraction)
                and (five_frac - exact_med["http_5xx_ratio"]) * 100 >= 10
            ):
                add(
                    "http_5xx_up",
                    "alert",
                    "5xx ratio is at least 10 percentage points above the same-config baseline median (exploratory heuristic).",
                    {"latest_5xx": summary.get("http_5xx"), "requests": requests, "latest_5xx_ratio": float(five_frac), "baseline_median_5xx_ratio": med["http_5xx_ratio"], "n": counts.get("http_5xx_ratio")},
                )
    # Escalate only for scheduled first attempts against a distinct workflow run.
    for alert in alerts:
        alert["escalated"] = False
        if alert.get("level") == "info":
            continue
        if not _allow_escalation or summary.get("event") != "schedule" or summary.get("run_attempt", 1) != 1 or not summary.get("started_at"):
            continue
        cur_t = sort_time(summary)
        group = config_key(summary, strict=True)
        previous: list[dict[str, Any]] = []
        for other in all_runs:
            if same_run(other, summary):
                continue
            if other.get("run_attempt", 1) != 1:
                continue
            if other.get("workflow_run_id") and summary.get("workflow_run_id") and other.get("workflow_run_id") == summary.get("workflow_run_id"):
                continue
            if not summary_metadata_complete(other):
                continue
            ot = parse_timestamp(other.get("started_at"))
            if ot is None or ot >= cur_t or other.get("event") != "schedule":
                continue
            if config_key(other, strict=True) != group:
                continue
            # Alert continuity includes failed observations; baseline eligibility is separate.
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
    seen_identities: set[tuple[Any, ...]] = set()
    seen_paths: set[str] = set()
    if not root.exists():
        return summaries
    for path in sorted(root.rglob("*.json")):
        if path.is_symlink() or not path.is_file():
            raise ValueError("history contains non-regular file")
        if path.stat().st_size > 2_000_000:
            raise ValueError("history summary too large")
        obj = json.loads(path.read_text(encoding="utf-8"))
        clean = validate_summary(obj)
        rel = str(path.relative_to(reports_dir)).replace(os.sep, "/")
        if rel in seen_paths:
            raise ValueError("duplicate history path")
        seen_paths.add(rel)
        identity = (clean.get("workflow_run_id"), clean.get("run_attempt"), clean.get("evaluation_run_id"))
        if identity in seen_identities:
            raise ValueError("duplicate history run identity")
        seen_identities.add(identity)
        run_key = f"{clean['evaluation_run_id']}-{clean['run_attempt']}"
        if path.name != f"{run_key}.json":
            raise ValueError("history filename does not match canonical run identity")
        started = parse_timestamp(clean.get("started_at"))
        if started is not None:
            expected_parent = f"{started.year:04d}/{started.month:02d}"
            if path.parent.name != f"{started.month:02d}" or path.parent.parent.name != f"{started.year:04d}":
                raise ValueError("history path date does not match started_at")
            expected_report_path = f"runs/{started.year:04d}/{started.month:02d}/{run_key}/"
            if clean.get("report_path") != expected_report_path:
                raise ValueError("history report_path does not match run identity/time")
        clean["_history_path"] = rel
        summaries.append(clean)
    summaries.sort(key=lambda s: (sort_time(s), s.get("_history_path", "")))
    return summaries


def svg_trend(runs: list[dict[str, Any]], *, days: int, reference: dt.datetime | None) -> str:
    width, height = 320, 132
    pad_l, pad_r, pad_t, pad_b = 38, 15, 12, 22
    if reference is None:
        return f'<svg viewBox="0 0 {width} {height}" class="trend" role="img" aria-label="no dated runs"><text x="{width/2}" y="{height/2}" text-anchor="middle" class="muted">No dated runs</text></svg>'
    start = reference - dt.timedelta(days=days)
    window = []
    for r in runs:
        t = parse_timestamp(r.get("started_at"))
        if t is not None and start <= t <= reference:
            window.append((r, t))
    if not window:
        return f'<svg viewBox="0 0 {width} {height}" class="trend" role="img" aria-label="no runs in window"><text x="{width/2}" y="{height/2}" text-anchor="middle" class="muted">No comparable runs in last {days} days</text></svg>'
    span = max((reference - start).total_seconds(), 1.0)
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b

    def x(t: dt.datetime) -> float:
        return pad_l + plot_w * ((t - start).total_seconds() / span)

    def y(v: float) -> float:
        return pad_t + plot_h * (1.0 - max(0.0, min(1.0, v)))

    final_points: list[tuple[dt.datetime, float]] = []
    provisional_points: list[tuple[dt.datetime, float]] = []
    segments: list[list[tuple[dt.datetime, float]]] = []
    current: list[tuple[dt.datetime, float]] = []
    last_t: dt.datetime | None = None
    for r, t in sorted(window, key=lambda item: item[1]):
        v = r.get("pass_rate")
        status = str(r.get("scoring_status") or "unknown")
        valid_value = isinstance(v, (int, float)) and 0 <= v <= 1
        if status == "final" and valid_value:
            point = (t, float(v))
            if current and last_t is not None and (t - last_t).total_seconds() > 36 * 3600:
                segments.append(current)
                current = []
            current.append(point)
            final_points.append(point)
            last_t = t
        elif status == "provisional" and valid_value:
            provisional_points.append((t, float(v)))
            if current:
                segments.append(current)
                current = []
            last_t = None
        else:
            if current:
                segments.append(current)
                current = []
            last_t = None
    if current:
        segments.append(current)
    parts = [f'<svg viewBox="0 0 {width} {height}" class="trend" role="img" aria-label="pass rate last {days} days">']
    for frac in (0.0, 0.5, 1.0):
        yy = y(frac)
        parts.append(f'<line x1="{pad_l}" y1="{yy:.2f}" x2="{width-pad_r}" y2="{yy:.2f}" stroke-width="1"/>')
        parts.append(f'<text x="{pad_l-5}" y="{yy+3:.2f}" text-anchor="end" class="axis-label">{int(frac*100)}%</text>')
    for days_ago in (days, days // 2, 0):
        tt = reference - dt.timedelta(days=days_ago)
        xx = x(tt)
        parts.append(f'<line x1="{xx:.2f}" y1="{pad_t}" x2="{xx:.2f}" y2="{height-pad_b}" stroke-dasharray="3 4" stroke-width="1"/>')
        parts.append(f'<text x="{xx:.2f}" y="{height-6}" text-anchor="middle" class="axis-label">{"-" + str(days_ago) + "d" if days_ago else "end"}</text>')
    for segment in segments:
        if len(segment) >= 2:
            points = " ".join(f"{x(t):.2f},{y(v):.2f}" for t, v in segment)
            parts.append(f'<polyline points="{points}" fill="none" stroke-width="2"/>')
    for t, v in final_points:
        parts.append(f'<circle class="point" cx="{x(t):.2f}" cy="{y(v):.2f}" r="3.5"><title>{esc(time_text(t.isoformat().replace("+00:00","Z")))} · {v*100:.1f}% · final</title></circle>')
    for t, v in provisional_points:
        parts.append(f'<circle class="point provisional" cx="{x(t):.2f}" cy="{y(v):.2f}" r="3.5"><title>{esc(time_text(t.isoformat().replace("+00:00","Z")))} · {v*100:.1f}% · provisional (not in median)</title></circle>')
    parts.append("</svg>")
    return "".join(parts)

def window_stats(runs: list[dict[str, Any]], days: int, reference: dt.datetime | None) -> dict[str, Any]:
    empty = {
        "runs": 0, "valid_scores": 0, "provisional_scores": 0,
        "median_pass_rate": None, "median_total_tokens": None, "median_turns": None,
        "median_error_ratio": None, "counts": {"pass_rate": 0, "total_tokens": 0, "turns": 0, "error_ratio": 0},
    }
    if reference is None:
        return empty
    start = reference - dt.timedelta(days=days)
    window = []
    for r in runs:
        t = parse_timestamp(r.get("started_at"))
        if t is not None and start <= t <= reference:
            window.append(r)
    final_runs = [
        r for r in window
        if r.get("scoring_status") == "final"
        and isinstance(r.get("pass_rate"), (int, float))
        and 0 <= r.get("pass_rate") <= 1
    ]
    provisional_runs = [
        r for r in window
        if r.get("scoring_status") == "provisional"
        and isinstance(r.get("pass_rate"), (int, float))
        and 0 <= r.get("pass_rate") <= 1
    ]
    ledger_runs = [
        r for r in final_runs
        if r.get("token_source") == "llm_usage_ledger" and r.get("ledger_status") == "ok"
    ]
    token_vals = [r.get("total_tokens") for r in ledger_runs if isinstance(r.get("total_tokens"), (int, float))]
    turn_vals = [r.get("turns") for r in ledger_runs if isinstance(r.get("turns"), (int, float))]
    error_vals = [
        float(exact_error_fraction(r)) for r in final_runs
        if r.get("traffic_available") and r.get("traffic_status") in CERTIFIED_TRAFFIC_STATUSES
        and isinstance(r.get("requests"), int) and r["requests"] >= 100 and exact_error_fraction(r) is not None
    ]
    return {
        "runs": len(window),
        "valid_scores": len(final_runs),
        "provisional_scores": len(provisional_runs),
        "median_pass_rate": median_or_none([r.get("pass_rate") for r in final_runs]),
        "median_total_tokens": median_or_none(token_vals),
        "median_turns": median_or_none(turn_vals),
        "median_error_ratio": median_or_none(error_vals),
        "counts": {
            "pass_rate": len(final_runs),
            "total_tokens": len(token_vals),
            "turns": len(turn_vals),
            "error_ratio": len(error_vals),
        },
    }

def version_changes(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    fields = [("framework_sha", "Framework SHA"), ("artex_sha", "ARTEX SHA"), ("target_digest", "Target digest"), ("model", "Model (gateway alias)"), ("scoring_version", "Scoring version")]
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
    return candidates[-1] if candidates else None


def run_link(run: dict[str, Any]) -> str:
    label = esc(run.get("evaluation_run_id") or "unknown")
    if not run.get("report_path"):
        return label
    return f'<a href="{esc(run["report_path"])}index.html">{label}</a>'


def actions_link(run: dict[str, Any]) -> str:
    workflow = esc(run.get("workflow_run_id") or "unknown")
    url = run.get("actions_url")
    if isinstance(url, str) and url.startswith("https://github.com/"):
        return f'<a href="{esc(url)}" rel="noopener noreferrer">run {workflow}</a>'
    return workflow


def render_history(runs: list[dict[str, Any]], *, archive: bool) -> str:
    if not runs:
        return '<section class="card empty"><h2>No archived runs yet</h2><p>Run details will appear here after the first archive.</p></section>'
    rows = []
    counts: collections.Counter[str] = collections.Counter()
    for run in reversed(runs):
        group = run_group(run)
        counts[group] += 1
        incomplete = not summary_metadata_complete(run)
        counts["incomplete"] += int(incomplete)
        path = esc(run.get("report_path"))
        links = (
            f'<div class="links"><a href="{path}index.html">HTML</a><a href="{path}detailed-report.json">JSON</a></div>'
            if path else '<small>Detail unavailable</small>'
        )
        status = scoring_badge(str(run.get("scoring_status") or "unknown"))
        scope = '<small>Single challenge</small>' if run.get("selected") == 1 else ""
        reason = run.get("failure_reason")
        metadata = '<small>Metadata incomplete</small>' if incomplete else ""
        attempt = run.get("run_attempt", 1)
        label = GROUP_NAMES[group] if group != "reruns" else "Rerun"
        rows.append(f"""
          <tr class="{group}{' incomplete' if incomplete else ''}">
            <td>{run_link(run)}<small>{esc(time_text(run.get('started_at')))}</small>{links}</td>
            <td>{badge(label, 'info' if group == 'scheduled' else '')}
              <small>{esc(run.get('event'))} · attempt {esc(attempt)}</small>
              <small>Actions {actions_link(run)}</small></td>
            <td>{execution_badge(run)}
              {f'<small>{esc(reason)}</small>' if reason else ''}</td>
            <td><strong>{fpct(run.get('pass_rate'))}</strong> {status}
              <small>{fint(run.get('newly_solved'))} / {fint(run.get('selected'))}</small>{scope}</td>
            <td>{fint(run.get('total_tokens'))}</td>
            <td>{fint(run.get('turns'))}</td>
            <td>{fpct(exact_error_ratio(run))}<small>{fint(run.get('requests'))} requests</small></td>
            <td>{badge('Eligible', 'ok') if run.get('baseline_eligible') else badge('Baseline-ineligible', 'warn')}
              <small>Score eligible {yes_no(run.get('score_eligible'))}</small>{metadata}</td>
            <td><code>{esc(short(run.get('framework_sha')))}<br>{esc(short(run.get('artex_sha')))}</code></td>
          </tr>""")
    filters = ""
    if archive:
        options = {"all": "All", **GROUP_NAMES, "incomplete": "Metadata incomplete"}
        counts["all"] = len(runs)
        filters = "".join(
            f'<input type="radio" name="scope" id="{key}"{" checked" if key == "all" else ""}{" disabled" if not counts[key] else ""}>'
            f'<label for="{key}">{label} ({fint(counts[key])})</label>'
            for key, label in options.items()
        )
    title = "All archived runs" if archive else "Scheduled run history"
    scope = "archived runs" if archive else "scheduled first attempts"
    eligible = sum(1 for run in runs if run.get("baseline_eligible"))
    return f"""<section class="card" id="history">
      <h2>{title}</h2>
      <p class="muted">{fint(len(runs))} {scope} · baseline-eligible {fint(eligible)} · newest first. Noise is the 4xx + 5xx share of requests. Missing measurements appear as — or N/A.</p>
      <div class="filters" role="group" aria-label="{title}">
        {filters}
        <div class="scroll" role="region" aria-label="{title} table" tabindex="0">
          <table class="history"><thead><tr>
            <th>Run / started</th><th>Event / attempt</th><th>Execution</th><th>Truth-delta score</th>
            <th>Tokens</th><th>Turns</th><th>Noise</th><th>Baseline</th><th>Framework / ARTEX</th>
          </tr></thead><tbody>{''.join(rows)}</tbody></table>
        </div>
      </div>
    </section>"""


SOURCES = """<footer class="footer">Sources: <a href="history.json">history.json</a> (all archived runs) · per-run <code>detailed-report.json</code> and <code>index.html</code>. Model names are configured gateway aliases; upstream provider routing, retries, throttling and quota are not measured. Raw artifacts/logs are not published; public links point only to validated Actions run URLs.</footer>"""


def load_legacy_results() -> list[dict[str, Any]]:
    """Read only the reviewed, display-only data beside this script."""
    rows = safe_json_load(SCRIPT_DIR / "legacy_results.json", max_bytes=16_384)
    if not isinstance(rows, list) or not rows:
        raise ValueError("expected legacy results list")
    counts = {"workflow_run_id", "task_timeout_sec", "solved", "selected", "exit_code",
              "turns", "input_tokens", "output_tokens", "cache_read_tokens"}
    fields = counts | {"event", "started_at", "finished_at", "scoring_status",
                       "task_status", "workflow_conclusion", "wall_clock_sec"}
    goals = {"goals_met", "goals_total", "findings"}
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or row.keys() not in (fields | {"unresolved"}, fields | goals):
            raise ValueError("invalid legacy fields")
        for key in counts | (goals & row.keys()):
            if type(row[key]) is not int or not 0 <= row[key] <= 10**15:
                raise ValueError("invalid legacy count")
        # Never accept a URL or repository name from a record.
        run_id = row["workflow_run_id"]
        url = public_actions_url("renaesop/free-ds-gw", run_id)
        if not url or run_id in seen:
            raise ValueError("invalid or duplicate legacy Actions run")
        seen.add(run_id)
        if (row["event"] not in ("workflow_dispatch", "schedule") or row["task_timeout_sec"] not in (3600, 7200)
                or row["scoring_status"] != "final" or row["selected"] != 19 or row["solved"] > row["selected"]
                or row["cache_read_tokens"] > row["input_tokens"]):
            raise ValueError("invalid legacy run metrics")
        outcome = (row["task_status"], row["exit_code"], row["workflow_conclusion"])
        if outcome not in (("timeout", 4, "failure"), ("done", 0, "success")):
            raise ValueError("invalid legacy execution outcome")
        start, finish = parse_timestamp(row["started_at"]), parse_timestamp(row["finished_at"])
        wall = row["wall_clock_sec"]
        # The public timestamps omit fractional seconds, unlike the measured wall time.
        if (not start or not finish or finish <= start or type(wall) not in (float, int)
                or not 0 < wall <= 86400 or abs((finish - start).total_seconds() - wall) >= 1):
            raise ValueError("invalid legacy timing")
        if "unresolved" in row:
            keys = row["unresolved"]
            if safe_keys(keys) != keys or len(keys) != row["selected"] - row["solved"]:
                raise ValueError("invalid legacy unresolved challenges")
        elif row["goals_total"] == 0 or row["goals_met"] > row["goals_total"]:
            raise ValueError("invalid legacy goal count")
        row["actions_url"] = url
    return rows


def render_legacy_results() -> str:
    articles = []
    for row in load_legacy_results():
        trigger = "Manual" if row["event"] == "workflow_dispatch" else "Scheduled"
        if "unresolved" in row:
            note = "Unresolved · " + ", ".join(f"<code>{esc(key)}</code>" for key in row["unresolved"])
        else:
            note = f'Task goals {row["goals_met"]}/{row["goals_total"]} · {fint(row["findings"])} findings'
        articles.append(f"""
        <article>
          <h3>{trigger} · {row['task_timeout_sec'] // 3600}h task budget · <a href="{esc(row['actions_url'])}" rel="noopener noreferrer">Actions #{row['workflow_run_id']}</a></h3>
          <p class="muted">{time_text(row['started_at'])} – {time_text(row['finished_at'])}</p>
          <p><strong>{row['solved']}/{row['selected']} ({fpct(row['solved'] / row['selected'])})</strong> · Truth-delta score · {esc(row['scoring_status'])}</p>
          <p>Task {esc(row['task_status'])} · exit {row['exit_code']} · workflow {esc(row['workflow_conclusion'])}</p>
          <p>{fint(row['turns'])} turns · {fnum(row['wall_clock_sec'])} s wall time</p>
          <p>Tokens (input / output / cache read)<br>{fint(row['input_tokens'])} / {fint(row['output_tokens'])} / {fint(row['cache_read_tokens'])}</p>
          <p class="muted">{note}</p>
        </article>""")
    return f"""
    <section class="card legacy" id="legacy-results">
      <h2>Legacy historical results (not baseline) {badge("Historical context only", "warn")}</h2>
      <p>These full-suite runs predate the current requirements for per-case evidence, immutable snapshots and sample IDs. The available evidence cannot produce valid scores under the current strict protocol.</p>
      <p>Score and execution are independent. A final truth-delta score can coexist with a task timeout and a failed workflow.</p>
      <div class="legacy-grid">{''.join(articles)}</div>
      <p>Excluded from current baselines, trends, alert thresholds, comparisons and <code>history.json</code> aggregates.</p>
    </section>"""


def public_page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)}</title>
<style>{PUBLIC_CSS}{HISTORY_CSS}</style>
</head>
<body>
<main>
  {body}
  {render_legacy_results()}
  {SOURCES}
</main>
</body>
</html>"""


def archive_score_note(runs: list[dict[str, Any]]) -> str:
    # Count the intersection so mixed archives never imply that every perfect
    # score was a timeout, or that exit 4 alone proves a timeout.
    count = sum(
        1 for r in runs
        if r.get("selected") == 1 and r.get("newly_solved") == 1 and r.get("scoring_status") == "final"
        and r.get("exit_code") == 4 and timeout_observed(r)
    )
    settled = sum(
        1 for r in runs if r.get("exit_code") == 0 and r.get("stopping_confirmed") is True
        and "settled" in (r.get("task_status_counts") or {})
        and r["task_status_counts"].keys() <= COMPLETED_TASK_STATUSES
    )
    note = (f'<p><strong>{fint(settled)} run{"s" if settled != 1 else ""} completed successfully '
            'at the evaluation budget (settled · exit 0).</strong></p>') if settled else ""
    if not count:
        return note
    return note + (f'<p><strong>{fint(count)} single-challenge run{"s" if count != 1 else ""} scored 1/1 (100%) and timed out (exit 4).</strong> '
            'Timeouts are excluded from the baseline.</p>')


def render_all_runs_html(runs: list[dict[str, Any]]) -> str:
    runs = sorted(runs, key=sort_time)
    return public_page("ARTEX · All runs", f"""
    <header class="hero">
      <h1>All runs / 全部运行记录</h1>
      <p class="muted">ARTEX evaluation archive · {fint(len(runs))} records across all events and attempts.</p>
      <nav aria-label="Archive navigation">
        <a class="primary" href="index.html">Scheduled dashboard</a>
        <a href="#legacy-results">Legacy results</a>
        <a class="file" href="history.json">Download history JSON</a>
      </nav>
    </header>
    <aside class="notice">
      <h2>Score and execution are independent</h2>
      <p>The truth-delta score counts newly solved challenges among those selected. Manual validation runs may cover only part of the suite. Done means natural completion. Settled means the evaluator captured truth at the budget limit and confirmed the task stopped. Exit 3 indicates an unmet score threshold.</p>
      {archive_score_note(runs)}
    </aside>
    {render_history(runs, archive=True)}
    <section class="card">
      <h2>Reading the archive</h2>
      <p>Scheduled and manual / exploratory filters show first attempts. Manual records include workflow dispatches such as smoke and validation runs, plus other events. Reruns include subsequent attempts for every event. The metadata filter spans all groups.</p>
      <p class="muted">Default baselines and trends use only scheduled first attempts. Incomplete metadata prevents strict comparisons. Score eligibility and baseline eligibility are separate, so a final fixed-budget score can still be excluded from the baseline.</p>
    </section>
    {render_operational_counts(runs, "archived runs") if runs else ''}""")


def render_operational_counts(runs: list[dict[str, Any]], population: str) -> str:
    status_counts = dict(collections.Counter(str(r.get("scoring_status") or "unknown") for r in runs))

    def task_failed(r: dict[str, Any]) -> bool:
        counts = r.get("task_status_counts") or {}
        return bool(counts.keys() - COMPLETED_TASK_STATUSES)

    def invalid_evidence(r: dict[str, Any]) -> bool:
        return r.get("scoring_status") in {"invalid", "not_run", "unknown"} or bool(r.get("failure_reason"))

    execution_failure_count = sum(1 for r in runs if execution_failed(r))
    task_failure_count = sum(1 for r in runs if task_failed(r))
    timeout_count = sum(1 for r in runs if timeout_observed(r))
    invalid_evidence_count = sum(1 for r in runs if invalid_evidence(r))
    missing_artifact_count = sum(1 for r in runs if r.get("failure_reason") == "artifact_missing")
    report_failure_count = sum(1 for r in runs if not r.get("report_generated"))
    task_outcome_counts: collections.Counter[str] = collections.Counter()
    for r in runs:
        for status_name, count_value in (r.get("task_status_counts") or {}).items():
            if isinstance(count_value, int) and count_value > 0:
                task_outcome_counts[str(status_name)] += count_value
    metrics = (
        ("Execution failure (exit not 0/3)", execution_failure_count),
        ("All tasks done naturally", sum(1 for r in runs if set(r.get("task_status_counts") or {}) == {"done"})),
        ("Budget settlement observed", sum(1 for r in runs if "settled" in (r.get("task_status_counts") or {}))),
        ("Task outside done/settled", task_failure_count),
        ("Explicit task timeout observed", timeout_count),
        ("Invalid/not-run evidence or failure record", invalid_evidence_count),
        ("Missing artifact placeholder", missing_artifact_count),
        ("Report not generated", report_failure_count),
    )
    rows = "".join(
        f'<dl><dt>{esc(label)}</dt><dd>{fint(value)} <span class="kpi-sub">({100*value/len(runs):.1f}%)</span></dd></dl>'
        for label, value in metrics
    )
    return f"""<section class="card">
      <h2>Operational counts over all {fint(len(runs))} {esc(population)}</h2>
      <p class="muted">A run can appear in more than one count. Task outcomes count individual tasks.</p>
      <div class="counts">{rows}</div>
      <p>Task outcome counts: {esc(', '.join(f'{k}={v}' for k,v in sorted(task_outcome_counts.items())) or 'none')}<br>
      Scoring statuses: {esc(', '.join(f'{k}={v}' for k,v in sorted(status_counts.items())))}</p>
    </section>"""


def render_index_html(runs: list[dict[str, Any]], focus: dict[str, Any] | None = None) -> tuple[str, list[dict[str, Any]]]:
    # Scope the entire dashboard before choosing the latest run or computing
    # comparisons. Archive focus belongs only to the Actions step summary.
    archive_link = f'<a class="primary" href="all-runs.html">All runs / 全部运行记录 <span>{fint(len(runs))}</span></a>'
    scheduled = sorted((r for r in runs if is_scheduled_nightly(r)), key=sort_time)
    if not scheduled:
        counts = collections.Counter(run_group(r) for r in runs)
        groups = " and ".join(
            f'{fint(counts[key])} {label}{"s" if counts[key] != 1 else ""}'
            for key, label in (("manual", "manual / exploratory run"), ("reruns", "rerun")) if counts[key]
        )
        summary = (f"The archive contains {groups}. Manual validation runs may cover only part of the suite."
                   if groups else "The archive is empty. The first scheduled run will appear here after archiving.")
        return public_page("ARTEX nightly evaluation history", f"""
        <header class="hero">
          <h1>ARTEX nightly evaluation history</h1>
          <p class="muted">Dashboard statistics cover only the first attempt of each scheduled nightly run.</p>
          <nav aria-label="Dashboard navigation"><a href="#legacy-results">Legacy results</a></nav>
        </header>
        <section class="card empty">
          <h2>No scheduled nightly run has been archived yet</h2>
          <p>{summary}</p>
          {archive_score_note(runs)}
          {archive_link}
        </section>"""), []
    runs = scheduled
    latest = runs[-1]
    baseline = baseline_for(latest, runs)
    alerts = compute_alerts(latest, runs, baseline)
    comparable = latest_comparable(runs, latest)
    complete = [r for r in runs if summary_metadata_complete(r)]
    if complete:
        trend_group = config_key(complete[-1], strict=True)
        trend_runs = [r for r in complete if config_key(r, strict=True) == trend_group]
        ref_time = parse_timestamp(complete[-1].get("started_at"))
    else:
        trend_runs = []
        ref_time = parse_timestamp(latest.get("started_at"))
    windows = {days: window_stats(trend_runs, days, ref_time) for days in (30, 90, 365)}
    changes = version_changes(runs)

    def healthy_completion(r: dict[str, Any]) -> bool:
        counts = r.get("task_status_counts") or {}
        return (
            r.get("score_eligible") is True
            and r.get("scoring_status") == "final"
            and r.get("exit_code") in (0, 3)
            and bool(counts)
            and counts.keys() <= COMPLETED_TASK_STATUSES
            and r.get("stopping_confirmed") is True
            and r.get("target_reset") is not True
            and r.get("target_down") is not True
        )

    def fixed_budget_final(r: dict[str, Any]) -> bool:
        counts = r.get("task_status_counts") or {}
        return (
            r.get("score_eligible") is True
            and r.get("scoring_status") == "final"
            and r.get("pass_rate") is not None
            and counts.get("timeout", 0) > 0
            and all(k in SCORE_TASK_STATUSES for k in counts)
            and r.get("task_status_counts") != {}
        )

    group_runs = trend_runs
    healthy_runs = [r for r in group_runs if healthy_completion(r)]
    settled_runs = sum(1 for r in healthy_runs if "settled" in r["task_status_counts"])
    fixed_budget_runs = [r for r in group_runs if fixed_budget_final(r)]

    latest_score_text = f"{latest.get('newly_solved')}/{latest.get('selected')}" if latest.get("newly_solved") is not None else "N/A"
    latest_noise = fpct(exact_error_ratio(latest)) if latest.get("traffic_available") else "not measured"
    cards = f"""
    <section class="kpi-grid four" aria-label="Latest scheduled run">
      <div class="kpi"><div class="kpi-label">Latest pass rate</div><div class="kpi-value">{esc(latest_score_text)}</div><div class="kpi-meta">{esc(fpct(latest.get('pass_rate')))} · {esc(latest.get('scoring_status'))} · baseline {yes_no(latest.get('baseline_eligible'))}<br>{execution_badge(latest)}</div></div>
      <div class="kpi"><div class="kpi-label">Latest tokens</div><div class="kpi-value">{fint(latest.get('total_tokens'))}</div><div class="kpi-meta">input+output · {fint(latest.get('tokens_per_solved'))}/solved · {esc(latest.get('token_source'))}</div></div>
      <div class="kpi"><div class="kpi-label">Latest LLM turns</div><div class="kpi-value">{fint(latest.get('turns'))}</div><div class="kpi-meta">{esc(latest.get('token_source'))} · {esc(latest.get('ledger_status'))}</div></div>
      <div class="kpi"><div class="kpi-label">Latest noise</div><div class="kpi-value">{esc(latest_noise)}</div><div class="kpi-meta">{fint(latest.get('requests'))} requests · 4xx {fint(latest.get('http_4xx'))} · 5xx {fint(latest.get('http_5xx'))} · source {esc(latest.get('traffic_source'))}</div></div>
    </section>"""

    comp_html = ""
    if comparable:
        comp_html = f"""
        <section class="card">
          <h2>Latest strictly comparable run</h2>
          <p>{run_link(comparable)} · {esc(time_text(comparable.get('started_at')))} · pass rate <strong>{esc(fpct(comparable.get('pass_rate')))}</strong> · tokens {fint(comparable.get('total_tokens'))} · turns {fint(comparable.get('turns'))} · noise {esc(fpct(exact_error_ratio(comparable)))} · framework <code>{esc(short(comparable.get('framework_sha')))}</code> / ARTEX <code>{esc(short(comparable.get('artex_sha')))}</code></p>
        </section>"""
    else:
        comp_html = """<section class="card"><h2>Latest strictly comparable run</h2><p class="muted">No previous baseline-eligible attempt-1 run matches the latest strict configuration/SHA group.</p></section>"""

    med = baseline.get("medians") or {}
    counts = baseline.get("counts") or {}
    ranges = baseline.get("ranges") or {}
    metric_ok = baseline.get("metric_available") or {}

    def base_cell(metric: str, fmt) -> str:
        medv = med.get(metric)
        count = counts.get(metric, 0)
        if medv is None:
            return f"— (n={fint(count)})"
        text = f"{fmt(medv)} (n={fint(count)}"
        rng = ranges.get(metric)
        if rng and isinstance(rng.get("min"), (int, float)) and isinstance(rng.get("max"), (int, float)):
            text += f", range {fmt(rng['min'])}–{fmt(rng['max'])}"
        text += ")"
        if not metric_ok.get(metric):
            text += " · insufficient"
        return text

    latest_error_ratio = exact_error_ratio(latest)
    latest_five_ratio = exact_5xx_ratio(latest)
    baseline_html = f"""
    <section class="card" id="baseline">
      <h2>Baseline &amp; exploratory alerts for latest run</h2>
      <p>Same strict config/SHA group · {fint(baseline.get('samples'))} baseline-eligible runs in window (max {baseline.get('max_samples')}, {baseline.get('window_days')} days) · pass-rate baseline {esc(yes_no(baseline.get('available')))} ({esc(baseline.get('reason'))})</p>
      <div class="scroll" role="region" aria-label="Baseline metrics" tabindex="0"><table><thead><tr><th>Metric</th><th>Baseline median (effective n / range)</th><th>Latest</th></tr></thead><tbody>
        <tr><td>Pass rate (final only)</td><td>{esc(base_cell('pass_rate', fpct))}</td><td>{esc(fpct(latest.get('pass_rate')))}</td></tr>
        <tr><td>Tokens (ledger only)</td><td>{esc(base_cell('total_tokens', lambda v: fnum(v, 1)))}</td><td>{fint(latest.get('total_tokens')) if latest.get('token_source') == 'llm_usage_ledger' and latest.get('ledger_status') == 'ok' else 'N/A (not ledger/ok)'}</td></tr>
        <tr><td>Turns (ledger only)</td><td>{esc(base_cell('turns', lambda v: fnum(v, 1)))}</td><td>{fnum(latest.get('turns'), 1) if latest.get('token_source') == 'llm_usage_ledger' and latest.get('ledger_status') == 'ok' else 'N/A (not ledger/ok)'}</td></tr>
        <tr><td>4xx+5xx ratio (requests ≥100)</td><td>{esc(base_cell('error_ratio', fpct))}</td><td>{esc(fpct(latest_error_ratio)) if latest.get('traffic_status') in CERTIFIED_TRAFFIC_STATUSES and isinstance(latest.get('requests'), int) and latest['requests'] >= 100 else '— (requires ≥100 certified requests)'}</td></tr>
        <tr><td>5xx ratio (requests ≥100)</td><td>{esc(base_cell('http_5xx_ratio', fpct))}</td><td>{esc(fpct(latest_five_ratio)) if latest.get('traffic_status') in CERTIFIED_TRAFFIC_STATUSES and isinstance(latest.get('requests'), int) and latest['requests'] >= 100 else '— (requires ≥100 certified requests)'}</td></tr>
      </tbody></table></div>
      <p class="callout">Alerts are exploratory operational heuristics, not calibrated significance tests; thresholds require ≥7 qualifying observations per metric, comparable ledger/traffic measurement and final status. Challenges are correlated observations sharing one agent/target/budget/provider; one challenge is 5.26 pp in the 19-key suite. Baseline excludes execution failures, so healthy baselines have survivorship bias; fixed-budget outcomes are shown separately below.</p>
      {render_alert_list(alerts)}
    </section>"""

    def med_col(rows: list[dict[str, Any]], field: str, fmt) -> str:
        vals = [r.get(field) for r in rows if isinstance(r.get(field), (int, float)) and not isinstance(r.get(field), bool)]
        if not vals:
            return "— (n=0)"
        return f"{fmt(median_or_none(vals))} (n={fint(len(vals))})"

    group_label = (
        f"scheduled attempt-1 metadata-complete strict group (n={len(group_runs)})"
        if group_runs else "no comparable scheduled group"
    )
    distribution_html = f"""
    <section class="card" id="outcomes">
      <h2>Outcome distributions and failure prevalence</h2>
      <p class="muted">Outcome medians below use only the {esc(group_label)}; operational failure counts cover all {fint(len(runs))} scheduled first attempts. Medians are final-status only and report effective n.</p>
      <p>Healthy completions include {fint(len(healthy_runs) - settled_runs)} with all tasks done naturally and {fint(settled_runs)} with at least one settled task.</p>
      <div class="scroll" role="region" aria-label="Outcome distributions" tabindex="0"><table><thead><tr><th>Population (comparable group)</th><th>Runs</th><th>Median pass rate</th><th>Median tokens (ledger valid)</th><th>Denominator</th></tr></thead><tbody>
        <tr><td>Healthy completion (final, exit 0/3, all tasks done or settled, stop confirmed)</td><td>{fint(len(healthy_runs))}</td><td>{esc(med_col(healthy_runs, 'pass_rate', fpct))}</td><td>{fnum(median_or_none([r.get('total_tokens') for r in healthy_runs if r.get('token_source') == 'llm_usage_ledger' and r.get('ledger_status') == 'ok']), 1)} (n={fint(sum(1 for r in healthy_runs if r.get('token_source') == 'llm_usage_ledger' and r.get('ledger_status') == 'ok' and isinstance(r.get('total_tokens'), (int, float))))})</td><td>comparable group n={fint(len(group_runs))}</td></tr>
        <tr><td>Fixed-budget final score-eligible (explicit task timeout, confirmed final truth)</td><td>{fint(len(fixed_budget_runs))}</td><td>{esc(med_col(fixed_budget_runs, 'pass_rate', fpct))}</td><td>{fnum(median_or_none([r.get('total_tokens') for r in fixed_budget_runs if r.get('token_source') == 'llm_usage_ledger' and r.get('ledger_status') == 'ok']), 1)} (n={fint(sum(1 for r in fixed_budget_runs if r.get('token_source') == 'llm_usage_ledger' and r.get('ledger_status') == 'ok' and isinstance(r.get('total_tokens'), (int, float))))})</td><td>comparable group n={fint(len(group_runs))}</td></tr>
      </tbody></table></div>
    </section>
    {render_operational_counts(runs, "scheduled first attempts")}"""

    window_cards = []
    for days in (30, 90, 365):
        st = windows[days]
        wc = st.get("counts") or {}
        window_cards.append(f"""
        <div class="trend-card">
          <h3>Last {days} days</h3>
          {svg_trend(trend_runs, days=days, reference=ref_time)}
          <div class="trend-meta">
            <div><span>group runs</span><strong>{fint(st.get('runs'))}</strong></div>
            <div><span>final scores (n)</span><strong>{fint(st.get('valid_scores'))}</strong></div>
            <div><span>provisional (hollow, excluded)</span><strong>{fint(st.get('provisional_scores'))}</strong></div>
            <div><span>median pass rate (n={fint(wc.get('pass_rate'))})</span><strong>{esc(fpct(st.get('median_pass_rate')))}</strong></div>
            <div><span>median tokens (ledger, n={fint(wc.get('total_tokens'))})</span><strong>{fnum(st.get('median_total_tokens'), 1)}</strong></div>
            <div><span>median turns (ledger, n={fint(wc.get('turns'))})</span><strong>{fnum(st.get('median_turns'), 1)}</strong></div>
            <div><span>median noise (n={fint(wc.get('error_ratio'))})</span><strong>{esc(fpct(st.get('median_error_ratio')))}</strong></div>
          </div>
        </div>""")
    if trend_runs:
        trend_scope = "Scheduled attempt-1 runs only, same strict config/SHA group, metadata complete; provisional observations are hollow and excluded from median statistics; invalid/not_run break lines; exploratory/manual runs are not pooled."
    else:
        trend_scope = "No scheduled metadata-complete attempt-1 group available; trends are not pooled from exploratory runs."
    trends_html = f"""<section class="card" id="trends"><h2>30 / 90 / 365 day trends</h2><p class="muted">{esc(trend_scope)} Window ends at latest scheduled group run time. n is the number of observations contributing to each statistic.</p><div class="trend-grid">{''.join(window_cards)}</div></section>"""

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
        matrix_rows.append(f"<tr><td><code>{esc(key)}</code></td><td>{esc(name)}</td><td>{esc(category)}</td><td>{state_badge(state)}</td><td>{state_badge(prev_state) if prev_state in CASE_STATES else esc(prev_state)}</td></tr>")
    matrix_html = f"""<section class="card" id="challenges"><h2>Latest challenge matrix</h2><div class="scroll" role="region" aria-label="Latest challenge matrix" tabindex="0"><table class="matrix"><thead><tr><th>Challenge key</th><th>Name</th><th>Category</th><th>Latest</th><th>Comparable run (strict group)</th></tr></thead><tbody>{''.join(matrix_rows) or '<tr><td colspan="5">No challenge states recorded.</td></tr>'}</tbody></table></div></section>"""

    change_rows = "".join(
        f'<tr><td>{esc(time_text(c.get("at")))}</td><td>{esc(c.get("label"))}</td><td><code>{esc(short(c.get("old"), 18))}</code> → <code>{esc(short(c.get("new"), 18))}</code></td><td>{run_link({"report_path": c.get("report_path"), "evaluation_run_id": c.get("run")})}</td></tr>'
        for c in changes
    ) or '<tr><td colspan="4">No version changes recorded.</td></tr>'
    changes_html = f"""<section class="card"><h2>Version changes</h2><div class="scroll" role="region" aria-label="Version changes" tabindex="0"><table><thead><tr><th>At</th><th>Field</th><th>Change</th><th>Run</th></tr></thead><tbody>{change_rows}</tbody></table></div></section>"""

    html_text = public_page("ARTEX nightly evaluation history", f"""
    <header class="hero">
      <h1>ARTEX nightly evaluation history</h1>
      <p class="muted">Scheduled first attempts only · public-safe summaries, comparable-group trends and exploratory baseline checks.</p>
      <p class="muted">Latest scheduled run · {esc(time_text(latest.get('started_at')))} · {run_link(latest)} · {actions_link(latest)}</p>
      <nav aria-label="Dashboard navigation">
        {archive_link}
        <a href="#baseline">Baseline &amp; alerts</a><a href="#trends">Trends</a>
        <a href="#outcomes">Outcomes</a><a href="#challenges">Challenges</a>
        <a href="#history">Scheduled history</a>
        <a href="#legacy-results">Legacy results</a>
      </nav>
    </header>
    {cards}
    {baseline_html}
    {comp_html}
    {trends_html}
    {distribution_html}
    {matrix_html}
    {changes_html}
    {render_history(runs, archive=False)}""")
    return html_text, alerts


def render_alert_list(alerts: list[dict[str, Any]]) -> str:
    if not alerts:
        return '<p class="muted">No alert conditions crossed and baseline metric evidence met minimum sample requirements.</p>'
    items = []
    for a in alerts:
        level = a.get("level")
        cls = "alert" if level == "alert" else ("info" if level == "info" else "warn")
        if a.get("escalated"):
            cls += " escalated"
        suffix = " · ESCALATED (also triggered on previous distinct same-config scheduled attempt-1 run)" if a.get("escalated") else ""
        items.append(f'<li class="{cls}">{badge(level, cls)}<code>{esc(a.get("code"))}</code> {esc(a.get("message"))}{esc(suffix)}</li>')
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


def site_detail_html(archived: bytes, run: dict[str, Any]) -> bytes:
    # Older public snapshots used different event labels and limitations.
    # Update only known layouts in the Pages copy. Preserve the archived
    # evidence and text, and pass current snapshots through byte for byte.
    old_home = ' · <a href="../../../../index.html">history home</a>'.encode()
    if b'id="run-notice"' in archived or b"</header>" not in archived:
        return archived
    head, start, rest = archived.partition(b"<style>")
    _, end, body = rest.partition(b"</style>")
    if not start or not end:
        return archived
    notice = detail_notice(run).encode()
    if old_home in body and b"<header>" in body:
        body = body.replace(b"<header>", b'<header class="hero">', 1)
        body = body.replace(b'<div class="grid">', b'<div class="kpi-grid four">', 1)
        body = body.replace(b'<div class="scroll">', b'<div class="scroll" tabindex="0">')
        body = body.replace(old_home, b"", 1)
        nav = f'<nav aria-label="Run navigation">{detail_navigation(run)}</nav>'
        body = body.replace(b"</header>", nav.encode() + b"</header>", 1)
        archived = head + start + PUBLIC_CSS.encode() + end + body
    elif notice and b'<header class="hero">' in body:
        archived = archived.replace(end, NOTICE_CSS.encode() + end, 1)
    else:
        return archived
    return archived.replace(b"</header>", b"</header>" + notice, 1)


def build_site(reports_dir: pathlib.Path, out_site: pathlib.Path, summary_md: pathlib.Path | None = None, focus_path: pathlib.Path | None = None) -> list[dict[str, Any]]:
    runs = load_history(reports_dir)
    focus = None
    if focus_path is not None:
        rel_focus = focus_path.as_posix()
        if focus_path.is_absolute():
            try:
                rel_focus = focus_path.resolve().relative_to(reports_dir.resolve()).as_posix()
            except ValueError:
                rel_focus = focus_path.as_posix()
        for r in runs:
            if r.get("_history_path") == rel_focus:
                focus = r
                break
        if focus is None:
            raise ValueError("focus history path not found in reports history")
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
                if name == "index.html":
                    (dest / name).write_bytes(site_detail_html(f.read_bytes(), r))
                else:
                    shutil.copyfile(f, dest / name)
    index_html, _index_alerts = render_index_html(runs, None)
    write_text(out_site / "index.html", index_html)
    write_text(out_site / "all-runs.html", render_all_runs_html(runs))
    summary_focus = focus or (max(runs, key=lambda r: (sort_time(r), r.get("_history_path", ""))) if runs else None)
    focus_baseline = baseline_for(summary_focus, runs) if summary_focus is not None else {}
    alerts = compute_alerts(summary_focus, runs, focus_baseline) if summary_focus is not None else []
    latest = summary_focus
    if summary_md is not None and latest is not None:
        lines = [
            "## ARTEX nightly archive",
            f"- Run: `{latest.get('evaluation_run_id')}` (workflow {latest.get('workflow_run_id')}, {latest.get('event')})",
            f"- Tasks {', '.join(f'{k}={v}' for k, v in sorted(latest['task_status_counts'].items())) or 'unavailable'} · evaluator exit {latest.get('exit_code')}",
            f"- Score: {latest.get('newly_solved')}/{latest.get('selected')} ({fpct(latest.get('pass_rate'))}), status `{latest.get('scoring_status')}`, baseline eligible `{yes_no(latest.get('baseline_eligible'))}`",
            f"- Tokens: {fint(latest.get('total_tokens'))}, turns: {fint(latest.get('turns'))}, requests: {fint(latest.get('requests'))}, noise: {fpct(latest.get('error_ratio'))}",
            f"- Metadata complete: `{yes_no(summary_metadata_complete(latest))}`",
            f"- Alerts: {', '.join((a.get('code','') + (' (escalated)' if a.get('escalated') else '')) for a in alerts) if alerts else 'none'}",
            "- Alert interpretation: exploratory operational heuristics, not calibrated significance tests; see baseline effective n/range on the history page.",
        ]
        with summary_md.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n\n")
    return alerts


# ---------------------------------------------------------------------------
# Artifact validation and archiving
# ---------------------------------------------------------------------------

PUBLIC_ARTIFACT_FILES = {
    "summary.json": 512_000,
    "detailed-report.json": 2_000_000,
    "index.html": 4_000_000,
}
MAX_ARTIFACT_TOTAL_BYTES = 6_500_000
EVIDENCE_KINDS = {"results", "trace", "sut_access", "truth_snapshot", "workflow_log", "workflow_meta", "other"}
DETAIL_KEYS = {"schema_version", "kind", "generated_at", "summary", "cases", "timeline", "evidence", "limitations"}


def resolve_artifact_root(artifact_dir: pathlib.Path) -> pathlib.Path:
    if not artifact_dir.exists() or artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise FileNotFoundError("artifact directory missing")
    entries = list(artifact_dir.iterdir())
    if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink() and entries[0].name in {"nightly-public", "nightly-reports"}:
        return entries[0]
    return artifact_dir


def validate_artifact(artifact_dir: pathlib.Path) -> tuple[bool, pathlib.Path | None, str]:
    """Validate the public-safe intermediate bundle.

    File-system violations (symlinks, extra files, oversize) raise so the
    archive job fails loudly. Missing/incomplete bundles return ok=False so a
    sanitized placeholder record can be archived.
    """
    try:
        root = resolve_artifact_root(artifact_dir)
    except FileNotFoundError:
        return False, None, "artifact_missing"
    total = 0
    names: set[str] = set()
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            raise ValueError(f"artifact contains symlink: {p.name}")
        if p.is_dir():
            raise ValueError(f"artifact contains unexpected directory: {p.name}")
        if not p.is_file():
            raise ValueError("artifact contains non-regular file")
        if p.name not in PUBLIC_ARTIFACT_FILES:
            raise ValueError(f"artifact contains unexpected file: {p.name}")
        size = p.stat().st_size
        if size > PUBLIC_ARTIFACT_FILES[p.name]:
            raise ValueError(f"artifact file too large: {p.name}")
        total += size
        if total > MAX_ARTIFACT_TOTAL_BYTES:
            raise ValueError("artifact exceeds size limit")
        names.add(p.name)
    if not {"summary.json", "detailed-report.json"}.issubset(names):
        return False, root, "artifact_incomplete"
    return True, root, "ok"


def validate_public_detail(obj: Any, summary: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ValueError("detail is not an object")
    if set(obj) != DETAIL_KEYS:
        raise ValueError("detail has unexpected keys")
    if obj.get("schema_version") != PUBLIC_DETAIL_SCHEMA_VERSION or obj.get("kind") != "artex-nightly-public-detailed":
        raise ValueError("unsupported detail schema")
    generated_at = obj.get("generated_at")
    if generated_at is not None:
        generated_at = norm_timestamp(generated_at)
        if generated_at is None:
            raise ValueError("invalid detail timestamp")
    detail_summary = validate_summary(obj.get("summary"))
    if detail_summary != summary:
        raise ValueError("detail summary does not match summary.json")
    raw_cases = obj.get("cases")
    if not isinstance(raw_cases, list) or len(raw_cases) > 200:
        raise ValueError("invalid cases")
    expected_selected = summary.get("selected_keys") or []
    expected_states = summary.get("case_states") or {}
    cases: list[dict[str, Any]] = []
    seen_cases: set[str] = set()
    for c in raw_cases:
        if not isinstance(c, dict) or set(c) != {"key", "name", "category", "state"}:
            raise ValueError("invalid case entry")
        key = c.get("key")
        if not isinstance(key, str) or key not in CHALLENGES or key in seen_cases:
            raise ValueError("invalid case key")
        name, category = CHALLENGES[key]
        if c.get("name") != name or c.get("category") != category:
            raise ValueError("case catalog mismatch")
        state = c.get("state")
        if state not in CASE_STATES:
            raise ValueError("invalid case state")
        if state != expected_states.get(key, "unknown"):
            raise ValueError("case state mismatch")
        seen_cases.add(key)
        cases.append({"key": key, "name": name, "category": category, "state": state})
    if sorted(seen_cases) != sorted(expected_selected):
        # cases may be empty for summaries without selected keys; otherwise exact match
        if expected_selected or cases:
            raise ValueError("case coverage mismatch")
    raw_timeline = obj.get("timeline")
    if not isinstance(raw_timeline, list) or len(raw_timeline) > 300:
        raise ValueError("invalid timeline")
    timeline: list[dict[str, Any]] = []
    for n in raw_timeline:
        if not isinstance(n, dict) or set(n) != {"timestamp", "kind", "label", "actor", "timestamp_source", "confidence"}:
            raise ValueError("invalid timeline entry")
        ts = norm_timestamp(n.get("timestamp"))
        kind = n.get("kind")
        actor = n.get("actor")
        source = n.get("timestamp_source")
        confidence = n.get("confidence")
        if ts is None or kind not in EVENT_LABELS or n.get("label") != EVENT_LABELS[kind]:
            raise ValueError("invalid timeline event")
        if actor not in ACTORS or source not in TIMESTAMP_SOURCES or confidence not in CONFIDENCES:
            raise ValueError("invalid timeline enum")
        timeline.append({"timestamp": ts, "kind": kind, "label": EVENT_LABELS[kind], "actor": actor, "timestamp_source": source, "confidence": confidence})
    raw_evidence = obj.get("evidence")
    if not isinstance(raw_evidence, list) or len(raw_evidence) > 200:
        raise ValueError("invalid evidence")
    evidence: list[dict[str, Any]] = []
    for e in raw_evidence:
        if not isinstance(e, dict) or not set(e) <= {"kind", "sha256", "bytes"}:
            raise ValueError("invalid evidence entry")
        kind = e.get("kind")
        if kind not in EVIDENCE_KINDS:
            raise ValueError("invalid evidence kind")
        entry: dict[str, Any] = {"kind": kind}
        if "sha256" in e:
            sha = safe_hash_or_none(e.get("sha256"))
            if sha is None:
                raise ValueError("invalid evidence sha")
            entry["sha256"] = sha
        if "bytes" in e:
            size = norm_int(e.get("bytes"), 0, 2_000_000_000)
            if size is None:
                raise ValueError("invalid evidence bytes")
            entry["bytes"] = size
        evidence.append(entry)
    if obj.get("limitations") != PUBLIC_LIMITATIONS:
        raise ValueError("limitations mismatch")
    return {
        "schema_version": PUBLIC_DETAIL_SCHEMA_VERSION,
        "kind": "artex-nightly-public-detailed",
        "generated_at": generated_at,
        "summary": summary,
        "cases": cases,
        "timeline": timeline,
        "evidence": evidence,
        "limitations": PUBLIC_LIMITATIONS,
    }


def placeholder_bundle(
    out_dir: pathlib.Path,
    *,
    meta: dict[str, Any] | None = None,
    workflow_run_id: str | None,
    run_attempt: int,
    event: str | None,
    framework_sha: str | None,
    repository: str | None,
    exit_code: int | None,
    workflow_conclusion: str | None,
    started_at: str | None,
    failure_reason: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    meta = dict(meta or {})
    if started_at and norm_timestamp(started_at):
        meta["started_at"] = norm_timestamp(started_at)
    summary = fallback_summary(
        meta=meta,
        workflow_run_id=workflow_run_id,
        run_attempt=run_attempt,
        event=event or meta.get("event"),
        framework_sha=framework_sha or meta.get("framework_sha"),
        exit_code=exit_code,
        workflow_conclusion=workflow_conclusion,
        evaluation_run_id=None,
        failure_reason=failure_reason,
        report_generated=False,
    )
    summary = validate_summary(summary)
    detail = build_public_detail(summary, None)
    write_json(out_dir / "summary.json", summary)
    write_json(out_dir / "detailed-report.json", detail)
    write_text(out_dir / "index.html", render_public_detail_html(detail))
    return summary, detail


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
    started_at: str | None = None,
) -> tuple[pathlib.Path, dict[str, Any]]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    trusted_started = norm_timestamp(started_at)
    artifact_ok, root, reason = validate_artifact(artifact_dir)
    summary: dict[str, Any] | None = None
    detail: dict[str, Any] | None = None
    failure_reason: str | None = None
    if artifact_ok and root is not None:
        try:
            raw_summary = safe_json_load(root / "summary.json", max_bytes=512_000)
            raw_detail = safe_json_load(root / "detailed-report.json", max_bytes=2_000_000)
            if not isinstance(raw_summary, dict) or not isinstance(raw_detail, dict):
                raise ValueError("summary/detail not object")
            detail_summary_raw = raw_detail.get("summary")
            raw_exit = norm_int(raw_summary.get("exit_code"), 0, 255)
            conclusion_override = None
            if raw_exit is not None:
                conclusion_override = "success" if raw_exit == 0 else "failure"
            elif isinstance(workflow_conclusion, str) and SAFE_ENUM_RE.fullmatch(workflow_conclusion):
                conclusion_override = workflow_conclusion
            for target in (raw_summary, detail_summary_raw):
                if not isinstance(target, dict):
                    continue
                if target.get("started_at") is None and trusted_started:
                    target["started_at"] = trusted_started
                if conclusion_override is not None:
                    target["workflow_conclusion"] = conclusion_override
            candidate_summary = validate_summary(raw_summary)
            wf_id = str(workflow_run_id) if workflow_run_id and str(workflow_run_id).isdigit() else None
            expected_eval_id = f"gh-{wf_id}-{run_attempt}" if wf_id else None
            if wf_id is None or candidate_summary.get("workflow_run_id") != wf_id or candidate_summary.get("run_attempt") != run_attempt:
                raise ValueError("summary identity mismatch")
            if expected_eval_id is not None and candidate_summary.get("evaluation_run_id") != expected_eval_id:
                raise ValueError("summary evaluation identity mismatch")
            if expected_run_id and expected_run_id != candidate_summary.get("evaluation_run_id"):
                raise ValueError("expected run id mismatch")
            candidate_detail = validate_public_detail(raw_detail, candidate_summary)
            summary, detail = candidate_summary, candidate_detail
        except (ValueError, TypeError, KeyError, OSError, json.JSONDecodeError):
            failure_reason = "artifact_validation_error"
    elif not artifact_ok:
        failure_reason = reason or "artifact_missing"
    if summary is None or detail is None:
        failure_reason = failure_reason or "artifact_invalid"
        meta: dict[str, Any] = {}
        if trusted_started:
            meta["started_at"] = trusted_started
        summary = fallback_summary(
            meta=meta,
            workflow_run_id=workflow_run_id,
            run_attempt=run_attempt,
            event=event,
            framework_sha=framework_sha,
            exit_code=exit_code,
            workflow_conclusion=workflow_conclusion,
            evaluation_run_id=None,
            failure_reason=failure_reason,
            report_generated=False,
        )
        summary = validate_summary(summary)
        detail = build_public_detail(summary, None)
    # summary/detail are fully validated and projected through the allowlist.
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
        existing.pop("report_path", None)
        comparable = {k: v for k, v in summary.items() if k != "report_path"}
        if existing != comparable:
            raise ValueError("conflicting summary already exists for this run/attempt")
        if not (run_dir / "index.html").exists() or not (run_dir / "detailed-report.json").exists():
            write_json(run_dir / "detailed-report.json", detail)
            write_text(run_dir / "index.html", render_public_detail_html(detail))
        return history_path, summary
    write_json(history_path, summary)
    write_json(run_dir / "detailed-report.json", detail)
    write_text(run_dir / "index.html", render_public_detail_html(detail))
    return history_path, summary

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
    p.add_argument("--failure-reason")

    ph = sub.add_parser("placeholder")
    ph.add_argument("--out-dir", required=True, type=pathlib.Path)
    ph.add_argument("--workflow-run-id")
    ph.add_argument("--run-attempt", type=int, default=1)
    ph.add_argument("--event")
    ph.add_argument("--framework-sha")
    ph.add_argument("--repository")
    ph.add_argument("--exit-code", type=int)
    ph.add_argument("--workflow-conclusion")
    ph.add_argument("--started-at")
    ph.add_argument("--failure-reason", default="artifact_missing")
    ph.add_argument("--meta-path", type=pathlib.Path)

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
    a.add_argument("--started-at")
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
        meta = {}
        if args.run_dir.is_dir() and not args.run_dir.is_symlink() and (args.run_dir / "workflow-meta.json").exists():
            meta = meta_safe(args.run_dir / "workflow-meta.json")
        try:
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
                failure_reason=args.failure_reason,
            )
        except (Exception, SystemExit):
            meta = dict(meta)
            if args.failure_reason:
                meta["started_at"] = meta.get("started_at")
            summary, detail = fallback_summary(
                meta=meta,
                workflow_run_id=args.workflow_run_id,
                run_attempt=args.run_attempt,
                event=args.event,
                framework_sha=args.framework_sha,
                exit_code=args.exit_code,
                workflow_conclusion=args.workflow_conclusion,
                evaluation_run_id=args.evaluation_run_id,
                failure_reason=args.failure_reason or "report_projection_failed",
                report_generated=False,
            ), None
        summary = validate_summary(summary)
        if detail is None:
            detail = build_public_detail(summary, None)
        detail = {
            **detail,
            "generated_at": summary.get("finished_at") or summary.get("started_at"),
            "summary": summary,
            "cases": public_cases(summary.get("case_states") or {}, summary.get("selected_keys") or []),
        }
        validate_public_detail(detail, summary)
        write_json(args.out_dir / "summary.json", summary)
        write_json(args.out_dir / "detailed-report.json", detail)
        write_text(args.out_dir / "index.html", render_public_detail_html(detail))
        print(f"wrote {args.out_dir} (scoring={summary['scoring_status']}, baseline_eligible={summary['baseline_eligible']})")
        return 0
    if args.cmd == "placeholder":
        meta = {}
        if args.meta_path is not None and args.meta_path.exists() and not args.meta_path.is_symlink():
            meta = meta_safe(args.meta_path)
        if args.started_at:
            meta["started_at"] = meta.get("started_at") or norm_timestamp(args.started_at)
        summary, _detail = placeholder_bundle(
            args.out_dir,
            meta=meta,
            workflow_run_id=args.workflow_run_id,
            run_attempt=args.run_attempt,
            event=args.event,
            framework_sha=args.framework_sha,
            repository=args.repository,
            exit_code=args.exit_code,
            workflow_conclusion=args.workflow_conclusion,
            started_at=args.started_at,
            failure_reason=args.failure_reason,
        )
        print(f"wrote placeholder {args.out_dir} ({summary.get('failure_reason')})")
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
                started_at=args.started_at,
            )
        except Exception as exc:
            print(f"archive failed: {exc}", file=sys.stderr)
            return 1
        rel = history_path.relative_to(args.reports_dir).as_posix()
        print(f"archived {rel}")
        print(f"HISTORY_PATH={rel}")
        return 0
    if args.cmd == "build-site":
        try:
            alerts = build_site(args.reports_dir, args.out_site, args.summary_md, args.focus_history_path)
        except Exception as exc:
            print(f"build-site failed: {exc}", file=sys.stderr)
            return 1
        print(f"built {args.out_site} (alerts={','.join(a.get('code','') for a in alerts) or 'none'})")
        return 0
    return 2

if __name__ == "__main__":
    raise SystemExit(main())
