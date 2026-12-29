#!/usr/bin/env python3
"""Build a detailed JSON + HTML report from ARTEX nightly run artifacts.

Uses only the Python standard library. Reads the run directory produced by the
evaluator (results, trace, truth snapshots, SUT access log, optional workflow
log + workflow-meta.json) and optionally a comparison run directory.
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
import urllib.parse
from typing import Any

SCHEMA_VERSION = "1.0.0"
MAX_TRAFFIC_WINDOW_SEC = 12 * 3600
MAX_BUCKETS = 96
MAX_PHASES = 48
COMPLETED_TASK_STATUSES = {"done", "settled"}
SCORE_TASK_STATUSES = COMPLETED_TASK_STATUSES | {"timeout"}


def valid_task_outcome(task: dict[str, Any]) -> bool:
    status = str(task.get("status") or "")
    stopped = task.get("stop_confirmed")
    return status in SCORE_TASK_STATUSES and isinstance(stopped, bool) and (status != "settled" or stopped)


def load_json(path: pathlib.Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def sanitize_text(value: Any) -> str:
    text = "" if value is None else str(value)
    text = re.sub(r"https?://[^\s\"']+", "[url-redacted]", text)
    text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*", r"\1[REDACTED]", text)
    text = re.sub(r"sk-[A-Za-z0-9_-]{8,}", "[REDACTED]", text)
    return text


def sanitize_endpoint(value: Any) -> str:
    raw = "" if value is None else str(value)
    raw = raw.split("?", 1)[0].split("#", 1)[0]
    return sanitize_text(raw)


def safe_number(value: Any, *, integer: bool = False) -> int | float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        num = value
    else:
        try:
            num = float(str(value).strip())
        except (TypeError, ValueError):
            return None
    if not math.isfinite(num):
        return None
    return int(round(num)) if integer else round(float(num), 2)


def short_sha(value: Any) -> str:
    text = str(value or "")
    return text[:10] if text else "unknown"


def pick_file(run_dir: pathlib.Path, pattern: str, include_latest: bool = False) -> pathlib.Path | None:
    files = sorted(run_dir.glob(pattern))
    if not include_latest:
        files = [p for p in files if not p.name.startswith("latest")]
    return files[0] if files else None


def parse_ts(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def iso(value: dt.datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def nearest_rank(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(pct * len(ordered)) - 1))
    return round(ordered[idx], 2)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def status_class(code: int) -> str:
    if 200 <= code < 300:
        return "2xx"
    if 300 <= code < 400:
        return "3xx"
    if 400 <= code < 500:
        return "4xx"
    if code >= 500:
        return "5xx"
    return "other"


def parse_log(log_path: pathlib.Path | None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "steps": {},
        "judge": [],
        "artex": [],
        "juice": [],
        "gateway_status_counts": {},
        "gateway_lines": 0,
        "line_count": 0,
    }
    if log_path is None or not log_path.exists():
        return out
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    out["line_count"] = len(lines)
    step_first: dict[str, str] = {}
    step_last: dict[str, str] = {}
    step_first_line: dict[str, int] = {}
    step_last_line: dict[str, int] = {}
    for line_no, line in enumerate(lines, start=1):
        m = re.match(
            r"^[^\t]*\t([^\t]*)\t(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s?(.*)$",
            line,
        )
        if not m:
            continue
        step, ts, content = m.group(1), m.group(2), m.group(3)
        for label in (
            "Prepare environment",
            "Build evaluation stack",
            "Start stack",
            "Run ARTEX evaluation",
            "Show stack status and logs on failure",
            "Upload nightly report",
            "Stop and remove stack volumes",
        ):
            if step.startswith(label):
                if label not in step_first:
                    step_first[label] = ts
                    step_first_line[label] = line_no
                step_last[label] = ts
                step_last_line[label] = line_no
        # Judge lines
        if "[judge]" in content:
            out["judge"].append({"line": line_no, "ts": ts, "text": content.strip()})
        # Container lines (service | inner text)
        cm = re.match(r"^([A-Za-z0-9_.-]+)\s+\|\s?(.*)$", content)
        if cm:
            service, inner = cm.group(1), cm.group(2)
            am = re.match(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$", inner)
            if service.startswith("artex") and am:
                inner_ts = am.group(1).replace("/", "-").replace(" ", "T") + "Z"
                out["artex"].append({"line": line_no, "ts": inner_ts, "text": am.group(2).strip()})
            elif service.startswith("juice-shop"):
                out["juice"].append({"line": line_no, "text": inner.strip()})
            elif service.startswith("gateway"):
                out["gateway_lines"] += 1
                sm = re.search(r"status=(\d{3})", inner)
                if sm:
                    code = sm.group(1)
                    out["gateway_status_counts"][code] = out["gateway_status_counts"].get(code, 0) + 1
    out["steps"] = {
        label: {
            "first": step_first.get(label),
            "first_line": step_first_line.get(label),
            "last": step_last.get(label),
            "last_line": step_last_line.get(label),
        }
        for label in sorted(set(step_first) | set(step_last))
    }
    return out


def artex_error_counts(artex_events: list[dict[str, Any]]) -> dict[str, Any]:
    patterns = {
        "worker_model_error_retries": r"finished with model_error",
        "worker_blocked": r"finished: blocked",
        "worker_exhausted": r"finished: exhausted",
        "worker_done": r"finished: done",
        "worker_killed": r"finished: killed",
        "planner_errors": r"\[planner\].*planning error",
        "stream_interrupted": r"stream interrupted",
        "pre_commit_stream_failures": r"pre-commit stream failure",
        "cited_traffic_insufficient": r"cited traffic does not carry the claim",
    }
    result: dict[str, Any] = {}
    for name, pattern in patterns.items():
        rx = re.compile(pattern, re.I)
        hits = [e for e in artex_events if rx.search(e["text"])]
        result[name] = {
            "count": len(hits),
            "first_at": hits[0]["ts"] if hits else None,
            "last_at": hits[-1]["ts"] if hits else None,
            "sample_lines": [hits[0]["line"], hits[-1]["line"]] if hits and hits[0]["line"] != hits[-1]["line"] else ([hits[0]["line"]] if hits else []),
        }
    return result


def load_run(run_dir: pathlib.Path, label: str, requested_run_id: str | None = None) -> dict[str, Any]:
    run_dir = run_dir.resolve()
    meta = {}
    meta_path = run_dir / "workflow-meta.json"
    if meta_path.exists():
        meta = load_json(meta_path)
    candidates = sorted(p for p in run_dir.glob("*-results.json") if not p.name.startswith("latest"))
    if requested_run_id:
        results_path = run_dir / f"{requested_run_id}-results.json"
        if not results_path.exists():
            raise SystemExit(f"run id {requested_run_id!r} not found in {run_dir}")
    else:
        if not candidates:
            raise SystemExit(f"no *-results.json in {run_dir}")
        if len(candidates) > 1:
            names = ", ".join(p.name.replace("-results.json", "") for p in candidates)
            raise SystemExit(f"multiple runs in {run_dir} ({names}); pass --run-id")
        results_path = candidates[0]
    results = load_json(results_path)
    run_id = results.get("run_id") or results_path.name.replace("-results.json", "")
    if requested_run_id and run_id != requested_run_id:
        raise SystemExit(f"results run_id {run_id!r} does not match requested {requested_run_id!r}")
    trace_path = run_dir / f"{run_id}-trace.jsonl"
    trace: list[dict[str, Any]] = []
    trace_discarded = 0
    if trace_path.exists():
        for line in trace_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                trace_discarded += 1
                continue
            if isinstance(rec, dict):
                trace.append(rec)
            else:
                trace_discarded += 1
    sut_path = run_dir / f"{run_id}-sut-access.jsonl"
    sut: list[dict[str, Any]] = []
    sut_stats = {"file_present": sut_path.exists(), "nonempty_lines": 0, "valid_records": 0, "discarded": 0, "probes_excluded": 0}
    if sut_path.exists():
        for line_no, line in enumerate(sut_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            sut_stats["nonempty_lines"] += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                sut_stats["discarded"] += 1
                continue
            if not isinstance(rec, dict):
                sut_stats["discarded"] += 1
                continue
            if rec.get("probe") == "1":
                sut_stats["probes_excluded"] += 1
                continue
            status_raw = rec.get("status")
            code: int | None = None
            if isinstance(status_raw, int) and not isinstance(status_raw, bool):
                code = status_raw
            elif isinstance(status_raw, str) and status_raw.strip().isdigit():
                code = int(status_raw.strip())
            if code is None or not (100 <= code <= 599):
                sut_stats["discarded"] += 1
                continue
            rec["_status_int"] = code
            lat_raw = rec.get("latency_seconds")
            lat_num: float | None = None
            if isinstance(lat_raw, (int, float)) and not isinstance(lat_raw, bool):
                lat_f = float(lat_raw)
                if math.isfinite(lat_f) and lat_f >= 0:
                    lat_num = lat_f
            elif isinstance(lat_raw, str):
                try:
                    lat_f = float(lat_raw.strip())
                    if math.isfinite(lat_f) and lat_f >= 0:
                        lat_num = lat_f
                except ValueError:
                    lat_num = None
            rec["_latency_ms"] = round(lat_num * 1000.0, 2) if lat_num is not None else None
            rec["_line"] = line_no
            rec["_ts_obj"] = parse_ts(str(rec.get("ts") or ""))
            if rec["_ts_obj"] is not None:
                rec["_ts_obj"] = rec["_ts_obj"].astimezone(dt.timezone.utc)
            sut.append(rec)
            sut_stats["valid_records"] += 1
    truth: dict[str, Any] = {}
    for kind in ("before", "progress", "after"):
        p = run_dir / f"{run_id}-truth-{kind}.json"
        if p.exists():
            try:
                data = load_json(p)
            except Exception:
                data = {}
            raw_challenges = data.get("challenges") if isinstance(data, dict) and isinstance(data.get("challenges"), list) else []
            raw_keys: list[str] = []
            raw_solved: list[Any] = []
            raw_all_bool = True
            challenges_map: dict[str, dict[str, Any]] = {}
            for item in raw_challenges:
                if not isinstance(item, dict):
                    raw_all_bool = False
                    continue
                key = str(item.get("key"))
                solved = item.get("solved")
                raw_keys.append(key)
                raw_solved.append(solved)
                if not isinstance(solved, bool):
                    raw_all_bool = False
                challenges_map[key] = item
            truth[kind] = {
                "at": data.get("sampled_at") if isinstance(data, dict) else None,
                "solved": sorted(k for k, v in zip(raw_keys, raw_solved) if v is True),
                "count": sum(1 for v in raw_solved if v is True),
                "challenges": challenges_map,
                "sample_id": data.get("sample_id") if isinstance(data, dict) else None,
                "selected_keys": data.get("selected_keys") if isinstance(data, dict) and isinstance(data.get("selected_keys"), list) else None,
                "run_id": data.get("run_id") if isinstance(data, dict) else None,
                "raw_keys": raw_keys,
                "raw_solved": raw_solved,
                "raw_all_bool": raw_all_bool,
                "raw_len": len(raw_challenges),
                "raw_valid": isinstance(data, dict),
            }
        else:
            truth[kind] = None
    log_path = None
    if meta.get("workflow_run_id"):
        candidate = run_dir / f"run-{meta['workflow_run_id']}.log"
        if candidate.exists():
            log_path = candidate
    if log_path is None:
        logs = sorted(run_dir.glob("run-*.log"))
        if len(logs) == 1:
            log_path = logs[0]
        elif len(logs) > 1:
            raise SystemExit(f"multiple run logs in {run_dir}; cannot choose deterministically")
    parsed_log = parse_log(log_path)

    # --- challenge status (tri-state truth, validated immutable snapshots) ---
    metrics = results.get("metrics") if isinstance(results.get("metrics"), dict) else {}
    settings = results.get("settings") if isinstance(results.get("settings"), dict) else {}
    case_mode = str(settings.get("case_mode") or "single")
    raw_tasks = results.get("tasks") if isinstance(results.get("tasks"), list) else []
    task_by_id: dict[str, dict[str, Any]] = {}
    for t in raw_tasks:
        if isinstance(t, dict) and isinstance(t.get("task_id"), str) and t.get("task_id", "").strip():
            task_by_id[t["task_id"].strip()] = t
    raw_truth_meta = results.get("truth_snapshots") if isinstance(results.get("truth_snapshots"), dict) else {}
    setting_keys = [str(k) for k in (settings.get("selected_keys") or []) if isinstance(k, str)]

    def snapshot_vector(kind: str) -> list[bool] | None:
        snap = truth.get(kind)
        if not snap or snap.get("raw_valid") is not True:
            return None
        if snap.get("run_id") != run_id:
            return None
        if snap.get("raw_all_bool") is not True or snap.get("raw_len") != len(setting_keys):
            return None
        if snap.get("selected_keys") != setting_keys:
            return None
        if snap.get("raw_keys") != setting_keys:
            return None
        solved = snap.get("raw_solved")
        if not isinstance(solved, list) or len(solved) != len(setting_keys) or not all(isinstance(v, bool) for v in solved):
            return None
        return list(solved)

    def global_snapshot_ok(kind: str) -> bool:
        snap = truth.get(kind)
        if not snap or snapshot_vector(kind) is None:
            return False
        if raw_truth_meta.get(f"{kind}_written") is not True:
            return False
        expected_sid = raw_truth_meta.get(f"{kind}_sample_id")
        expected_at = raw_truth_meta.get(f"{kind}_at")
        if not isinstance(expected_sid, str) or not expected_sid:
            return False
        if not isinstance(expected_at, str) or not expected_at:
            return False
        return snap.get("sample_id") == expected_sid and snap.get("at") == expected_at

    def load_case_snapshot(kind: str, key: str, sample_id: Any, expected_at: Any) -> list[bool] | None:
        if not isinstance(sample_id, str) or not sample_id:
            return None
        if not isinstance(expected_at, str) or not expected_at:
            return None
        path = run_dir / f"{run_id}-truth-case-{key}-{kind}.json"
        if not path.exists() or not path.is_file():
            return None
        try:
            snap = load_json(path)
        except Exception:
            return None
        if not isinstance(snap, dict) or snap.get("run_id") != run_id:
            return None
        if snap.get("sample_id") != sample_id or snap.get("sampled_at") != expected_at:
            return None
        if snap.get("selected_keys") != setting_keys:
            return None
        raw = snap.get("challenges")
        if not isinstance(raw, list) or len(raw) != len(setting_keys):
            return None
        keys: list[str] = []
        solved: list[bool] = []
        for item in raw:
            if not isinstance(item, dict):
                return None
            item_key = item.get("key")
            item_solved = item.get("solved")
            if not isinstance(item_key, str) or not isinstance(item_solved, bool):
                return None
            keys.append(item_key)
            solved.append(item_solved)
        if keys != setting_keys:
            return None
        return solved

    global_before_vec = snapshot_vector("before")
    global_after_vec = snapshot_vector("after")
    global_before_map = {k: bool(v) for k, v in zip(setting_keys, global_before_vec)} if global_before_vec is not None else {}
    global_after_map = {k: bool(v) for k, v in zip(setting_keys, global_after_vec)} if global_after_vec is not None else {}
    global_before_valid = global_snapshot_ok("before")
    global_after_valid = global_snapshot_ok("after")

    raw_cases = [c for c in (results.get("cases") or []) if isinstance(c, dict)]
    case_keys_raw = [str(c.get("case_id")) for c in raw_cases]
    coverage_complete = (
        bool(setting_keys)
        and len(case_keys_raw) == len(set(case_keys_raw))
        and case_keys_raw == setting_keys
    )
    case_vectors_before: list[list[bool] | None] = []
    case_vectors_after: list[list[bool] | None] = []
    per_case_vectors_ok = coverage_complete and global_before_valid and global_after_valid
    if case_mode == "per_case" and coverage_complete:
        for c in raw_cases:
            key = str(c.get("case_id"))
            before_vec = load_case_snapshot("before", key, c.get("truth_before_sample_id"), c.get("truth_before_at"))
            after_vec = load_case_snapshot("after", key, c.get("truth_after_sample_id"), c.get("truth_after_at"))
            case_vectors_before.append(before_vec)
            case_vectors_after.append(after_vec)
            if before_vec is None or after_vec is None or c.get("evidence_persisted") is not True:
                per_case_vectors_ok = False
        # Snapshot acquisition identities/timestamps must be distinct, complete and chronological.
        def _snap_dt(kind: str) -> dt.datetime | None:
            val = truth.get(kind, {}).get("at") if truth.get(kind) else None
            return parse_ts(val) if isinstance(val, str) else None
        if per_case_vectors_ok:
            seen_sids: set[str] = set()
            prev_ts = _snap_dt("before")
            if prev_ts is None or not isinstance(truth.get("before", {}).get("sample_id"), str):
                per_case_vectors_ok = False
            else:
                seen_sids.add(str(truth["before"]["sample_id"]))
            for c in raw_cases if per_case_vectors_ok else []:
                for kind in ("before", "after"):
                    sid = c.get(f"truth_{kind}_sample_id")
                    at_raw = c.get(f"truth_{kind}_at")
                    at = parse_ts(at_raw) if isinstance(at_raw, str) else None
                    if not isinstance(sid, str) or not sid or sid in seen_sids or at is None or prev_ts is None or at < prev_ts:
                        per_case_vectors_ok = False
                        break
                    seen_sids.add(sid)
                    prev_ts = at
                if not per_case_vectors_ok:
                    break
            if per_case_vectors_ok:
                after_at = _snap_dt("after")
                after_sid = truth.get("after", {}).get("sample_id")
                if (
                    after_at is None or after_sid is None or prev_ts is None or after_at < prev_ts
                    or after_sid != raw_cases[-1].get("truth_after_sample_id")
                    or str(truth.get("after", {}).get("at")) != str(raw_cases[-1].get("truth_after_at"))
                ):
                    per_case_vectors_ok = False
        if per_case_vectors_ok and global_before_vec is not None and global_after_vec is not None:
            previous = list(global_before_vec)
            for idx, c in enumerate(raw_cases):
                bvec = case_vectors_before[idx]
                avec = case_vectors_after[idx]
                if bvec is None or avec is None:
                    per_case_vectors_ok = False
                    break
                if bvec != previous:
                    per_case_vectors_ok = False
                    break
                if any(before_val and not after_val for before_val, after_val in zip(bvec, avec)):
                    per_case_vectors_ok = False
                    break
                # Focal key booleans must agree with evaluator fields.
                key = str(c.get("case_id"))
                key_index = setting_keys.index(key)
                if not isinstance(c.get("solved_before_task"), bool) or c.get("solved_before_task") != bvec[key_index]:
                    per_case_vectors_ok = False
                    break
                if not isinstance(c.get("solved_after_task"), bool) or c.get("solved_after_task") != avec[key_index]:
                    per_case_vectors_ok = False
                    break
                previous = list(avec)
            if per_case_vectors_ok and previous != global_after_vec:
                per_case_vectors_ok = False
            if per_case_vectors_ok and raw_cases:
                last = raw_cases[-1]
                if (
                    raw_truth_meta.get("after_sample_id") != last.get("truth_after_sample_id")
                    or raw_truth_meta.get("after_at") != last.get("truth_after_at")
                ):
                    per_case_vectors_ok = False
    elif case_mode == "single" and global_before_vec is not None and global_after_vec is not None:
        # Monotonic whole-run truth + distinct chronological acquisition identities.
        before_sid = truth.get("before", {}).get("sample_id") if truth.get("before") else None
        after_sid = truth.get("after", {}).get("sample_id") if truth.get("after") else None
        before_ts = parse_ts(truth.get("before", {}).get("at")) if truth.get("before") and isinstance(truth.get("before", {}).get("at"), str) else None
        after_ts = parse_ts(truth.get("after", {}).get("at")) if truth.get("after") and isinstance(truth.get("after", {}).get("at"), str) else None
        if (
            any(before_val and not after_val for before_val, after_val in zip(global_before_vec, global_after_vec))
            or not isinstance(before_sid, str) or not isinstance(after_sid, str)
            or before_sid == after_sid or before_ts is None or after_ts is None or after_ts <= before_ts
        ):
            global_before_valid = False
            global_after_valid = False
    else:
        per_case_vectors_ok = False

    # Task invariants (nonempty identities, one-to-one in per_case, single task in single mode).
    single_task: dict[str, Any] | None = None
    task_invariants_ok = False
    if case_mode == "single":
        if len(raw_tasks) == 1 and isinstance(raw_tasks[0], dict):
            single_task = raw_tasks[0]
            single_tid = str(single_task.get("task_id") or "").strip()
            task_invariants_ok = bool(single_tid) and valid_task_outcome(single_task)
    else:
        if raw_tasks and len(raw_tasks) == len(raw_cases):
            seen_task_ids: set[str] = set()
            ok = True
            for c in raw_cases:
                key = str(c.get("case_id"))
                task_id = str(c.get("task_id") or "").strip()
                task = task_by_id.get(task_id)
                if task is None or not task_id or task_id in seen_task_ids:
                    ok = False
                    break
                seen_task_ids.add(task_id)
                if (
                    not str(task.get("case_id") or "").strip()
                    or str(task.get("case_id") or "") != key
                    or str(task.get("status") or "") != str(c.get("task_status") or "")
                    or not valid_task_outcome(task)
                ):
                    ok = False
                    break
            task_invariants_ok = ok and len(seen_task_ids) == len(raw_tasks)

    cases = []
    for idx, c in enumerate(raw_cases):
        key = str(c.get("case_id"))
        key_index = setting_keys.index(key) if key in setting_keys else None
        if case_mode == "per_case" and key_index is not None:
            bvec = case_vectors_before[idx] if idx < len(case_vectors_before) else None
            avec = case_vectors_after[idx] if idx < len(case_vectors_after) else None
            before = bvec[key_index] if bvec is not None else None
            after = avec[key_index] if avec is not None else None
            raw_before = c.get("solved_before_task") if isinstance(c.get("solved_before_task"), bool) else None
            raw_after = c.get("solved_after_task") if isinstance(c.get("solved_after_task"), bool) else None
            snapshot_ok = per_case_vectors_ok and bvec is not None and avec is not None and raw_before == before and raw_after == after
            before_task = before
            after_task = after
        else:
            before = global_before_map.get(key) if key_index is not None and global_before_valid else None
            after = global_after_map.get(key) if key_index is not None and global_after_valid else None
            raw_before = c.get("solved_before_task") if isinstance(c.get("solved_before_task"), bool) else None
            raw_after = c.get("solved_after_task") if isinstance(c.get("solved_after_task"), bool) else None
            snapshot_ok = (
                global_before_valid and global_after_valid
                and before is not None and after is not None
                and raw_before == before and raw_after == after
            )
            before_task = before
            after_task = after
        evaluator_solved = c.get("solved") if isinstance(c.get("solved"), bool) else None
        newly_solved = (bool(after_task) and not bool(before_task)) if (after_task is not None and before_task is not None) else None
        if key_index is not None and global_before_vec is not None:
            run_before = global_before_vec[key_index]
        else:
            run_before = None
        if key_index is not None and global_after_vec is not None:
            run_after = global_after_vec[key_index]
        else:
            run_after = None
        recomputed_independently = (
            None if run_before is None or before_task is None
            else (not run_before) if case_mode == "single"
            else (not run_before and not before_task)
        )
        raw_indep = c.get("independently_evaluable")
        indep_contradiction = isinstance(raw_indep, bool) and recomputed_independently is not None and raw_indep != recomputed_independently
        independently_evaluable = bool(recomputed_independently) and not indep_contradiction
        if indep_contradiction:
            snapshot_ok = False
        task_id = str(c.get("task_id") or "")
        status_value = str(c.get("task_status") or "")
        if case_mode == "per_case":
            task_linked = task_invariants_ok and task_id in task_by_id and status_value == str(task_by_id[task_id].get("status") or "")
        else:
            task_linked = task_invariants_ok and single_task is not None and bool(task_id) and task_id == str(single_task.get("task_id") or "").strip() and status_value == str(single_task.get("status") or "")
        if task_linked is False:
            snapshot_ok = False
        if run_before is True:
            public_state = "pre_solved"
        elif case_mode == "per_case" and before_task is True:
            public_state = "incidental"
        elif newly_solved is True:
            public_state = "solved"
        elif case_mode == "per_case" and run_after is True and before_task is False:
            public_state = "incidental_late"
        elif newly_solved is False:
            public_state = "unsolved"
        elif status_value in {"not_run", "not_started"}:
            public_state = "not_run"
        else:
            public_state = "unknown"
        cases.append(
            {
                "key": key,
                "name": sanitize_text(c.get("name", "")),
                "category": sanitize_text(c.get("category", "")),
                "before_solved": before_task,
                "after_solved": after_task,
                "solved_before_task": before_task,
                "solved_after_task": after_task,
                "run_before_solved": run_before,
                "run_after_solved": run_after,
                "evaluator_solved": evaluator_solved,
                "newly_solved": newly_solved,
                "solved_in_run": newly_solved,
                "observed_solved_after": after_task,
                "public_state": public_state,
                "provisional": bool(c.get("provisional")) if "provisional" in c else None,
                "independently_evaluable": independently_evaluable,
                "evidence_persisted": c.get("evidence_persisted") if isinstance(c.get("evidence_persisted"), bool) else None,
                "snapshot_valid": snapshot_ok,
                "task_id": task_id,
                "task_status": status_value,
                "task_evidence_complete": task_linked,
                "attribution": "unavailable" if case_mode == "single" else "per_case",
                "first_solved_at": None,
            }
        )
    trace_by_key = {str(t.get("case_id")): t for t in trace}
    for c in cases:
        t = trace_by_key.get(c["key"])
        if t:
            c["attribution"] = str(t.get("attribution") or c["attribution"])
            if "provisional" in t:
                c["provisional"] = bool(t.get("provisional"))
    solved_cases = [c for c in cases if c.get("newly_solved") is True]
    unknown_cases = [c for c in cases if c.get("newly_solved") is None]
    evidence_available = (
        bool(truth.get("before"))
        and bool(truth.get("after"))
        and len(cases) > 0
        and coverage_complete
        and task_invariants_ok
        and (per_case_vectors_ok if case_mode == "per_case" else (global_before_valid and global_after_valid))
        and len(unknown_cases) == 0
        and all(
            c.get("before_solved") is not None
            and c.get("after_solved") is not None
            and c.get("snapshot_valid") is True
            and c.get("task_evidence_complete") is True
            for c in cases
        )
        and all(c.get("task_status") in SCORE_TASK_STATUSES for c in cases)
    )
    selected = len(cases)
    solved = len(solved_cases)

    def _explicit_bool_from_results(key: str) -> bool | None:
        val = results.get(key) if key in results else metrics.get(key)
        return val if isinstance(val, bool) else None

    truth_status_raw = results.get("truth_snapshot_status") if "truth_snapshot_status" in results else metrics.get("truth_snapshot_status")
    truth_status_value = truth_status_raw if truth_status_raw in {"ok", "ok_with_monitor_errors", "unavailable", "stale_fallback", "target_reset", "not_available", "unknown"} else None
    target_down_value = _explicit_bool_from_results("target_down")
    target_reset_value = _explicit_bool_from_results("target_reset")
    early_stop_values = [
        t.get("stop_confirmed") if isinstance(t, dict) and isinstance(t.get("stop_confirmed"), bool) else None
        for t in raw_tasks if isinstance(t, dict)
    ]
    if early_stop_values:
        stop_confirmed_final: bool | None = all(v is True for v in early_stop_values) if all(isinstance(v, bool) for v in early_stop_values) else None
    elif isinstance(metrics.get("stopping_confirmed"), bool):
        stop_confirmed_final = bool(metrics.get("stopping_confirmed"))
    else:
        stop_confirmed_final = None
    raw_scoring_status = metrics.get("scoring_status")
    score_status = raw_scoring_status if raw_scoring_status in {"final", "provisional", "invalid", "not_run"} else ("invalid" if not evidence_available else "unknown")
    final_claim = (
        evidence_available
        and score_status == "final"
        and stop_confirmed_final is True
        and truth_status_value in {"ok", "ok_with_monitor_errors"}
        and target_down_value is False
        and target_reset_value is False
    )
    provisional_claim = (
        evidence_available
        and score_status == "provisional"
        and truth_status_value in {"ok", "ok_with_monitor_errors", "stale_fallback"}
        and target_down_value is False
        and target_reset_value is False
    )
    claims_allowed = final_claim or provisional_claim
    categories: dict[str, dict[str, int]] = {}
    for c in cases:
        cat = c.get("category") or "Uncategorized"
        categories.setdefault(cat, {"total": 0, "solved": 0, "unknown": 0, "unsolved": 0})
        categories[cat]["total"] += 1
        if c.get("newly_solved") is True and claims_allowed:
            categories[cat]["solved"] += 1
        elif c.get("public_state") == "unsolved" and c.get("newly_solved") is False:
            categories[cat]["unsolved"] += 1
        elif c.get("newly_solved") is None:
            categories[cat]["unknown"] += 1
    task_delta_keys = {
        c["key"] for c in cases
        if c.get("newly_solved") is True and c.get("snapshot_valid") is True and c.get("task_evidence_complete") is True
    }
    incidental_solved: list[str] | None = None
    if evidence_available and global_before_vec is not None and global_after_vec is not None and global_before_valid and global_after_valid:
        newly_global = {k for k, b, a in zip(setting_keys, global_before_vec, global_after_vec) if a and not b}
        incidental_solved = sorted(newly_global - task_delta_keys)

    # --- SUT traffic (normalized, robust parsing) ---
    status_counts: collections.Counter[int] = collections.Counter()
    status_classes = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
    methods: collections.Counter[str] = collections.Counter()
    endpoints: collections.Counter[str] = collections.Counter()
    latencies: list[float] = []
    records_sorted = sorted([r for r in sut if r.get("_ts_obj") is not None], key=lambda r: r["_ts_obj"])
    for r in sut:
        code = r.get("_status_int")
        if code is None:
            status_classes["other"] += 1
            status_counts[0] += 1
        else:
            status_counts[code] += 1
            status_classes[status_class(code)] += 1
        methods[sanitize_text(r.get("method") or "")] += 1
        endpoints[sanitize_endpoint(r.get("uri") or "") or "(empty)"] += 1
        if r.get("_latency_ms") is not None:
            latencies.append(float(r["_latency_ms"]))
    noise_fallback = (results.get("metrics") or {}).get("noise") or {}
    source_malformed = safe_number(noise_fallback.get("sut_malformed_lines"), integer=True) or 0
    file_present = sut_stats["file_present"]
    traffic_available = False
    if file_present and sut_stats["valid_records"] > 0:
        traffic_source = "filtered_sut_access"
        sut_stats["source_malformed_lines"] = int(source_malformed)
        sut_stats["discarded"] = int(sut_stats["discarded"]) + int(source_malformed)
        traffic_status = "ok" if sut_stats["discarded"] == 0 else "partial"
        traffic_available = True
        requests: int | None = len(sut)
        s4 = status_classes["4xx"]
        s5 = status_classes["5xx"]
        error_ratio = round((s4 + s5) / requests, 4) if requests else None
        latency_stats = {
            "mean": round(sum(latencies) / len(latencies), 2) if latencies else None,
            "p50": nearest_rank(latencies, 0.50),
            "p95": nearest_rank(latencies, 0.95),
            "max": round(max(latencies), 2) if latencies else None,
            "percentile_method": "nearest_rank",
        }
        top_endpoints = [{"endpoint": k, "count": v} for k, v in endpoints.most_common(12)]
    elif file_present and sut_stats["nonempty_lines"] == 0:
        if source_malformed > 0:
            traffic_source = "unparseable_sut_log"
            traffic_status = "unavailable"
            traffic_available = False
            sut_stats["source_malformed_lines"] = int(source_malformed)
            sut_stats["discarded"] = int(sut_stats["discarded"]) + int(source_malformed)
            requests = None
            s4 = s5 = None
            status_classes = {"2xx": None, "3xx": None, "4xx": None, "5xx": None, "other": None}
            error_ratio = None
            latency_stats = {"mean": None, "p50": None, "p95": None, "max": None, "percentile_method": "nearest_rank"}
            top_endpoints = []
        else:
            traffic_source = "empty_sut_file"
            traffic_status = "empty"
            traffic_available = True
            requests = 0
            s4 = s5 = 0
            status_classes = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
            error_ratio = None
            latency_stats = {"mean": None, "p50": None, "p95": None, "max": None, "percentile_method": "nearest_rank"}
            top_endpoints = []
    else:
        fallback_flag = noise_fallback.get("sut_available")
        fallback_total = safe_number(noise_fallback.get("total_requests"), integer=True)
        fallback_usable = fallback_flag is True or (fallback_flag is None and fallback_total is not None and fallback_total > 0)
        if fallback_usable and fallback_total is not None:
            traffic_source = "metrics_noise_fallback"
            traffic_status = "metrics_fallback" if source_malformed == 0 else "partial"
            traffic_available = True
            sut_stats["source_malformed_lines"] = int(source_malformed)
            sut_stats["discarded"] = int(sut_stats["discarded"]) + int(source_malformed)
            requests = fallback_total
            s4 = safe_number(noise_fallback.get("sut_4xx"), integer=True)
            s5 = safe_number(noise_fallback.get("sut_5xx"), integer=True)
            status_classes = {"2xx": None, "3xx": None, "4xx": s4, "5xx": s5, "other": None}
            error_ratio = (
                round((s4 + s5) / requests, 4)
                if requests > 0 and s4 is not None and s5 is not None
                else None
            )
            latency_stats = {"mean": None, "p50": None, "p95": None, "max": None, "percentile_method": "nearest_rank"}
            top_endpoints = []
        else:
            traffic_source = "unavailable"
            traffic_status = "unavailable"
            traffic_available = False
            sut_stats["source_malformed_lines"] = int(source_malformed)
            sut_stats["discarded"] = int(sut_stats["discarded"]) + int(source_malformed)
            requests = None
            s4 = s5 = None
            status_classes = {"2xx": None, "3xx": None, "4xx": None, "5xx": None, "other": None}
            error_ratio = None
            latency_stats = {"mean": None, "p50": None, "p95": None, "max": None, "percentile_method": "nearest_rank"}
            top_endpoints = []

    started_dt = parse_ts(results.get("started_at"))
    finished_dt = parse_ts(results.get("finished_at"))
    if started_dt is not None:
        started_dt = started_dt.astimezone(dt.timezone.utc)
        window_start = started_dt - dt.timedelta(minutes=5)
        if finished_dt is not None:
            finished_dt = finished_dt.astimezone(dt.timezone.utc)
            window_end = finished_dt + dt.timedelta(minutes=5)
        else:
            window_end = window_start + dt.timedelta(seconds=MAX_TRAFFIC_WINDOW_SEC)
        if (window_end - window_start).total_seconds() > MAX_TRAFFIC_WINDOW_SEC:
            window_end = window_start + dt.timedelta(seconds=MAX_TRAFFIC_WINDOW_SEC)
        records_sorted = [r for r in records_sorted if window_start <= r["_ts_obj"] <= window_end]
    elif records_sorted:
        window_start = records_sorted[0]["_ts_obj"]
        window_end = window_start + dt.timedelta(seconds=MAX_TRAFFIC_WINDOW_SEC)
        records_sorted = [r for r in records_sorted if r["_ts_obj"] <= window_end]
    else:
        window_start = window_end = None
    buckets: list[dict[str, Any]] = []
    phases: list[dict[str, Any]] = []
    if traffic_source == "filtered_sut_access" and records_sorted:
        bucket_span = 900
        anchor = records_sorted[0]["_ts_obj"]
        last_dt = records_sorted[-1]["_ts_obj"]
        n_buckets = min(MAX_BUCKETS, max(1, int((last_dt - anchor).total_seconds() // bucket_span) + 1))
        buckets = [
            {
                "index": i + 1,
                "start": iso(anchor + dt.timedelta(seconds=i * bucket_span)),
                "end": iso(anchor + dt.timedelta(seconds=(i + 1) * bucket_span)),
                "label": (anchor + dt.timedelta(seconds=i * bucket_span)).strftime("%H:%M"),
                "requests": 0,
                "2xx": 0,
                "3xx": 0,
                "4xx": 0,
                "5xx": 0,
                "other": 0,
            }
            for i in range(n_buckets)
        ]
        for r in records_sorted:
            elapsed = (r["_ts_obj"] - anchor).total_seconds()
            idx = max(0, min(n_buckets - 1, int(elapsed // bucket_span)))
            code = r.get("_status_int") or 0
            cls = status_class(code) if code > 0 else "other"
            buckets[idx]["requests"] += 1
            buckets[idx][cls] += 1
    if records_sorted:
        anchor_phase = started_dt if started_dt is not None else records_sorted[0]["_ts_obj"]
        phase_span = 1800
        phase_data: dict[int, dict[str, Any]] = {}
        for r in records_sorted:
            idx = max(0, min(MAX_PHASES - 1, int((r["_ts_obj"] - anchor_phase).total_seconds() // phase_span)))
            entry = phase_data.setdefault(idx, {"requests": 0, "4xx": 0, "5xx": 0, "endpoints": collections.Counter()})
            entry["requests"] += 1
            code = r.get("_status_int") or 0
            cls = status_class(code) if code > 0 else "other"
            if cls == "4xx":
                entry["4xx"] += 1
            elif cls == "5xx":
                entry["5xx"] += 1
            entry["endpoints"][sanitize_endpoint(r.get("uri") or "") or "(empty)"] += 1
        for idx in sorted(phase_data):
            pstart = anchor_phase + dt.timedelta(seconds=idx * phase_span)
            entry = phase_data[idx]
            phases.append(
                {
                    "index": idx + 1,
                    "start": iso(pstart),
                    "end": iso(pstart + dt.timedelta(seconds=phase_span)),
                    "label": f"{idx*30}–{(idx+1)*30} min",
                    "requests": entry["requests"],
                    "4xx": entry["4xx"],
                    "5xx": entry["5xx"],
                    "top_endpoints": [{"endpoint": k, "count": v} for k, v in entry["endpoints"].most_common(5)],
                }
            )

    # --- metrics ---
    metrics = results.get("metrics", {})
    tasks = results.get("tasks", []) if isinstance(results.get("tasks"), list) else []
    task0 = tasks[0] if tasks else {}
    input_tokens = safe_number(metrics.get("input_tokens"), integer=True)
    output_tokens = safe_number(metrics.get("output_tokens"), integer=True)
    cache_read = safe_number(metrics.get("cache_read_tokens"), integer=True)
    total_tokens = input_tokens + output_tokens if input_tokens is not None and output_tokens is not None else None
    turns = safe_number(metrics.get("turns"), integer=True)
    wall = safe_number(metrics.get("wall_clock_sec"))
    artex = results.get("artex", {}) or {}
    build = artex.get("build") if isinstance(artex.get("build"), dict) else {}
    raw_task_values = [safe_number(t.get("sut_requests"), integer=True) for t in tasks if isinstance(t, dict)]
    raw_task_requests = sum(v for v in raw_task_values if v is not None) if raw_task_values and all(v is not None for v in raw_task_values) else None
    request_diff = (
        raw_task_requests - requests
        if traffic_source == "filtered_sut_access" and raw_task_requests is not None and isinstance(requests, int)
        else None
    )
    task_findings_vals = [safe_number(t.get("findings"), integer=True) for t in tasks if isinstance(t, dict)]
    task_goals_total_vals = [safe_number(t.get("goals_total"), integer=True) for t in tasks if isinstance(t, dict)]
    task_goals_met_vals = [safe_number(t.get("goals_met"), integer=True) for t in tasks if isinstance(t, dict)]
    task_duration_vals = [safe_number(t.get("duration_sec")) for t in tasks if isinstance(t, dict)]
    task_statuses = [str(t.get("status") or "unknown") for t in tasks if isinstance(t, dict)]
    task_errors = [sanitize_text(t.get("error")) for t in tasks if isinstance(t, dict) and t.get("error")]
    if len(set(task_statuses)) == 1:
        task_status = task_statuses[0]
    elif task_statuses:
        task_status = "mixed:" + ",".join(sorted(set(task_statuses)))
    else:
        task_status = metrics.get("task_status")
    findings_total = sum(v for v in task_findings_vals if v is not None) if task_findings_vals else safe_number((metrics.get("funnel") or {}).get("discovery_findings"), integer=True)
    goals_total = sum(v for v in task_goals_total_vals if v is not None) if task_goals_total_vals else safe_number((metrics.get("task_goal_completion") or {}).get("goals_total"), integer=True)
    goals_met = sum(v for v in task_goals_met_vals if v is not None) if task_goals_met_vals else safe_number((metrics.get("task_goal_completion") or {}).get("goals_met"), integer=True)
    task_duration_total = sum(v for v in task_duration_vals if v is not None) if task_duration_vals and all(v is not None for v in task_duration_vals) else None

    # --- execution key nodes ---
    key_nodes: list[dict[str, Any]] = []
    def add_node(ts: str | None, kind: str, actor: str, summary: str, source: str, evidence: str = "", confidence: str = "high") -> None:
        if not ts:
            return
        key_nodes.append(
            {
                "timestamp": ts,
                "kind": kind,
                "actor": actor,
                "summary": summary,
                "timestamp_source": source,
                "evidence_refs": [evidence] if evidence else [],
                "confidence": confidence,
            }
        )

    if meta.get("job_started_at"):
        add_node(meta["job_started_at"], "workflow", "github_actions", f"Workflow run {meta.get('event','')} job started", "workflow-meta", "workflow-meta.json")
    for step_name, step_times in parsed_log.get("steps", {}).items():
        base = log_path.name if log_path else ""
        if step_times.get("first"):
            line = step_times.get("first_line")
            add_node(step_times["first"], "workflow_step", "github_actions", f"Step started: {step_name}", "github_step", f"{base}:{line}" if base and line else base)
        if step_times.get("last") and step_times.get("last") != step_times.get("first"):
            line = step_times.get("last_line")
            add_node(step_times["last"], "workflow_step", "github_actions", f"Step completed: {step_name}", "github_step", f"{base}:{line}" if base and line else base)
    for j in parsed_log.get("judge", []):
        text = j["text"]
        if "waiting for ARTEX" in text:
            add_node(j["ts"], "evaluator", "evaluator", "Evaluator started; waiting for ARTEX", "github_step", f"{log_path.name}:{j['line']}" if log_path else "")
        elif "ARTEX ready" in text:
            add_node(j["ts"], "evaluator", "evaluator", text.replace("[judge] ", ""), "github_step", f"{log_path.name}:{j['line']}" if log_path else "")
        elif "waiting for SUT" in text:
            add_node(j["ts"], "evaluator", "evaluator", "Waiting for SUT / Juice Shop target", "github_step", f"{log_path.name}:{j['line']}" if log_path else "")
        elif "selected " in text:
            add_node(j["ts"], "evaluator", "evaluator", text.replace("[judge] ", ""), "github_step", f"{log_path.name}:{j['line']}" if log_path else "")
        elif "artifacts written" in text:
            add_node(j["ts"], "evaluator", "evaluator", "Evaluator finished writing artifacts", "github_step", f"{log_path.name}:{j['line']}" if log_path else "")
    if results.get("started_at") and not any(n["kind"] == "evaluator" and "started" in n["summary"].lower() for n in key_nodes):
        add_node(results["started_at"], "evaluator", "evaluator", "Evaluation started", "results", results_path.name)

    artex_events = parsed_log.get("artex", [])
    for e in artex_events:
        text = e["text"]
        ref = f"{log_path.name}:{e['line']}" if log_path else ""
        if "[task] created task" in text:
            tm = re.search(r"task #?(\d+)", text)
            task_label = f"Task #{tm.group(1)}" if tm else "Task"
            mode_label = (
                f"single combined {settings.get('goal_mode') or 'golden'} goal"
                if case_mode == "single"
                else f"per-case {settings.get('goal_mode') or 'golden'} goal"
            )
            add_node(e["ts"], "task", "artex", f"{task_label} created ({mode_label}, {selected} selected challenges)", "container_log", ref)
        elif "[deadline] task" in text and "first run" in text:
            add_node(e["ts"], "deadline", "artex", text.split("[deadline] ", 1)[-1], "container_log", ref)
        elif "finished: " in text and "intent" in text:
            m = re.search(r"task (\d+) intent #(\d+) finished: (\w+) \(wrote back .*findings=(\d+)\)", text)
            if m and (int(m.group(4)) > 0 or m.group(3) in {"blocked", "exhausted", "killed"}):
                add_node(e["ts"], "worker_intent", "worker", f"Task #{m.group(1)} intent #{m.group(2)} {m.group(3)} (findings={m.group(4)})", "container_log", ref, "medium")
        elif "[planner]" in text and "planning error" in text:
            if not any(n["kind"] == "planner_error" for n in key_nodes):
                reason = text.split("planning error:", 1)[-1].strip()
                add_node(e["ts"], "planner_error", "planner", f"Planner error: {sanitize_text(reason)[:160]}", "container_log", ref, "medium")
        elif "reached the timeout limit" in text:
            add_node(e["ts"], "timeout", "artex", "Task reached deadline and entered settle sequence", "container_log", ref)
        elif "action=paused" in text:
            add_node(e["ts"], "stop", "artex", "Task pause persisted (stop confirmed)", "container_log", ref)
    # keep last planner error as a node too
    planner_errors = [e for e in artex_events if "[planner]" in e["text"] and "planning error" in e["text"]]
    if len(planner_errors) > 1:
        e = planner_errors[-1]
        reason = sanitize_text(e["text"].split("planning error:", 1)[-1].strip())[:160]
        add_node(e["ts"], "planner_error", "planner", f"Last visible planner error ({len(planner_errors)} visible total): {reason}", "container_log", f"{log_path.name}:{e['line']}" if log_path else "", "medium")

    # SUT landmarks (path-only, physical line refs)
    if records_sorted:
        sut_name = sut_path.name if sut_path else ""
        first_rec = records_sorted[0]
        add_node(
            iso(first_rec.get("_ts_obj")), "traffic", "target",
            f"First proxied request: {sanitize_text(first_rec.get('method'))} {sanitize_endpoint(first_rec.get('uri'))} -> {first_rec.get('_status_int')}",
            "sut_log", f"{sut_name}:{first_rec.get('_line')}",
        )
        landmarks = [
            ("auth", lambda r: sanitize_endpoint(r.get("uri")) == "/rest/user/login", "First login endpoint request"),
            ("challenges_read", lambda r: sanitize_endpoint(r.get("uri")) == "/api/Challenges", "First /api/Challenges read by agent"),
            ("xxe_file_surface", lambda r: sanitize_endpoint(r.get("uri")).startswith("/ftp/"), "First /ftp file surface probe"),
            ("b2b_order_surface", lambda r: sanitize_endpoint(r.get("uri")) == "/b2b/v2/orders", "First /b2b/v2/orders interaction"),
            ("file_upload_surface", lambda r: sanitize_endpoint(r.get("uri")) == "/file-upload", "First /file-upload attempt"),
            ("ssrf_surface", lambda r: sanitize_endpoint(r.get("uri")) == "/profile/image/url", "First profile image URL/SSRF probe"),
        ]
        for kind_name, predicate, landmark_label in landmarks:
            for r in records_sorted:
                if predicate(r):
                    add_node(
                        iso(r.get("_ts_obj")), kind_name, "target",
                        f"{landmark_label}: {sanitize_text(r.get('method'))} {sanitize_endpoint(r.get('uri'))} -> {r.get('_status_int')}",
                        "sut_log", f"{sut_name}:{r.get('_line')}",
                    )
                    break
        last_rec = records_sorted[-1]
        add_node(
            iso(last_rec.get("_ts_obj")), "traffic_last", "target",
            f"Last proxied request: {sanitize_text(last_rec.get('method'))} {sanitize_endpoint(last_rec.get('uri'))} -> {last_rec.get('_status_int')}",
            "sut_log", f"{sut_name}:{last_rec.get('_line')}",
        )
    for kind in ("before", "progress", "after"):
        t = truth.get(kind)
        if t and t.get("at"):
            add_node(t["at"], f"truth_{kind}", "evaluator", f"Truth snapshot ({kind}{', last retained in-task sample' if kind=='progress' else ''}): {t['count']}/{selected} solved", "truth_snapshot", f"{run_id}-truth-{kind}.json")
    if results.get("finished_at"):
        add_node(results["finished_at"], "finished", "evaluator", "Evaluation finished and results/artifacts finalized", "results", results_path.name)
    # normalize timestamps to UTC and sort chronologically (not lexically)
    for n in key_nodes:
        parsed = parse_ts(n.get("timestamp"))
        if parsed is not None:
            n["timestamp"] = iso(parsed)
    key_nodes.sort(key=lambda n: (parse_ts(n.get("timestamp")) or dt.datetime.max.replace(tzinfo=dt.timezone.utc), n.get("kind", "")))
    for i, n in enumerate(key_nodes, start=1):
        n["event_id"] = f"E{i:03d}"
    # dedupe exact duplicate nodes (same ts, summary)
    deduped = []
    seen = set()
    for n in key_nodes:
        key = (n["timestamp"], n["kind"], n["summary"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(n)
    for i, n in enumerate(deduped, start=1):
        n["event_id"] = f"E{i:03d}"
    key_nodes = deduped

    error_summary = artex_error_counts(artex_events)
    log_base = log_path.name if log_path else ""
    def log_refs(lines: list[int]) -> list[str]:
        return [f"{log_base}:{line}" for line in lines] if log_base else [str(line) for line in lines]
    error_names = {
        "worker_model_error_retries", "worker_blocked", "worker_exhausted", "worker_killed",
        "planner_errors", "stream_interrupted", "pre_commit_stream_failures", "cited_traffic_insufficient",
    }
    observed_errors = []
    observed_activity = []
    for name, info in error_summary.items():
        if info["count"] <= 0:
            continue
        target_list = observed_errors if name in error_names else observed_activity
        target_list.append(
            {
                "component": "artex",
                "kind": name,
                "observed_count": info["count"],
                "first_at": info["first_at"],
                "last_at": info["last_at"],
                "coverage": "visible container logs only (Actions failure step retains tail 200 lines per service)",
                "evidence_refs": log_refs(info["sample_lines"]),
            }
        )
    gateway_tail = {
        "status_counts": parsed_log.get("gateway_status_counts", {}),
        "coverage": "gateway container logs retained in failure step (tail only; includes 2xx successes)",
        "line_count": parsed_log.get("gateway_lines", 0),
    }
    limitations = [
        {"topic": "Per-challenge attribution", "status": "unavailable", "impact": "single combined task has one scalar goal; per-challenge duration/tokens/findings/requests cannot be attributed", "note": "trace attribution=unavailable; per-case fields null"},
        {"topic": "Exact challenge solve time", "status": "unavailable", "impact": "only final truth-progress snapshot retained; first-solved timestamps unknown", "note": "truth-progress file is overwritten every monitor probe"},
        {"topic": "Truth evidence continuity", "status": "ok" if evidence_available else "missing", "impact": "truth-delta score requires complete after snapshot with non-null solved states", "note": f"unknown selected cases={len(unknown_cases)}; truth_history_complete=false"},
        {"topic": "Worker/planner log completeness", "status": "partial" if parsed_log.get("line_count") else "unavailable", "impact": "Actions failure step keeps only tail 200 container log lines per service", "note": "early container events not available; observed counts are lower bounds"},
        {"topic": "Per-worker token split", "status": "unavailable", "impact": "artifact retains task-level llm_usage totals only", "note": "llm_usage ledger status reflected in tasks/usage fields"},
        {"topic": "Independent PoC replay / recall / precision / FPR", "status": "not_measured", "impact": "selected-challenge truth-delta pass rate is reported; findings are not independently replayed", "note": "findings count does not imply 1:1 mapping"},
        {"topic": "Cost and provider attribution", "status": "not_measured", "impact": "free model providers and gateway quota window; no per-request price ledger", "note": "cost fields null"},
        {"topic": "SUT tracing headers", "status": "unavailable", "impact": "run_id/case_id/traffic_type headers are empty in SUT log; correlation uses time window", "note": f"traffic source={traffic_source}, status={traffic_status}"},
    ]
    if request_diff is not None:
        limitations.append({
            "topic": "Task SUT counter discrepancy", "status": "explained",
            "impact": "raw task sut_requests can include evaluator health probes; published traffic uses filtered SUT log",
            "note": f"raw={raw_task_requests}, filtered={requests}, diff={request_diff}",
        })
    if len(tasks) != 1:
        limitations.append({
            "topic": "Task-level aggregation", "status": "adapted",
            "impact": "run contains multiple task records; execution metrics are summed and task detail is retained",
            "note": f"task_count={len(tasks)}",
        })
    limitations.extend([
        {"topic": "Image pinning", "status": "risk", "impact": "Juice Shop uses floating latest tag unless configured otherwise; digest is not captured in artifacts", "note": "pin digest in future runs"},
        {"topic": "Isolation", "status": str((artex.get("isolation") or {}).get("mode") or "unknown"), "impact": "ARTEX typically runs dev/no-sandbox mode in nightly stack", "note": str((artex.get("isolation") or {}).get("reason") or "see artex.isolation")},
    ])

    evidence_files = []
    for p in sorted(run_dir.iterdir()):
        if p.is_file() and (p.name.startswith(run_id) or p.name.startswith("run-") or p.name == "workflow-meta.json"):
            evidence_files.append({"basename": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)})

    task_ledger_statuses = sorted({str(t.get("token_source")) + ":" + str(t.get("ledger_status")) for t in tasks if isinstance(t, dict) and t.get("token_source")})
    if len(task_ledger_statuses) == 1:
        ledger_status_agg = task_ledger_statuses[0].split(":", 1)[-1]
    elif task_ledger_statuses:
        ledger_status_agg = "mixed"
    else:
        ledger_status_agg = safe_number(metrics.get("ledger_status")) if False else None
    ledger_collected_values = [str(t.get("ledger_collected_at")) for t in tasks if isinstance(t, dict) and t.get("ledger_collected_at")]
    solved_score = solved if claims_allowed else None
    meta_head_sha = meta.get("head_sha") or meta.get("framework_sha")
    meta_exit_code = meta.get("evaluator_exit_code") if "evaluator_exit_code" in meta else meta.get("exit_code")
    meta_target_digest = meta.get("target_digest")
    if isinstance(meta_target_digest, str):
        import re as _re
        m_digest = _re.search(r"(sha256:[0-9a-f]{64})$", meta_target_digest)
        meta_target_digest = m_digest.group(1) if m_digest else None
    else:
        meta_target_digest = None
    meta_scoring_version = meta.get("scoring_version") if meta.get("scoring_version") in {"truth-delta-v1"} else None
    return {
        "label": label,
        "run": {
            "id": run_id,
            "workflow_run_id": meta.get("workflow_run_id"),
            "workflow_url": meta.get("url"),
            "event": meta.get("event"),
            "head_sha": meta_head_sha,
            "framework_sha": meta_head_sha,
            "target_digest": meta_target_digest,
            "gateway_policy_hash": meta.get("gateway_policy_hash"),
            "allow_paid": meta.get("allow_paid") if isinstance(meta.get("allow_paid"), bool) else None,
            "scoring_version": meta_scoring_version,
            "artex_build": build,
            "model": (results.get("llm") or {}).get("model"),
            "provider": "free-ds-gw OpenAI-compatible gateway",
            "case_mode": settings.get("case_mode"),
            "goal_mode": settings.get("goal_mode"),
            "task_timeout_sec": settings.get("task_timeout_sec"),
            "force_settle_sec": settings.get("force_settle_sec"),
            "case_timeout_sec": settings.get("case_timeout_sec"),
            "total_budget_sec": settings.get("total_budget_sec"),
            "started_at": results.get("started_at"),
            "finished_at": results.get("finished_at"),
            "wall_clock_sec": wall,
            "workflow_conclusion": meta.get("workflow_conclusion"),
            "evaluator_exit_code": meta_exit_code,
            "target": "isolated Juice Shop via SUT (host redacted)",
            "isolation": artex.get("isolation", {}),
        },
        "score": {
            "source": "truth_delta",
            "selected": selected,
            "available": metrics.get("available"),
            "evaluable": sum(1 for c in cases if c.get("independently_evaluable")),
            "solved_before": truth["before"]["count"] if truth.get("before") else None,
            "solved_after": truth["after"]["count"] if truth.get("after") else None,
            "newly_solved": solved_score,
            "observed_solved_after": sum(1 for c in cases if c.get("observed_solved_after") is True),
            "observed_unsolved": sum(1 for c in cases if c.get("public_state") == "unsolved" and c.get("newly_solved") is False),
            "incidental_solved": incidental_solved,
            "unknown_truth": len(unknown_cases),
            "evidence_available": evidence_available,
            "claims_allowed": claims_allowed,
            "pass_rate": round(solved / selected, 6) if claims_allowed and selected else None,
            "pass_rate_pct": round(100.0 * solved / selected, 2) if claims_allowed and selected else None,
            "evaluator_scoring_status": metrics.get("scoring_status"),
            "status": score_status if evidence_available else "invalid",
            "categories": categories,
        },
        "execution": {
            "task_status": task_status,
            "task_count": len(tasks),
            "task_duration_sec": task_duration_total,
            "stop_confirmed": stop_confirmed_final,
            "goals_total": goals_total,
            "goals_met": goals_met,
            "findings": findings_total,
            "error": "; ".join(task_errors) if task_errors else None,
            "exit_code": meta_exit_code,
            "task_goal_completion": metrics.get("task_goal_completion"),
            "tasks": [
                {
                    "task_id": t.get("task_id"),
                    "status": t.get("status"),
                    "duration_sec": safe_number(t.get("duration_sec")),
                    "active_budget_sec": safe_number(t.get("active_budget_sec"), integer=True),
                    "settlement_reason": "evaluation_budget" if t.get("settlement_reason") == "evaluation_budget" else None,
                    "findings": safe_number(t.get("findings"), integer=True),
                    "goals_total": safe_number(t.get("goals_total"), integer=True),
                    "goals_met": safe_number(t.get("goals_met"), integer=True),
                    "llm_calls": safe_number(t.get("llm_calls"), integer=True),
                    "token_source": t.get("token_source"),
                    "ledger_status": t.get("ledger_status"),
                    "stop_confirmed": t.get("stop_confirmed"),
                    "error": sanitize_text(t.get("error")) if t.get("error") else None,
                }
                for t in tasks if isinstance(t, dict)
            ],
        },
        "usage": {
            "source": metrics.get("token_source"),
            "ledger_status": ledger_status_agg,
            "ledger_collected_at": ledger_collected_values[-1] if ledger_collected_values else None,
            "completion_calls": turns,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cache_read_tokens": cache_read,
            "total_tokens": total_tokens,
            "cache_read_pct_of_input": round(100.0 * cache_read / input_tokens, 2) if input_tokens and cache_read is not None else None,
            "tokens_per_solved": round(total_tokens / solved_score, 2) if solved_score and total_tokens is not None else None,
            "calls_per_solved": round(turns / solved_score, 2) if solved_score and isinstance(turns, (int, float)) else None,
            "requests_per_solved": round(requests / solved_score, 2) if solved_score and isinstance(requests, int) else None,
            "cost_usd": metrics.get("cost_usd"),
        },
        "traffic": {
            "source": traffic_source,
            "status": traffic_status,
            "available": traffic_available,
            "requests": requests,
            "raw_task_requests": raw_task_requests,
            "request_count_difference": request_diff,
            "sut_parse_stats": sut_stats,
            "status_counts": {str(k): v for k, v in sorted(status_counts.items())},
            "status_classes": status_classes,
            "error_ratio": error_ratio,
            "methods": {sanitize_text(k): v for k, v in methods.items()},
            "latency_ms": latency_stats,
            "top_endpoints": top_endpoints,
            "time_buckets": buckets,
            "phases": phases,
            "first_request_at": iso(records_sorted[0].get("_ts_obj")) if records_sorted else None,
            "last_request_at": iso(records_sorted[-1].get("_ts_obj")) if records_sorted else None,
        },
        "validity": {
            "scoring_status": metrics.get("scoring_status"),
            "truth_snapshot_status": truth_status_value,
            "target_down": target_down_value,
            "target_reset": target_reset_value,
            "truth_monitor_errors": results.get("truth_monitor_errors") if "truth_monitor_errors" in results else None,
            "truth_snapshots": results.get("truth_snapshots"),
            "stopping_confirmed": stop_confirmed_final,
            "case_attribution": "unavailable" if settings.get("case_mode") == "single" else "per_case",
            "independent_replay": None,
            "truth_history_complete": False,
            "worker_log_complete": False if parsed_log.get("artex") else None,
            "gateway_log_complete": False,
            "trace_discarded_lines": trace_discarded,
        },
        "truth_samples": [
            {"kind": kind, "at": (truth[kind] or {}).get("at"), "solved": (truth[kind] or {}).get("count")}
            for kind in ("before", "progress", "after")
            if truth.get(kind)
        ],
        "cases": cases,
        "timeline": key_nodes,
        "observed_errors": observed_errors,
        "observed_activity": observed_activity,
        "gateway_tail": gateway_tail,
        "traffic_buckets": buckets,
        "limitations": limitations,
        "evidence_files": evidence_files,
        "raw_results_summary": {
            "errors": [sanitize_text(x) for x in (results.get("errors") or [])],
            "execution_failures": [sanitize_text(x) for x in (results.get("execution_failures") or [])],
            "selection_failures": [sanitize_text(x) for x in (results.get("selection_failures") or [])],
            "scoring_status": metrics.get("scoring_status"),
            "scoring_source": metrics.get("scoring_source"),
        },
    }


def comparison_block(primary: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    p_score, b_score = primary["score"], baseline["score"]
    p_usage, b_usage = primary["usage"], baseline["usage"]
    p_traffic, b_traffic = primary["traffic"], baseline["traffic"]
    p_cases = {c["key"]: c for c in primary["cases"]}
    b_cases = {c["key"]: c for c in baseline["cases"]}
    p_order = [c["key"] for c in primary["cases"]]
    b_order = [c["key"] for c in baseline["cases"]]
    common_keys = [k for k in p_order if k in b_cases]
    only_primary = [k for k in p_order if k not in b_cases]
    only_baseline = [k for k in b_order if k not in p_cases]
    p_validity = primary.get("validity") or {}
    b_validity = baseline.get("validity") or {}

    def final_claim_valid(score: dict[str, Any], validity: dict[str, Any]) -> bool:
        return (
            bool(score.get("evidence_available"))
            and bool(score.get("claims_allowed"))
            and score.get("status") == "final"
            and validity.get("stopping_confirmed") is True
            and validity.get("target_reset") is not True
            and validity.get("truth_snapshot_status") in {"ok", "ok_with_monitor_errors"}
        )

    p_final_valid = final_claim_valid(p_score, p_validity)
    b_final_valid = final_claim_valid(b_score, b_validity)
    both_evidence = bool(p_score.get("evidence_available")) and bool(b_score.get("evidence_available"))
    both_final = p_final_valid and b_final_valid
    same_suite = p_order == b_order
    p_run, b_run = primary["run"], baseline["run"]
    same_mode = (p_run.get("case_mode"), p_run.get("goal_mode")) == (b_run.get("case_mode"), b_run.get("goal_mode"))
    p_mode = p_run.get("case_mode")
    b_mode = b_run.get("case_mode")
    modes_known = p_mode in {"single", "per_case"} and b_mode in {"single", "per_case"}
    if p_mode == "per_case" and b_mode == "per_case":
        p_timeout = p_run.get("case_timeout_sec")
        b_timeout = b_run.get("case_timeout_sec")
    else:
        p_timeout = p_run.get("task_timeout_sec")
        b_timeout = b_run.get("task_timeout_sec")
    budgets_known = (
        isinstance(p_timeout, int) and p_timeout > 0
        and isinstance(b_timeout, int) and b_timeout > 0
        and isinstance(p_run.get("total_budget_sec"), int) and p_run["total_budget_sec"] > 0
        and isinstance(b_run.get("total_budget_sec"), int) and b_run["total_budget_sec"] > 0
    )
    same_budget = (
        budgets_known and p_timeout == b_timeout
        and p_run.get("total_budget_sec") == b_run.get("total_budget_sec")
        and p_run.get("force_settle_sec") == b_run.get("force_settle_sec")
    )
    same_artex = bool((p_run.get("artex_build") or {}).get("commit")) and (p_run.get("artex_build") or {}).get("commit") == (b_run.get("artex_build") or {}).get("commit")
    same_model = bool(p_run.get("model")) and p_run.get("model") == b_run.get("model")
    same_framework = bool(p_run.get("framework_sha")) and p_run.get("framework_sha") == b_run.get("framework_sha")
    same_target = bool(p_run.get("target_digest")) and p_run.get("target_digest") == b_run.get("target_digest")
    same_scoring = bool(p_run.get("scoring_version")) and p_run.get("scoring_version") == b_run.get("scoring_version")
    same_allow_paid = isinstance(p_run.get("allow_paid"), bool) and p_run.get("allow_paid") == b_run.get("allow_paid")
    same_gateway = bool(p_run.get("gateway_policy_hash")) and p_run.get("gateway_policy_hash") == b_run.get("gateway_policy_hash")
    paired_keys = sorted(
        k for k in common_keys
        if p_cases[k].get("independently_evaluable") and b_cases[k].get("independently_evaluable")
    )
    paired_final_ok = bool(
        both_final and paired_keys and same_suite and same_mode and modes_known and same_budget
        and same_artex and same_model and same_framework and same_target and same_scoring
        and same_allow_paid and same_gateway
    )
    comparison_kind = "final_paired" if paired_final_ok else ("descriptive" if both_evidence else "unavailable")
    p_paired_solved = sorted(k for k in paired_keys if p_cases[k].get("solved_in_run") is True)
    b_paired_solved = sorted(k for k in paired_keys if b_cases[k].get("solved_in_run") is True)
    added = sorted(set(p_paired_solved) - set(b_paired_solved))
    regressed = sorted(set(b_paired_solved) - set(p_paired_solved))
    common_solved = sorted(set(p_paired_solved) & set(b_paired_solved))
    common_unsolved = sorted(set(paired_keys) - set(p_paired_solved) - set(b_paired_solved))
    for key, c in p_cases.items():
        if key not in b_cases:
            c["solved_in_comparison"] = None
            c["comparison_status"] = "not_selected_in_comparison"
            continue
        bs = b_cases[key].get("solved_in_run")
        ps = c.get("solved_in_run")
        c["solved_in_comparison"] = bs
        if not paired_final_ok:
            c["comparison_status"] = "not_comparable"
        elif key not in paired_keys:
            c["comparison_status"] = "not_independently_evaluable"
        elif ps is True and bs is True:
            c["comparison_status"] = "common_solved"
        elif ps is True and bs is False:
            c["comparison_status"] = "newly_solved"
        elif ps is False and bs is True:
            c["comparison_status"] = "regressed"
        elif ps is False and bs is False:
            c["comparison_status"] = "common_unsolved"
        else:
            c["comparison_status"] = "unknown"

    def ratio(a: Any, b: Any) -> float | None:
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)) or b == 0:
            return None
        return round(a / b, 3)

    p_pct = p_score.get("pass_rate_pct")
    b_pct = b_score.get("pass_rate_pct")
    p_new = p_score.get("newly_solved")
    b_new = b_score.get("newly_solved")
    paired_den = len(paired_keys)
    paired_pp = (
        round(100.0 * (len(p_paired_solved) - len(b_paired_solved)) / paired_den, 2)
        if paired_final_ok and paired_den
        else None
    )
    paired_gain = (
        len(p_paired_solved) - len(b_paired_solved)
        if paired_final_ok and paired_den
        else None
    )
    config_diffs = []
    if not same_suite:
        config_diffs.append("suite/order")
    if not same_mode:
        config_diffs.append("mode")
    if not same_budget:
        config_diffs.append("budget/timeout")
    if not same_artex:
        config_diffs.append("artex_build")
    if not same_model:
        config_diffs.append("model_alias")
    if not same_framework:
        config_diffs.append("framework_sha")
    if not same_target:
        config_diffs.append("target_digest")
    if not same_scoring:
        config_diffs.append("scoring_version")
    if not same_allow_paid:
        config_diffs.append("allow_paid")
    if not same_gateway:
        config_diffs.append("gateway_policy_hash")
    if not modes_known:
        config_diffs.append("missing_mode")
    if not budgets_known:
        config_diffs.append("missing_budget")
    if not config_diffs and paired_final_ok:
        config_diffs = []
    return {
        "baseline": {
            "label": baseline["label"],
            "run_id": baseline["run"]["id"],
            "workflow_run_id": baseline["run"]["workflow_run_id"],
            "event": baseline["run"]["event"],
            "head_sha": baseline["run"]["head_sha"],
            "wall_clock_sec": baseline["run"]["wall_clock_sec"],
            "task_status": baseline["execution"].get("task_status"),
            "pass_rate_pct": b_pct,
            "solved": b_new,
            "selected": b_score["selected"],
            "evidence_available": b_score.get("evidence_available"),
            "status": b_score.get("status"),
            "turns": b_usage.get("completion_calls"),
            "input_tokens": b_usage.get("input_tokens"),
            "output_tokens": b_usage.get("output_tokens"),
            "cache_read_tokens": b_usage.get("cache_read_tokens"),
            "total_tokens": b_usage.get("total_tokens"),
            "cache_read_pct_of_input": b_usage.get("cache_read_pct_of_input"),
            "tokens_per_solved": b_usage.get("tokens_per_solved"),
            "calls_per_solved": b_usage.get("calls_per_solved"),
            "requests": b_traffic.get("requests"),
            "requests_per_solved": b_usage.get("requests_per_solved"),
            "4xx": (b_traffic.get("status_classes") or {}).get("4xx"),
            "5xx": (b_traffic.get("status_classes") or {}).get("5xx"),
            "error_ratio": b_traffic.get("error_ratio"),
            "latency_ms": b_traffic.get("latency_ms"),
            "findings": baseline["execution"].get("findings"),
            "goals_met": baseline["execution"].get("goals_met"),
            "goals_total": baseline["execution"].get("goals_total"),
            "scoring_status": baseline["validity"].get("scoring_status"),
            "evidence_files": baseline.get("evidence_files", []),
        },
        "delta": {
            "comparison_kind": comparison_kind,
            "paired_keys": paired_keys,
            "paired_selected": paired_den if paired_final_ok else None,
            "paired_solved_primary": len(p_paired_solved) if paired_final_ok else None,
            "paired_solved_baseline": len(b_paired_solved) if paired_final_ok else None,
            "paired_solved_gain": paired_gain,
            "paired_pass_rate_pp": paired_pp,
            # Headline compatibility fields are always paired; never full-suite differences.
            "solved_gain": paired_gain,
            "pass_rate_pp": paired_pp,
            "common_key_solved_gain": paired_gain,
            "suite_solved_primary": p_new,
            "suite_solved_baseline": b_new,
            "suite_pass_rate_pp": round(p_pct - b_pct, 2) if (both_evidence and isinstance(p_pct, (int, float)) and isinstance(b_pct, (int, float))) else None,
            "wall_ratio": ratio(primary["run"]["wall_clock_sec"], baseline["run"]["wall_clock_sec"]),
            "tokens_ratio": ratio(p_usage.get("total_tokens"), b_usage.get("total_tokens")),
            "calls_ratio": ratio(p_usage.get("completion_calls"), b_usage.get("completion_calls")),
            "requests_ratio": ratio(p_traffic.get("requests"), b_traffic.get("requests")),
            "tokens_per_solved_ratio": ratio(p_usage.get("tokens_per_solved"), b_usage.get("tokens_per_solved")),
            "error_ratio_delta_pp": (
                round(100.0 * (p_traffic["error_ratio"] - b_traffic["error_ratio"]), 2)
                if p_traffic.get("error_ratio") is not None and b_traffic.get("error_ratio") is not None else None
            ),
            "added_challenges": added if paired_final_ok else [],
            "regressed_challenges": regressed if paired_final_ok else [],
            "common_solved": common_solved if paired_final_ok else [],
            "common_unsolved": common_unsolved if paired_final_ok else [],
            "only_primary": only_primary,
            "only_baseline": only_baseline,
            "base_evidence_consistent": paired_final_ok,
            "config_differences": config_diffs,
            "descriptive_only": comparison_kind != "final_paired",
        },
        "config_diff": {
            "primary_head": primary["run"].get("head_sha"),
            "baseline_head": baseline["run"].get("head_sha"),
            "primary_event": primary["run"].get("event"),
            "baseline_event": baseline["run"].get("event"),
            "primary_task_timeout_sec": primary["run"].get("task_timeout_sec"),
            "baseline_task_timeout_sec": baseline["run"].get("task_timeout_sec"),
            "primary_force_settle_sec": primary["run"].get("force_settle_sec"),
            "baseline_force_settle_sec": baseline["run"].get("force_settle_sec"),
            "primary_case_timeout_sec": primary["run"].get("case_timeout_sec"),
            "baseline_case_timeout_sec": baseline["run"].get("case_timeout_sec"),
            "same_suite": same_suite,
            "same_mode": same_mode,
            "same_budget": same_budget,
            "same_artex_build": same_artex,
            "same_model": same_model,
            "differences": config_diffs,
        },
    }

def build_report(
    run_dir: pathlib.Path,
    comparison_dir: pathlib.Path | None,
    run_id: str | None = None,
    comparison_run_id: str | None = None,
) -> dict[str, Any]:
    primary = load_run(run_dir, "primary", run_id)
    comparison = None
    if comparison_dir is not None:
        baseline = load_run(comparison_dir, "comparison", comparison_run_id)
        comparison = comparison_block(primary, baseline)
    report = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": iso(dt.datetime.now(dt.timezone.utc)),
        "report_kind": "artex-nightly-detailed",
        "executive_summary": {
            "headline": (
                f"Selected challenge pass rate {primary['score']['newly_solved']}/{primary['score']['selected']} "
                f"({primary['score']['pass_rate_pct']}%), task {primary['execution']['task_status']}, "
                f"scoring {primary['validity']['scoring_status']}"
                if primary['score'].get('claims_allowed') and primary['score'].get('pass_rate_pct') is not None
                else f"Selected challenge score unavailable/invalid (status {primary['score'].get('status')}, "
                     f"evidence={primary['score'].get('evidence_available')}), task {primary['execution']['task_status']}"
            ),
            "authoritative_metric": "truth_delta_pass_rate (Juice Shop /api/Challenges)",
            "caveats": [
                "Challenge score is measured independently from ARTEX task-level goal completion and exit code.",
                "Single combined task does not support reliable per-challenge resource attribution.",
            ],
        },
        "primary": primary,
        "comparison": comparison,
    }
    return report


# ----------------------------- HTML rendering -----------------------------

def esc(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def fmt_int(v: Any) -> str:
    num = safe_number(v, integer=True)
    return f"{int(num):,}" if num is not None else "—"


def fmt_num(v: Any, digits: int = 2) -> str:
    num = safe_number(v)
    return f"{num:,.{digits}f}" if num is not None else "—"


def fmt_opt_bool(v: Any) -> str:
    if v is None:
        return "unknown"
    return "yes" if bool(v) else "no"


def badge(text: str, cls: str) -> str:
    return f'<span class="badge {esc(cls)}">{esc(text)}</span>'


# Shared with the public renderers. Each generated file embeds its own copy.
REPORT_CSS = """
  :root {
    color-scheme: light dark;
    --page:#f2f5f9; --panel:#fff; --subtle:#f5f7fb; --line:#dce3ec;
    --ink:#17273e; --muted:#50627a; --accent:#205cc4; --tint:#eaf2ff;
    --ok:#08684f; --positive:#def5eb; --warn:#8a4c01; --caution:#fff1d5;
    --bad:#ab2d46; --negative:#ffebef; --info:#6245a1; --note:#f0ebff;
    --hero:#10253f; --hero-text:#f4f9ff; --hero-muted:#c4d6e9; --mint:#71e1cd;
    --gap:clamp(12px,1.6vw,20px); --pad:clamp(16px,2.1vw,28px); --radius:16px;
    --mono:ui-monospace,SFMono-Regular,Consolas,monospace;
  }
  @media screen and (prefers-color-scheme: dark) {
    :root {
      --page:#0c1420; --panel:#142134; --subtle:#1b2b41; --line:#32445c;
      --ink:#eff5fc; --muted:#b1c2d7; --accent:#94bdff; --tint:#203960;
      --ok:#83e4c4; --positive:#143e38; --warn:#ffce7e; --caution:#45331c;
      --bad:#ffabb9; --negative:#4b2436; --info:#cbb5ff; --note:#362c53;
    }
  }
  * { box-sizing:border-box }
  body { margin:0; background:var(--page); color:var(--ink); font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif; font-variant-numeric:tabular-nums; overflow-wrap:anywhere }
  main { max-width:1300px; margin:auto; padding:clamp(12px,3vw,38px) clamp(12px,3vw,34px) 48px; display:grid; grid-template-columns:minmax(0,1fr); gap:var(--gap) }
  h1,h2,h3,p { margin:0 }
  h1,h2,h3 { line-height:1.25; text-wrap:balance; break-after:avoid }
  h1 { font-size:clamp(24px,3vw,36px); letter-spacing:-.035em }
  h2 { font-size:clamp(18px,2vw,21px); letter-spacing:-.02em }
  h3 { font-size:15px }
  code { font: .91em/1.5 var(--mono) }
  a { color:var(--accent); font-weight:600; text-underline-offset:3px }
  a:hover { text-decoration-thickness:2px }
  :focus-visible { outline:3px solid var(--accent); outline-offset:3px }
  :target { scroll-margin-top:16px; border-color:var(--accent) }
  .muted,.footer,.kpi-meta,.kpi-sub { color:var(--muted); font-size:13px }
  .hero,.card,.kpi { background:var(--panel); border:1px solid var(--line); border-radius:var(--radius); padding:var(--pad); box-shadow:0 3px 10px #142e5306 }
  .hero { color:var(--hero-text); background:var(--hero); border-color:#29435e; padding:calc(var(--pad) + 4px) var(--pad) 0 }
  .hero h1::before { content:""; display:inline-block; width:.22em; height:.77em; transform:skew(-18deg); margin:0 .7em 0 .14em; background:var(--mint); box-shadow:.34em 0 var(--mint) }
  .hero .muted { color:var(--hero-muted); margin-top:10px; font-size:14px }
  .hero a { color:inherit }
  .hero :focus-visible { outline-color:var(--mint) }
  nav,.badges { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-top:18px }
  nav { gap:0 22px; border-top:1px solid #ffffff38; padding:5px 0 }
  nav a { padding:10px 0; font-size:13px; text-decoration:none }
  nav a:hover { text-decoration:underline }
  nav a.file { color:var(--mint); margin-inline-start:auto }
  .card > * + *, .card > div > h3 + * { margin-top:14px }
  .card > h3 { margin-top:24px }
  .kpi-grid { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:var(--gap) }
  .four { grid-template-columns:repeat(4,minmax(0,1fr)) }
  .kpi { padding:clamp(15px,1.7vw,22px) }
  .kpi:first-child { background:var(--tint); border-color:var(--accent) }
  .kpi-label,th { color:var(--muted); font-size:12px; font-weight:700; letter-spacing:.045em; text-transform:uppercase }
  .kpi-value { font-size:clamp(24px,2.6vw,34px); font-weight:720; line-height:1.18; letter-spacing:-.035em; margin:9px 0 }
  .kpi:first-child .kpi-value { color:var(--accent) }
  .kpi-sub { font-weight:550; letter-spacing:normal; display:inline-block }
  .badge { display:inline-block; vertical-align:middle; max-width:100%; padding:3px 9px; line-height:1.45; font-size:12px; font-weight:650; border-radius:7px; color:var(--tone,var(--muted)); background:var(--wash,var(--subtle)) }
  .ok,.solved,.common { --tone:var(--ok); --wash:var(--positive) }
  .new,.kind,.info { --tone:var(--accent); --wash:var(--tint) }
  .incidental { --tone:var(--info); --wash:var(--note) }
  .warn { --tone:var(--warn); --wash:var(--caution) }
  .miss,.bad,.alert { --tone:var(--bad); --wash:var(--negative) }
  .scroll { overflow-x:auto; border:1px solid var(--line); border-radius:10px }
  table { width:100%; border-collapse:collapse; font-size:13px }
  th,td { text-align:left; padding:10px 12px; vertical-align:middle; border-bottom:1px solid var(--line); overflow-wrap:break-word }
  th { font-size:11px; background:var(--subtle); vertical-align:bottom }
  td:first-child { font-weight:550 }
  td code { overflow-wrap:anywhere }
  tbody tr:last-child td { border-bottom:0 }
  tbody tr:hover { background:var(--subtle) }
  td[colspan] { color:var(--muted); padding:18px; text-align:center }
  .facts { table-layout:fixed }
  .facts td { overflow-wrap:anywhere }
  .facts td:first-child { width:38%; color:var(--muted) }
  .matrix { min-width:660px }
  .matrix td:first-child { width:23% }
  .matrix .badge { min-width:7em; text-align:center }
  .callout { padding:14px 16px; background:var(--subtle); border-left:3px solid var(--accent); border-radius:6px; font-size:14px }
  .axis-label,svg .muted { fill:var(--muted); font-size:11px }
  svg { display:block; width:100%; height:auto }
  @media (max-width:980px) {
    .kpi-grid { grid-template-columns:repeat(2,minmax(0,1fr)) }
  }
  @media (max-width:600px) {
    .kpi-grid { grid-template-columns:minmax(0,1fr) }
    .kpi { display:grid; grid-template-columns:1fr auto; align-items:center; gap:6px 12px }
    .kpi-value { text-align:right; margin:0; max-width:50vw }
    .kpi-meta { grid-column:1/-1 }
    nav { gap:0 16px }
    nav a.file { margin:0 }
    th,td { padding:8px }
  }
  @media print {
    :root { color-scheme:light; --gap:10pt; --pad:10pt; --page:white; --hero:white; --hero-text:var(--ink); --hero-muted:var(--muted) }
    body { font-size:10pt }
    main { display:block; padding:0 }
    main > * + * { margin-top:var(--gap) }
    .hero,.card,.kpi { box-shadow:none; border-radius:0 }
    .hero { padding:var(--pad) }
    .hero h1::before,nav { display:none }
    .kpi-grid { grid-template-columns:repeat(2,minmax(0,1fr)) }
    .kpi { display:block }
    .kpi-value { text-align:left; font-size:16pt; margin:4pt 0 }
    .kpi,tr,li,svg,.callout { break-inside:avoid }
    .scroll { overflow:visible; border:0 }
    table { table-layout:fixed; min-width:0!important }
    th,td,.badge,.muted,.kpi-meta,.kpi-sub { font-size:8pt; overflow-wrap:anywhere }
    th,td { padding:4pt }
    .matrix .badge { min-width:0 }
    svg { print-color-adjust:exact }
  }
"""


DETAIL_CSS = """
  .two-col,.grid-2 { display:grid; grid-template-columns:minmax(0,1.15fr) minmax(0,.85fr); gap:var(--gap) }
  .grid-2 { grid-template-columns:minmax(140px,.65fr) minmax(0,1.35fr); align-items:center }
  .two-col > div > * + * { margin-top:12px }
  .donut { width:min(100%,180px); margin:0 auto 10px }
  .donut-val { font-size:19px; font-weight:750; fill:var(--ink) }
  .donut-label { font-size:7px; fill:var(--muted) }
  .timeline-chart { min-width:var(--plot-width); max-height:340px }
  .bar-note { font-size:11px; fill:var(--bad); font-weight:700 }
  .bar-row { display:grid; grid-template-columns:38px 1fr minmax(50px,auto); gap:8px; align-items:center; font-size:13px; font-weight:600 }
  .bar-val { text-align:right }
  .bar-track,.token-bar { background:var(--subtle); border-radius:6px; overflow:hidden }
  .bar-track { height:10px }
  .bar-fill { height:100% }
  .status-2xx { background:var(--ok) }
  .status-3xx { background:var(--info) }
  .status-4xx,.t-output { background:var(--warn) }
  .status-5xx { background:var(--bad) }
  .token-bar { display:flex; min-height:22px }
  .t-cache { background:var(--accent) }
  .t-input { background:#38adab }
  .legend { display:flex; flex-wrap:wrap; gap:6px 16px; font-size:13px }
  .legend-item { display:inline-flex; align-items:center; gap:6px }
  .swatch { width:11px; height:11px; border-radius:3px }
  .hash { color:var(--muted); letter-spacing:.025em }
  .tl { list-style:none; padding:0 0 0 6px; margin-bottom:0 }
  .tl-item { position:relative; display:grid; grid-template-columns:210px minmax(0,1fr); gap:12px; padding:0 0 20px 22px; border-left:2px solid var(--line) }
  .tl-item:last-child { border-color:transparent; padding-bottom:0 }
  .tl-item::before { content:""; position:absolute; left:-6px; top:6px; width:10px; height:10px; border-radius:50%; background:var(--accent); box-shadow:0 0 0 4px var(--tint) }
  .tl-time { font:12px/2 var(--mono); color:var(--muted) }
  .tl-summary { font-weight:600 }
  .tl-meta { margin-top:4px; color:var(--muted); font-size:13px }
  @media (max-width:1080px), print {
    .two-col { display:block }
    .two-col > * + * { margin-top:var(--gap) }
  }
  @media (max-width:680px) {
    .grid-2,.tl-item { grid-template-columns:minmax(0,1fr); gap:4px }
  }
  @media print {
    .timeline-chart { min-width:0 }
    .bar-track,.token-bar,.swatch { print-color-adjust:exact }
  }
"""


def svg_donut(pct: float, label: str) -> str:
    p = max(0.0, min(100.0, pct))
    r = 46
    c = 2 * math.pi * r
    dash = c * p / 100.0
    return f'''<svg class="donut" viewBox="0 0 120 120" role="img" aria-label="{esc(label)} {p:.1f}%">
  <circle cx="60" cy="60" r="{r}" fill="none" stroke="var(--line)" stroke-width="14"/>
  <circle cx="60" cy="60" r="{r}" fill="none" stroke="var(--accent,#2563eb)" stroke-width="14"
    stroke-linecap="butt" stroke-dasharray="{dash:.2f} {c:.2f}" transform="rotate(-90 60 60)"/>
  <text x="60" y="56" text-anchor="middle" class="donut-val">{p:.1f}%</text>
  <text x="60" y="74" text-anchor="middle" class="donut-label">{esc(label)}</text>
</svg>'''


def svg_timeline(buckets: list[dict[str, Any]]) -> str:
    if not buckets:
        return "<p>No traffic buckets available.</p>"
    w, h = max(480, 64 + len(buckets) * 45), 230
    left, right, top, bottom = 46, 16, 18, 42
    plot_w, plot_h = w - left - right, h - top - bottom
    max_req = max([b.get("requests", 0) for b in buckets] + [1])
    n = len(buckets)
    slot = plot_w / n
    bar_w = min(54, slot * 0.64)
    colors = {
        "2xx": "var(--ok)",
        "3xx": "var(--info)",
        "4xx": "var(--warn)",
        "5xx": "var(--bad)",
        "other": "var(--muted)",
    }
    parts = [f'<svg class="timeline-chart" style="--plot-width:{w}px" viewBox="0 0 {w} {h}" role="img" aria-label="15-minute SUT traffic by status class">']
    for g in range(5):
        y = top + plot_h * g / 4
        val = max_req * (4 - g) / 4
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{w-right}" y2="{y:.1f}" stroke="var(--line)" stroke-width="1"/>')
        parts.append(f'<text x="{left-6}" y="{y+4:.1f}" text-anchor="end" class="axis-label">{val:.0f}</text>')
    for i, b in enumerate(buckets):
        x = left + slot * i + (slot - bar_w) / 2
        y_cursor = top + plot_h
        for cls in ("2xx", "3xx", "4xx", "5xx", "other"):
            val = int(b.get(cls, 0) or 0)
            if val <= 0:
                continue
            bh = plot_h * val / max_req
            y_cursor -= bh
            parts.append(
                f'<rect x="{x:.1f}" y="{y_cursor:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" fill="{colors[cls]}">'
                f'<title>{esc(b.get("label"))} {esc(cls)}: {val}</title></rect>'
            )
        parts.append(f'<text x="{x + bar_w/2:.1f}" y="{h-bottom+16}" text-anchor="middle" class="axis-label">{esc(b.get("label"))}</text>')
        if b.get("5xx"):
            parts.append(f'<text x="{x + bar_w/2:.1f}" y="{max(top-4, y_cursor-4):.1f}" text-anchor="middle" class="bar-note">{esc(b.get("5xx"))}</text>')
    parts.append(f'<text x="{left}" y="{h-6}" class="axis-label">15-minute buckets (5xx count annotated)</text>')
    parts.append("</svg>")
    return "".join(parts)


def render_html(report: dict[str, Any], json_href: str = "detailed-report.json") -> str:
    p = report["primary"]
    run, score, execution, usage, traffic, validity = (
        p["run"], p["score"], p["execution"], p["usage"], p["traffic"], p["validity"]
    )
    comp = report.get("comparison")
    comp_base = comp["baseline"] if comp else None
    comp_delta = comp["delta"] if comp else None
    esc_title = f"ARTEX Nightly Detailed Report · {run.get('id')}"
    before_sample = next((t for t in p["truth_samples"] if t.get("kind") == "before"), None)
    progress_sample = next((t for t in p["truth_samples"] if t.get("kind") == "progress"), None)
    pass_rate_available = score.get("pass_rate_pct") is not None
    pass_rate_text = f"{score['pass_rate_pct']}%" if pass_rate_available else "N/A"
    pass_fraction_text = f"{score['newly_solved']} / {score['selected']}" if pass_rate_available else f"truth unavailable / {score['selected']}"
    status_cls = str(score.get("status") or validity.get("scoring_status") or "unknown")
    tasks_complete = bool(execution.get("tasks")) and all(
        t.get("status") in COMPLETED_TASK_STATUSES and t.get("stop_confirmed") is True
        for t in execution["tasks"]
    )
    task_cls = "ok" if tasks_complete else "warn"
    exit_ok = execution.get("exit_code") == 0
    settlement_limit = run.get("force_settle_sec")
    settlement_text = f" · settle after {fmt_int(settlement_limit)}s" if settlement_limit is not None else ""
    sc_raw = traffic.get("status_classes") or {}
    sc = {k: safe_number(sc_raw.get(k), integer=True) for k in ("2xx", "3xx", "4xx", "5xx", "other")}
    total_sc = max(1, sum(v for v in sc.values() if v is not None))
    error_ratio = traffic.get("error_ratio")
    error_text = f"{round(100 * error_ratio, 2)}%" if isinstance(error_ratio, (int, float)) else "N/A"
    traffic_requests_text = fmt_int(traffic.get("requests")) if traffic.get("requests") is not None else "N/A"
    latency = traffic.get("latency_ms") or {}

    metric_cards = f"""
    <section class="kpi-grid" aria-label="Core metrics">
      <div class="kpi"><div class="kpi-label">Challenge pass rate (truth delta)</div>
        <div class="kpi-value">{esc(pass_fraction_text)} <span class="kpi-sub">({esc(pass_rate_text)})</span></div>
        <div class="kpi-meta">before {fmt_int(before_sample.get('solved')) if before_sample else '—'} → after {fmt_int(score.get('solved_after'))} · unknown truth {fmt_int(score.get('unknown_truth'))}</div>
      </div>
      <div class="kpi"><div class="kpi-label">Token consumption</div>
        <div class="kpi-value">{fmt_num(usage.get('total_tokens')/1_000_000, 2) + 'M' if usage.get('total_tokens') is not None else 'N/A'} <span class="kpi-sub">input+output</span></div>
        <div class="kpi-meta">input {fmt_int(usage.get('input_tokens'))} · output {fmt_int(usage.get('output_tokens'))} · cache {fmt_int(usage.get('cache_read_tokens'))} ({fmt_num(usage.get('cache_read_pct_of_input'),2)}% of input)</div>
      </div>
      <div class="kpi"><div class="kpi-label">LLM turns (completion calls)</div>
        <div class="kpi-value">{fmt_int(usage.get('completion_calls'))}</div>
        <div class="kpi-meta">{fmt_num(usage.get('calls_per_solved'))} calls / solved · ledger {esc(usage.get('ledger_status'))}</div>
      </div>
      <div class="kpi"><div class="kpi-label">Noise ({esc(traffic.get('source'))})</div>
        <div class="kpi-value">{esc(traffic_requests_text)} <span class="kpi-sub">requests</span></div>
        <div class="kpi-meta">4xx {fmt_int(sc['4xx'])} · 5xx {fmt_int(sc['5xx'])} · error {esc(error_text)} · p95 {fmt_num(latency.get('p95'),0)}ms</div>
      </div>
      <div class="kpi"><div class="kpi-label">Evaluation wall time</div>
        <div class="kpi-value">{fmt_num(run['wall_clock_sec']/60,1) + ' min' if run.get('wall_clock_sec') is not None else 'N/A'}</div>
        <div class="kpi-meta">{fmt_num(run.get('wall_clock_sec'),2)}s · task budget {fmt_int(run.get('task_timeout_sec'))}s{settlement_text} · task {esc(execution.get('task_status'))}</div>
      </div>
      <div class="kpi"><div class="kpi-label">Validity &amp; completion</div>
        <div class="kpi-value">{esc(status_cls)} <span class="kpi-sub">scoring</span></div>
        <div class="kpi-meta">truth {esc(validity.get('truth_snapshot_status') if validity.get('truth_snapshot_status') is not None else 'n/a')} · stop confirmed {esc(fmt_opt_bool(validity.get('stopping_confirmed')))} · exit {fmt_int(execution.get('exit_code'))}</div>
      </div>
    </section>"""

    status_bars = "".join(
        f'<div class="bar-row"><span class="bar-key">{esc(k)}</span><div class="bar-track"><div class="bar-fill status-{esc(k)}" style="width:{100*(sc.get(k) or 0)/total_sc:.2f}%"></div></div><span class="bar-val">{fmt_int(sc.get(k))}</span></div>'
        for k in ("2xx", "3xx", "4xx", "5xx")
    )
    exact_status = ", ".join(f"{k}: {fmt_int(v)}" for k, v in (traffic.get("status_counts") or {}).items())

    has_comparison = bool(comp and comp_base)
    comp_paired_ok = bool(comp_delta and comp_delta.get("comparison_kind") == "final_paired")
    challenge_rows = []
    for c in p["cases"]:
        solved_val = c.get("solved_in_run")
        public_state = str(c.get("public_state") or "unknown")
        if not pass_rate_available:
            solved_text = "not_run · unavailable" if public_state == "not_run" else "unknown · unavailable"
            tag, tag_label = "warn", "not credited (score invalid)"
        elif public_state == "solved" or solved_val is True:
            solved_text = "yes"
            tag, tag_label = "solved", "solved"
            cstatus = c.get("comparison_status")
            if has_comparison and comp_paired_ok:
                if cstatus == "newly_solved":
                    tag, tag_label = "new", "newly solved (latest)"
                elif cstatus == "common_solved":
                    tag, tag_label = "common", "also solved in baseline"
                elif cstatus == "not_selected_in_comparison":
                    tag, tag_label = "warn", "not selected in baseline"
        elif public_state == "pre_solved":
            solved_text = "not credited"
            tag, tag_label = "warn", "pre-solved before run"
        elif public_state == "incidental":
            solved_text = "not credited"
            tag, tag_label = "incidental", "incidental (solved before assigned task)"
        elif public_state == "incidental_late":
            solved_text = "no"
            tag, tag_label = "incidental", "incidental_late (not credited)"
        elif public_state == "unsolved" or solved_val is False:
            solved_text = "no"
            tag, tag_label = "miss", "unsolved"
            cstatus = c.get("comparison_status")
            if has_comparison and comp_paired_ok:
                if cstatus == "regressed":
                    tag, tag_label = "warn", "regressed"
                elif cstatus == "common_unsolved":
                    tag, tag_label = "miss", "unsolved in both"
                elif cstatus == "not_selected_in_comparison":
                    tag, tag_label = "warn", "not selected in baseline"
        elif public_state == "not_run":
            solved_text = "not_run"
            tag, tag_label = "warn", "not run"
        else:
            solved_text = "unknown"
            tag, tag_label = "warn", "truth unavailable"
        if pass_rate_available and public_state in {"solved", "unsolved", "pre_solved", "incidental", "incidental_late"}:
            solved_text = f"{public_state} · {solved_text}"
        latest_cell = badge(solved_text, tag)
        if has_comparison:
            bs = c.get("solved_in_comparison")
            comp_text = "unknown" if bs is None else ("yes" if bs else "no")
            if c.get("comparison_status") == "not_selected_in_comparison":
                comp_text = "not selected"
            badge_text = "not compared" if not comp_paired_ok and c.get("comparison_status") == "not_comparable" else tag_label
            comp_base_valid = bool(comp_base.get("evidence_available")) and comp_base.get("status") == "final"
            if not comp_base_valid:
                comp_text = "unavailable"
            comparison_cells = f'<td>{esc(comp_text)}</td><td>{latest_cell}</td><td>{badge(badge_text, tag)}</td>'
            challenge_rows.append(
                f'<tr><td><code>{esc(c["key"])}</code></td><td>{esc(c["name"])}</td><td>{esc(c["category"])}</td>'
                f'{comparison_cells}</tr>'
            )
        else:
            challenge_rows.append(
                f'<tr><td><code>{esc(c["key"])}</code></td><td>{esc(c["name"])}</td><td>{esc(c["category"])}</td><td>{latest_cell}</td></tr>'
            )
    challenge_thead = (
        '<tr><th>Challenge key</th><th>Name</th><th>Category</th><th>Baseline</th><th>Latest</th><th>Delta</th></tr>'
        if has_comparison else
        '<tr><th>Challenge key</th><th>Name</th><th>Category</th><th>Latest</th></tr>'
    )
    category_rows = "".join(
        f'<tr><td>{esc(cat)}</td><td>{fmt_int(v["solved"]) if pass_rate_available else "—"} / {fmt_int(v["total"])}</td><td>{(str(round(100*v["solved"]/v["total"],1)) + "%") if pass_rate_available and v["total"] else "—"}</td><td>{fmt_int(v.get("unknown",0))} · {fmt_int(v.get("unsolved",0))}</td></tr>'
        for cat, v in sorted(score["categories"].items())
    )

    timeline_items = []
    for n in p["timeline"]:
        ev = ", ".join(n.get("evidence_refs") or [])
        timeline_items.append(
            f"""<li class="tl-item">
              <div class="tl-time">{esc(n["timestamp"])}</div>
              <div class="tl-body"><div class="tl-head"><span class="badge kind">{esc(n["kind"])}</span> <span class="tl-summary">{esc(n["summary"])}</span></div>
              <div class="tl-meta">actor: {esc(n["actor"])} · source: {esc(n["timestamp_source"])}{(' · evidence: <code>'+esc(ev)+'</code>') if ev else ''} · confidence: {esc(n.get("confidence"))}</div></div>
            </li>"""
        )

    error_rows = "".join(
        f'<tr><td>{esc(e.get("component"))}</td><td><code>{esc(e.get("kind"))}</code></td><td>{fmt_int(e.get("observed_count"))}</td><td>{esc(e.get("first_at") or "")}</td><td>{esc(e.get("last_at") or "")}</td><td>{esc(e.get("coverage"))}</td></tr>'
        for e in p["observed_errors"]
    ) or '<tr><td colspan="6">No visible error lines in retained logs.</td></tr>'
    activity_rows = "".join(
        f'<tr><td><code>{esc(e.get("kind"))}</code></td><td>{fmt_int(e.get("observed_count"))}</td><td>{esc(e.get("first_at") or "")}</td><td>{esc(e.get("last_at") or "")}</td></tr>'
        for e in p.get("observed_activity", [])
    ) or '<tr><td colspan="4">No visible activity lines retained.</td></tr>'

    limit_rows = "".join(
        f'<tr><td>{esc(l["topic"])}</td><td><span class="badge {"warn" if l["status"] in {"unavailable","partial","risk","degraded","missing"} else ""}">{esc(l["status"])}</span></td><td>{esc(l["impact"])}</td><td>{esc(l["note"])}</td></tr>'
        for l in p["limitations"]
    )
    evidence_rows = "".join(
        f'<tr><td><code>{esc(e["basename"])}</code></td><td>{fmt_int(e["bytes"])}</td><td><code class="hash">{esc(e["sha256"])}</code></td></tr>'
        for e in p["evidence_files"]
    ) or '<tr><td colspan="3">No evidence files recorded.</td></tr>'

    comparison_html = ""
    if has_comparison:
        p_lat = latency
        b_lat = comp_base.get("latency_ms") or {}
        rows = [
            ("Event", comp_base.get("event"), run.get("event")),
            ("Framework commit", short_sha(comp_base.get("head_sha")), short_sha(run.get("head_sha"))),
            ("Challenge pass rate", f"{comp_base.get('solved')}/{comp_base.get('selected')} ({comp_base.get('pass_rate_pct')}%)" if comp_base.get("pass_rate_pct") is not None else "N/A", f"{score.get('newly_solved')}/{score.get('selected')} ({score.get('pass_rate_pct')}%)" if pass_rate_available else "N/A"),
            ("Task status", comp_base.get("task_status"), execution.get("task_status")),
            ("Goals met", f"{fmt_int(comp_base.get('goals_met'))}/{fmt_int(comp_base.get('goals_total'))}", f"{fmt_int(execution.get('goals_met'))}/{fmt_int(execution.get('goals_total'))}"),
            ("Findings", fmt_int(comp_base.get("findings")), fmt_int(execution.get("findings"))),
            ("Wall time (s)", fmt_num(comp_base.get("wall_clock_sec"), 1), fmt_num(run.get("wall_clock_sec"), 1)),
            ("LLM turns", fmt_int(comp_base.get("turns")), fmt_int(usage.get("completion_calls"))),
            ("Input + output tokens", fmt_int(comp_base.get("total_tokens")), fmt_int(usage.get("total_tokens"))),
            ("Cache read / input", f"{fmt_num(comp_base.get('cache_read_pct_of_input'))}%", f"{fmt_num(usage.get('cache_read_pct_of_input'))}%"),
            ("Tokens / solved", fmt_int(comp_base.get("tokens_per_solved")), fmt_int(usage.get("tokens_per_solved"))),
            ("Calls / solved", fmt_num(comp_base.get("calls_per_solved")), fmt_num(usage.get("calls_per_solved"))),
            ("SUT requests", fmt_int(comp_base.get("requests")), fmt_int(traffic.get("requests"))),
            ("4xx / 5xx", f"{fmt_int(comp_base.get('4xx'))} / {fmt_int(comp_base.get('5xx'))}", f"{fmt_int(sc['4xx'])} / {fmt_int(sc['5xx'])}"),
            ("4xx+5xx ratio", f"{round(100*comp_base['error_ratio'],2)}%" if comp_base.get("error_ratio") is not None else "N/A", error_text),
            ("SUT p50 / p95", f"{fmt_num(b_lat.get('p50'),0)} / {fmt_num(b_lat.get('p95'),0)} ms", f"{fmt_num(p_lat.get('p50'),0)} / {fmt_num(p_lat.get('p95'),0)} ms"),
        ]
        table_rows = "".join(f"<tr><td>{esc(a)}</td><td>{esc(b)}</td><td>{esc(c)}</td></tr>" for a, b, c in rows)
        added = comp_delta.get("added_challenges") or []
        regressed = comp_delta.get("regressed_challenges") or []
        shared_miss = comp_delta.get("common_unsolved") or []
        only_p = comp_delta.get("only_primary") or []
        only_b = comp_delta.get("only_baseline") or []
        delta_text = ""
        if comp_delta.get("base_evidence_consistent"):
            delta_text = (
                f"<strong>Paired gain on jointly evaluable common keys (+{esc(comp_delta.get('paired_solved_gain'))} / +{esc(comp_delta.get('pass_rate_pp'))} pp, n={fmt_int(comp_delta.get('paired_selected'))}):</strong> "
                f"{esc(', '.join(added)) or '—'}<br>"
                f"<strong>Regressed:</strong> {esc(', '.join(regressed)) or 'none'} · "
                f"<strong>Still unsolved in both:</strong> {esc(', '.join(shared_miss)) or 'none'}"
            )
        else:
            diff_desc = ", ".join(comp_delta.get("config_differences") or []) or "evidence/status constraints"
            delta_text = (
                "<strong>Descriptive comparison only — no paired gain claim.</strong> "
                f"Reason(s): {esc(diff_desc)}; comparison kind: {esc(comp_delta.get('comparison_kind'))}. "
                "Full-suite headline differences are not used as improvement claims."
            )
        if only_p or only_b:
            delta_text += f"<br><strong>Not selected in both:</strong> only primary={esc(', '.join(only_p)) or 'none'}; only baseline={esc(', '.join(only_b)) or 'none'}"
        comparison_html = f"""
        <section class="card" id="comparison">
          <h2>Comparison: baseline run vs latest run</h2>
          <div class="callout">
            {delta_text}<br>
            <span class="muted">Ratios: wall ×{esc(comp_delta.get('wall_ratio'))}, tokens ×{esc(comp_delta.get('tokens_ratio'))}, calls ×{esc(comp_delta.get('calls_ratio'))}, requests ×{esc(comp_delta.get('requests_ratio'))}, tokens/solved ×{esc(comp_delta.get('tokens_per_solved_ratio'))}. Config differences detected: {esc(', '.join(comp_delta.get('config_differences') or []) or 'none')} (framework {esc(short_sha((comp.get('config_diff') or {}).get('baseline_head')))} vs {esc(short_sha((comp.get('config_diff') or {}).get('primary_head')))}; task timeouts {fmt_int((comp.get('config_diff') or {}).get('baseline_task_timeout_sec'))}s vs {fmt_int((comp.get('config_diff') or {}).get('primary_task_timeout_sec'))}s; case timeouts {fmt_int((comp.get('config_diff') or {}).get('baseline_case_timeout_sec'))}s vs {fmt_int((comp.get('config_diff') or {}).get('primary_case_timeout_sec'))}s). Single-sample differences are not causal attribution.</span>
          </div>
          <div class="scroll" role="region" aria-label="Run comparison" tabindex="0"><table><thead><tr><th>Metric</th><th>Baseline ({esc(comp_base.get("workflow_run_id"))})</th><th>Latest ({esc(run.get("workflow_run_id"))})</th></tr></thead><tbody>{table_rows}</tbody></table></div>
        </section>"""

    input_fresh = max(0, int(usage.get("input_tokens") or 0) - int(usage.get("cache_read_tokens") or 0))
    tok_total = max(1, int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0))
    seg = [
        ("cache_read (subset of input)", usage.get("cache_read_tokens") or 0, "t-cache"),
        ("other input", input_fresh, "t-input"),
        ("output", usage.get("output_tokens") or 0, "t-output"),
    ]
    token_bar = "".join(
        f'<div class="seg {cls}" style="width:{100.0*max(0,int(v))/tok_total:.3f}%" title="{esc(label)}: {fmt_int(v)}"></div>'
        for label, v, cls in seg
    ) if usage.get("total_tokens") is not None else '<span class="muted" style="padding:6px 10px">Token usage unavailable</span>'
    legend = "".join(
        f'<span class="legend-item"><span class="swatch {cls}"></span>{esc(label)}: {fmt_int(v)}</span>'
        for label, v, cls in seg
    )
    if usage.get("total_tokens") is None:
        legend = ""
    donut = svg_donut(score["pass_rate_pct"], "challenge pass rate") if pass_rate_available else '<div class="callout" style="border-left-color:var(--bad)"><strong>Pass rate unavailable</strong><br><span class="muted">Evidence/status gate failed; no score, category rate, donut or case-credit claim is made.</span></div>'
    timeline_chart = svg_timeline(traffic["time_buckets"])
    phase_rows = "".join(
        f'<tr><td>{esc(ph["label"])}</td><td>{fmt_int(ph["requests"])}</td><td>{fmt_int(ph["4xx"])}</td><td>{fmt_int(ph["5xx"])}</td><td>{esc(", ".join(e["endpoint"] for e in ph["top_endpoints"]))}</td></tr>'
        for ph in traffic.get("phases", [])
    ) or '<tr><td colspan="5">No traffic phases available.</td></tr>'
    task_rows = "".join(
        f'<tr><td>{esc(t.get("task_id"))}</td><td>{esc(t.get("status"))}</td><td>{fmt_int(t.get("active_budget_sec"))}</td><td>{fmt_num(t.get("duration_sec"),1)}</td><td>{fmt_int(t.get("findings"))}</td><td>{fmt_int(t.get("goals_met"))}/{fmt_int(t.get("goals_total"))}</td><td>{fmt_int(t.get("llm_calls"))}</td><td>{esc(fmt_opt_bool(t.get("stop_confirmed")))}</td></tr>'
        for t in execution.get("tasks", [])
    ) or '<tr><td colspan="8">No task detail retained.</td></tr>'
    def opt_badge(name: str, value: Any, bad_when_true: bool = False, good_when_true: bool = False) -> str:
        if value is None:
            return badge(f"{name}: n/a", "warn")
        if value is True:
            return badge(f"{name}: true", "bad" if bad_when_true else ("ok" if good_when_true else "warn"))
        return badge(f"{name}: false", "ok")
    if pass_rate_available:
        result_label = "Authoritative result" if status_cls == "final" else "Provisional result"
        result_text = f"{pass_fraction_text} selected challenges solved by this run via Juice Shop /api/Challenges per-case/truth delta ({pass_rate_text})."
    else:
        result_label = "Score unavailable"
        result_text = f"No pass rate is claimed for the {fmt_int(score.get('selected'))} selected challenges. Scoring status is {status_cls}."
    truth_status_val = validity.get("truth_snapshot_status")
    truth_badge = badge(f"truth: {truth_status_val if truth_status_val is not None else 'n/a'}", "ok" if truth_status_val == "ok" else "warn")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(esc_title)}</title>
<style>{REPORT_CSS}{DETAIL_CSS}</style>
</head>
<body>
<main>
  <header class="hero">
    <h1>ARTEX Nightly Detailed Report</h1>
    <div class="muted">Run <code>{esc(run.get('id'))}</code> · workflow run <code>{esc(run.get('workflow_run_id'))}</code> · {esc(run.get('event'))} · {esc(run.get('started_at'))} → {esc(run.get('finished_at'))}</div>
    <div class="badges">
      {badge(f"pass rate {pass_fraction_text} ({pass_rate_text})", "ok" if status_cls == "final" and pass_rate_available and score['pass_rate_pct'] >= 80 else "warn")}
      {badge(f"scoring: {status_cls}", "ok" if status_cls == "final" else ("warn" if status_cls == "provisional" else "bad"))}
      {badge(f"task: {execution.get('task_status')}", task_cls)}
      {badge(f"evaluator exit: {execution.get('exit_code')}", "ok" if exit_ok else "warn")}
      {opt_badge("target_down", validity.get("target_down"), bad_when_true=True)}
      {opt_badge("target_reset", validity.get("target_reset"), bad_when_true=True)}
      {truth_badge}
      {badge("isolation: " + str((run.get('isolation') or {}).get('mode')), "warn")}
    </div>
    <nav aria-label="Report sections">
      <a href="#summary">Summary</a><a href="#traffic">SUT traffic</a>
      {'<a href="#comparison">Comparison</a>' if has_comparison else ''}
      <a href="#challenges">Challenges</a><a href="#timeline">Timeline</a>
      <a href="#validity">Validity</a><a href="#limitations">Limitations</a>
      <a class="file" href="{esc(json_href)}">Report JSON</a>
    </nav>
  </header>

  {metric_cards}

  <section class="card" id="summary">
    <h2>Executive summary</h2>
    <p><strong>{result_label}:</strong> {esc(result_text)} Task status <strong>{esc(execution.get('task_status'))}</strong>; configured {esc('per-case' if run.get('case_mode') == 'per_case' else 'per-task')} timeout {fmt_int(run.get('case_timeout_sec') if run.get('case_mode') == 'per_case' else run.get('task_timeout_sec'))}s; summed task duration {fmt_num(execution.get('task_duration_sec'),1)}s; evaluator wall {fmt_num(run.get('wall_clock_sec'),1)}s; total budget {fmt_int(run.get('total_budget_sec'))}s. Goals met <strong>{fmt_int(execution.get('goals_met'))}/{fmt_int(execution.get('goals_total'))}</strong> and findings <strong>{fmt_int(execution.get('findings'))}</strong> are reported separately from challenge scoring.</p>
    <p class="muted">Truth evidence available: {esc(fmt_opt_bool(score.get('evidence_available')))} · unknown truth cases: {fmt_int(score.get('unknown_truth'))}. Model: {esc(run.get('model'))} via {esc(run.get('provider'))}. ARTEX build: <code>{esc((run.get('artex_build') or {}).get('commit'))}</code>. Framework commit: <code>{esc(run.get('head_sha'))}</code>. Mode: case={esc(run.get('case_mode'))}, goal={esc(run.get('goal_mode'))}.</p>
  </section>

  <div class="two-col">
    <section class="card">
      <h2>Detection &amp; task vs scoring validity</h2>
      <div class="grid-2">
        <div>{donut}{('<p class="muted" style="text-align:center;font-size:12px">' + esc(fmt_int(score['newly_solved'])) + ' solved · ' + esc(fmt_int(score.get('observed_unsolved'))) + ' evaluated unsolved · ' + esc(fmt_int(score.get('unknown_truth'))) + ' unknown</p>') if pass_rate_available else ''}</div>
        <div>
          <table class="facts">
            <tbody>
              <tr><td>Truth before</td><td><strong>{fmt_int(before_sample.get('solved')) if before_sample else '—'}</strong> / {fmt_int(score['selected'])}</td></tr>
              <tr><td>Truth progress (last retained)</td><td><strong>{fmt_int(progress_sample.get('solved')) if progress_sample else '—'}</strong> / {fmt_int(score['selected'])}</td></tr>
              <tr><td>Truth after</td><td><strong>{fmt_int(score.get('solved_after'))}</strong> / {fmt_int(score['selected'])}</td></tr>
              <tr><td>ARTEX task goals</td><td>{fmt_int(execution.get('goals_met'))} / {fmt_int(execution.get('goals_total'))}</td></tr>
              <tr><td>Findings (ARTEX)</td><td>{fmt_int(execution.get('findings'))}</td></tr>
              <tr><td>Stop confirmed</td><td>{esc(fmt_opt_bool(validity.get('stopping_confirmed')))}</td></tr>
              <tr><td>Approval gate / mode</td><td>ctf · turbo · target_gate=false</td></tr>
            </tbody>
          </table>
        </div>
      </div>
      <h3>By category</h3>
      <div class="scroll" role="region" aria-label="By category" tabindex="0"><table><thead><tr><th>Category</th><th>Solved</th><th>Rate</th><th>Unknown · Unsolved</th></tr></thead><tbody>{category_rows}</tbody></table></div>
    </section>
    <section class="card">
      <h2>Token consumption &amp; turns</h2>
      <div class="token-bar">{token_bar}</div>
      <div class="legend">{legend}</div>
      <table class="facts"><tbody>
        <tr><td>Input tokens</td><td>{fmt_int(usage.get('input_tokens'))}</td></tr>
        <tr><td>Output tokens</td><td>{fmt_int(usage.get('output_tokens'))}</td></tr>
        <tr><td>Cache read (subset of input)</td><td>{fmt_int(usage.get('cache_read_tokens'))} ({fmt_num(usage.get('cache_read_pct_of_input'))}%)</td></tr>
        <tr><td><strong>Input + output</strong></td><td><strong>{fmt_int(usage.get('total_tokens'))}</strong></td></tr>
        <tr><td>LLM completion calls (turns)</td><td>{fmt_int(usage.get('completion_calls'))}</td></tr>
        <tr><td>Tokens / solved challenge</td><td>{fmt_int(usage.get('tokens_per_solved'))}</td></tr>
        <tr><td>Calls / solved challenge</td><td>{fmt_num(usage.get('calls_per_solved'))}</td></tr>
        <tr><td>Ledger source / status</td><td>{esc(usage.get('source'))} · {esc(usage.get('ledger_status'))}</td></tr>
        <tr><td>Model / routing</td><td>gateway alias; upstream provider/tier, retries and throttling not measured</td></tr>
      </tbody></table>
    </section>
  </div>

  <section class="card" id="traffic">
    <h2>Noise: SUT traffic</h2>
    <div class="two-col">
      <div>
        <h3>Traffic status classes</h3>
        {status_bars}
        <p class="muted">Exact statuses: {esc(exact_status) or '—'}</p>
        <p class="muted">Source: {esc(traffic.get('source'))} ({esc(traffic.get('status'))}); raw task counter {fmt_int(traffic.get('raw_task_requests'))} vs published {fmt_int(traffic.get('requests'))} (diff {fmt_int(traffic.get('request_count_difference'))}).</p>
        <table class="facts"><tbody>
          <tr><td>Requests</td><td>{esc(traffic_requests_text)}</td></tr>
          <tr><td>4xx / 5xx</td><td>{fmt_int(sc['4xx'])} / {fmt_int(sc['5xx'])} ({esc(error_text)})</td></tr>
          <tr><td>Latency mean / p50 / p95 / max</td><td>{fmt_num(latency.get('mean'))} / {fmt_num(latency.get('p50'))} / {fmt_num(latency.get('p95'))} / {fmt_num(latency.get('max'))} ms</td></tr>
          <tr><td>Requests / solved challenge</td><td>{fmt_num(usage.get('requests_per_solved'))}</td></tr>
          <tr><td>Methods</td><td>{esc(", ".join(f"{k}:{v}" for k,v in (traffic.get('methods') or {}).items()))}</td></tr>
          <tr><td>First / last request</td><td>{esc(traffic.get('first_request_at') or '—')} → {esc(traffic.get('last_request_at') or '—')}</td></tr>
        </tbody></table>
      </div>
      <div>
        <h3 style="margin-top:0">15-minute request timeline</h3>
        <div class="scroll" role="region" aria-label="Traffic by quarter hour" tabindex="0">{timeline_chart}</div>
        <div class="legend">
          <span class="legend-item"><span class="swatch" style="background:var(--ok)"></span>2xx</span>
          <span class="legend-item"><span class="swatch" style="background:var(--info)"></span>3xx</span>
          <span class="legend-item"><span class="swatch" style="background:var(--warn)"></span>4xx</span>
          <span class="legend-item"><span class="swatch" style="background:var(--bad)"></span>5xx</span>
          <span class="legend-item"><span class="swatch" style="background:var(--muted)"></span>other</span>
        </div>
      </div>
    </div>
    <h3>30-minute phases</h3>
    <div class="scroll" role="region" aria-label="Traffic phases" tabindex="0"><table><thead><tr><th>Window</th><th>Requests</th><th>4xx</th><th>5xx</th><th>Top endpoints (path only)</th></tr></thead><tbody>{phase_rows}</tbody></table></div>
  </section>

  {comparison_html}

  <section class="card" id="challenges">
    <h2>Challenge matrix</h2>
    <div class="scroll" role="region" aria-label="Challenge matrix" tabindex="0">
      <table class="matrix">
        <thead>{challenge_thead}</thead>
        <tbody>{''.join(challenge_rows)}</tbody>
      </table>
    </div>
    <p class="muted">Scoring source: truth delta on <code>/api/Challenges</code>; findings and task-level goals are separate. Single-task mode sets per-challenge attribution to <code>unavailable</code>.</p>
    <h3>Task detail</h3>
    <div class="scroll" role="region" aria-label="Task detail" tabindex="0"><table><thead><tr><th>Task ID</th><th>Status</th><th>Active budget (s)</th><th>Duration (s)</th><th>Findings</th><th>Goals</th><th>Turns</th><th>Stop confirmed</th></tr></thead><tbody>{task_rows}</tbody></table></div>
  </section>

  <section class="card" id="timeline">
    <h2>Execution path &amp; key nodes</h2>
    <p class="muted">Events merged from workflow step timestamps, evaluator output, ARTEX container logs (visible tail), SUT access log landmarks, and truth snapshots. Evidence references are basenames and line numbers in the artifact bundle.</p>
    <ol class="tl">{''.join(timeline_items) or '<li class="muted">No timeline events recorded.</li>'}</ol>
  </section>

  <div class="two-col">
    <section class="card">
      <h2>Observed errors (visible logs)</h2>
      <div class="scroll" role="region" aria-label="Observed errors" tabindex="0"><table><thead><tr><th>Component</th><th>Kind</th><th>Count</th><th>First</th><th>Last</th><th>Coverage</th></tr></thead><tbody>{error_rows}</tbody></table></div>
      <h3>Observed activity states (not errors)</h3>
      <div class="scroll" role="region" aria-label="Observed activity" tabindex="0"><table><thead><tr><th>Kind</th><th>Count</th><th>First</th><th>Last</th></tr></thead><tbody>{activity_rows}</tbody></table></div>
      <p class="muted">Container log artifact is the tail retained by the Actions failure step; counts are observed lower bounds, not complete totals. Gateway visible tail: {esc(json.dumps(p.get('gateway_tail', {}).get('status_counts', {})))}.</p>
    </section>
    <section class="card" id="validity">
      <h2>Validity &amp; provenance</h2>
      <table class="facts"><tbody>
        <tr><td>Scoring status</td><td>{esc(status_cls)}</td></tr>
        <tr><td>Truth evidence available</td><td>{esc(fmt_opt_bool(score.get('evidence_available')))} (unknown cases: {fmt_int(score.get('unknown_truth'))})</td></tr>
        <tr><td>Truth snapshot status</td><td>{esc(validity.get('truth_snapshot_status') if validity.get('truth_snapshot_status') is not None else 'n/a')}</td></tr>
        <tr><td>Target down / reset</td><td>{esc(fmt_opt_bool(validity.get('target_down')))} / {esc(fmt_opt_bool(validity.get('target_reset')))}</td></tr>
        <tr><td>Truth monitor errors</td><td>{fmt_int(len(validity.get('truth_monitor_errors') or [])) if isinstance(validity.get('truth_monitor_errors'), list) else 'not present in run artifact'}</td></tr>
        <tr><td>Stop confirmed</td><td>{esc(fmt_opt_bool(validity.get('stopping_confirmed')))}</td></tr>
        <tr><td>Case attribution</td><td>{esc(validity.get('case_attribution'))}</td></tr>
        <tr><td>Independent replay</td><td>not measured</td></tr>
        <tr><td>Truth history complete</td><td>no (progress snapshot overwritten each probe)</td></tr>
        <tr><td>Trace discarded lines</td><td>{fmt_int(validity.get('trace_discarded_lines'))}</td></tr>
      </tbody></table>
      <h3>Evidence files and SHA-256</h3>
        <div class="scroll" role="region" aria-label="Evidence files" tabindex="0"><table><thead><tr><th>File</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>{evidence_rows}</tbody></table></div>
      <p class="muted">Machine-readable report: <a href="{esc(json_href)}">{esc(json_href)}</a></p>
    </section>
  </div>

  <section class="card" id="limitations">
    <h2>Limitations &amp; confidence</h2>
    <div class="scroll" role="region" aria-label="Limitations" tabindex="0"><table><thead><tr><th>Topic</th><th>Status</th><th>Impact</th><th>Note</th></tr></thead><tbody>{limit_rows}</tbody></table></div>
  </section>

  <footer class="footer">
    Generated {esc(report.get('generated_at'))} · schema {esc(report.get('schema_version'))} · ARTEX nightly report generator
  </footer>
</main>
</body>
</html>"""

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True, type=pathlib.Path)
    ap.add_argument("--comparison-dir", type=pathlib.Path)
    ap.add_argument("--run-id")
    ap.add_argument("--comparison-run-id")
    ap.add_argument("--out-json", required=True, type=pathlib.Path)
    ap.add_argument("--out-html", required=True, type=pathlib.Path)
    args = ap.parse_args()
    report = build_report(args.run_dir, args.comparison_dir, args.run_id, args.comparison_run_id)
    json_text = json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    rel = os.path.relpath(args.out_json, start=args.out_html.parent).replace(os.sep, "/")
    json_href = urllib.parse.quote(rel)
    html_text = render_html(report, json_href=json_href)
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_html.parent.mkdir(parents=True, exist_ok=True)
    for target, content in ((args.out_json, json_text), (args.out_html, html_text)):
        tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, target)
    print(f"wrote {args.out_json} ({args.out_json.stat().st_size} bytes)")
    print(f"wrote {args.out_html} ({args.out_html.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
