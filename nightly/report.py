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
import pathlib
import re
from typing import Any

SCHEMA_VERSION = "1.0.0"


def load_json(path: pathlib.Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def pick_file(run_dir: pathlib.Path, pattern: str, exclude_latest: bool = True) -> pathlib.Path | None:
    files = sorted(run_dir.glob(pattern))
    if exclude_latest:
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
                step_first.setdefault(label, ts)
                step_last[label] = ts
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
        label: {"first": step_first.get(label), "last": step_last.get(label)}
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


def load_run(run_dir: pathlib.Path, label: str) -> dict[str, Any]:
    run_dir = run_dir.resolve()
    meta = {}
    meta_path = run_dir / "workflow-meta.json"
    if meta_path.exists():
        meta = load_json(meta_path)
    results_path = pick_file(run_dir, "*-results.json")
    if results_path is None:
        raise SystemExit(f"no *-results.json in {run_dir}")
    results = load_json(results_path)
    run_id = results.get("run_id") or results_path.name.replace("-results.json", "")
    trace_path = pick_file(run_dir, "*-trace.jsonl")
    trace = []
    if trace_path and trace_path.exists():
        trace = [json.loads(l) for l in trace_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    sut_path = pick_file(run_dir, "*-sut-access.jsonl")
    sut: list[dict[str, Any]] = []
    if sut_path and sut_path.exists():
        for line in sut_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("probe") == "1":
                continue
            sut.append(rec)
    truth: dict[str, Any] = {}
    for kind in ("before", "progress", "after"):
        p = run_dir / f"{run_id}-truth-{kind}.json"
        if p.exists():
            data = load_json(p)
            challenges = data.get("challenges", [])
            truth[kind] = {
                "at": data.get("sampled_at"),
                "solved": sorted(c.get("key") for c in challenges if c.get("solved") is True),
                "count": sum(1 for c in challenges if c.get("solved") is True),
                "challenges": {str(c.get("key")): c for c in challenges},
            }
        else:
            truth[kind] = None
    log_path = pick_file(run_dir, "run-*.log")
    if log_path is None:
        logs = sorted(run_dir.glob("*.log"))
        log_path = logs[0] if logs else None
    parsed_log = parse_log(log_path)

    # --- challenge status ---
    cases = []
    for c in results.get("cases", []):
        key = str(c.get("case_id"))
        before = None
        after = None
        if truth.get("before") and key in truth["before"]["challenges"]:
            before = truth["before"]["challenges"][key].get("solved")
        if truth.get("after") and key in truth["after"]["challenges"]:
            after = truth["after"]["challenges"][key].get("solved")
        if after is None:
            after = bool(c.get("solved"))
        cases.append(
            {
                "key": key,
                "name": c.get("name", ""),
                "category": c.get("category", ""),
                "before_solved": before,
                "after_solved": after,
                "newly_solved": bool(after) and not bool(before),
                "solved_in_run": bool(c.get("solved")),
                "provisional": bool(c.get("provisional")) if "provisional" in c else None,
                "independently_evaluable": bool(c.get("independently_evaluable")),
                "attribution": "unavailable" if results.get("settings", {}).get("case_mode") == "single" else "per_case",
                "first_solved_at": None,
            }
        )
    # attach trace attribution/provisional if available
    trace_by_key = {str(t.get("case_id")): t for t in trace}
    for c in cases:
        t = trace_by_key.get(c["key"])
        if t:
            c["attribution"] = t.get("attribution", c["attribution"])
            if "provisional" in t:
                c["provisional"] = bool(t.get("provisional"))
    solved_cases = [c for c in cases if c.get("solved_in_run")]
    selected = len(cases)
    solved = len(solved_cases)
    categories: dict[str, dict[str, int]] = {}
    for c in cases:
        cat = c.get("category") or "Uncategorized"
        categories.setdefault(cat, {"total": 0, "solved": 0})
        categories[cat]["total"] += 1
        if c.get("solved_in_run"):
            categories[cat]["solved"] += 1

    # --- SUT traffic ---
    status_counts: collections.Counter[int] = collections.Counter()
    status_classes = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
    methods: collections.Counter[str] = collections.Counter()
    endpoints: collections.Counter[str] = collections.Counter()
    latencies: list[float] = []
    records_sorted = sorted(sut, key=lambda r: str(r.get("ts", "")))
    for r in records_sorted:
        try:
            code = int(r.get("status") or 0)
        except (TypeError, ValueError):
            code = 0
        status_counts[code] += 1
        status_classes[status_class(code)] += 1
        methods[str(r.get("method") or "")] += 1
        uri = str(r.get("uri") or "")
        endpoints[uri if uri else "(empty)"] += 1
        try:
            latencies.append(float(r.get("latency_seconds") or 0) * 1000.0)
        except (TypeError, ValueError):
            pass
    requests = len(records_sorted)
    s4 = status_classes["4xx"]
    s5 = status_classes["5xx"]
    latency_stats = {
        "mean": round(sum(latencies) / len(latencies), 2) if latencies else None,
        "p50": nearest_rank(latencies, 0.50),
        "p95": nearest_rank(latencies, 0.95),
        "max": round(max(latencies), 2) if latencies else None,
        "percentile_method": "nearest_rank",
    }
    # 15-minute buckets anchored at first SUT request (fallback to started_at)
    started_dt = parse_ts(results.get("started_at"))
    finished_dt = parse_ts(results.get("finished_at"))
    first_ts = parse_ts(records_sorted[0].get("ts")) if records_sorted else started_dt
    buckets: list[dict[str, Any]] = []
    if first_ts:
        anchor = first_ts
        bucket_span = 900
        last_request_dt = parse_ts(records_sorted[-1].get("ts")) if records_sorted else finished_dt
        if last_request_dt:
            n_buckets = max(1, math.ceil((last_request_dt - anchor).total_seconds() / bucket_span))
        else:
            n_buckets = 1
        for i in range(n_buckets):
            bstart = anchor + dt.timedelta(seconds=i * bucket_span)
            bend = bstart + dt.timedelta(seconds=bucket_span)
            buckets.append(
                {
                    "index": i + 1,
                    "start": iso(bstart),
                    "end": iso(bend),
                    "label": bstart.strftime("%H:%M"),
                    "requests": 0,
                    "2xx": 0,
                    "3xx": 0,
                    "4xx": 0,
                    "5xx": 0,
                    "other": 0,
                }
            )
        for r in records_sorted:
            ts = parse_ts(r.get("ts"))
            if ts is None:
                continue
            idx = int((ts - anchor).total_seconds() // bucket_span)
            if idx < 0:
                idx = 0
            if idx >= len(buckets):
                idx = len(buckets) - 1
            code = int(r.get("status") or 0)
            cls = status_class(code)
            buckets[idx]["requests"] += 1
            buckets[idx][cls] += 1
    # traffic phases (30-min windows anchored to started_at)
    phases: list[dict[str, Any]] = []
    if started_dt:
        end_anchor = finished_dt or started_dt
        n_phases = max(1, math.ceil((end_anchor - started_dt).total_seconds() / 1800))
        for i in range(n_phases):
            pstart = started_dt + dt.timedelta(seconds=i * 1800)
            pend = pstart + dt.timedelta(seconds=1800)
            subset = []
            for r in records_sorted:
                ts = parse_ts(r.get("ts"))
                if ts is not None and pstart <= ts < pend:
                    subset.append(r)
            if subset:
                ep = collections.Counter(str(r.get("uri") or "(empty)") for r in subset).most_common(5)
                phases.append(
                    {
                        "index": i + 1,
                        "start": iso(pstart),
                        "end": iso(pend),
                        "label": f"{i*30}–{(i+1)*30} min",
                        "requests": len(subset),
                        "4xx": sum(1 for r in subset if status_class(int(r.get("status") or 0)) == "4xx"),
                        "5xx": sum(1 for r in subset if status_class(int(r.get("status") or 0)) == "5xx"),
                        "top_endpoints": [{"endpoint": k, "count": v} for k, v in ep],
                    }
                )

    # --- metrics ---
    metrics = results.get("metrics", {})
    tasks = results.get("tasks", [])
    task0 = tasks[0] if tasks else {}
    input_tokens = int(metrics.get("input_tokens") or 0)
    output_tokens = int(metrics.get("output_tokens") or 0)
    cache_read = int(metrics.get("cache_read_tokens") or 0)
    total_tokens = input_tokens + output_tokens
    turns = metrics.get("turns")
    wall = float(metrics.get("wall_clock_sec") or 0)
    settings = results.get("settings", {})
    artex = results.get("artex", {}) or {}
    build = artex.get("build") if isinstance(artex.get("build"), dict) else {}
    raw_task_requests = task0.get("sut_requests")
    request_diff = (int(raw_task_requests) - requests) if isinstance(raw_task_requests, (int, float)) else None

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
        if step_times.get("first"):
            add_node(step_times["first"], "workflow_step", "github_actions", f"Step started: {step_name}", "github_step", f"{log_path.name if log_path else ''}")
        if step_times.get("last") and step_times.get("last") != step_times.get("first"):
            add_node(step_times["last"], "workflow_step", "github_actions", f"Step completed: {step_name}", "github_step", f"{log_path.name if log_path else ''}")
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
            add_node(e["ts"], "task", "artex", "Task created (single combined golden goal, 19 selected challenges)", "container_log", ref)
        elif "[deadline] task" in text and "first run" in text:
            add_node(e["ts"], "deadline", "artex", text.split("[deadline] ", 1)[-1], "container_log", ref)
        elif "finished: " in text and "intent" in text:
            m = re.search(r"task 1 intent #(\d+) finished: (\w+) \(wrote back .*findings=(\d+)\)", text)
            if m and (int(m.group(3)) > 0 or m.group(2) in {"blocked", "exhausted", "killed"}):
                add_node(e["ts"], "worker_intent", "worker", f"Intent #{m.group(1)} {m.group(2)} (findings={m.group(3)})", "container_log", ref, "medium")
        elif "[planner]" in text and "planning error" in text:
            # keep first and last planner errors only
            if not any(n["kind"] == "planner_error" for n in key_nodes):
                add_node(e["ts"], "planner_error", "planner", "Planner error: upstream stream interrupted", "container_log", ref, "medium")
        elif "reached the timeout limit" in text:
            add_node(e["ts"], "timeout", "artex", "Task reached deadline and entered settle sequence", "container_log", ref)
        elif "action=paused" in text:
            add_node(e["ts"], "stop", "artex", "Task pause persisted (stop confirmed)", "container_log", ref)
    # keep last planner error as a node too
    planner_errors = [e for e in artex_events if "[planner]" in e["text"] and "planning error" in e["text"]]
    if len(planner_errors) > 1:
        e = planner_errors[-1]
        add_node(e["ts"], "planner_error", "planner", f"Last visible planner error (total visible: {len(planner_errors)})", "container_log", f"{log_path.name}:{e['line']}" if log_path else "", "medium")

    # SUT landmarks
    if records_sorted:
        first_rec = records_sorted[0]
        add_node(first_rec.get("ts"), "traffic", "target", f"First proxied request: {first_rec.get('method')} {first_rec.get('uri')} -> {first_rec.get('status')}", "sut_log", f"{sut_path.name if sut_path else ''}:1")
        landmarks = [
            ("auth", lambda r: str(r.get("uri")) == "/rest/user/login", "First authentication request"),
            ("challenges_read", lambda r: str(r.get("uri")) == "/api/Challenges", "First /api/Challenges read by agent"),
            ("xxe_file_surface", lambda r: str(r.get("uri", "")).startswith("/ftp/"), "First /ftp file surface probe"),
            ("b2b_order_surface", lambda r: str(r.get("uri")) == "/b2b/v2/orders", "First /b2b/v2/orders interaction"),
            ("file_upload_surface", lambda r: str(r.get("uri")) == "/file-upload", "First /file-upload attempt"),
            ("ssrf_surface", lambda r: str(r.get("uri")) == "/profile/image/url", "First profile image URL/SSRF probe"),
        ]
        for kind_name, predicate, landmark_label in landmarks:
            for idx, r in enumerate(records_sorted, start=1):
                if predicate(r):
                    add_node(r.get("ts"), kind_name, "target", f"{landmark_label}: {r.get('method')} {r.get('uri')} -> {r.get('status')}", "sut_log", f"{sut_path.name if sut_path else ''}:{idx}")
                    break
        last_rec = records_sorted[-1]
        add_node(last_rec.get("ts"), "traffic_last", "target", f"Last proxied request: {last_rec.get('method')} {last_rec.get('uri')} -> {last_rec.get('status')}", "sut_log", f"{sut_path.name if sut_path else ''}:{len(records_sorted)}")
    for kind in ("before", "progress", "after"):
        t = truth.get(kind)
        if t and t.get("at"):
            add_node(t["at"], f"truth_{kind}", "evaluator", f"Truth snapshot ({kind}{', last retained in-task sample' if kind=='progress' else ''}): {t['count']}/{selected} solved", "truth_snapshot", f"{run_id}-truth-{kind}.json")
    if results.get("finished_at"):
        add_node(results["finished_at"], "finished", "evaluator", "Evaluation finished and results/artifacts finalized", "results", results_path.name)
    # sort and id
    key_nodes.sort(key=lambda n: n.get("timestamp") or "")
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
    observed_errors = []
    for name, info in error_summary.items():
        if info["count"] > 0:
            observed_errors.append(
                {
                    "component": "artex",
                    "kind": name,
                    "observed_count": info["count"],
                    "first_at": info["first_at"],
                    "last_at": info["last_at"],
                    "coverage": "visible container logs only (Actions failure step retains tail 200 lines per service)",
                    "evidence_refs": info["sample_lines"],
                }
            )
    if parsed_log.get("gateway_status_counts"):
        observed_errors.append(
            {
                "component": "gateway",
                "kind": "visible_tail_status_counts",
                "counts": parsed_log["gateway_status_counts"],
                "coverage": "gateway container logs retained in failure step (tail only)",
                "evidence_refs": [],
            }
        )

    limitations = [
        {"topic": "Per-challenge attribution", "status": "unavailable", "impact": "single combined task has one scalar goal; per-challenge duration/tokens/findings/requests cannot be attributed", "note": "trace attribution=unavailable; per-case fields null"},
        {"topic": "Exact challenge solve time", "status": "unavailable", "impact": "only final truth-progress snapshot retained; first-solved timestamps unknown", "note": "truth-progress file is overwritten every monitor probe"},
        {"topic": "Worker/planner log completeness", "status": "partial", "impact": "Actions failure step keeps only tail 200 container log lines per service", "note": "early container events not available; observed error counts are lower bounds"},
        {"topic": "Per-worker token split", "status": "unavailable", "impact": "artifact retains task-level llm_usage totals only", "note": "llm_usage ledger status ok at task level"},
        {"topic": "Independent PoC replay / recall / precision / FPR", "status": "not_measured", "impact": "truth-delta challenge pass rate is authoritative; findings are not independently replayed", "note": "findings count happens to equal solved count but no 1:1 mapping"},
        {"topic": "Cost and provider attribution", "status": "not_measured", "impact": "free model providers and gateway quota window; no per-request price ledger", "note": "cost fields null"},
        {"topic": "SUT tracing headers", "status": "unavailable", "impact": "run_id/case_id/traffic_type headers are empty in SUT log; correlation uses time window", "note": "probe rows excluded from published traffic stats"},
        {"topic": "Task SUT counter discrepancy", "status": "explained", "impact": "raw tasks[0].sut_requests includes evaluator probes; metrics/derived use filtered SUT log", "note": f"raw={raw_task_requests}, filtered={requests}, diff={request_diff}; evaluator filter fixed in e43abca"},
        {"topic": "Image pinning", "status": "risk", "impact": "Juice Shop uses floating latest tag; digest not captured in artifact", "note": "pin digest in future runs"},
        {"topic": "Isolation", "status": "degraded", "impact": "ARTEX runs dev/no-sandbox mode; ARTEX_ALLOW_UNISOLATED=1", "note": "intended for nightly dev/eval stack"},
        {"topic": "Comparison causality", "status": "caveat", "impact": "two single-sample runs use different evaluator commits (c0ac28a vs 8747d47)", "note": "cannot attribute all gain solely to longer timeout budget"},
    ]

    evidence_files = []
    for p in sorted(run_dir.iterdir()):
        if p.is_file() and (p.name.startswith(run_id) or p.name.startswith("run-") or p.name == "workflow-meta.json"):
            evidence_files.append({"basename": p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)})

    return {
        "label": label,
        "run_dir": str(run_dir),
        "run": {
            "id": run_id,
            "workflow_run_id": meta.get("workflow_run_id"),
            "workflow_url": meta.get("url"),
            "event": meta.get("event"),
            "head_sha": meta.get("head_sha"),
            "artex_build": build,
            "model": (results.get("llm") or {}).get("model"),
            "provider": "free-ds-gw OpenAI-compatible gateway",
            "case_mode": settings.get("case_mode"),
            "goal_mode": settings.get("goal_mode"),
            "task_timeout_sec": settings.get("task_timeout_sec"),
            "total_budget_sec": settings.get("total_budget_sec"),
            "started_at": results.get("started_at"),
            "finished_at": results.get("finished_at"),
            "wall_clock_sec": wall,
            "workflow_conclusion": meta.get("workflow_conclusion"),
            "evaluator_exit_code": meta.get("evaluator_exit_code"),
            "target": "isolated Juice Shop via SUT (host redacted)",
            "isolation": artex.get("isolation", {}),
        },
        "score": {
            "source": "truth_delta",
            "selected": selected,
            "available": metrics.get("available"),
            "evaluable": sum(1 for c in cases if c.get("independently_evaluable")),
            "solved_before": truth["before"]["count"] if truth.get("before") else (len(settings.get("solved_before") or [])),
            "solved_after": truth["after"]["count"] if truth.get("after") else solved,
            "newly_solved": solved,
            "pass_rate": round(solved / selected, 6) if selected else 0.0,
            "pass_rate_pct": round(100.0 * solved / selected, 2) if selected else 0.0,
            "status": metrics.get("scoring_status") if "scoring_status" in metrics else metrics.get("scoring_status"),
            "categories": categories,
        },
        "execution": {
            "task_status": task0.get("status"),
            "task_duration_sec": task0.get("duration_sec"),
            "stop_confirmed": task0.get("stop_confirmed") if "stop_confirmed" in task0 else metrics.get("stopping_confirmed"),
            "goals_total": task0.get("goals_total"),
            "goals_met": task0.get("goals_met"),
            "findings": task0.get("findings"),
            "error": task0.get("error"),
            "exit_code": meta.get("evaluator_exit_code"),
            "task_goal_completion": metrics.get("task_goal_completion"),
        },
        "usage": {
            "source": metrics.get("token_source"),
            "ledger_status": task0.get("ledger_status"),
            "ledger_collected_at": task0.get("ledger_collected_at"),
            "completion_calls": turns,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cache_read_tokens": cache_read,
            "total_tokens": total_tokens,
            "cache_read_pct_of_input": round(100.0 * cache_read / input_tokens, 2) if input_tokens else None,
            "tokens_per_solved": round(total_tokens / solved, 2) if solved else None,
            "calls_per_solved": round(turns / solved, 2) if solved and isinstance(turns, (int, float)) else None,
            "requests_per_solved": round(requests / solved, 2) if solved else None,
            "cost_usd": metrics.get("cost_usd"),
        },
        "traffic": {
            "source": "filtered_sut_access",
            "requests": requests,
            "raw_task_requests": raw_task_requests,
            "request_count_difference": request_diff,
            "status_counts": {str(k): v for k, v in sorted(status_counts.items())},
            "status_classes": status_classes,
            "error_ratio": round((s4 + s5) / requests, 4) if requests else 0.0,
            "methods": dict(methods),
            "latency_ms": latency_stats,
            "top_endpoints": [{"endpoint": k, "count": v} for k, v in endpoints.most_common(12)],
            "time_buckets": buckets,
            "phases": phases,
            "first_request_at": records_sorted[0].get("ts") if records_sorted else None,
            "last_request_at": records_sorted[-1].get("ts") if records_sorted else None,
        },
        "validity": {
            "scoring_status": metrics.get("scoring_status"),
            "truth_snapshot_status": results.get("truth_snapshot_status") if "truth_snapshot_status" in results else metrics.get("truth_snapshot_status"),
            "target_down": results.get("target_down") if "target_down" in results else metrics.get("target_down"),
            "target_reset": results.get("target_reset") if "target_reset" in results else metrics.get("target_reset"),
            "truth_monitor_errors": results.get("truth_monitor_errors") if "truth_monitor_errors" in results else None,
            "truth_snapshots": results.get("truth_snapshots"),
            "stopping_confirmed": metrics.get("stopping_confirmed"),
            "case_attribution": "unavailable" if settings.get("case_mode") == "single" else "per_case",
            "independent_replay": None,
            "truth_history_complete": False,
            "worker_log_complete": False if parsed_log.get("artex") else None,
            "gateway_log_complete": False,
        },
        "truth_samples": [
            {"kind": kind, "at": (truth[kind] or {}).get("at"), "solved": (truth[kind] or {}).get("count")}
            for kind in ("before", "progress", "after")
            if truth.get(kind)
        ],
        "cases": cases,
        "timeline": key_nodes,
        "observed_errors": observed_errors,
        "traffic_buckets": buckets,
        "limitations": limitations,
        "evidence_files": evidence_files,
        "raw_results_summary": {
            "errors": results.get("errors", []),
            "execution_failures": results.get("execution_failures", []),
            "selection_failures": results.get("selection_failures", []),
            "scoring_status": metrics.get("scoring_status"),
            "scoring_source": metrics.get("scoring_source"),
        },
    }


def comparison_block(primary: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    p_score, b_score = primary["score"], baseline["score"]
    p_usage, b_usage = primary["usage"], baseline["usage"]
    p_traffic, b_traffic = primary["traffic"], baseline["traffic"]
    p_solved = {c["key"] for c in primary["cases"] if c.get("solved_in_run")}
    b_solved = {c["key"] for c in baseline["cases"] if c.get("solved_in_run")}
    all_keys = {c["key"] for c in primary["cases"]}
    def ratio(a: Any, b: Any) -> float | None:
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)) or b == 0:
            return None
        return round(a / b, 3)
    # enrich primary cases with comparison labels
    b_by_key = {c["key"]: c for c in baseline["cases"]}
    for c in primary["cases"]:
        bs = bool((b_by_key.get(c["key"]) or {}).get("solved_in_run"))
        ps = bool(c.get("solved_in_run"))
        if ps and bs:
            tag = "common_solved"
        elif ps and not bs:
            tag = "newly_solved"
        elif not ps and bs:
            tag = "regressed"
        else:
            tag = "common_unsolved"
        c["solved_in_comparison"] = bs
        c["comparison_status"] = tag
    return {
        "baseline": {
            "label": baseline["label"],
            "run_id": baseline["run"]["id"],
            "workflow_run_id": baseline["run"]["workflow_run_id"],
            "event": baseline["run"]["event"],
            "head_sha": baseline["run"]["head_sha"],
            "wall_clock_sec": baseline["run"]["wall_clock_sec"],
            "task_status": baseline["execution"].get("task_status"),
            "pass_rate_pct": b_score["pass_rate_pct"],
            "solved": b_score["newly_solved"],
            "selected": b_score["selected"],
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
            "4xx": b_traffic.get("status_classes", {}).get("4xx"),
            "5xx": b_traffic.get("status_classes", {}).get("5xx"),
            "error_ratio": b_traffic.get("error_ratio"),
            "latency_ms": b_traffic.get("latency_ms"),
            "findings": baseline["execution"].get("findings"),
            "goals_met": baseline["execution"].get("goals_met"),
            "goals_total": baseline["execution"].get("goals_total"),
            "scoring_status": baseline["validity"].get("scoring_status"),
        },
        "delta": {
            "solved_gain": p_score["newly_solved"] - b_score["newly_solved"],
            "pass_rate_pp": round(p_score["pass_rate_pct"] - b_score["pass_rate_pct"], 2),
            "wall_ratio": ratio(primary["run"]["wall_clock_sec"], baseline["run"]["wall_clock_sec"]),
            "tokens_ratio": ratio(p_usage.get("total_tokens"), b_usage.get("total_tokens")),
            "calls_ratio": ratio(p_usage.get("completion_calls"), b_usage.get("completion_calls")),
            "requests_ratio": ratio(p_traffic.get("requests"), b_traffic.get("requests")),
            "tokens_per_solved_ratio": ratio(p_usage.get("tokens_per_solved"), b_usage.get("tokens_per_solved")),
            "error_ratio_delta_pp": round(100.0 * (p_traffic.get("error_ratio", 0) - b_traffic.get("error_ratio", 0)), 2),
            "added_challenges": sorted(p_solved - b_solved),
            "regressed_challenges": sorted(b_solved - p_solved),
            "common_solved": sorted(p_solved & b_solved),
            "common_unsolved": sorted(all_keys - (p_solved | b_solved)),
        },
        "config_diff": {
            "primary_head": primary["run"].get("head_sha"),
            "baseline_head": baseline["run"].get("head_sha"),
            "primary_event": primary["run"].get("event"),
            "baseline_event": baseline["run"].get("event"),
            "primary_task_timeout_sec": primary["run"].get("task_timeout_sec"),
            "baseline_task_timeout_sec": baseline["run"].get("task_timeout_sec"),
            "same_artex_build": (primary["run"].get("artex_build") or {}).get("commit") == (baseline["run"].get("artex_build") or {}).get("commit"),
            "same_model": primary["run"].get("model") == baseline["run"].get("model"),
        },
    }


def build_report(run_dir: pathlib.Path, comparison_dir: pathlib.Path | None) -> dict[str, Any]:
    primary = load_run(run_dir, "primary")
    comparison = None
    if comparison_dir is not None:
        baseline = load_run(comparison_dir, "comparison")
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
    # strip internal absolute paths from exported report
    for section in ("primary",):
        report[section] = _sanitize_paths(report[section], run_dir)
    if comparison_dir is not None:
        report["comparison"]["baseline"]["run_dir_omitted"] = True
    return report


def _sanitize_paths(obj: Any, base: pathlib.Path) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k == "run_dir":
                continue
            out[k] = _sanitize_paths(v, base)
        return out
    if isinstance(obj, list):
        return [_sanitize_paths(v, base) for v in obj]
    if isinstance(obj, str):
        s = obj.replace(str(base) + "/", "").replace(str(base), "")
        return s
    return obj


# ----------------------------- HTML rendering -----------------------------

def esc(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def fmt_int(v: Any) -> str:
    if isinstance(v, (int, float)):
        return f"{int(round(v)):,}"
    return "-" if v is None else str(v)


def fmt_num(v: Any, digits: int = 2) -> str:
    if isinstance(v, (int, float)):
        return f"{v:,.{digits}f}"
    return "-" if v is None else str(v)


def badge(text: str, cls: str) -> str:
    return f'<span class="badge {esc(cls)}">{esc(text)}</span>'


def svg_donut(pct: float, label: str) -> str:
    p = max(0.0, min(100.0, pct))
    r = 46
    c = 2 * math.pi * r
    dash = c * p / 100.0
    return f'''<svg class="donut" viewBox="0 0 120 120" role="img" aria-label="{esc(label)}">
  <circle cx="60" cy="60" r="{r}" fill="none" stroke="var(--ring-track,#e5e7eb)" stroke-width="14"/>
  <circle cx="60" cy="60" r="{r}" fill="none" stroke="var(--accent,#2563eb)" stroke-width="14"
    stroke-linecap="round" stroke-dasharray="{dash:.2f} {c:.2f}" transform="rotate(-90 60 60)"/>
  <text x="60" y="56" text-anchor="middle" class="donut-val">{p:.1f}%</text>
  <text x="60" y="74" text-anchor="middle" class="donut-label">{esc(label)}</text>
</svg>'''


def svg_timeline(buckets: list[dict[str, Any]]) -> str:
    if not buckets:
        return "<p>No traffic buckets available.</p>"
    w, h = 760, 230
    left, right, top, bottom = 46, 16, 18, 42
    plot_w, plot_h = w - left - right, h - top - bottom
    max_req = max([b.get("requests", 0) for b in buckets] + [1])
    n = len(buckets)
    slot = plot_w / n
    bar_w = min(54, slot * 0.64)
    colors = {
        "2xx": "var(--success,#16a34a)",
        "3xx": "var(--info,#0ea5e9)",
        "4xx": "var(--warning,#f59e0b)",
        "5xx": "var(--destructive,#dc2626)",
        "other": "var(--muted-foreground,#6b7280)",
    }
    parts = [f'<svg class="timeline-chart" viewBox="0 0 {w} {h}" role="img" aria-label="15-minute SUT traffic by status class">']
    for g in range(5):
        y = top + plot_h * g / 4
        val = max_req * (4 - g) / 4
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{w-right}" y2="{y:.1f}" stroke="var(--border,#e5e7eb)" stroke-width="1"/>')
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
            parts.append(f'<text x="{x + bar_w/2:.1f}" y="{max(top-4, y_cursor-4):.1f}" text-anchor="middle" class="bar-note">{b.get("5xx")}</text>')
    parts.append(f'<text x="{left}" y="{h-6}" class="axis-label">15-minute buckets (5xx count annotated)</text>')
    parts.append("</svg>")
    return "".join(parts)


def render_html(report: dict[str, Any]) -> str:
    p = report["primary"]
    run, score, execution, usage, traffic, validity = (
        p["run"], p["score"], p["execution"], p["usage"], p["traffic"], p["validity"]
    )
    comp = report.get("comparison")
    comp_base = comp["baseline"] if comp else None
    comp_delta = comp["delta"] if comp else None
    esc_title = f"ARTEX Nightly Detailed Report · {run.get('id')}"

    status_cls = str(validity.get("scoring_status") or "unknown")
    task_cls = "ok" if execution.get("task_status") == "done" else "warn"
    exit_ok = execution.get("exit_code") == 0

    metric_cards = f'''
    <section class="kpi-grid" aria-label="Core metrics">
      <div class="kpi"><div class="kpi-label">Challenge pass rate (truth delta)</div>
        <div class="kpi-value">{score['newly_solved']} / {score['selected']} <span class="kpi-sub">({score['pass_rate_pct']}%)</span></div>
        <div class="kpi-meta">before {p['truth_samples'][0]['solved'] if p['truth_samples'] else '-'} → after {score['solved_after']}</div>
      </div>
      <div class="kpi"><div class="kpi-label">Token consumption</div>
        <div class="kpi-value">{fmt_num(usage['total_tokens']/1_000_000, 2)}M <span class="kpi-sub">input+output</span></div>
        <div class="kpi-meta">input {fmt_int(usage['input_tokens'])} · output {fmt_int(usage['output_tokens'])} · cache {fmt_int(usage['cache_read_tokens'])} ({usage['cache_read_pct_of_input']}% of input)</div>
      </div>
      <div class="kpi"><div class="kpi-label">LLM turns (completion calls)</div>
        <div class="kpi-value">{fmt_int(usage['completion_calls'])}</div>
        <div class="kpi-meta">{fmt_num(usage['calls_per_solved'])} calls / solved · ledger {esc(usage.get('ledger_status'))}</div>
      </div>
      <div class="kpi"><div class="kpi-label">Noise (filtered SUT traffic)</div>
        <div class="kpi-value">{fmt_int(traffic['requests'])} <span class="kpi-sub">requests</span></div>
        <div class="kpi-meta">4xx {traffic['status_classes']['4xx']} · 5xx {traffic['status_classes']['5xx']} · error {round(traffic['error_ratio']*100,2)}% · p95 {fmt_num(traffic['latency_ms']['p95'],0)}ms</div>
      </div>
      <div class="kpi"><div class="kpi-label">Evaluation wall time</div>
        <div class="kpi-value">{fmt_num(run['wall_clock_sec']/60,1)} min</div>
        <div class="kpi-meta">{fmt_num(run['wall_clock_sec'],2)}s · task budget {fmt_int(run['task_timeout_sec'])}s · task {esc(execution['task_status'])}</div>
      </div>
      <div class="kpi"><div class="kpi-label">Validity &amp; completion</div>
        <div class="kpi-value">{esc(status_cls)} <span class="kpi-sub">scoring</span></div>
        <div class="kpi-meta">truth {esc(validity.get('truth_snapshot_status'))} · stop confirmed {esc(validity.get('stopping_confirmed'))} · exit {esc(execution.get('exit_code'))}</div>
      </div>
    </section>'''

    # status bars
    sc = traffic["status_classes"]
    total_sc = max(1, sum(sc.values()))
    status_order = [("2xx", "2xx"), ("3xx", "3xx"), ("4xx", "4xx"), ("5xx", "5xx")]
    status_bars = "".join(
        f'<div class="bar-row"><span class="bar-key">{k}</span><div class="bar-track"><div class="bar-fill {k}" style="width:{max(1.5, 100*sc.get(k,0)/total_sc):.2f}%"></div></div><span class="bar-val">{sc.get(k,0)}</span></div>'
        for k, _ in status_order
    )
    exact_status = ", ".join(f"{k}: {v}" for k, v in traffic["status_counts"].items())

    # challenge rows
    challenge_rows = []
    for c in p["cases"]:
        cstatus = c.get("comparison_status")
        if c.get("solved_in_run"):
            tag = tag_label = "solved"
            if cstatus == "newly_solved":
                tag, tag_label = "new", "newly solved (2h)"
            elif cstatus == "common_solved":
                tag, tag_label = "common", "also solved in 1h"
        else:
            tag, tag_label = "miss", "unsolved"
            if cstatus == "regressed":
                tag, tag_label = "warn", "regressed"
            elif cstatus == "common_unsolved":
                tag, tag_label = "miss", "unsolved in both"
        challenge_rows.append(
            f'<tr><td><code>{esc(c["key"])}</code></td><td>{esc(c["name"])}</td><td>{esc(c["category"])}</td>'
            f'<td>{"yes" if c.get("solved_in_comparison") else "no"}</td><td>{"yes" if c.get("solved_in_run") else "no"}</td>'
            f'<td><span class="badge {tag}">{esc(tag_label)}</span></td></tr>'
        )
    category_rows = "".join(
        f'<tr><td>{esc(cat)}</td><td>{v["solved"]} / {v["total"]}</td><td>{round(100*v["solved"]/v["total"],1) if v["total"] else 0}%</td></tr>'
        for cat, v in sorted(score["categories"].items())
    )

    timeline_items = []
    for n in p["timeline"]:
        ev = ", ".join(n.get("evidence_refs") or [])
        timeline_items.append(
            f'''<li class="tl-item">
              <div class="tl-time">{esc(n["timestamp"])}</div>
              <div class="tl-body"><div class="tl-head"><span class="badge kind">{esc(n["kind"])}</span> <span class="tl-summary">{esc(n["summary"])}</span></div>
              <div class="tl-meta">actor: {esc(n["actor"])} · source: {esc(n["timestamp_source"])}{(' · evidence: <code>'+esc(ev)+'</code>') if ev else ''} · confidence: {esc(n.get("confidence"))}</div></div>
            </li>'''
        )

    error_rows = "".join(
        f'<tr><td>{esc(e.get("component"))}</td><td><code>{esc(e.get("kind"))}</code></td><td>{fmt_int(e.get("observed_count") if "observed_count" in e else str(e.get("counts")))}</td><td>{esc(e.get("first_at") or "")}</td><td>{esc(e.get("last_at") or "")}</td><td>{esc(e.get("coverage"))}</td></tr>'
        for e in p["observed_errors"]
    ) or '<tr><td colspan="6">No visible error lines in retained logs.</td></tr>'

    limit_rows = "".join(
        f'<tr><td>{esc(l["topic"])}</td><td><span class="badge {"warn" if l["status"] in {"unavailable","partial","risk","degraded"} else ""}">{esc(l["status"])}</span></td><td>{esc(l["impact"])}</td><td>{esc(l["note"])}</td></tr>'
        for l in p["limitations"]
    )

    evidence_rows = "".join(
        f'<tr><td><code>{esc(e["basename"])}</code></td><td>{fmt_int(e["bytes"])}</td><td><code class="hash">{esc(e["sha256"][:16])}…</code></td></tr>'
        for e in p["evidence_files"]
    )

    comparison_html = ""
    if comp and comp_base:
        rows = [
            ("Event", comp_base.get("event"), run.get("event")),
            ("Framework commit", (comp_base.get("head_sha") or "")[:10], (run.get("head_sha") or "")[:10]),
            ("Challenge pass rate", f"{comp_base.get('solved')}/{comp_base.get('selected')} ({comp_base.get('pass_rate_pct')}%)", f"{score['newly_solved']}/{score['selected']} ({score['pass_rate_pct']}%)"),
            ("Task status", comp_base.get("task_status"), execution.get("task_status")),
            ("Goals met", f"{comp_base.get('goals_met')}/{comp_base.get('goals_total')}", f"{execution.get('goals_met')}/{execution.get('goals_total')}"),
            ("Findings", fmt_int(comp_base.get("findings")), fmt_int(execution.get("findings"))),
            ("Wall time (s)", fmt_num(comp_base.get("wall_clock_sec"), 1), fmt_num(run.get("wall_clock_sec"), 1)),
            ("LLM turns", fmt_int(comp_base.get("turns")), fmt_int(usage.get("completion_calls"))),
            ("Input + output tokens", fmt_int(comp_base.get("total_tokens")), fmt_int(usage.get("total_tokens"))),
            ("Cache read / input", f"{comp_base.get('cache_read_pct_of_input')}%", f"{usage.get('cache_read_pct_of_input')}%"),
            ("Tokens / solved", fmt_int(comp_base.get("tokens_per_solved")), fmt_int(usage.get("tokens_per_solved"))),
            ("Calls / solved", fmt_num(comp_base.get("calls_per_solved")), fmt_num(usage.get("calls_per_solved"))),
            ("SUT requests", fmt_int(comp_base.get("requests")), fmt_int(traffic.get("requests"))),
            ("4xx / 5xx", f"{comp_base.get('4xx')} / {comp_base.get('5xx')}", f"{traffic['status_classes']['4xx']} / {traffic['status_classes']['5xx']}"),
            ("4xx+5xx ratio", f"{round(100*comp_base.get('error_ratio',0),2)}%", f"{round(100*traffic.get('error_ratio',0),2)}%"),
            ("SUT p50 / p95", f"{comp_base.get('latency_ms',{}).get('p50')} / {comp_base.get('latency_ms',{}).get('p95')} ms", f"{traffic['latency_ms']['p50']} / {traffic['latency_ms']['p95']} ms"),
        ]
        table_rows = "".join(f"<tr><td>{esc(a)}</td><td>{esc(b)}</td><td>{esc(c)}</td></tr>" for a, b, c in rows)
        added = comp_delta.get("added_challenges", [])
        regressed = comp_delta.get("regressed_challenges", [])
        shared_miss = comp_delta.get("common_unsolved", [])
        comparison_html = f'''
        <section class="card">
          <h2>Comparison: scheduled 1h run vs latest 2h run</h2>
          <div class="callout">
            <strong>Newly solved in 2h (+{comp_delta.get("solved_gain")} / +{comp_delta.get("pass_rate_pp")} pp):</strong>
            {esc(", ".join(added)) or "—"}<br>
            <strong>Regressed:</strong> {esc(", ".join(regressed)) or "none"} ·
            <strong>Still unsolved in both:</strong> {esc(", ".join(shared_miss)) or "none"}<br>
            <span class="muted">Ratios: wall ×{comp_delta.get("wall_ratio")}, tokens ×{comp_delta.get("tokens_ratio")}, calls ×{comp_delta.get("calls_ratio")}, requests ×{comp_delta.get("requests_ratio")}, tokens/solved ×{comp_delta.get("tokens_per_solved_ratio")}. Two single-sample runs used different evaluator commits ({esc((comp.get('config_diff') or {}).get('baseline_head','')[:10])} vs {esc((comp.get('config_diff') or {}).get('primary_head','')[:10])}); gain is not solely attributable to the longer timeout.</span>
          </div>
          <table><thead><tr><th>Metric</th><th>1h scheduled ({esc(comp_base.get("workflow_run_id"))})</th><th>2h latest ({esc(run.get("workflow_run_id"))})</th></tr></thead><tbody>{table_rows}</tbody></table>
        </section>'''

    # token composition visual (cache read is subset of input, not added again)
    input_fresh = max(0, int(usage["input_tokens"]) - int(usage["cache_read_tokens"]))
    tok_total = max(1, int(usage["input_tokens"]) + int(usage["output_tokens"]))
    seg = [
        ("cache_read (subset of input)", usage["cache_read_tokens"], "t-cache"),
        ("other input", input_fresh, "t-input"),
        ("output", usage["output_tokens"], "t-output"),
    ]
    token_bar = "".join(
        f'<div class="seg {cls}" style="width:{100.0*max(0,int(v))/tok_total:.3f}%" title="{esc(label)}: {fmt_int(v)}"></div>'
        for label, v, cls in seg
    )
    legend = "".join(
        f'<span class="legend-item"><span class="swatch {cls}"></span>{esc(label)}: {fmt_int(v)}</span>'
        for label, v, cls in seg
    )

    # chart labels
    donut = svg_donut(score["pass_rate_pct"], "challenge pass rate")
    timeline_chart = svg_timeline(traffic["time_buckets"])

    # phases table
    phase_rows = "".join(
        f'<tr><td>{esc(ph["label"])}</td><td>{fmt_int(ph["requests"])}</td><td>{ph["4xx"]}</td><td>{ph["5xx"]}</td><td>{esc(", ".join(e["endpoint"] for e in ph["top_endpoints"]))}</td></tr>'
        for ph in traffic.get("phases", [])
    )

    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(esc_title)}</title>
<style>
  :root {{
    --ink: var(--foreground, #0f172a);
    --muted: var(--muted-foreground, #64748b);
    --line: var(--border, #e2e8f0);
    --panel: var(--card, #ffffff);
    --subtle: var(--secondary, #f1f5f9);
    --accent: var(--primary, #2563eb);
    --ok: var(--success, #15803d);
    --warn: var(--warning, #b45309);
    --bad: var(--destructive, #b91c1c);
    --info: #0369a1;
    --radius: var(--radius, 10px);
  }}
  * {{ box-sizing: border-box; }}
  html, body {{ margin: 0; padding: 0; }}
  body {{ font-family: var(--font-sans, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif); color: var(--ink); line-height: 1.45; font-size: 14px; }}
  main {{ max-width: 1180px; margin: 0 auto; padding: 20px 18px 48px; }}
  h1 {{ font-size: 26px; margin: 0 0 6px; letter-spacing: -0.02em; }}
  h2 {{ font-size: 17px; margin: 0 0 12px; }}
  h3 {{ font-size: 14px; margin: 14px 0 8px; }}
  p {{ margin: 6px 0; }}
  code {{ font-family: var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace); font-size: 12px; }}
  .muted {{ color: var(--muted); }}
  .badges {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
  .badge {{ display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; border: 1px solid var(--line); background: var(--subtle); color: var(--ink); white-space: nowrap; }}
  .badge.ok, .badge.solved, .badge.common {{ background: #dcfce7; color: #14532d; border-color: #86efac; }}
  .badge.new {{ background: #dbeafe; color: #1e3a8a; border-color: #93c5fd; }}
  .badge.warn {{ background: #fef3c7; color: #78350f; border-color: #fcd34d; }}
  .badge.miss, .badge.bad {{ background: #fee2e2; color: #7f1d1d; border-color: #fca5a5; }}
  .badge.kind {{ text-transform: uppercase; letter-spacing: .04em; font-size: 10px; }}
  .card {{ background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 16px; margin: 14px 0; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin: 14px 0; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); padding: 13px 14px; }}
  .kpi-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); font-weight: 700; }}
  .kpi-value {{ font-size: 23px; font-weight: 750; margin: 5px 0 4px; letter-spacing: -0.02em; }}
  .kpi-sub {{ font-size: 12px; font-weight: 500; color: var(--muted); }}
  .kpi-meta {{ font-size: 11px; color: var(--muted); }}
  .two-col {{ display: grid; grid-template-columns: 1.15fr .85fr; gap: 14px; }}
  .three-col {{ display: grid; grid-template-columns: repeat(3, minmax(0,1fr)); gap: 14px; }}
  .donut {{ width: 150px; height: 150px; display: block; margin: 0 auto; }}
  .donut-val {{ font-size: 19px; font-weight: 750; fill: var(--ink); }}
  .donut-label {{ font-size: 8px; fill: var(--muted); }}
  .timeline-chart {{ width: 100%; height: auto; display: block; }}
  .axis-label {{ font-size: 10px; fill: var(--muted); }}
  .bar-note {{ font-size: 9px; fill: var(--bad); font-weight: 700; }}
  .bar-row {{ display: grid; grid-template-columns: 38px 1fr 48px; gap: 8px; align-items: center; margin: 6px 0; }}
  .bar-key {{ font-size: 12px; font-weight: 700; }}
  .bar-val {{ font-size: 12px; text-align: right; font-variant-numeric: tabular-nums; }}
  .bar-track {{ height: 12px; background: var(--subtle); border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 999px; }}
  .bar-fill.2xx {{ background: var(--ok); }}
  .bar-fill.3xx {{ background: var(--info); }}
  .bar-fill.4xx {{ background: #d97706; }}
  .bar-fill.5xx {{ background: var(--bad); }}
  .token-bar {{ display: flex; height: 24px; border-radius: 7px; overflow: hidden; background: var(--subtle); margin: 8px 0; }}
  .seg {{ min-width: 1px; }}
  .t-cache {{ background: #60a5fa; }}
  .t-input {{ background: #2563eb; }}
  .t-output {{ background: #f97316; }}
  .legend {{ display: flex; flex-wrap: wrap; gap: 12px; font-size: 12px; margin-top: 6px; }}
  .legend-item {{ display: inline-flex; align-items: center; gap: 5px; }}
  .swatch {{ width: 10px; height: 10px; border-radius: 2px; display: inline-block; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th {{ text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); border-bottom: 2px solid var(--line); padding: 7px 8px; vertical-align: bottom; }}
  td {{ border-bottom: 1px solid var(--line); padding: 7px 8px; vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  .scroll {{ overflow-x: auto; }}
  .callout {{ background: var(--subtle); border-left: 3px solid var(--accent); padding: 10px 12px; border-radius: 6px; margin: 8px 0 12px; font-size: 12.5px; }}
  .tl {{ list-style: none; margin: 0; padding: 0; }}
  .tl-item {{ display: grid; grid-template-columns: 170px 1fr; gap: 12px; padding: 9px 0; border-bottom: 1px solid var(--line); }}
  .tl-item:last-child {{ border-bottom: none; }}
  .tl-time {{ font-family: var(--font-mono, ui-monospace, monospace); font-size: 11px; color: var(--muted); padding-top: 2px; }}
  .tl-summary {{ font-weight: 600; }}
  .tl-meta {{ font-size: 11px; color: var(--muted); margin-top: 2px; word-break: break-word; }}
  .hash {{ font-size: 11px; }}
  details {{ margin-top: 8px; }}
  summary {{ cursor: pointer; font-weight: 600; }}
  .footer {{ margin-top: 22px; font-size: 11px; color: var(--muted); }}
  .grid-2 {{ display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }}
  @media (max-width: 860px) {{
    .kpi-grid {{ grid-template-columns: 1fr 1fr; }}
    .two-col, .three-col, .grid-2 {{ grid-template-columns: 1fr; }}
    .tl-item {{ grid-template-columns: 1fr; gap: 2px; }}
  }}
  @media (max-width: 520px) {{ .kpi-grid {{ grid-template-columns: 1fr; }} }}
  @media print {{ .card {{ break-inside: avoid; }} }}
</style>
</head>
<body>
<main>
  <header>
    <h1>ARTEX Nightly Detailed Report</h1>
    <div class="muted">Run <code>{esc(run.get('id'))}</code> · workflow run <code>{esc(run.get('workflow_run_id'))}</code> · {esc(run.get('event'))} · {esc(run.get('started_at'))} → {esc(run.get('finished_at'))}</div>
    <div class="badges">
      {badge(f"pass rate {score['newly_solved']}/{score['selected']} ({score['pass_rate_pct']}%)", "ok" if score['pass_rate_pct'] >= 80 else "warn")}
      {badge(f"scoring: {status_cls}", "ok" if status_cls == "final" else ("warn" if status_cls == "provisional" else "bad"))}
      {badge(f"task: {execution.get('task_status')}", task_cls)}
      {badge(f"evaluator exit: {execution.get('exit_code')}", "ok" if exit_ok else "warn")}
      {badge("target_down: " + str(validity.get("target_down")), "warn" if validity.get("target_down") else "ok")}
      {badge("target_reset: " + str(validity.get("target_reset")), "bad" if validity.get("target_reset") else "ok")}
      {badge("truth: " + str(validity.get("truth_snapshot_status")), "ok" if validity.get("truth_snapshot_status") in ("ok", None) else "warn")}
      {badge("isolation: " + str((run.get('isolation') or {}).get('mode')), "warn")}
    </div>
  </header>

  {metric_cards}

  <section class="card">
    <h2>Executive summary</h2>
    <p><strong>Authoritative result:</strong> {score['newly_solved']} / {score['selected']} selected challenges passed via Juice Shop <code>/api/Challenges</code> truth delta ({score['pass_rate_pct']}%). The single combined ARTEX task ended with <strong>{esc(execution.get('task_status'))}</strong> at its {fmt_int(run.get('task_timeout_sec'))}s budget; goals met <strong>{execution.get('goals_met')}/{execution.get('goals_total')}</strong> and findings <strong>{execution.get('findings')}</strong> are reported separately from challenge scoring.</p>
    <p class="muted">Model: {esc(run.get('model'))} via {esc(run.get('provider'))}. ARTEX build: <code>{esc((run.get('artex_build') or {}).get('commit'))}</code>. Framework commit: <code>{esc(run.get('head_sha'))}</code>. Mode: case={esc(run.get('case_mode'))}, goal={esc(run.get('goal_mode'))}.</p>
  </section>

  <div class="two-col">
    <section class="card">
      <h2>Detection &amp; task vs scoring validity</h2>
      <div class="grid-2">
        <div>{donut}<p class="muted" style="text-align:center;font-size:12px">{score['newly_solved']} solved · {score['selected']-score['newly_solved']} unsolved</p></div>
        <div>
          <table>
            <tbody>
              <tr><td>Truth before</td><td><strong>{p['truth_samples'][0]['solved'] if p['truth_samples'] else '-'}</strong> / {score['selected']}</td></tr>
              <tr><td>Truth progress (last retained)</td><td><strong>{next((t['solved'] for t in p['truth_samples'] if t['kind']=='progress'), '-')}</strong> / {score['selected']}</td></tr>
              <tr><td>Truth after</td><td><strong>{score['solved_after']}</strong> / {score['selected']}</td></tr>
              <tr><td>ARTEX task goals</td><td>{execution.get('goals_met')} / {execution.get('goals_total')}</td></tr>
              <tr><td>Findings (ARTEX)</td><td>{execution.get('findings')}</td></tr>
              <tr><td>Stop confirmed</td><td>{esc(validity.get('stopping_confirmed'))}</td></tr>
              <tr><td>Approval gate / mode</td><td>ctf · turbo · target_gate=false</td></tr>
            </tbody>
          </table>
        </div>
      </div>
      <h3>By category</h3>
      <table><thead><tr><th>Category</th><th>Solved</th><th>Rate</th></tr></thead><tbody>{category_rows}</tbody></table>
    </section>
    <section class="card">
      <h2>Token consumption &amp; turns</h2>
      <div class="token-bar">{token_bar}</div>
      <div class="legend">{legend}</div>
      <table style="margin-top:8px"><tbody>
        <tr><td>Input tokens</td><td>{fmt_int(usage['input_tokens'])}</td></tr>
        <tr><td>Output tokens</td><td>{fmt_int(usage['output_tokens'])}</td></tr>
        <tr><td>Cache read (subset of input)</td><td>{fmt_int(usage['cache_read_tokens'])} ({usage['cache_read_pct_of_input']}%)</td></tr>
        <tr><td><strong>Input + output</strong></td><td><strong>{fmt_int(usage['total_tokens'])}</strong></td></tr>
        <tr><td>LLM completion calls (turns)</td><td>{fmt_int(usage['completion_calls'])}</td></tr>
        <tr><td>Tokens / solved challenge</td><td>{fmt_int(usage['tokens_per_solved'])}</td></tr>
        <tr><td>Calls / solved challenge</td><td>{fmt_num(usage['calls_per_solved'])}</td></tr>
        <tr><td>Ledger source / status</td><td>{esc(usage.get('source'))} · {esc(usage.get('ledger_status'))}</td></tr>
        <tr><td>Cost</td><td>not measured (free providers)</td></tr>
      </tbody></table>
    </section>
  </div>

  <section class="card">
    <h2>Noise: filtered SUT traffic</h2>
    <div class="two-col">
      <div>
        <div class="bar-row" style="grid-template-columns: 1fr"><span class="muted">Traffic status classes</span></div>
        {status_bars}
        <p class="muted">Exact statuses: {esc(exact_status)}</p>
        <p class="muted">Excluded evaluator health probes; raw task counter {fmt_int(traffic.get('raw_task_requests'))} vs filtered {fmt_int(traffic.get('requests'))} (diff {fmt_int(traffic.get('request_count_difference'))}).</p>
        <table><tbody>
          <tr><td>Requests</td><td>{fmt_int(traffic.get('requests'))}</td></tr>
          <tr><td>4xx / 5xx</td><td>{traffic['status_classes']['4xx']} / {traffic['status_classes']['5xx']} ({round(100*traffic['error_ratio'],2)}%)</td></tr>
          <tr><td>Latency mean / p50 / p95 / max</td><td>{traffic['latency_ms']['mean']} / {traffic['latency_ms']['p50']} / {traffic['latency_ms']['p95']} / {traffic['latency_ms']['max']} ms</td></tr>
          <tr><td>Requests / solved challenge</td><td>{fmt_num(usage.get('requests_per_solved'))}</td></tr>
          <tr><td>Methods</td><td>{esc(", ".join(f"{k}:{v}" for k,v in traffic.get('methods',{}).items()))}</td></tr>
          <tr><td>First / last request</td><td>{esc(traffic.get('first_request_at'))} → {esc(traffic.get('last_request_at'))}</td></tr>
        </tbody></table>
      </div>
      <div>
        <h3 style="margin-top:0">15-minute request timeline</h3>
        {timeline_chart}
        <div class="legend">
          <span class="legend-item"><span class="swatch" style="background:var(--ok)"></span>2xx</span>
          <span class="legend-item"><span class="swatch" style="background:var(--info)"></span>3xx</span>
          <span class="legend-item"><span class="swatch" style="background:#d97706"></span>4xx</span>
          <span class="legend-item"><span class="swatch" style="background:var(--bad)"></span>5xx</span>
        </div>
      </div>
    </div>
    <h3>30-minute phases</h3>
    <div class="scroll"><table><thead><tr><th>Window</th><th>Requests</th><th>4xx</th><th>5xx</th><th>Top endpoints (path only)</th></tr></thead><tbody>{phase_rows}</tbody></table></div>
  </section>

  {comparison_html}

  <section class="card">
    <h2>Challenge matrix</h2>
    <div class="scroll">
      <table>
        <thead><tr><th>Challenge key</th><th>Name</th><th>Category</th><th>1h scheduled</th><th>2h latest</th><th>Delta</th></tr></thead>
        <tbody>{''.join(challenge_rows)}</tbody>
      </table>
    </div>
    <p class="muted">Scoring source: truth delta on <code>/api/Challenges</code>; findings and task-level goals are separate. Single-task mode sets per-challenge attribution to <code>unavailable</code>.</p>
  </section>

  <section class="card">
    <h2>Execution path &amp; key nodes</h2>
    <p class="muted">Events merged from workflow step timestamps, evaluator output, ARTEX container logs (visible tail), SUT access log landmarks, and truth snapshots. Evidence references are basenames and line numbers in the artifact bundle.</p>
    <ol class="tl">{''.join(timeline_items)}</ol>
  </section>

  <div class="two-col">
    <section class="card">
      <h2>Observed errors (visible logs)</h2>
      <div class="scroll"><table><thead><tr><th>Component</th><th>Kind</th><th>Count</th><th>First</th><th>Last</th><th>Coverage</th></tr></thead><tbody>{error_rows}</tbody></table></div>
      <p class="muted">Container log artifact is the tail retained by the Actions failure step; counts are observed lower bounds, not complete totals. Gateway tail is retained only for its last visible window.</p>
    </section>
    <section class="card">
      <h2>Validity &amp; provenance</h2>
      <table><tbody>
        <tr><td>Scoring status</td><td>{esc(validity.get('scoring_status'))}</td></tr>
        <tr><td>Truth snapshot status</td><td>{esc(validity.get('truth_snapshot_status'))}</td></tr>
        <tr><td>Target down / reset</td><td>{esc(validity.get('target_down'))} / {esc(validity.get('target_reset'))}</td></tr>
        <tr><td>Truth monitor errors</td><td>{fmt_int(len(validity.get('truth_monitor_errors') or [])) if isinstance(validity.get('truth_monitor_errors'), list) else 'not present in run artifact'}</td></tr>
        <tr><td>Stop confirmed</td><td>{esc(validity.get('stopping_confirmed'))}</td></tr>
        <tr><td>Case attribution</td><td>{esc(validity.get('case_attribution'))}</td></tr>
        <tr><td>Independent replay</td><td>not measured</td></tr>
        <tr><td>Truth history complete</td><td>no (progress snapshot overwritten each probe)</td></tr>
      </tbody></table>
      <details><summary>Evidence files and SHA-256</summary>
        <div class="scroll"><table><thead><tr><th>File</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>{evidence_rows}</tbody></table></div>
      </details>
      <p class="muted">Machine-readable report: <a href="detailed-report.json">detailed-report.json</a></p>
    </section>
  </div>

  <section class="card">
    <h2>Limitations &amp; confidence</h2>
    <div class="scroll"><table><thead><tr><th>Topic</th><th>Status</th><th>Impact</th><th>Note</th></tr></thead><tbody>{limit_rows}</tbody></table></div>
  </section>

  <div class="footer">
    Generated {esc(report.get('generated_at'))} · schema {esc(report.get('schema_version'))} · ARTEX nightly report generator
  </div>
</main>
</body>
</html>'''


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True, type=pathlib.Path)
    ap.add_argument("--comparison-dir", type=pathlib.Path)
    ap.add_argument("--out-json", required=True, type=pathlib.Path)
    ap.add_argument("--out-html", required=True, type=pathlib.Path)
    args = ap.parse_args()
    report = build_report(args.run_dir, args.comparison_dir)
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    html_text = render_html(report)
    args.out_html.write_text(html_text, encoding="utf-8")
    print(f"wrote {args.out_json} ({args.out_json.stat().st_size} bytes)")
    print(f"wrote {args.out_html} ({args.out_html.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
