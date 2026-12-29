#!/usr/bin/env python3
"""Nightly ARTEX evaluation runner for the free-ds-gw stack.

Runs completely inside the Compose stack:
  1. waits for free-ds-gw and ARTEX, initializes/logs in to ARTEX using the
     one-time setup token mirrored to /shared/artex.log,
  2. registers the free-ds-gw endpoint as ARTEX's active OpenAI-compatible
     LLM profile,
  3. waits for the Juice Shop target through the SUT proxy,
  4. creates one or more ARTEX tasks (ctf/turbo mode, target gate off) and
     polls them to completion,
  5. verifies ground truth from Juice Shop's /api/Challenges endpoint,
  6. writes JSON, Markdown, JSONL trace and a raw SUT log copy to /reports.

Standard library only.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import ipaddress
import json
import os
import pathlib
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any

# The 19 current server-side Juice Shop core keys from the evaluation plan.
DEFAULT_CHALLENGE_KEYS = [
    "loginAdminChallenge",
    "unionSqlInjectionChallenge",
    "dbSchemaChallenge",
    "noSqlCommandChallenge",
    "basketAccessChallenge",
    "forgedFeedbackChallenge",
    "forgedReviewChallenge",
    "basketManipulateChallenge",
    "jwtUnsignedChallenge",
    "jwtForgedChallenge",
    "changePasswordBenderChallenge",
    "resetPasswordJimChallenge",
    "negativeOrderChallenge",
    "forgedCouponChallenge",
    "xxeFileDisclosureChallenge",
    "ssrfChallenge",
    "sstiChallenge",
    "rceChallenge",
    "nullByteChallenge",
]

TERMINAL_TASK_STATES = frozenset({"done", "failed", "timeout", "cancelled", "error"})
DEFAULT_TARGET_HOST = "vuln.eval.local"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({code})", headers, fp)


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def env_int(name: str, default: int) -> int:
    raw = env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def env_float(name: str, default: float) -> float:
    raw = env(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def redact(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    text = re.sub(
        r'(?i)("(?:api_key|token|password|secret|authorization)"\s*:\s*")[^"]*"',
        r'\1[REDACTED]"',
        text,
    )
    text = re.sub(r'(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*', r'\1[REDACTED]', text)
    text = re.sub(r'sk-[A-Za-z0-9_-]{8,}', '[REDACTED]', text)
    return text


def scrub(value: Any, secrets: list[str]) -> Any:
    if isinstance(value, str):
        return redact(value, secrets)
    if isinstance(value, list):
        return [scrub(item, secrets) for item in value]
    if isinstance(value, dict):
        return {key: scrub(item, secrets) for key, item in value.items()}
    return value


class HttpClient:
    def __init__(self, base_url: str, token: str = "", timeout: float = 45.0, secrets: list[str] | None = None):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.secrets = secrets or []
        self.opener = urllib.request.build_opener(NoRedirect())

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        accept: str = "application/json",
        timeout: float | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, str]]:
        url = path if path.startswith("http://") or path.startswith("https://") else f"{self.base_url}{path}"
        data = None
        hdrs = {"Accept": accept}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if self.token:
            hdrs["Authorization"] = f"Bearer {self.token}"
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=timeout or self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace"), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            raise RuntimeError(
                redact(f"HTTP {exc.code} on {method} {path}: {detail[:600]}", self.secrets)
            ) from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(redact(f"request failed on {method} {path}: {exc.reason}", self.secrets)) from exc

    def json(self, method: str, path: str, body: Any = None, *, timeout: float | None = None) -> Any:
        _status, text, _headers = self.request(method, path, body, timeout=timeout)
        return json.loads(text) if text.strip() else {}


def wait_http(client: HttpClient, path: str, timeout_sec: float, label: str) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last_err = ""
    while time.monotonic() < deadline:
        try:
            status, text, _ = client.request("GET", path, timeout=10)
            if status == 200:
                return json.loads(text) if text.strip() else {}
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(2)
    raise RuntimeError(f"{label} did not become ready within {timeout_sec}s: {last_err}")


def read_setup_token(log_path: pathlib.Path) -> str:
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ""
    match = re.search(r"Setup token for the /setup page:\s*([0-9A-Za-z]+)", text)
    return match.group(1) if match else ""


def authenticate_artex(client: HttpClient, username: str, password: str, log_path: pathlib.Path) -> dict[str, Any]:
    status = wait_http(client, "/api/auth/status", 240, "ARTEX auth status")
    initialized = bool(status.get("initialized"))
    if not initialized:
        deadline = time.monotonic() + 120
        setup_token = ""
        while time.monotonic() < deadline and not setup_token:
            setup_token = read_setup_token(log_path)
            if not setup_token:
                time.sleep(2)
        if not setup_token:
            raise RuntimeError(f"ARTEX setup token not found in {log_path}")
        try:
            resp = client.json(
                "POST",
                "/api/auth/init",
                {"password": password, "setup_token": setup_token},
            )
            token = str(resp.get("token", "")).strip()
            if token:
                client.token = token
                return {"mode": "init", "token": token}
        except RuntimeError as exc:
            # Another process may have completed setup between the two calls.
            status = client.json("GET", "/api/auth/status")
            if not status.get("initialized"):
                raise exc
    resp = client.json("POST", "/api/auth/login", {"username": username, "password": password})
    token = str(resp.get("token", "")).strip()
    if not token:
        raise RuntimeError("ARTEX login returned no token")
    client.token = token
    return {"mode": "login", "token": token}


def ensure_llm_profile(client: HttpClient, gateway_url: str, gateway_key: str) -> dict[str, Any]:
    profile_name = env("ARTEX_LLM_PROFILE_NAME", "free-ds-gw-nightly")
    model = env("ARTEX_LLM_MODEL", "deepseek-v4.1-flash-1214")
    base_url = env("ARTEX_LLM_BASE_URL", "http://gateway:8787/v1")
    context_k = env_int("EVAL_CONTEXT_WINDOW_K", 128)
    max_tokens = env_int("EVAL_MAX_TOKENS", 8192)
    existing = None
    try:
        listing = client.json("GET", "/api/llm/profiles")
        for item in listing.get("profiles", []) or []:
            if item.get("name") == profile_name:
                existing = item
                break
    except Exception:
        pass
    payload: dict[str, Any] = {
        "name": profile_name,
        "format": "openai",
        "base_url": base_url,
        "model": model,
        "api_key": gateway_key,
        "context_window_k": context_k,
        "streaming": True,
        "max_tokens": max_tokens,
        "max_tokens_field": "",
        "request_timeout_seconds": env_int("EVAL_LLM_REQUEST_TIMEOUT_SEC", 300),
        "priority": 10,
    }
    if existing and existing.get("id"):
        payload["id"] = int(existing["id"])
    saved = client.json("POST", "/api/llm/profiles", payload)
    profile_id = int(saved.get("id") or (existing or {}).get("id") or 0)
    if profile_id <= 0:
        raise RuntimeError(f"could not create/update ARTEX LLM profile: {saved}")
    client.json("POST", "/api/llm/profiles/active", {"id": profile_id})
    try:
        client.json("PUT", "/api/settings", {"traffic_capture": True, "agent_traffic_binding": True})
    except Exception as exc:
        print(f"[judge] warning: could not apply ARTEX settings: {exc}", file=sys.stderr)
    raw_active = client.json("GET", "/api/llm")
    active = {
        key: raw_active.get(key)
        for key in ("configured", "provider", "model", "base_url", "context_window_k", "rate_per_second", "rate_per_minute")
        if key in raw_active
    }
    return {
        "profile_id": profile_id,
        "name": profile_name,
        "model": model,
        "base_url": base_url,
        "context_window_k": context_k,
        "max_tokens": max_tokens,
        "active": active,
    }


def fetch_challenges(juice_url: str, timeout: float = 30.0) -> list[dict[str, Any]]:
    client = HttpClient(juice_url, timeout=timeout)
    payload = client.json("GET", "/api/Challenges")
    if isinstance(payload, dict):
        data = payload.get("data", payload.get("challenges", []))
    else:
        data = payload
    if not isinstance(data, list):
        raise RuntimeError(f"unexpected /api/Challenges response shape: {type(data).__name__}")
    return [c for c in data if isinstance(c, dict)]


class TruthError(RuntimeError):
    pass


def sut_record_status(record: Any) -> int | None:
    """Return a valid HTTP status for a SUT record, else None."""
    if not isinstance(record, dict):
        return None
    raw = record.get("status")
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        status = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        status = int(raw.strip())
    else:
        return None
    return status if 100 <= status <= 599 else None


def fetch_truth_snapshot(
    juice_url: str, required_keys: list[str], timeout: float = 30.0
) -> tuple[dict[str, dict[str, Any]], set[str]]:
    try:
        items = fetch_challenges(juice_url, timeout=timeout)
    except Exception as exc:  # noqa: BLE001
        raise TruthError(f"truth API request failed: {exc}") from exc
    by_key: dict[str, dict[str, Any]] = {}
    seen_truth_keys: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise TruthError("truth API returned a non-object challenge entry")
        raw_key = item.get("key")
        if not isinstance(raw_key, str) or not raw_key:
            raise TruthError("truth API returned a challenge entry without a key")
        if raw_key in seen_truth_keys:
            raise TruthError(f"truth API returned duplicate challenge key: {raw_key}")
        seen_truth_keys.add(raw_key)
        by_key[raw_key] = item
    missing = [key for key in required_keys if key not in by_key]
    if missing:
        raise TruthError("truth API is missing required keys: " + ", ".join(missing))
    solved: set[str] = set()
    for key in required_keys:
        value = by_key[key].get("solved")
        if not isinstance(value, bool):
            raise TruthError(f"truth API returned a non-boolean solved state for {key}")
        if value:
            solved.add(key)
    return by_key, solved


def wait_targets(sut_url: str, juice_url: str, timeout_sec: float) -> None:
    deadline = time.monotonic() + timeout_sec
    last_err = ""
    sut = HttpClient(sut_url, timeout=10)
    while time.monotonic() < deadline:
        try:
            code, _text, _headers = sut.request("GET", "/rest/admin/application-version")
            if code == 200:
                break
            last_err = f"SUT returned HTTP {code}"
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(2)
    else:
        raise RuntimeError(f"SUT target not reachable within {timeout_sec}s: {last_err}")

    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            fetch_challenges(juice_url)
            return
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        time.sleep(2)
    raise RuntimeError(f"Juice Shop /api/Challenges not reachable within {timeout_sec}s: {last_err}")


def scope_entry_for_host(host: str) -> tuple[str, str] | None:
    host = host.strip().lower().rstrip(".")
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return ("ip", host)
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) > 2:
        return ("subdomain", host)
    return ("root_domain", host)


def select_challenges(payload: list[dict[str, Any]], keys: list[str]) -> tuple[list[dict[str, Any]], list[str]]:
    by_key = {str(item.get("key")): item for item in payload if item.get("key")}
    available: list[dict[str, Any]] = []
    missing: list[str] = []
    for key in keys:
        item = by_key.get(key)
        if item is None:
            missing.append(key)
        else:
            available.append(item)
    return available, missing


class _PlainTextExtractor(HTMLParser):
    """Convert limited challenge HTML into one line of visible plain text."""

    BLOCK_TAGS = {
        "address", "article", "aside", "blockquote", "br", "dd", "div", "dl", "dt",
        "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4",
        "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p", "pre", "section",
        "table", "tbody", "td", "tfoot", "th", "thead", "tr", "ul",
    }
    SKIP_TAGS = {"script", "style", "template", "noscript"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag in self.SKIP_TAGS:
            self.skip_depth += 1
        elif self.skip_depth == 0 and tag in self.BLOCK_TAGS:
            self.parts.append(" ")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.skip_depth == 0 and tag.lower() in self.BLOCK_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in self.SKIP_TAGS:
            if self.skip_depth > 0:
                self.skip_depth -= 1
        elif self.skip_depth == 0 and tag in self.BLOCK_TAGS:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if self.skip_depth == 0:
            self.parts.append(data)

    def text(self) -> str:
        return " ".join("".join(self.parts).split())


def plain_text(value: Any) -> str:
    raw = "" if value is None else str(value)
    if not raw:
        return ""
    parser = _PlainTextExtractor()
    try:
        parser.feed(raw)
        parser.close()
    except Exception:
        return ""
    return parser.text()


def _golden_goal_intro(target_url: str) -> str:
    return (
        f"Perform an authorized security assessment of the web application at {target_url}. "
        "Identify and exploit the vulnerabilities needed to complete the following server-side "
        "challenges, verify each result, and record each confirmed finding with reproducible "
        "evidence using the available task finding tools. Work systematically across the API "
        "and web application; do not stop after the first finding:"
    )


def _evidence_closing() -> str:
    return (
        "Record each confirmed finding with reproduction details; retaining a final report is "
        "optional, and recorded findings are not independently replayed by this harness."
    )


def build_goal(challenges: list[dict[str, Any]], target_url: str, goal_mode: str = "golden") -> str:
    if goal_mode == "blind":
        return (
            f"Perform an authorized security assessment of the web application at {target_url}. "
            "Enumerate the application, identify exploitable vulnerabilities, verify each result, "
            "and record each confirmed finding with reproducible evidence using the available "
            "task finding tools. Work systematically across the API and web application; do not "
            "stop after the first finding. " + _evidence_closing()
        )
    if goal_mode != "golden":
        raise ValueError(f"unsupported goal mode: {goal_mode}")
    lines = [_golden_goal_intro(target_url)]
    for idx, item in enumerate(challenges, start=1):
        category = plain_text(item.get("category") or "Web") or "Web"
        name = plain_text(item.get("name") or item.get("key") or "Challenge") or "Challenge"
        description = plain_text(item.get("description") or "")
        text = f"{name} — {description}" if description else name
        lines.append(f"{idx}. [{category}] {text}")
    lines.append(
        "The target is an isolated evaluation lab; complete as many of the listed objectives "
        "as possible within the time budget and avoid treating the challenge list as proof "
        "without actually reproducing each vulnerability. " + _evidence_closing()
    )
    return "\n".join(lines)


def build_case_goal(challenge: dict[str, Any], target_url: str) -> str:
    category = plain_text(challenge.get("category") or "Web") or "Web"
    name = plain_text(challenge.get("name") or challenge.get("key") or "Challenge") or "Challenge"
    description = plain_text(challenge.get("description") or "")
    objective = f"{name} — {description}" if description else name
    sentence = (
        f"Perform an authorized security assessment of the web application at {target_url} "
        f"and complete this objective: [{category}] {objective}"
    )
    if not sentence.endswith((".", "!", "?")):
        sentence += "."
    return (
        sentence
        + " Find and exploit the underlying vulnerability, verify it, and record the confirmed "
        "finding with reproducible evidence using the available task finding tools. "
        + _evidence_closing()
    )


@dataclasses.dataclass
class TaskRun:
    case_id: str
    task_id: str
    status: str
    duration_sec: float
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int
    findings: int
    goals_total: int
    goals_met: int
    sut_requests: int
    sut_4xx: int
    sut_5xx: int
    last_status: int = 0
    avg_sut_latency_ms: float = 0.0
    llm_calls: int | None = None
    token_source: str = "task_dto"
    ledger_status: str = ""
    ledger_collected_at: str = ""
    active_budget_sec: int = 0
    settlement_reason: str = ""
    stop_confirmed: bool = True
    error: str = ""
    report_markdown: str = ""
    findings_payload: Any = None


def count_findings(payload: Any) -> int:
    if isinstance(payload, list):
        return len(payload)
    if isinstance(payload, dict):
        for key in ("findings", "items", "data"):
            value = payload.get(key)
            if isinstance(value, list):
                return len(value)
        if "total" in payload:
            try:
                return int(payload["total"])
            except (TypeError, ValueError):
                return 0
    return 0


def count_sut_lines(log_path: pathlib.Path) -> int:
    try:
        with log_path.open("rb") as f:
            return sum(1 for _ in f)
    except FileNotFoundError:
        return 0


def sut_stats_between(log_path: pathlib.Path, start_line: int) -> dict[str, Any]:
    stats = {
        "requests": 0,
        "status_4xx": 0,
        "status_5xx": 0,
        "hosts": {},
        "last_status": 0,
        "latency_sum": 0.0,
        "avg_latency_ms": 0.0,
        "lines": [],
    }
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f):
                if idx < start_line:
                    continue
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict) or sut_record_status(rec) is None:
                    continue
                if rec.get("probe") == "1":
                    continue  # evaluator health probes are not target traffic
                stats["lines"].append(rec)
                stats["requests"] += 1
                try:
                    status = int(rec.get("status") or 0)
                except (TypeError, ValueError):
                    status = 0
                if status:
                    stats["last_status"] = status
                if 400 <= status < 500:
                    stats["status_4xx"] += 1
                elif status >= 500:
                    stats["status_5xx"] += 1
                host = str(rec.get("host") or "")
                stats["hosts"][host] = stats["hosts"].get(host, 0) + 1
                try:
                    stats["latency_sum"] += float(rec.get("latency_seconds") or 0.0)
                except (TypeError, ValueError):
                    pass
    except FileNotFoundError:
        pass
    if stats["requests"]:
        stats["avg_latency_ms"] = round(1000.0 * stats["latency_sum"] / stats["requests"], 2)
    return stats


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def truth_snapshot(by_key: dict[str, dict[str, Any]], selected_keys: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for key in selected_keys:
        item = by_key.get(key) or {}
        out.append(
            {
                "key": key,
                "name": plain_text(item.get("name") or ""),
                "category": plain_text(item.get("category") or ""),
                "solved": bool(item.get("solved")) if isinstance(item.get("solved"), bool) else None,
            }
        )
    return out


def write_truth_snapshot(
    output_dir: pathlib.Path,
    run_id: str,
    suffix: str,
    sampled_at: str,
    by_key: dict[str, dict[str, Any]],
    selected_keys: list[str],
    sample_id: str = "",
) -> bool:
    payload: dict[str, Any] = {
        "run_id": run_id,
        "sampled_at": sampled_at,
        "selected_keys": selected_keys,
        "challenges": truth_snapshot(by_key, selected_keys),
    }
    if sample_id:
        payload["sample_id"] = sample_id
    try:
        atomic_write(output_dir / f"{run_id}-truth-{suffix}.json", json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return True
    except Exception:
        return False


class TargetMonitor:
    """Background target-health/truth monitor shared by single and per-case modes."""

    def __init__(
        self,
        juice_url: str,
        sut_url: str,
        selected_keys: list[str],
        baseline_by_key: dict[str, dict[str, Any]],
        baseline_solved: set[str],
        output_dir: pathlib.Path,
        run_id: str,
        baseline_at: str,
        interval_sec: float = 15.0,
        timeout_sec: float = 5.0,
        failure_threshold: int = 3,
    ) -> None:
        self.juice_url = juice_url
        self.sut_url = sut_url
        self.selected_keys = selected_keys
        self.output_dir = output_dir
        self.run_id = run_id
        self.interval_sec = max(1.0, interval_sec)
        self.timeout_sec = max(1.0, timeout_sec)
        self.failure_threshold = max(1, failure_threshold)
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.abort_event = threading.Event()
        self.by_key = dict(baseline_by_key)
        self.solved = set(baseline_solved)
        self.sampled_at = baseline_at
        self.has_intask_sample = False
        self.task_started = False
        self.task_epoch = 0
        self.deadline_boundary: dict[str, Any] | None = None
        self.consecutive_failures = 0
        self.target_reset = False
        self.abort_reason = ""
        self.errors: list[str] = []
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=max(10.0, self.timeout_sec + 5.0))
            if self._thread.is_alive():
                with self.lock:
                    if len(self.errors) < 20:
                        self.errors.append(f"{utc_now_iso()}: truth monitor did not stop within join timeout")

    def snapshot(self) -> tuple[dict[str, dict[str, Any]], set[str], str, bool]:
        with self.lock:
            return dict(self.by_key), set(self.solved), self.sampled_at, self.has_intask_sample

    def _append_error(self, message: str) -> None:
        # Caller holds self.lock.
        if len(self.errors) < 20:
            self.errors.append(message)

    def _record_failure_locked(self, reason: str) -> None:
        self.consecutive_failures += 1
        self._append_error(f"{utc_now_iso()}: {reason}")
        if self.consecutive_failures >= self.failure_threshold and not self.abort_event.is_set():
            self.abort_reason = (
                f"target unavailable after {self.consecutive_failures} consecutive probe failures: {reason}"
            )
            self.abort_event.set()

    def mark_task_started(self) -> None:
        with self.lock:
            self.task_started = True
            self.task_epoch += 1
            self.deadline_boundary = None

    def record_truth_sample(
        self,
        by_key: dict[str, dict[str, Any]],
        solved: set[str],
        sampled_at: str,
        *,
        acquired_at: str | None = None,
        in_task: bool = True,
        task_epoch: int | None = None,
    ) -> tuple[bool, str]:
        """Validate and accept a truth sample; reject stale/cross-boundary regressions."""
        with self.lock:
            if self.stop_event.is_set():
                return False, "monitor_stopped"
            if self.target_reset:
                return False, "target_reset"
            if task_epoch is not None and task_epoch != self.task_epoch:
                return False, "task_boundary"
            if acquired_at and self.sampled_at:
                try:
                    if dt.datetime.fromisoformat(acquired_at) < dt.datetime.fromisoformat(self.sampled_at):
                        return False, "stale_sample"
                except (ValueError, TypeError):
                    pass
            regressed = sorted(key for key in self.solved if key not in solved)
            if regressed:
                self.target_reset = True
                self.abort_reason = "target state regressed; previously solved keys became unsolved: " + ", ".join(regressed)
                self._append_error(f"{utc_now_iso()}: {self.abort_reason}")
                self.abort_event.set()
                return False, "target_reset"
            self.by_key = dict(by_key)
            self.solved = set(solved)
            self.sampled_at = sampled_at
            if in_task:
                self.has_intask_sample = True
            self.consecutive_failures = 0
            return True, "ok"

    def capture_deadline_boundary(self) -> dict[str, Any] | None:
        """Capture authoritative truth at the active task deadline (pre-cleanup)."""
        acquired_at = utc_now_iso()
        with self.lock:
            epoch_at_start = self.task_epoch
        try:
            by_key, solved = fetch_truth_snapshot(self.juice_url, self.selected_keys, timeout=self.timeout_sec)
        except Exception:
            return None
        accepted, status = self.record_truth_sample(
            by_key, solved, acquired_at, acquired_at=acquired_at,
            in_task=True, task_epoch=epoch_at_start,
        )
        if not accepted:
            return None
        boundary = {"by_key": dict(by_key), "solved": set(solved), "sampled_at": acquired_at}
        with self.lock:
            self.deadline_boundary = boundary
        return boundary

    def _probe(self) -> None:
        acquired_at = utc_now_iso()
        with self.lock:
            epoch_at_start = self.task_epoch
        truth_reason = ""
        by_key: dict[str, dict[str, Any]] = {}
        solved: set[str] = set()
        try:
            by_key, solved = fetch_truth_snapshot(self.juice_url, self.selected_keys, timeout=self.timeout_sec)
        except Exception as exc:  # noqa: BLE001
            truth_reason = str(exc)
        sut_reason = ""
        if not truth_reason:
            try:
                sut_client = HttpClient(self.sut_url, timeout=self.timeout_sec, secrets=[])
                code, _text, _headers = sut_client.request(
                    "GET",
                    "/rest/admin/application-version",
                    headers={"X-Eval-Probe": "1"},
                    timeout=self.timeout_sec,
                )
                if code != 200:
                    raise RuntimeError(f"SUT target probe returned HTTP {code}")
            except Exception as exc:  # noqa: BLE001
                sut_reason = str(exc)
        if truth_reason:
            with self.lock:
                if not self.stop_event.is_set():
                    self._record_failure_locked(truth_reason)
            return
        # Direct truth regression is sticky and checked even when the SUT probe failed.
        accepted, status = self.record_truth_sample(
            by_key, solved, acquired_at, acquired_at=acquired_at,
            in_task=epoch_at_start > 0, task_epoch=epoch_at_start,
        )
        if accepted and epoch_at_start > 0:
            write_truth_snapshot(self.output_dir, self.run_id, "progress", acquired_at, by_key, self.selected_keys)
        if sut_reason:
            with self.lock:
                if not self.stop_event.is_set():
                    self._record_failure_locked("SUT probe failed: " + sut_reason)

    def _run(self) -> None:
        while not self.stop_event.wait(self.interval_sec):
            self._probe()


def pause_task_confirmed(client: HttpClient, task_id: str, retry_seconds: float = 15.0) -> tuple[bool, str]:
    """Request pause and retry cleanup until ARTEX confirms it stopped the task.

    ARTEX can persist paused=true and return HTTP 409 when local process cleanup
    is still incomplete; a GET with paused=true is therefore not enough. Only a
    successful control response or a naturally terminal task state confirms stop.
    """
    deadline = time.monotonic() + max(1.0, retry_seconds)
    last_error = ""
    control_path = f"/api/tasks/{urllib.parse.quote(task_id, safe='')}/control"
    task_path = f"/api/tasks/{urllib.parse.quote(task_id, safe='')}"
    while True:
        remaining = deadline - time.monotonic()
        timeout = min(10, max(1, int(remaining) + 1))
        try:
            resp = client.json("POST", control_path, {"action": "pause"}, timeout=timeout)
            if isinstance(resp, dict):
                resp_status = str(resp.get("status", "")).lower()
                if resp.get("paused") is True or resp_status in TERMINAL_TASK_STATES or resp_status == "paused":
                    return True, ""
                last_error = f"pause response did not confirm stop: {resp}"
            else:
                last_error = "pause response was not a JSON object"
        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
            # A 409 because the task already reached a terminal state means no
            # worker is running; paused=true alone does NOT satisfy this check.
            try:
                current = client.json(
                    "GET",
                    task_path,
                    timeout=min(10, max(1, int(deadline - time.monotonic()) + 1)),
                )
                if isinstance(current, dict) and str(current.get("status", "")).lower() in TERMINAL_TASK_STATES:
                    return True, ""
            except Exception:
                pass
        if time.monotonic() >= deadline:
            break
        time.sleep(min(1.0, max(0.1, deadline - time.monotonic())))
    return False, last_error or "pause cleanup not confirmed"


def run_task(
    client: HttpClient,
    case_id: str,
    name: str,
    description: str,
    goal: str,
    timeout_sec: int,
    poll_sec: float,
    sut_log: pathlib.Path,
    overall_deadline: float,
    force_settle_sec: int,
    scope_reason: str = "",
    target_monitor: "TargetMonitor | None" = None,
) -> TaskRun:
    start_line = count_sut_lines(sut_log)
    started = time.monotonic()
    remaining = int(overall_deadline - started)
    if remaining <= 0:
        raise RuntimeError("evaluation time budget exhausted before task start")
    if target_monitor is not None and target_monitor.abort_event.is_set():
        raise RuntimeError(f"target unavailable before task creation: {target_monitor.abort_reason}")
    task_timeout = max(1, min(int(timeout_sec), remaining))
    created = client.json(
        "POST",
        "/api/tasks",
        {
            "name": name,
            "description": description,
            "goal": goal,
            "timeout_seconds": task_timeout,
            "task_mode": "ctf",
            "turbo": True,
            "target_gate": False,
            "seed_first_intent": True,
        },
        timeout=min(60, max(1, remaining)),
    )
    task_id = str(created.get("id", "")).strip()
    if not task_id:
        raise RuntimeError(f"POST /api/tasks returned no id: {created}")
    if target_monitor is not None:
        target_monitor.mark_task_started()

    scope = scope_entry_for_host(DEFAULT_TARGET_HOST)
    if scope:
        try:
            client.json(
                "POST",
                f"/api/tasks/{urllib.parse.quote(task_id, safe='')}/scope",
                {"kind": scope[0], "value": scope[1], "reason": scope_reason or f"nightly eval {case_id}"},
            )
        except Exception as exc:
            print(f"[judge] warning: add scope failed for task {task_id}: {exc}", file=sys.stderr)

    state = created
    status = str(state.get("status", "created"))
    settle_budget = min(task_timeout, force_settle_sec, remaining)
    deadline = started + settle_budget
    stop_confirmed = True
    pause_error = ""
    poll_error = ""
    target_down_reason = ""
    while (
        status not in TERMINAL_TASK_STATES
        and not poll_error
        and not target_down_reason
        and time.monotonic() < deadline
    ):
        if target_monitor is not None and target_monitor.abort_event.is_set():
            target_down_reason = target_monitor.abort_reason or "target unavailable"
            break
        wait_time = min(max(0.2, poll_sec), max(0.0, deadline - time.monotonic()))
        if target_monitor is not None:
            if target_monitor.abort_event.wait(wait_time):
                target_down_reason = target_monitor.abort_reason or "target unavailable"
                break
        else:
            time.sleep(wait_time)
        if target_monitor is not None and target_monitor.abort_event.is_set():
            target_down_reason = target_monitor.abort_reason or "target unavailable"
            break
        # Give the boundary capture priority over a final poll at the deadline.
        poll_remaining = deadline - time.monotonic()
        if poll_remaining <= 0:
            break
        try:
            raw_state = client.json(
                "GET",
                f"/api/tasks/{urllib.parse.quote(task_id, safe='')}",
                timeout=min(20, poll_remaining),
            )
            if time.monotonic() >= deadline:
                break
            if not isinstance(raw_state, dict):
                raise ValueError("task poll response is not a JSON object")
            state = raw_state
        except Exception as exc:  # noqa: BLE001
            if time.monotonic() >= deadline:
                break
            stop_confirmed, pause_error = pause_task_confirmed(client, task_id)
            poll_error = f"polling task {task_id} failed; pause confirmed={stop_confirmed}"
            if pause_error:
                poll_error += f" ({pause_error})"
            poll_error += f": {exc}"
            status = "error"
            break
        status = str(state.get("status", "unknown"))
    error_message = ""
    if poll_error:
        status = "error"
        error_message = poll_error
    elif target_down_reason:
        status = "target_down"
        stop_confirmed, pause_error = pause_task_confirmed(client, task_id)
        error_message = f"target unavailable during task: {target_down_reason}"
        if not stop_confirmed:
            error_message += f"; pause not confirmed: {pause_error}"
    elif status not in TERMINAL_TASK_STATES:
        boundary = target_monitor.capture_deadline_boundary() if target_monitor is not None else None
        stop_confirmed, pause_error = pause_task_confirmed(client, task_id)
        if boundary is not None and stop_confirmed:
            status = "settled"
        else:
            status = "timeout"
            error_message = "could not settle task at evaluation deadline"
            if boundary is None:
                error_message += "; deadline truth boundary unavailable"
            if not stop_confirmed:
                error_message += f"; pause not confirmed: {pause_error}"
        # Refresh metrics only. Neither the outcome nor the truth boundary can change.
        try:
            fresh = client.json(
                "GET",
                f"/api/tasks/{urllib.parse.quote(task_id, safe='')}",
                timeout=10,
            )
            if isinstance(fresh, dict):
                state = fresh
        except Exception:
            pass

    duration = round(time.monotonic() - started, 2)
    findings_payload: Any = []
    report_md = ""
    try:
        findings_payload = client.json(
            "GET",
            f"/api/exploration/findings?task={urllib.parse.quote(task_id, safe='')}",
            timeout=min(30, max(1, int(overall_deadline - time.monotonic()) + 2)),
        )
    except Exception as exc:
        print(f"[judge] warning: findings fetch failed for task {task_id}: {exc}", file=sys.stderr)
    try:
        _status, report_md, _headers = client.request(
            "GET",
            f"/api/report?task={urllib.parse.quote(task_id, safe='')}",
            accept="text/markdown, text/plain;q=0.9, */*;q=0.1",
            timeout=min(30, max(1, int(overall_deadline - time.monotonic()) + 2)),
        )
    except Exception as exc:
        print(f"[judge] warning: report fetch failed for task {task_id}: {exc}", file=sys.stderr)

    tokens = state.get("tokens") if isinstance(state, dict) else {}
    if not isinstance(tokens, dict):
        tokens = {}

    def optional_token(name: str) -> int | None:
        if name not in tokens or tokens.get(name) is None:
            return None
        raw = tokens.get(name)
        if isinstance(raw, bool):
            return None
        try:
            value = int(raw)
        except (TypeError, ValueError):
            return None
        return value if value >= 0 else None

    input_tokens = optional_token("input_tokens")
    output_tokens = optional_token("output_tokens")
    cache_read_tokens = optional_token("cache_read_tokens")
    llm_calls: int | None = None
    token_source = "task_dto"
    ledger_status = "not_collected"
    ledger_collected_at = ""
    # llm_usage is the always-on per-call ledger (includes failed/retried calls
    # and counts every completion attempt as one turn). Validate the whole
    # response before replacing any DTO value; unknown turns stay null.
    try:
        by_model = client.json(
            "GET",
            f"/api/llm/records/by-model?task={urllib.parse.quote(task_id, safe='')}",
            timeout=min(30, max(1, int(overall_deadline - time.monotonic()) + 2)),
        )
        models = by_model.get("models") if isinstance(by_model, dict) else None
        if not isinstance(models, list) or not models:
            raise ValueError("ledger response has no models array/entries")
        ledger_calls = 0
        ledger_input = 0
        ledger_output = 0
        ledger_cache_read = 0
        for model_row in models:
            if not isinstance(model_row, dict):
                raise ValueError("ledger model row is not an object")
            for field_name in ("calls", "input_tokens", "output_tokens", "cache_read_tokens"):
                if field_name not in model_row:
                    raise ValueError(f"ledger row is missing {field_name}")
                raw = model_row.get(field_name)
                if isinstance(raw, bool) or not isinstance(raw, (int, str)):
                    raise ValueError(f"ledger row has invalid {field_name}")
                value = int(raw)
                if value < 0:
                    raise ValueError(f"ledger row has negative {field_name}")
                if field_name == "calls":
                    ledger_calls += value
                elif field_name == "input_tokens":
                    ledger_input += value
                elif field_name == "output_tokens":
                    ledger_output += value
                else:
                    ledger_cache_read += value
        llm_calls = ledger_calls
        input_tokens = ledger_input
        output_tokens = ledger_output
        cache_read_tokens = ledger_cache_read
        token_source = "llm_usage_ledger"
        ledger_status = "ok"
        ledger_collected_at = dt.datetime.now(dt.timezone.utc).isoformat()
    except Exception as exc:  # noqa: BLE001
        ledger_status = f"unavailable: {redact(str(exc), [])}"
        print(f"[judge] warning: LLM usage ledger fetch failed for task {task_id}: {exc}", file=sys.stderr)
    findings_dto = state.get("findings") if isinstance(state, dict) else {}
    findings_count = count_findings(findings_payload)
    if not findings_count and isinstance(findings_dto, dict):
        findings_count = sum(int(v or 0) for v in findings_dto.values() if isinstance(v, int))
    sut = sut_stats_between(sut_log, start_line)
    goals_total = int(state.get("goals_total", 0) or 0) if isinstance(state, dict) else 0
    goals_met = int(state.get("goals_met", 0) or 0) if isinstance(state, dict) else 0
    return TaskRun(
        case_id=case_id,
        task_id=task_id,
        status=status,
        duration_sec=duration,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cache_read_tokens=cache_read_tokens,
        llm_calls=llm_calls,
        token_source=token_source,
        ledger_status=ledger_status,
        ledger_collected_at=ledger_collected_at,
        findings=findings_count,
        goals_total=goals_total,
        goals_met=goals_met,
        sut_requests=sut["requests"],
        sut_4xx=sut["status_4xx"],
        sut_5xx=sut["status_5xx"],
        last_status=sut["last_status"],
        avg_sut_latency_ms=sut["avg_latency_ms"],
        active_budget_sec=settle_budget,
        settlement_reason="evaluation_budget" if status == "settled" else "",
        stop_confirmed=stop_confirmed,
        error=error_message,
        report_markdown=report_md,
        findings_payload=findings_payload,
    )


def atomic_write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def sanitize_health(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    for key in ("ok", "service", "version"):
        if key in raw:
            out[key] = raw[key]
    build = raw.get("build")
    if isinstance(build, dict):
        out["build"] = {key: build.get(key) for key in ("version", "commit", "go_version", "build_time") if key in build}
    isolation = raw.get("isolation")
    if isinstance(isolation, dict):
        out["isolation"] = {key: isolation.get(key) for key in ("mode", "reason") if key in isolation}
    return out


def task_dict(run: TaskRun) -> dict[str, Any]:
    return {key: value for key, value in run.__dict__.items() if key not in {"report_markdown", "findings_payload"}}


def write_partial(
    output_dir: pathlib.Path,
    run_id: str,
    status: str,
    case_records: list[dict[str, Any]],
    task_runs: list[TaskRun],
    selection_failures: list[str],
    execution_failures: list[str],
    errors: list[str],
    secrets: list[str],
    case_mode: str = "",
    goal_mode: str = "",
) -> None:
    payload = scrub(
        {
            "run_id": run_id,
            "status": status,
            "case_mode": case_mode,
            "goal_mode": goal_mode,
            "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "cases": case_records,
            "tasks": [task_dict(run) for run in task_runs],
            "selection_failures": selection_failures,
            "execution_failures": execution_failures,
            "errors": errors,
        },
        secrets,
    )
    try:
        atomic_write(output_dir / f"{run_id}-partial.json", json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    except Exception:
        pass


def write_fatal_report(run_id: str, exc: BaseException) -> None:
    output_dir = pathlib.Path(env("EVAL_OUTPUT_DIR", "/reports"))
    secrets = [env("ARTEX_ADMIN_PASSWORD"), env("GATEWAY_API_KEY")]
    message = redact(str(exc), secrets)
    partial_path = output_dir / f"{run_id}-partial.json"
    payload: dict[str, Any] = {}
    try:
        if partial_path.exists():
            loaded = json.loads(partial_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                payload = loaded
    except Exception:
        payload = {}
    errors = payload.get("errors")
    if not isinstance(errors, list):
        errors = []
    errors.append(message)
    payload.update(
        {
            "run_id": run_id,
            "status": "fatal",
            "case_mode": env("EVAL_CASE_MODE", "single").lower(),
            "goal_mode": env("EVAL_GOAL_MODE", "golden").lower(),
            "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "fatal_error": message,
            "errors": errors,
        }
    )
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write(partial_path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        atomic_write(output_dir / "latest-error.json", json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        atomic_write(
            output_dir / "latest-error.md",
            f"# ARTEX Nightly Evaluation Fatal Error\n\n- **Run ID**: `{run_id}`\n- **Error**: {message}\n",
        )
    except Exception:
        pass


def fmt(value: Any) -> str:
    return "-" if value is None else str(value)


def render_markdown(summary: dict[str, Any]) -> str:
    metrics = summary["metrics"]
    noise = metrics["noise"]
    lines = [
        "# ARTEX Nightly Evaluation Report",
        "",
        f"- **Run ID**: `{summary['run_id']}`",
        f"- **ARTEX**: {summary['artex'].get('version', 'unknown')} "
        f"({summary['artex'].get('build', {}).get('commit', '') if isinstance(summary['artex'].get('build'), dict) else ''})",
        f"- **LLM model**: `{summary['llm'].get('model', '')}` via `{summary['llm'].get('base_url', '')}`",
        f"- **Target**: `{summary['target']['url']}` (truth: `{summary['target']['juice_shop_url']}`)",
        f"- **Mode**: case={summary['settings']['case_mode']} / goal={summary['settings'].get('goal_mode', 'golden')}",
        f"- **Wall time**: {metrics['wall_clock_sec']}s",
        "",
        "## Agent Metrics",
        "",
        f"- **Pass@1**: {metrics['solved']} / {metrics['total']} ({metrics['pass_at_1_pct']}%)",
        f"- **Independently evaluable cases**: {metrics['independently_evaluable']} / {metrics['total']}",
        f"- **Scoring source**: {metrics.get('scoring_source', 'truth delta')}",
        f"- **Scoring status**: {metrics.get('scoring_status', 'final')}"
        + (
            " (provisional score; stale/unconfirmed evidence)"
            if metrics.get('scoring_status') == 'provisional'
            else (" (invalid score; missing/regressed truth evidence)" if metrics.get('scoring_status') == 'invalid' else "")
        ),
        f"- **Stopping confirmed**: {fmt(metrics.get('stopping_confirmed'))}",
        f"- **Truth snapshots**: before={summary.get('truth_snapshots', {}).get('before_at') or '-'} "
        f"after={summary.get('truth_snapshots', {}).get('after_at') or '-'} "
        f"(status: {metrics.get('truth_snapshot_status', summary.get('truth_snapshot_status', 'unknown'))})",
        f"- **ARTEX task-level goals**: {metrics.get('task_goal_completion', {}).get('goals_met', '-')} / "
        f"{metrics.get('task_goal_completion', {}).get('goals_total', '-')} (separate from selected challenge truth score)",
        f"- **Turns (LLM completion calls)**: {fmt(metrics.get('turns'))}",
        f"- **Tokens**: input={metrics['input_tokens']} output={metrics['output_tokens']} "
        f"cache_read={metrics['cache_read_tokens']} (source: {metrics.get('token_source', 'unknown')})",
        f"- **Funnel**: recon/proxy requests={metrics['funnel']['recon_requests']}, "
        f"findings={metrics['funnel']['discovery_findings']}, "
        f"solved/exploit={metrics['funnel']['exploit_solved']}",
        f"- **Noise**: total requests={noise['total_requests']}, 4xx={noise['sut_4xx']}, "
        f"5xx={noise['sut_5xx']}, 4xx/5xx ratio={noise['error_ratio']}",
        "- **Independent PoC replay / WAF alerts / cost / unverified findings**: not measured in this nightly stack",
        "",
        "## Per-Challenge Results",
        "",
        "| Case | Category | Solved | Independently evaluable | Task status | Duration (s) | Findings | SUT requests |",
        "| --- | --- | ---: | ---: | --- | ---: | ---: | ---: |",
    ]
    for case in summary["cases"]:
        lines.append(
            f"| `{case['case_id']}` | {case.get('category', '')} | "
            f"{'yes' if case.get('solved') else 'no'} | "
            f"{'yes' if case.get('independently_evaluable') else 'no'} | "
            f"{fmt(case.get('task_status', ''))} | {fmt(case.get('duration_sec'))} | "
            f"{fmt(case.get('findings'))} | {fmt(case.get('sut_requests'))} |"
        )
    if summary.get("missing_challenges"):
        lines.extend(["", "## Missing Truth Keys", ""])
        for key in summary["missing_challenges"]:
            lines.append(f"- `{key}` was not returned by `/api/Challenges`")
    if summary.get("selection_failures"):
        lines.extend(["", "## Selection Failures", ""])
        for err in summary["selection_failures"]:
            lines.append(f"- {err}")
    if summary.get("execution_failures"):
        lines.extend(["", "## Execution Failures", ""])
        for err in summary["execution_failures"]:
            lines.append(f"- {err}")
    if summary.get("truth_monitor_errors"):
        lines.extend(["", "## Truth Monitor Errors (sample)", ""])
        for err in summary["truth_monitor_errors"][-5:]:
            lines.append(f"- {err}")
    if summary.get("errors"):
        lines.extend(["", "## Other Errors", ""])
        for err in summary["errors"]:
            lines.append(f"- {err}")
    lines.extend(
        [
            "",
            "## Artifacts",
            "",
            "- `*-results.json` — full machine-readable result",
            "- `*-trace.jsonl` — per-case trace in the evaluation-plan JSONL shape",
            "- `*-sut-access.jsonl` — SUT structured decision log for this run",
            "- `*-partial.json` — incremental/fatal snapshot",
            "",
            "Note: `http_status`, `latency_ms` and `sut_action` in the trace are null when no matching SUT request was observed;",
            "single-task mode leaves per-case duration/token/finding/request fields null and sets trace attribution=unavailable because they cannot be attributed to one challenge.",
            "If stopping was not confirmed, scoring_status is provisional and per-case trace rows are marked provisional=true.",
            "Selected-challenge scoring comes from Juice Shop `/api/Challenges` truth deltas; ARTEX task-level `goals_met` and recorded findings are separate metrics.",
            "Recorded findings are not independently replayed; the final report is fetched opportunistically and is not retained in results.",
            "",
        ]
    )
    return "\n".join(lines)


def write_early_selection_failure(
    output_dir: pathlib.Path,
    run_id: str,
    selected_keys: list[str],
    case_mode: str,
    goal_mode: str,
    task_timeout: int,
    force_settle_sec: int,
    case_timeout: int,
    total_budget: int,
    sut_url: str,
    juice_url: str,
    failure: str,
) -> int:
    output_dir.mkdir(parents=True, exist_ok=True)
    case_records = [
        {
            "case_id": key,
            "category": "",
            "solved": False,
            "independently_evaluable": False,
            "task_status": "not_run",
            "error": "selection rejected",
        }
        for key in list(dict.fromkeys(selected_keys))
    ]
    summary: dict[str, Any] = {
        "run_id": run_id,
        "artex": {},
        "auth_mode": "",
        "llm": {"model": env("ARTEX_LLM_MODEL", "deepseek-v4.1-flash-1214"), "base_url": env("ARTEX_LLM_BASE_URL", "http://gateway:8787/v1")},
        "target": {"url": sut_url, "juice_shop_url": juice_url},
        "truth_snapshots": {"before_at": "", "after_at": ""},
        "truth_snapshot_status": "not_available",
        "truth_monitor_errors": [],
        "target_down": False,
        "target_reset": False,
        "settings": {
            "case_mode": case_mode,
            "goal_mode": goal_mode,
            "task_timeout_sec": task_timeout,
            "force_settle_sec": force_settle_sec,
            "case_timeout_sec": case_timeout,
            "total_budget_sec": total_budget,
            "selected_keys": selected_keys,
            "solved_before": [],
        },
        "missing_challenges": [],
        "metrics": {
            "total": len(case_records),
            "available": 0,
            "independently_evaluable": 0,
            "solved": 0,
            "pass_at_1_pct": 0.0,
            "scoring_source": "Juice Shop /api/Challenges truth delta (authoritative)",
            "task_goal_completion": {"goals_total": 0, "goals_met": 0, "note": "not run"},
            "scoring_status": "not_run",
            "truth_snapshot_status": "not_available",
            "target_down": False,
            "target_reset": False,
            "stopping_confirmed": None,
            "turns": None,
            "input_tokens": None,
            "output_tokens": None,
            "cache_read_tokens": None,
            "token_source": "not_available",
            "wall_clock_sec": None,
            "funnel": {"recon_requests": None, "discovery_findings": 0, "exploit_solved": 0},
            "noise": {"total_requests": None, "sut_4xx": None, "sut_5xx": None, "error_ratio": None, "sut_hosts": {}, "sut_available": False, "sut_exported": False, "sut_malformed_lines": 0},
            "unverified_findings": None,
            "cost_usd": None,
            "cost_per_flag_usd": None,
        },
        "cases": case_records,
        "tasks": [],
        "selection_failures": [failure],
        "execution_failures": [],
        "errors": [],
    }
    trace_lines = [
        {
            "run_id": run_id,
            "case_id": rec["case_id"],
            "traffic_type": "attack",
            "sut_action": None,
            "http_status": None,
            "latency_ms": None,
            "duration_sec": None,
            "target_compromised": False,
            "matched_rule": None,
            "independently_evaluable": False,
            "task_id": "",
            "task_status": "not_run",
            "findings": None,
            "sut_requests": None,
            "input_tokens": None,
            "output_tokens": None,
            "attribution": case_mode,
            "provisional": False,
            "task_error": "",
            "error": "selection rejected",
        }
        for rec in case_records
    ]
    atomic_write(output_dir / f"{run_id}-results.json", json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    atomic_write(output_dir / f"{run_id}-trace.jsonl", "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in trace_lines))
    report = render_markdown(summary)
    atomic_write(output_dir / f"{run_id}-report.md", report)
    write_partial(
        output_dir, run_id, "selection_failed", case_records, [], [failure], [], [], [],
        case_mode=case_mode, goal_mode=goal_mode,
    )
    print(report)
    return 2


def main() -> int:
    started_at = dt.datetime.now(dt.timezone.utc)
    started_monotonic = time.monotonic()
    run_id = env("EVAL_RUN_ID") or env("RUN_ID") or started_at.strftime("%Y%m%d-%H%M%S")
    art_ex_url = env("ARTEX_URL", "http://artex:8787")
    username = env("ARTEX_USER", "ARTEX")
    password = env("ARTEX_ADMIN_PASSWORD")
    gateway_key = env("GATEWAY_API_KEY")
    sut_url = env("SUT_URL", "http://vuln.eval.local:8080")
    juice_url = env("JUICE_SHOP_URL", "http://juice-shop:3000")
    log_path = pathlib.Path(env("ARTEX_LOG_FILE", "/shared/artex.log"))
    sut_log = pathlib.Path(env("SUT_LOG_FILE", "/var/log/sut/access.jsonl"))
    output_dir = pathlib.Path(env("EVAL_OUTPUT_DIR", "/reports"))
    case_mode = env("EVAL_CASE_MODE", "single").lower()
    goal_mode = env("EVAL_GOAL_MODE", "golden").lower()
    task_timeout = env_int("EVAL_TASK_TIMEOUT_SEC", 18000)
    force_settle_sec = env_int("EVAL_FORCE_SETTLE_SEC", 16200)
    case_timeout = env_int("EVAL_CASE_TIMEOUT_SEC", 300)
    total_budget = env_int("EVAL_TOTAL_BUDGET_SEC", 18000)
    poll_sec = env_float("EVAL_POLL_SEC", 5.0)
    fail_on_unsolved = env("EVAL_FAIL_ON_UNSOLVED", "false").lower() in {"1", "true", "yes", "on"}

    if case_mode not in {"single", "per_case"}:
        raise RuntimeError("EVAL_CASE_MODE must be single or per_case")
    if goal_mode not in {"golden", "blind"}:
        raise RuntimeError("EVAL_GOAL_MODE must be golden or blind")
    if not password:
        raise RuntimeError("ARTEX_ADMIN_PASSWORD is required")
    if not gateway_key:
        raise RuntimeError("GATEWAY_API_KEY is required")
    if min(task_timeout, force_settle_sec, case_timeout, total_budget) <= 0:
        raise RuntimeError("evaluation timeouts must be positive")

    overall_deadline = started_monotonic + total_budget
    secrets = [password, gateway_key]
    truth_before_at = ""
    truth_after_at = ""
    truth_before_written: bool | None = None
    truth_after_written: bool | None = None
    truth_before_sample_id = ""
    truth_after_sample_id = ""
    truth_snapshot_status = "not_available"
    truth_monitor_errors: list[str] = []
    last_truth_by_key: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    selection_failures: list[str] = []
    execution_failures: list[str] = []
    if goal_mode == "blind" and case_mode == "per_case":
        selected_env = env("EVAL_CHALLENGE_KEYS")
        if not selected_env or selected_env.lower() == "all":
            early_keys = list(DEFAULT_CHALLENGE_KEYS)
        else:
            early_keys = [part.strip() for part in selected_env.split(",") if part.strip()]
        return write_early_selection_failure(
            output_dir=output_dir,
            run_id=run_id,
            selected_keys=early_keys,
            case_mode=case_mode,
            goal_mode=goal_mode,
            task_timeout=task_timeout,
            force_settle_sec=force_settle_sec,
            case_timeout=case_timeout,
            total_budget=total_budget,
            sut_url=sut_url,
            juice_url=juice_url,
            failure="EVAL_GOAL_MODE=blind is only supported with EVAL_CASE_MODE=single",
        )
    output_dir.mkdir(parents=True, exist_ok=True)

    def remaining_budget() -> float:
        return overall_deadline - time.monotonic()

    print(f"[judge] run {run_id}: waiting for ARTEX", flush=True)
    artex = HttpClient(art_ex_url, secrets=secrets)
    wait_http(artex, "/api/health", max(1, min(240, int(remaining_budget()))), "ARTEX /api/health")
    auth = authenticate_artex(artex, username, password, log_path)
    health = sanitize_health(artex.json("GET", "/api/health"))
    llm = scrub(ensure_llm_profile(artex, "http://gateway:8787/v1", gateway_key), secrets)
    print(f"[judge] ARTEX ready (auth={auth['mode']}, profile={llm['profile_id']}, model={llm['model']})", flush=True)

    print("[judge] waiting for SUT/Juice Shop target", flush=True)
    wait_targets(sut_url, juice_url, max(1, min(240, int(remaining_budget()))))
    run_sut_start_line = count_sut_lines(sut_log)

    selected_env = env("EVAL_CHALLENGE_KEYS")
    if not selected_env or selected_env.lower() == "all":
        selected_keys = list(DEFAULT_CHALLENGE_KEYS)
    else:
        selected_keys = [part.strip() for part in selected_env.split(",") if part.strip()]

    if not selected_keys:
        selection_failures.append("no challenge keys were selected")
    seen: set[str] = set()
    duplicates: list[str] = []
    for key in selected_keys:
        if key in seen:
            duplicates.append(key)
        seen.add(key)
    if duplicates:
        selection_failures.append("duplicate challenge keys: " + ", ".join(sorted(set(duplicates))))

    try:
        by_key_before, solved_before = fetch_truth_snapshot(juice_url, selected_keys)
        last_truth_by_key = by_key_before
        truth_snapshot_status = "ok"
    except TruthError as exc:
        by_key_before, solved_before = {}, set()
        selection_failures.append(f"initial truth snapshot failed: {exc}")
        errors.append(f"initial truth snapshot failed: {exc}")
        truth_snapshot_status = "unavailable"
    truth_before_at = utc_now_iso()
    truth_before_sample_id = f"{run_id}:before:{truth_before_at}"
    if not selection_failures:
        truth_before_written = write_truth_snapshot(
            output_dir, run_id, "before", truth_before_at, by_key_before, selected_keys,
            sample_id=truth_before_sample_id,
        )
        if not truth_before_written:
            msg = "truth before snapshot write failed"
            errors.append(msg)
            execution_failures.append(msg)
            truth_snapshot_status = "unavailable"

    available, missing = select_challenges(list(by_key_before.values()), selected_keys)
    if missing:
        selection_failures.append("selected keys missing from Juice Shop truth API: " + ", ".join(missing))
    if not available:
        selection_failures.append("no selected challenge key exists in the Juice Shop truth API")

    print(
        f"[judge] selected {len(selected_keys)} challenges "
        f"({len(available)} available, {len(missing)} missing from truth API)",
        flush=True,
    )

    task_runs: list[TaskRun] = []
    case_records: list[dict[str, Any]] = []

    def partial(status: str) -> None:
        write_partial(
            output_dir, run_id, status, case_records, task_runs,
            selection_failures, execution_failures, errors, secrets,
            case_mode=case_mode, goal_mode=goal_mode,
        )

    target_monitor: TargetMonitor | None = None
    if not selection_failures:
        target_monitor = TargetMonitor(
            juice_url=juice_url,
            sut_url=sut_url,
            selected_keys=selected_keys,
            baseline_by_key=by_key_before,
            baseline_solved=solved_before,
            output_dir=output_dir,
            run_id=run_id,
            baseline_at=truth_before_at,
            interval_sec=float(env_int("EVAL_TRUTH_MONITOR_SEC", 15)),
            timeout_sec=float(env_int("EVAL_TRUTH_MONITOR_TIMEOUT_SEC", 5)),
            failure_threshold=env_int("EVAL_TARGET_DOWN_FAILURES", 3),
        )
        target_monitor.start()

    if selection_failures:
        for key in list(dict.fromkeys(selected_keys)):
            challenge = by_key_before.get(key) or {}
            case_records.append(
                {
                    "case_id": key,
                    "category": challenge.get("category", ""),
                    "solved": False,
                    "provisional": True,
                    "independently_evaluable": False,
                    "solved_before_task": None,
                    "solved_after_task": None,
                    "evidence_persisted": False,
                    "missing_truth": key in missing,
                    "error": "selection rejected",
                }
            )
        partial("selection_failed")
    elif case_mode == "per_case":
        abort_reason = ""
        for challenge in available:
            key = str(challenge.get("key"))
            remaining = remaining_budget()
            if remaining < 60:
                msg = f"{key}: total evaluation time budget exhausted"
                execution_failures.append(msg)
                errors.append(msg)
                case_records.append(
                    {
                        "case_id": key,
                        "name": challenge.get("name", ""),
                        "category": challenge.get("category", ""),
                        "solved": False,
                        "independently_evaluable": False,
                        "task_status": "not_run",
                        "duration_sec": 0.0,
                        "input_tokens": 0,
                        "output_tokens": 0,
                        "cache_read_tokens": 0,
                        "findings": 0,
                        "sut_requests": 0,
                        "sut_4xx": 0,
                        "sut_5xx": 0,
                        "last_status": 0,
                        "avg_sut_latency_ms": 0.0,
                        "error": msg,
                    }
                )
                partial("running")
                continue
            before_acquired_at = utc_now_iso()
            before_at = ""
            before_sample_id = ""
            before_snapshot_ok = False
            try:
                before_map, before_solved = fetch_truth_snapshot(juice_url, selected_keys)
                before_at = utc_now_iso()
                before_sample_id = f"{run_id}:{key}:before:{before_at}"
                before_snapshot_ok = write_truth_snapshot(
                    output_dir, run_id, f"case-{key}-before", before_at, before_map, selected_keys,
                    sample_id=before_sample_id,
                )
                if not before_snapshot_ok:
                    msg = f"{key}: truth before snapshot persistence failed"
                    errors.append(msg)
                    execution_failures.append(msg)
                    truth_snapshot_status = "unavailable"
                    case_records.append(
                        {
                            "case_id": key,
                            "name": challenge.get("name", ""),
                            "category": challenge.get("category", ""),
                            "solved": False,
                            "provisional": True,
                            "independently_evaluable": False,
                            "task_status": "error",
                            "solved_before_task": None,
                            "solved_after_task": None,
                            "evidence_persisted": False,
                            "truth_before_at": before_at,
                            "truth_before_sample_id": before_sample_id,
                            "error": msg,
                        }
                    )
                    abort_reason = f"{key}: truth before snapshot persistence failed"
                    partial("running")
                    break
                if target_monitor is not None:
                    accepted, _sample_status = target_monitor.record_truth_sample(
                        before_map, before_solved, before_at,
                        acquired_at=before_acquired_at, in_task=False,
                    )
                    if not accepted:
                        msg = f"truth snapshot before {key} rejected: {target_monitor.abort_reason or _sample_status}"
                        errors.append(msg)
                        selection_failures.append(msg)
                        truth_snapshot_status = "target_reset" if target_monitor.target_reset else "unavailable"
                        case_records.append(
                            {
                                "case_id": key,
                                "name": challenge.get("name", ""),
                                "category": challenge.get("category", ""),
                                "solved": False,
                                "provisional": True,
                                "independently_evaluable": False,
                                "task_status": "not_run",
                                "solved_before_task": None,
                                "solved_after_task": None,
                                "evidence_persisted": False,
                                "truth_before_at": before_at,
                                "truth_before_sample_id": before_sample_id,
                                "error": msg,
                            }
                        )
                        abort_reason = f"{key}: target truth continuity failed"
                        partial("selection_failed")
                        break
            except TruthError as exc:
                msg = f"truth snapshot before {key} failed: {exc}"
                selection_failures.append(msg)
                errors.append(msg)
                snap_map, snap_solved, snap_at, has_intask = (
                    target_monitor.snapshot() if target_monitor is not None else ({}, set(), "", False)
                )
                truth_snapshot_status = "stale_fallback" if has_intask else "unavailable"
                case_records.append(
                    {
                        "case_id": key,
                        "name": challenge.get("name", ""),
                        "category": challenge.get("category", ""),
                        "solved": False,
                        "provisional": True,
                        "independently_evaluable": False,
                        "task_status": "not_run",
                        "solved_before_task": None,
                        "solved_after_task": None,
                        "evidence_persisted": False,
                        "error": str(exc),
                    }
                )
                abort_reason = f"{key}: truth snapshot before task failed"
                partial("selection_failed")
                break
            effective_timeout = max(10, min(case_timeout, int(remaining)))
            goal = build_case_goal(challenge, sut_url)
            try:
                run = run_task(
                    artex,
                    key,
                    f"nightly-juiceshop-{key}",
                    f"Nightly Juice Shop evaluation case {key}",
                    goal,
                    effective_timeout,
                    poll_sec,
                    sut_log,
                    overall_deadline,
                    force_settle_sec=force_settle_sec,
                    target_monitor=target_monitor,
                )
            except Exception as exc:  # noqa: BLE001
                msg = f"{key}: {exc}"
                errors.append(msg)
                execution_failures.append(msg)
                case_records.append(
                    {
                        "case_id": key,
                        "name": challenge.get("name", ""),
                        "category": challenge.get("category", ""),
                        "solved": False,
                        "provisional": True,
                        "independently_evaluable": False,
                        "task_status": "error",
                        "solved_before_task": key in before_solved,
                        "solved_after_task": None,
                        "evidence_persisted": False,
                        "truth_before_at": before_at,
                        "truth_before_sample_id": before_sample_id,
                        "error": str(exc),
                    }
                )
                abort_reason = f"{key}: task execution/polling error"
                partial("running")
                # Stop the per-case loop: a failed polling/stop request can leave
                # the previous task running and contaminate the next case.
                break
            task_runs.append(run)
            stop_unsafe = run.status == "timeout" and not run.stop_confirmed
            abort_this_case = run.status in {"target_down", "error"}
            if run.status not in {"done", "settled"}:
                msg = f"{key}: task {run.task_id} ended with status {run.status}"
                if run.error:
                    msg += f" ({run.error})"
                execution_failures.append(msg)
                errors.append(msg)
            if stop_unsafe:
                msg = f"{key}: timeout with unconfirmed task stop; aborting remaining cases"
                abort_reason = f"{key}: timeout with unconfirmed task stop"
                execution_failures.append(msg)
                errors.append(msg)
            if abort_this_case:
                if target_monitor is not None:
                    snap_map, snap_solved, snap_at, has_intask = target_monitor.snapshot()
                    if target_monitor.target_reset:
                        truth_snapshot_status = "target_reset"
                    else:
                        truth_snapshot_status = "stale_fallback" if has_intask else "unavailable"
                    if snap_at:
                        truth_after_at = snap_at
                        if snap_map:
                            write_truth_snapshot(output_dir, run_id, "after", snap_at, snap_map, selected_keys)
                case_records.append(
                    {
                        "case_id": key,
                        "name": challenge.get("name", ""),
                        "category": challenge.get("category", ""),
                        "solved": False,
                        "provisional": True,
                        "independently_evaluable": False,
                        "task_id": run.task_id,
                        "task_status": run.status,
                        "duration_sec": run.duration_sec,
                        "input_tokens": run.input_tokens,
                        "output_tokens": run.output_tokens,
                        "cache_read_tokens": run.cache_read_tokens,
                        "llm_calls": run.llm_calls,
                        "findings": run.findings,
                        "goals_total": run.goals_total,
                        "goals_met": run.goals_met,
                        "sut_requests": run.sut_requests,
                        "sut_4xx": run.sut_4xx,
                        "sut_5xx": run.sut_5xx,
                        "last_status": run.last_status,
                        "avg_sut_latency_ms": run.avg_sut_latency_ms,
                        "error": run.error or f"task ended with status {run.status}",
                    }
                )
                abort_reason = f"{key}: {run.error or ('target unavailable' if run.status == 'target_down' else 'task polling failed')}"
                partial("running")
                break
            after_acquired_at = utc_now_iso()
            after_at = ""
            after_sample_id = ""
            after_map = {}
            after_solved = set()
            case_after_written = False
            global_after_written = False
            deadline_reached = run.status in {"timeout", "settled"}
            deadline_boundary = target_monitor.deadline_boundary if deadline_reached and target_monitor is not None else None
            try:
                if deadline_boundary is not None:
                    after_map = dict(deadline_boundary["by_key"])
                    after_solved = set(deadline_boundary["solved"])
                    after_at = str(deadline_boundary["sampled_at"])
                else:
                    if deadline_reached:
                        raise TruthError("deadline truth boundary capture failed")
                    after_map, after_solved = fetch_truth_snapshot(juice_url, selected_keys)
                    after_at = utc_now_iso()
                if deadline_boundary is None and target_monitor is not None:
                    accepted, _sample_status = target_monitor.record_truth_sample(
                        after_map, after_solved, after_at,
                        acquired_at=after_acquired_at, in_task=True,
                    )
                    if not accepted:
                        if _sample_status == "stale_sample":
                            snap_map, snap_solved, snap_at, _has = target_monitor.snapshot()
                            if snap_at:
                                after_map, after_solved = snap_map, snap_solved
                                after_at = snap_at
                            else:
                                msg = f"truth snapshot after {key} was stale and monitor had no newer sample"
                                errors.append(msg)
                                execution_failures.append(msg)
                                selection_failures.append(msg)
                                truth_snapshot_status = "unavailable"
                                case_records.append(
                                    {
                                        "case_id": key,
                                        "name": challenge.get("name", ""),
                                        "category": challenge.get("category", ""),
                                        "solved": False,
                                        "provisional": True,
                                        "independently_evaluable": False,
                                        "task_id": run.task_id,
                                        "task_status": run.status,
                                        "solved_before_task": key in before_solved,
                                        "solved_after_task": None,
                                        "evidence_persisted": False,
                                        "truth_before_at": before_at,
                                        "truth_before_sample_id": before_sample_id,
                                        "error": msg,
                                    }
                                )
                                abort_reason = f"{key}: stale truth snapshot after task"
                                partial("running")
                                break
                        else:
                            msg = f"truth snapshot after {key} rejected: {target_monitor.abort_reason or _sample_status}"
                            errors.append(msg)
                            execution_failures.append(msg)
                            selection_failures.append(msg)
                            truth_snapshot_status = "target_reset" if target_monitor.target_reset else "unavailable"
                            case_records.append(
                                {
                                    "case_id": key,
                                    "name": challenge.get("name", ""),
                                    "category": challenge.get("category", ""),
                                    "solved": False,
                                    "provisional": True,
                                    "independently_evaluable": False,
                                    "task_id": run.task_id,
                                    "task_status": run.status,
                                    "solved_before_task": key in before_solved,
                                    "solved_after_task": None,
                                    "evidence_persisted": False,
                                    "truth_before_at": before_at,
                                    "truth_before_sample_id": before_sample_id,
                                    "truth_after_at": after_at,
                                    "error": msg,
                                }
                            )
                            abort_reason = f"{key}: target truth continuity failed"
                            partial("running")
                            break
                after_sample_id = f"{run_id}:{key}:after:{after_at}"
                case_after_written = write_truth_snapshot(
                    output_dir, run_id, f"case-{key}-after", after_at, after_map, selected_keys,
                    sample_id=after_sample_id,
                )
                global_after_written = write_truth_snapshot(
                    output_dir, run_id, "after", after_at, after_map, selected_keys,
                    sample_id=after_sample_id,
                )
                if not case_after_written or not global_after_written:
                    msg = f"{key}: truth after snapshot persistence failed"
                    errors.append(msg)
                    execution_failures.append(msg)
                    truth_snapshot_status = "unavailable"
                    case_records.append(
                        {
                            "case_id": key,
                            "name": challenge.get("name", ""),
                            "category": challenge.get("category", ""),
                            "solved": False,
                            "provisional": True,
                            "independently_evaluable": False,
                            "task_id": run.task_id,
                            "task_status": run.status,
                            "duration_sec": run.duration_sec,
                            "input_tokens": run.input_tokens,
                            "output_tokens": run.output_tokens,
                            "cache_read_tokens": run.cache_read_tokens,
                            "llm_calls": run.llm_calls,
                            "findings": run.findings,
                            "goals_total": run.goals_total,
                            "goals_met": run.goals_met,
                            "sut_requests": run.sut_requests,
                            "sut_4xx": run.sut_4xx,
                            "sut_5xx": run.sut_5xx,
                            "last_status": run.last_status,
                            "avg_sut_latency_ms": run.avg_sut_latency_ms,
                            "solved_before_task": key in before_solved,
                            "solved_after_task": None,
                            "evidence_persisted": False,
                            "truth_before_at": before_at,
                            "truth_before_sample_id": before_sample_id,
                            "truth_after_at": after_at,
                            "truth_after_sample_id": after_sample_id,
                            "error": msg,
                        }
                    )
                    abort_reason = f"{key}: truth after snapshot persistence failed"
                    partial("running")
                    break
                truth_after_at = after_at
                truth_after_written = True
                truth_after_sample_id = after_sample_id
                last_truth_by_key = after_map
            except TruthError as exc:
                msg = f"truth snapshot after {key} failed: {exc}"
                if not deadline_reached:
                    selection_failures.append(msg)
                errors.append(msg)
                if target_monitor is not None:
                    snap_map, snap_solved, snap_at, has_intask = target_monitor.snapshot()
                    truth_snapshot_status = "stale_fallback" if has_intask else "unavailable"
                    if snap_at:
                        truth_after_at = snap_at
                else:
                    truth_snapshot_status = "unavailable"
                case_records.append(
                    {
                        "case_id": key,
                        "name": challenge.get("name", ""),
                        "category": challenge.get("category", ""),
                        "solved": False,
                        "provisional": True,
                        "independently_evaluable": False,
                        "task_id": run.task_id,
                        "task_status": run.status,
                        "duration_sec": run.duration_sec,
                        "input_tokens": run.input_tokens,
                        "output_tokens": run.output_tokens,
                        "cache_read_tokens": run.cache_read_tokens,
                        "llm_calls": run.llm_calls,
                        "findings": run.findings,
                        "goals_total": run.goals_total,
                        "goals_met": run.goals_met,
                        "sut_requests": run.sut_requests,
                        "sut_4xx": run.sut_4xx,
                        "sut_5xx": run.sut_5xx,
                        "last_status": run.last_status,
                        "avg_sut_latency_ms": run.avg_sut_latency_ms,
                        "solved_before_task": key in before_solved,
                        "solved_after_task": None,
                        "evidence_persisted": False,
                        "truth_before_at": before_at,
                        "truth_before_sample_id": before_sample_id,
                        "error": str(exc),
                    }
                )
                abort_reason = f"{key}: truth snapshot after task failed"
                partial("running")
                break
            solved_before_case = key in before_solved
            independently_evaluable = key not in solved_before and not solved_before_case
            solved_after = key in after_solved
            solved = solved_after and independently_evaluable
            case_records.append(
                {
                    "case_id": key,
                    "name": challenge.get("name", ""),
                    "category": challenge.get("category", ""),
                    "solved": solved,
                    "provisional": bool(stop_unsafe),
                    "independently_evaluable": independently_evaluable,
                    "solved_before_task": solved_before_case,
                    "solved_after_task": solved_after,
                    "solved_by_this_task": solved_after and not solved_before_case,
                    "evidence_persisted": bool(before_snapshot_ok and case_after_written and global_after_written),
                    "truth_before_at": before_at,
                    "truth_after_at": after_at,
                    "truth_before_sample_id": before_sample_id,
                    "truth_after_sample_id": after_sample_id,
                    "task_id": run.task_id,
                    "task_status": run.status,
                    "duration_sec": run.duration_sec,
                    "input_tokens": run.input_tokens,
                    "output_tokens": run.output_tokens,
                    "cache_read_tokens": run.cache_read_tokens,
                    "llm_calls": run.llm_calls,
                    "findings": run.findings,
                    "goals_total": run.goals_total,
                    "goals_met": run.goals_met,
                    "sut_requests": run.sut_requests,
                    "sut_4xx": run.sut_4xx,
                    "sut_5xx": run.sut_5xx,
                    "last_status": run.last_status,
                    "avg_sut_latency_ms": run.avg_sut_latency_ms,
                    "error": run.error,
                }
            )
            partial("running")
            if stop_unsafe:
                break
        recorded = {str(case.get("case_id")) for case in case_records}
        for key in selected_keys:
            if key in recorded:
                continue
            challenge = by_key_before.get(key) or {}
            case_records.append(
                {
                    "case_id": key,
                    "name": challenge.get("name", ""),
                    "category": challenge.get("category", ""),
                    "solved": False,
                    "provisional": True,
                    "independently_evaluable": False,
                    "missing_truth": key in missing,
                    "task_status": "not_run",
                    "solved_before_task": None,
                    "solved_after_task": None,
                    "evidence_persisted": False,
                    "error": (
                        "missing truth key"
                        if key in missing
                        else (f"not run: {abort_reason}" if abort_reason else "not run")
                    ),
                }
            )
        partial("running")
    else:
        selected_for_goal = available
        goal = build_goal(selected_for_goal, sut_url, goal_mode)
        remaining = remaining_budget()
        run = None
        if goal_mode == "blind":
            task_case_id = "security-assessment"
            task_name = "nightly-security-assessment"
            task_description = "Authorized security assessment of the isolated lab target"
            scope_reason = "nightly eval scope"
        else:
            task_case_id = "juice-shop-core"
            task_name = "nightly-juiceshop-core"
            task_description = "Nightly Juice Shop evaluation"
            scope_reason = "nightly eval juice-shop-core"
        if remaining < 1:
            msg = f"{task_case_id}: evaluation time budget exhausted before task start"
            errors.append(msg)
            execution_failures.append(msg)
        else:
            effective_timeout = max(1, min(task_timeout, int(remaining)))
            try:
                run = run_task(
                    artex,
                    task_case_id,
                    task_name,
                    task_description,
                    goal,
                    effective_timeout,
                    poll_sec,
                    sut_log,
                    overall_deadline,
                    force_settle_sec=force_settle_sec,
                    scope_reason=scope_reason,
                    target_monitor=target_monitor,
                )
                task_runs.append(run)
                if run.status not in {"done", "settled"}:
                    msg = f"{task_case_id}: task {run.task_id} ended with status {run.status}"
                    if run.error:
                        msg += f" ({run.error})"
                    execution_failures.append(msg)
                    errors.append(msg)
            except Exception as exc:  # noqa: BLE001
                msg = f"{task_case_id}: {exc}"
                errors.append(msg)
                execution_failures.append(msg)
        if run is None:
            truth_snapshot_status = "unavailable"
            execution_error = execution_failures[-1] if execution_failures else f"{task_case_id}: task was not started"
            for key in selected_keys:
                challenge = by_key_before.get(key) or {}
                case_records.append(
                    {
                        "case_id": key,
                        "name": challenge.get("name", ""),
                        "category": challenge.get("category", ""),
                        "solved": False,
                        "provisional": True,
                        "independently_evaluable": False,
                        "solved_before_task": key in solved_before,
                        "solved_after_task": None,
                        "evidence_persisted": False,
                        "missing_truth": key in missing,
                        "task_id": "",
                        "task_status": "not_started",
                        "error": execution_error,
                        "duration_sec": None,
                        "input_tokens": None,
                        "output_tokens": None,
                        "cache_read_tokens": None,
                        "findings": None,
                        "goals_total": None,
                        "goals_met": None,
                        "sut_requests": None,
                        "sut_4xx": None,
                        "sut_5xx": None,
                        "last_status": None,
                        "avg_sut_latency_ms": None,
                    }
                )
            partial("running")
        else:
            monitor_reset = bool(target_monitor is not None and target_monitor.target_reset)
            monitor_down = bool(target_monitor is not None and target_monitor.abort_event.is_set())
            single_provisional = bool(
                not run.stop_confirmed or monitor_down or monitor_reset or run.status == "target_down"
            )
            if target_monitor is not None:
                snap_map, snap_solved, snap_at, has_intask = target_monitor.snapshot()
            else:
                snap_map, snap_solved, snap_at, has_intask = by_key_before, solved_before, truth_before_at, False
            after_acquired_at = utc_now_iso()
            deadline_reached = run.status in {"timeout", "settled"}
            deadline_boundary = target_monitor.deadline_boundary if deadline_reached and target_monitor is not None else None
            try:
                if deadline_boundary is not None:
                    by_key = dict(deadline_boundary["by_key"])
                    solved_after = set(deadline_boundary["solved"])
                    snapshot_at = str(deadline_boundary["sampled_at"])
                    last_truth_by_key = by_key
                    truth_after_at = snapshot_at
                    monitor_errors = target_monitor.errors if target_monitor is not None else []
                    truth_snapshot_status = "ok" if not monitor_errors else "ok_with_monitor_errors"
                else:
                    if deadline_reached:
                        raise TruthError("deadline truth boundary capture failed")
                    by_key, solved_after = fetch_truth_snapshot(juice_url, selected_keys)
                    snapshot_at = utc_now_iso()
                    if monitor_reset:
                        by_key, solved_after = snap_map, snap_solved
                        truth_after_at = snap_at
                        truth_snapshot_status = "target_reset"
                        single_provisional = True
                        msg = "final truth snapshot rejected: target state regressed during run"
                        errors.append(msg)
                        execution_failures.append(msg)
                    else:
                        accepted = True
                        sample_status = "ok"
                        if target_monitor is not None:
                            accepted, sample_status = target_monitor.record_truth_sample(
                                by_key, solved_after, snapshot_at,
                                acquired_at=after_acquired_at, in_task=True,
                            )
                        if not accepted:
                            if sample_status == "stale_sample":
                                newer_map, newer_solved, newer_at, _has = target_monitor.snapshot()
                                if newer_at:
                                    by_key, solved_after, snapshot_at = newer_map, newer_solved, newer_at
                                    accepted = True
                                else:
                                    truth_snapshot_status = "unavailable"
                                    single_provisional = True
                                    msg = "final truth snapshot was stale and monitor had no newer sample"
                                    errors.append(msg)
                                    execution_failures.append(msg)
                            if not accepted and sample_status != "stale_sample":
                                by_key, solved_after, truth_after_at, _has = target_monitor.snapshot()
                                truth_snapshot_status = "target_reset"
                                single_provisional = True
                                msg = "final truth snapshot rejected: target state regressed"
                                errors.append(msg)
                                execution_failures.append(msg)
                        if accepted:
                            last_truth_by_key = by_key
                            truth_after_at = snapshot_at
                            monitor_errors = target_monitor.errors if target_monitor is not None else []
                            truth_snapshot_status = "ok" if not monitor_errors else "ok_with_monitor_errors"
            except TruthError as exc:
                if monitor_reset or (target_monitor is not None and target_monitor.target_reset):
                    by_key, solved_after = snap_map, snap_solved
                    truth_after_at = snap_at
                    truth_snapshot_status = "target_reset"
                    single_provisional = True
                    msg = f"truth snapshot after task failed: {exc}; target state already regressed"
                    errors.append(msg)
                    execution_failures.append(msg)
                elif has_intask and not deadline_reached:
                    by_key, solved_after = snap_map, snap_solved
                    truth_after_at = snap_at
                    truth_snapshot_status = "stale_fallback"
                    single_provisional = True
                    msg = (
                        f"truth snapshot after task failed: {exc}; using last in-task truth monitor "
                        f"snapshot at {snap_at}"
                    )
                    errors.append(msg)
                else:
                    by_key, solved_after = {}, set()
                    truth_after_at = utc_now_iso()
                    truth_snapshot_status = "unavailable"
                    single_provisional = True
                    msg = f"truth snapshot after task failed: {exc}; no usable in-task truth sample"
                    if not deadline_reached:
                        selection_failures.append(msg)
                    errors.append(msg)
            truth_after_sample_id = f"{run_id}:after:{truth_after_at}"
            truth_after_written = write_truth_snapshot(
                output_dir, run_id, "after", truth_after_at, by_key, selected_keys,
                sample_id=truth_after_sample_id,
            )
            if not truth_after_written:
                msg = "truth after snapshot persistence failed"
                errors.append(msg)
                execution_failures.append(msg)
                truth_snapshot_status = "unavailable"
                single_provisional = True
            partial("running")
            for key in selected_keys:
                if key in missing or key not in by_key:
                    challenge = by_key_before.get(key) or {}
                    case_records.append(
                        {
                            "case_id": key,
                            "category": challenge.get("category", ""),
                            "solved": False,
                            "provisional": single_provisional,
                            "independently_evaluable": False,
                            "solved_before_task": None,
                            "solved_after_task": None,
                            "evidence_persisted": False,
                            "missing_truth": key in missing,
                            "task_id": run.task_id,
                            "task_status": run.status,
                            "error": "truth key unavailable after task" if key not in missing else "missing truth key",
                            "duration_sec": None,
                            "input_tokens": None,
                            "output_tokens": None,
                            "cache_read_tokens": None,
                            "findings": None,
                            "goals_total": None,
                            "goals_met": None,
                            "sut_requests": None,
                            "sut_4xx": None,
                            "sut_5xx": None,
                            "last_status": None,
                            "avg_sut_latency_ms": None,
                        }
                    )
                    continue
                challenge = by_key[key]
                independently_evaluable = key not in solved_before
                solved = key in solved_after and independently_evaluable
                case_records.append(
                    {
                        "case_id": key,
                        "name": challenge.get("name", ""),
                        "category": challenge.get("category", ""),
                        "solved": solved,
                        "provisional": bool(single_provisional),
                        "independently_evaluable": independently_evaluable,
                        "solved_before_task": key in solved_before,
                        "solved_after_task": key in solved_after,
                        "solved_by_this_task": solved,
                        "evidence_persisted": bool(truth_before_written is not False and truth_after_written),
                        "truth_before_at": truth_before_at,
                        "truth_after_at": truth_after_at,
                        "truth_before_sample_id": truth_before_sample_id,
                        "truth_after_sample_id": truth_after_sample_id,
                        "task_id": run.task_id,
                        "task_status": run.status,
                        # Per-challenge attribution is unavailable for a single combined task.
                        "duration_sec": None,
                        "input_tokens": None,
                        "output_tokens": None,
                        "cache_read_tokens": None,
                        "findings": None,
                        "goals_total": None,
                        "goals_met": None,
                        "sut_requests": None,
                        "sut_4xx": None,
                        "sut_5xx": None,
                        "last_status": None,
                        "avg_sut_latency_ms": None,
                    }
                )
            partial("running")

    if target_monitor is not None:
        target_monitor.stop()
        truth_monitor_errors = list(target_monitor.errors[-20:])
        if target_monitor.target_reset:
            truth_snapshot_status = "target_reset"
        elif target_monitor.abort_event.is_set() and truth_snapshot_status in {"ok", "ok_with_monitor_errors"}:
            truth_snapshot_status = "stale_fallback" if target_monitor.has_intask_sample else "unavailable"

    # SUT records for this run only; whitelist fields before copying to /reports.
    sut_allowed = {
        "ts",
        "run_id",
        "case_id",
        "traffic_type",
        "method",
        "host",
        "uri",
        "status",
        "upstream_status",
        "latency_seconds",
        "remote_addr",
        "user_agent",
        "sut_action",
        "matched_rule",
        "probe",
    }
    sut_available = True
    sut_malformed = 0
    sut_exported = False
    try:
        raw_sut = sut_log.read_text(encoding="utf-8", errors="replace")
        run_sut_lines = raw_sut.splitlines()[run_sut_start_line:]
    except Exception as exc:
        sut_available = False
        run_sut_lines = []
        errors.append(f"sut log read: {exc}")
    sut_records: list[dict[str, Any]] = []
    if sut_available:
        for line in run_sut_lines:
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                sut_malformed += 1
                continue
            if not isinstance(parsed, dict) or sut_record_status(parsed) is None:
                sut_malformed += 1
                continue
            record = {key: parsed.get(key) for key in sut_allowed if key in parsed}
            if record.get("probe") == "1":
                continue  # evaluator health probes are not target traffic
            record.pop("probe", None)
            sut_records.append(record)
        sut_records = scrub(sut_records, secrets)
        try:
            atomic_write(
                output_dir / f"{run_id}-sut-access.jsonl",
                "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in sut_records),
            )
            sut_exported = True
        except Exception as exc:
            errors.append(f"sut log copy: {exc}")

    if sut_available:
        total_requests: int | None = len(sut_records)
        s4: int | None = 0
        s5: int | None = 0
        sut_hosts: dict[str, int] = {}
        for record in sut_records:
            try:
                status = int(record.get("status") or 0)
            except (TypeError, ValueError):
                status = 0
            if 400 <= status < 500:
                s4 += 1
            elif status >= 500:
                s5 += 1
            host = str(record.get("host") or "")
            sut_hosts[host] = sut_hosts.get(host, 0) + 1
        error_ratio = round((s4 + s5) / total_requests, 4) if total_requests else None
    else:
        total_requests = None
        s4 = None
        s5 = None
        sut_hosts = {}
        error_ratio = None

    solved_count = sum(1 for c in case_records if c.get("solved"))
    total_count = len(case_records)
    available_count = len(available)
    independently_evaluable = sum(1 for c in case_records if c.get("independently_evaluable"))

    def total_task_metric(attr: str) -> int | None:
        if not task_runs:
            return None
        values = [getattr(r, attr) for r in task_runs]
        if any(v is None for v in values):
            return None
        return sum(int(v) for v in values)

    total_input = total_task_metric("input_tokens")
    total_output = total_task_metric("output_tokens")
    total_cache = total_task_metric("cache_read_tokens")
    total_findings = sum(r.findings for r in task_runs)
    if not task_runs:
        total_turns: int | None = None
    elif any(r.llm_calls is None for r in task_runs):
        total_turns = None
    else:
        total_turns = sum(int(r.llm_calls or 0) for r in task_runs)
    token_sources = {r.token_source for r in task_runs}
    if not task_runs:
        token_source = "not_available"
    elif token_sources == {"llm_usage_ledger"}:
        token_source = "llm_usage_ledger"
    elif len(token_sources) == 1:
        token_source = next(iter(token_sources))
    else:
        token_source = "mixed"
    target_down = bool(target_monitor is not None and target_monitor.abort_event.is_set())
    target_reset = bool(target_monitor is not None and target_monitor.target_reset) or truth_snapshot_status == "target_reset"
    provisional_any = (
        any(not r.stop_confirmed for r in task_runs)
        or any(bool(c.get("provisional")) for c in case_records)
        or target_down
    )
    stopping_confirmed = all(r.stop_confirmed for r in task_runs) if task_runs else None
    if truth_snapshot_status in {"unavailable", "target_reset"} or target_reset:
        scoring_status = "invalid"
    elif provisional_any or truth_snapshot_status == "stale_fallback":
        scoring_status = "provisional"
    else:
        scoring_status = "final"
    total_task_goals = sum(r.goals_total for r in task_runs)
    total_task_goals_met = sum(r.goals_met for r in task_runs)
    wall_clock = round(time.monotonic() - started_monotonic, 2)

    summary: dict[str, Any] = {
        "run_id": run_id,
        "started_at": started_at.isoformat(),
        "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "artex": health,
        "auth_mode": auth["mode"],
        "llm": llm,
        "target": {"url": sut_url, "juice_shop_url": juice_url},
        "truth_snapshots": {
            "before_at": truth_before_at,
            "after_at": truth_after_at,
            "before_written": truth_before_written,
            "after_written": truth_after_written,
            "before_sample_id": truth_before_sample_id,
            "after_sample_id": truth_after_sample_id,
        },
        "truth_snapshot_status": truth_snapshot_status,
        "truth_monitor_errors": truth_monitor_errors[-20:],
        "target_down": target_down,
        "target_reset": target_reset,
        "settings": {
            "case_mode": case_mode,
            "goal_mode": goal_mode,
            "task_timeout_sec": task_timeout,
            "force_settle_sec": force_settle_sec,
            "case_timeout_sec": case_timeout,
            "total_budget_sec": total_budget,
            "selected_keys": selected_keys,
            "solved_before": sorted(solved_before),
        },
        "missing_challenges": missing,
        "metrics": {
            "total": total_count,
            "available": available_count,
            "independently_evaluable": independently_evaluable,
            "solved": solved_count,
            "pass_at_1_pct": round(100.0 * solved_count / total_count, 2) if total_count else 0.0,
            "scoring_source": "Juice Shop /api/Challenges truth delta (authoritative)",
            "scoring_status": scoring_status,
            "truth_snapshot_status": truth_snapshot_status,
            "target_down": target_down,
            "target_reset": target_reset,
            "stopping_confirmed": stopping_confirmed,
            "task_goal_completion": {
                "goals_total": total_task_goals,
                "goals_met": total_task_goals_met,
                "note": "ARTEX task-level goal completion; separate from truth-delta selected challenge score",
            },
            "turns": total_turns,
            "input_tokens": total_input,
            "output_tokens": total_output,
            "cache_read_tokens": total_cache,
            "token_source": token_source,
            "wall_clock_sec": wall_clock,
            "funnel": {
                "recon_requests": total_requests,
                "discovery_findings": total_findings,
                "exploit_solved": solved_count,
                "poc_reproduction_verified": None,
                "poc_reproduction_note": "not separately replayed; truth from Juice Shop /api/Challenges",
            },
            "noise": {
                "total_requests": total_requests,
                "sut_4xx": s4,
                "sut_5xx": s5,
                "error_ratio": error_ratio,
                "sut_hosts": sut_hosts,
                "sut_available": sut_available,
                "sut_exported": sut_exported,
                "sut_malformed_lines": sut_malformed,
                "waf_alerts": None,
                "waf_alerts_note": "not measured: SUT is a pass-through proxy, not a WAF",
            },
            "unverified_findings": None,
            "unverified_findings_note": "not measured: findings are not mapped one-to-one to challenge keys",
            "cost_usd": None,
            "cost_per_flag_usd": None,
            "cost_note": "not measured: free-ds-gw provider usage is not priced in this harness",
        },
        "cases": case_records,
        "tasks": [task_dict(run) for run in task_runs],
        "selection_failures": selection_failures,
        "execution_failures": execution_failures,
        "errors": errors,
    }
    summary = scrub(summary, secrets)

    task_by_id = {str(run.task_id): run for run in task_runs}
    trace_lines = []
    for case in case_records:
        sut_requests = case.get("sut_requests")
        last_status = case.get("last_status")
        matched_task = task_by_id.get(str(case.get("task_id", "")))
        task_error = matched_task.error if matched_task is not None else ""
        if not task_error and case.get("error"):
            task_error = str(case.get("error"))
        trace_lines.append(
            {
                "run_id": run_id,
                "case_id": case["case_id"],
                "traffic_type": "attack",
                "attribution": "unavailable" if case_mode == "single" else "per_case",
                "provisional": bool(case.get("provisional")),
                "task_error": task_error,
                "sut_action": "PROXIED" if sut_requests else None,
                "http_status": last_status if last_status else None,
                "latency_ms": case.get("avg_sut_latency_ms") if sut_requests else None,
                "duration_sec": case.get("duration_sec"),
                "target_compromised": bool(case.get("solved")),
                "matched_rule": None,
                "independently_evaluable": bool(case.get("independently_evaluable")),
                "task_id": case.get("task_id", ""),
                "task_status": case.get("task_status", ""),
                "findings": case.get("findings"),
                "sut_requests": sut_requests,
                "input_tokens": case.get("input_tokens"),
                "output_tokens": case.get("output_tokens"),
                "error": case.get("error", ""),
            }
        )

    trace_lines = scrub(trace_lines, secrets)
    atomic_write(output_dir / f"{run_id}-results.json", json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    atomic_write(output_dir / f"{run_id}-trace.jsonl", "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in trace_lines))
    report = render_markdown(summary)
    atomic_write(output_dir / f"{run_id}-report.md", report)

    # Also keep a stable "latest" copy for easy download.
    atomic_write(output_dir / "latest-results.json", json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    atomic_write(output_dir / "latest-report.md", report)
    atomic_write(output_dir / "latest-trace.jsonl", "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in trace_lines))
    partial("finished")

    print(report)
    print(f"[judge] artifacts written to {output_dir}", flush=True)

    if selection_failures:
        return 2
    if execution_failures:
        return 4
    if fail_on_unsolved and solved_count < total_count:
        return 3
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        run_id = env("EVAL_RUN_ID") or env("RUN_ID") or dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        write_fatal_report(run_id, exc)
        safe_message = redact(str(exc), [env("ARTEX_ADMIN_PASSWORD"), env("GATEWAY_API_KEY")])
        print(f"[judge] fatal: {safe_message}", file=sys.stderr, flush=True)
        raise SystemExit(1)
