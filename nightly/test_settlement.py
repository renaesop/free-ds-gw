"""Exercise deadline handling through immutable evidence and public projection."""

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from nightly import public_report, report
from nightly.evaluator import judge


KEY = "loginAdminChallenge"
SECOND = "dbSchemaChallenge"


def truth(*solved):
    return {k: {"key": k, "name": k, "solved": k in solved} for k in (KEY, SECOND)}, set(solved)


class SettlementTest(unittest.TestCase):
    def evaluate(self, samples, *, pause=True, natural=False, poll_delay=0, **overrides):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.results = self.root / "gh-123-1-results.json"
        sut = self.root / "sut.log"
        sut.touch()
        env = {
            "ARTEX_ADMIN_PASSWORD": "example-password", "GATEWAY_API_KEY": "example-api-key",
            "EVAL_RUN_ID": "gh-123-1", "EVAL_OUTPUT_DIR": tmp.name, "SUT_LOG_FILE": str(sut),
            "EVAL_CHALLENGE_KEYS": KEY, "EVAL_POLL_SEC": "20000", **overrides,
        }
        self.now = 0
        self.events = []
        self.timeouts = []
        samples = iter(samples)

        def advance(seconds):
            self.now += seconds

        def start(monitor):
            monitor.abort_event.wait = advance

        def sample(*args, **kwargs):
            self.events.append(("truth", self.now))
            item = next(samples)
            if isinstance(item, Exception):
                raise item
            return item

        def request(method, path, body=None, **kwargs):
            if path == "/api/tasks":
                self.timeouts.append(body["timeout_seconds"])
                return {"id": f"task-{len(self.timeouts)}", "status": "running"}
            if path.endswith("/control"):
                self.events.append(("pause", self.now))
                return {"paused": pause}
            if method == "GET" and path.startswith("/api/tasks/"):
                self.events.append(("poll", self.now))
                advance(poll_delay)
                return {"status": "done" if natural else "running"}
            if path.startswith("/api/llm/"):
                return {"models": [{"calls": 1, "input_tokens": 2, "output_tokens": 1, "cache_read_tokens": 0}]}
            return {}

        client = Mock()
        client.json.side_effect = request
        client.request.return_value = (200, "", {})
        profile = {"profile_id": "example", "model": "deepseek-v4.1-flash-1214"}
        with (patch.dict(os.environ, env, clear=True), patch.object(judge, "time") as clock,
              patch.object(judge, "HttpClient", return_value=client),
              patch.object(judge, "wait_http"), patch.object(judge, "wait_targets"),
              patch.object(judge, "authenticate_artex", return_value={"mode": "test"}),
              patch.object(judge, "ensure_llm_profile", return_value=profile),
              patch.object(judge.TargetMonitor, "start", start),
              patch.object(judge, "fetch_truth_snapshot", side_effect=sample),
              contextlib.redirect_stdout(io.StringIO())):
            clock.monotonic.side_effect = lambda: self.now
            clock.sleep.side_effect = advance
            self.exit_code = judge.main()
        return json.loads(self.results.read_text())

    def project(self, raw):
        primary = report.load_run(self.root, "test")
        summary = public_report.project_summary_from_report(
            primary, raw_results=raw, workflow_run_id="123", run_attempt=1, event="schedule",
            framework_sha="a" * 40, repository=None, exit_code=self.exit_code,
            workflow_conclusion=None, evaluation_run_id="gh-123-1",
            meta={"target_digest": "sha256:" + "b" * 64, "artex_sha": "c" * 40,
                  "gateway_policy_hash": "d" * 64, "allow_paid": False},
        )
        return public_report.validate_summary(summary)

    def test_default_boundary_precedes_cleanup_and_ignores_late_solve(self):
        raw = self.evaluate([truth(), truth(), truth(KEY)])
        self.assertEqual(self.exit_code, 0)
        self.assertEqual(self.timeouts, [18000])
        self.assertEqual(self.events, [("truth", 0), ("truth", 16200), ("pause", 16200), ("poll", 16200)])
        self.assertEqual(raw["execution_failures"], [])
        self.assertEqual(raw["tasks"][0]["status"], "settled")
        self.assertEqual(raw["tasks"][0]["settlement_reason"], "evaluation_budget")
        self.assertEqual(raw["tasks"][0]["active_budget_sec"], 16200)
        self.assertEqual(raw["settings"]["total_budget_sec"], 18000)
        self.assertEqual(raw["cases"][0]["task_status"], "settled")
        summary = self.project(raw)
        self.assertEqual(summary["force_settle_sec"], 16200)
        self.assertEqual(summary["task_timeout_sec"], 18000)
        self.assertEqual(summary["scoring_status"], "final")
        self.assertEqual(summary["newly_solved"], 0)
        self.assertTrue(summary["baseline_eligible"])
        self.assertNotIn("task_not_done", summary["exclusion_reasons"])

    def test_short_timeout_and_threshold(self):
        raw = self.evaluate([truth(), truth()], EVAL_TASK_TIMEOUT_SEC="60", EVAL_FAIL_ON_UNSOLVED="true")
        self.assertEqual(self.exit_code, 3)
        self.assertEqual(self.timeouts, [60])
        self.assertEqual(raw["tasks"][0]["active_budget_sec"], 60)
        self.assertTrue(self.project(raw)["baseline_eligible"])

    def test_natural_completion(self):
        raw = self.evaluate([truth(), truth(KEY)], natural=True, EVAL_POLL_SEC="5")
        self.assertEqual(self.exit_code, 0)
        self.assertEqual(self.events, [("truth", 0), ("poll", 5), ("truth", 5)])
        self.assertEqual(raw["tasks"][0]["status"], "done")
        self.assertTrue(self.project(raw)["baseline_eligible"])

    def test_terminal_poll_arriving_at_deadline_cannot_skip_boundary(self):
        raw = self.evaluate([truth(), truth(KEY)], natural=True, poll_delay=1,
                            EVAL_FORCE_SETTLE_SEC="60", EVAL_POLL_SEC="59")
        self.assertEqual(self.events[:4], [("truth", 0), ("poll", 59), ("truth", 60), ("pause", 60)])
        self.assertEqual(raw["tasks"][0]["status"], "settled")
        self.assertEqual(self.exit_code, 0)

    def test_per_case_boundaries(self):
        raw = self.evaluate([truth(), truth(), truth(KEY), truth(KEY), truth(KEY, SECOND)],
                            EVAL_CASE_MODE="per_case", EVAL_CHALLENGE_KEYS=f"{KEY},{SECOND}",
                            EVAL_FORCE_SETTLE_SEC="60")
        self.assertEqual(self.exit_code, 0)
        self.assertEqual(self.timeouts, [300, 300])
        self.assertEqual([v for k, v in self.events if k == "pause"], [60, 120])
        summary = self.project(raw)
        self.assertEqual(summary["task_status_counts"], {"settled": 2})
        self.assertEqual(summary["newly_solved"], 2)
        self.assertTrue(summary["baseline_eligible"])

    def test_missing_second_boundary_cannot_reuse_first(self):
        raw = self.evaluate([truth(), truth(), truth(KEY), truth(KEY), judge.TruthError("offline")],
                            EVAL_CASE_MODE="per_case", EVAL_CHALLENGE_KEYS=f"{KEY},{SECOND}")
        self.assertEqual(self.exit_code, 4)
        self.assertEqual([t["status"] for t in raw["tasks"]], ["settled", "timeout"])
        self.assertEqual([v for k, v in self.events if k == "pause"], [300, 600])
        self.assertFalse(raw["cases"][1]["evidence_persisted"])
        self.assertFalse(self.project(raw)["score_eligible"])

    def test_failed_settlement(self):
        for pause, boundary in [(False, truth(KEY)), (True, judge.TruthError("offline"))]:
            with self.subTest(pause=pause):
                raw = self.evaluate([truth(), boundary], pause=pause)
                self.assertEqual(self.exit_code, 4)
                self.assertEqual(raw["tasks"][0]["status"], "timeout")
                self.assertTrue(raw["execution_failures"])
                self.assertIn(raw["metrics"]["scoring_status"], {"provisional", "invalid"})
                self.assertFalse(self.project(raw)["baseline_eligible"])

    def test_settled_requires_confirmed_stop_and_matching_evidence(self):
        raw = self.evaluate([truth(), truth(KEY)])
        self.assertTrue(self.project(raw)["score_eligible"])
        for field, value in [("stop_confirmed", False), ("stop_confirmed", 1), ("status", "done")]:
            with self.subTest(field=field):
                changed = {**raw, "tasks": [{**raw["tasks"][0], field: value}]}
                self.results.write_text(json.dumps(changed))
                self.assertFalse(self.project(changed)["score_eligible"])
        self.results.write_text(json.dumps(raw))
        (self.root / "gh-123-1-truth-after.json").unlink()
        self.assertFalse(self.project(raw)["score_eligible"])

    def test_remaining_budget_and_explicit_smoke_override(self):
        for env in ({"EVAL_TOTAL_BUDGET_SEC": "60"},
                    {"EVAL_TASK_TIMEOUT_SEC": "60", "EVAL_FORCE_SETTLE_SEC": "60"}):
            with self.subTest(env=env):
                raw = self.evaluate([truth(), truth(KEY)], **env)
                self.assertEqual(self.exit_code, 0)
                self.assertEqual(self.timeouts, [60])
                self.assertEqual(raw["tasks"][0]["active_budget_sec"], 60)
                self.assertEqual(self.events[1:3], [("truth", 60), ("pause", 60)])
                self.assertTrue(self.project(raw)["score_eligible"])
        with self.assertRaisesRegex(RuntimeError, "positive"):
            self.evaluate([], EVAL_FORCE_SETTLE_SEC="0")

    def test_legacy_timeout_retains_score_but_never_enters_baseline(self):
        summary = self.project(self.evaluate([truth(), truth(KEY)]))
        legacy = {**summary, "task_status_counts": {"timeout": 1}, "exit_code": 4,
                  "task_timeout_sec": 60, "total_budget_sec": 9000}
        del legacy["force_settle_sec"]
        old = public_report.validate_summary(legacy)
        self.assertIsNone(old["force_settle_sec"])
        self.assertEqual(old["newly_solved"], 1)
        self.assertTrue(old["score_eligible"])
        self.assertFalse(old["baseline_eligible"])
        self.assertIn("Timeout · exit 4", public_report.execution_badge(old))
        for changed in ({"exit_code": 4}, {"task_status_counts": {"timeout": 1}},
                        {"event": "workflow_dispatch"}, {"run_attempt": 2},
                        {"truth_monitor_error_count": 1}, {"target_digest": None}):
            with self.subTest(changed=changed):
                self.assertFalse(public_report.validate_summary({**summary, **changed})["baseline_eligible"])
        for changed in ({"force_settle_sec": 59}, {"force_settle_sec": 18001},
                        {"stopping_confirmed": False}, {"target_down": True}, {"target_reset": True}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                public_report.validate_summary({**summary, **changed})
        self.assertNotEqual(public_report.config_key(summary),
                            public_report.config_key({**summary, "force_settle_sec": 60}))

    def test_settled_public_bundle_archive_and_site(self):
        self.evaluate([truth(), truth(KEY)])
        meta_path = self.root / "workflow-meta.json"
        meta_path.write_text(json.dumps({
            "artex_sha": "a" * 40, "target_digest": "sha256:" + "b" * 64,
            "gateway_policy_hash": "c" * 64, "allow_paid": False, "exit_code": 0,
            "task_timeout_sec": 18000, "force_settle_sec": 16200,
        }))
        meta = public_report.meta_safe(meta_path)
        self.assertEqual(meta["force_settle_sec"], 16200)
        detailed = report.build_report(self.root, None)
        self.assertEqual(detailed["primary"]["execution"]["tasks"][0]["active_budget_sec"], 16200)
        self.assertIn("task: settled", report.render_html(detailed))
        for event in ("workflow_dispatch", "schedule"):
            with self.subTest(event=event):
                context = dict(workflow_run_id="123", run_attempt=1, event=event, framework_sha="d" * 40,
                               repository=None, exit_code=None, workflow_conclusion=None, expected_run_id="gh-123-1")
                summary, detail = public_report.project_run_dir(
                    self.root, meta=meta, evaluation_run_id="gh-123-1", **context)
                bundle = self.root / "bundle"
                public_report.write_json(bundle / "summary.json", summary)
                public_report.write_json(bundle / "detailed-report.json", detail)
                history = self.root / event
                _, archived = public_report.archive_run(bundle, history, **context)
                self.assertEqual(archived["task_status_counts"], {"settled": 1})
                self.assertEqual(archived["baseline_eligible"], event == "schedule")
                site = self.root / f"{event}-site"
                public_report.build_site(history, site)
                home = (site / "index.html").read_text()
                archive = (site / "all-runs.html").read_text()
                page = (site / archived["report_path"] / "index.html").read_text()
                self.assertIn("Settled · exit 0", archive)
                self.assertIn("Settled · exit 0", page)
                self.assertIn("settle=16,200s", page)
                self.assertNotIn("Timeout · exit 4", archive)
                if event == "schedule":
                    self.assertIn("Settled · exit 0", home)
                    self.assertIn("all tasks done or settled, stop confirmed)</td><td>1</td>", home)
                else:
                    self.assertIn("1 run completed successfully", home)
                    self.assertNotIn("gh-123-1", home)
                    self.assertIn("Baseline-ineligible", page)
