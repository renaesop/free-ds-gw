"""Regression tests for the public HTML views."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from nightly import public_report as report


MANUAL = {
    "evaluation_run_id": "manual-example", "event": "workflow_dispatch", "run_attempt": 1,
    "selected": 1, "newly_solved": 1, "pass_rate": 1.0, "scoring_status": "final",
    "exit_code": 4, "task_status_counts": {"timeout": 1}, "baseline_eligible": False,
    "score_eligible": True, "started_at": "2026-01-03T00:00:00Z",
}
SCHEDULED = {
    **MANUAL, "evaluation_run_id": "nightly-example", "event": "schedule",
    "exit_code": 0, "task_status_counts": {"done": 1}, "baseline_eligible": True,
    "started_at": "2026-01-01T00:00:00Z",
}


class PublicViewsTest(unittest.TestCase):
    def test_empty_dashboard_summarizes_archive_without_rows(self):
        rerun = {**SCHEDULED, "run_attempt": 2, "evaluation_run_id": "retry-example",
                 "baseline_eligible": False}
        page, alerts = report.render_index_html([MANUAL, rerun])
        self.assertIn("No scheduled nightly run has been archived yet", page)
        self.assertIn("1 manual / exploratory run", page)
        self.assertIn("1 rerun", page)
        self.assertIn("1 single-challenge run scored 1/1 (100%) and timed out (exit 4)", page)
        self.assertIn('href="all-runs.html"', page)
        self.assertNotIn("manual-example", page)
        self.assertNotIn("retry-example", page)
        self.assertNotIn("<table", page)
        self.assertEqual(alerts, [])
        empty, _ = report.render_index_html([])
        self.assertNotIn("scored 1/1", empty)

    def test_legacy_panel_is_separate_in_every_archive_state(self):
        for runs in ([], [MANUAL], [MANUAL, SCHEDULED]):
            home, _ = report.render_index_html(runs)
            archive = report.render_all_runs_html(runs)
            self.assertIn('href="all-runs.html"', home)
            self.assertIn('href="index.html"', archive)
            for page in (home, archive):
                self.assertEqual(page.count('id="legacy-results"'), 1)
                self.assertIn('href="#legacy-results"', page)
                before, rest = page.split('id="legacy-results"')
                panel, after = rest.split('</section>', 1)
                self.assertIn('Legacy historical results (not baseline)', panel)
                self.assertIn('immutable snapshots', panel)
                self.assertIn('sample IDs', panel)
                self.assertIn('alert thresholds', panel)
                self.assertIn('history.json', panel)
                self.assertEqual(panel.count('href='), 2)
                _, manual, scheduled = panel.split('<article>')
                manual_values = (
                    'href="https://github.com/renaesop/free-ds-gw/actions/runs/52445481894"',
                    '2026-12-29 04:05:02 UTC – 2026-12-29 06:05:33 UTC',
                    'Manual · 2h', '17/19 (89.47%)', 'timeout · exit 4 · workflow failure',
                    '1,258 turns', '7,231.26 s', '78,399,696 / 473,076 / 72,008,768',
                    'noSqlCommandChallenge', 'ssrfChallenge',
                )
                scheduled_values = (
                    'href="https://github.com/renaesop/free-ds-gw/actions/runs/52424870507"',
                    '2026-12-29 02:29:00 UTC – 2026-12-29 03:24:28 UTC',
                    'Scheduled · 1h', '11/19 (57.89%)', 'done · exit 0 · workflow success',
                    '456 turns', '3,327.87 s', '25,957,844 / 181,326 / 23,774,400',
                    'Task goals 1/1 · 12 findings',
                )
                for article, values in ((manual, manual_values), (scheduled, scheduled_values)):
                    self.assertIn('Truth-delta score · final', article)
                    for value in values:
                        self.assertIn(value, article)
                for value in ('52445481894', '52424870507', '17/19', '11/19', '89.47%', '57.89%'):
                    self.assertNotIn(value, before + after)
                self.assertNotRegex(page, r'(?i)<(?:script|link|iframe|img)\b|\bsrc=|@import|url\(')
                self.assertNotIn('{render_', page)

    def test_legacy_does_not_affect_scheduled_statistics_or_json(self):
        run = dict(SCHEDULED, selected_keys=["loginAdminChallenge"], framework_sha="a" * 40,
                   artex_sha="b" * 40, target_digest="sha256:" + "c" * 64,
                   model="deepseek-v4.1-flash-1214", gateway_policy_hash="d" * 64,
                   allow_paid=False, case_mode="suite", goal_mode="all", task_timeout_sec=3600,
                   case_timeout_sec=300, total_budget_sec=3600, scoring_version="truth-delta-v1")
        with tempfile.TemporaryDirectory() as tmp, patch.object(report, "load_history", return_value=[run]):
            site = Path(tmp) / "site"
            report.build_site(Path(tmp), site)
            page = (site / "index.html").read_text()
            self.assertIn('<div class="kpi-value">1/1</div>', page)
            self.assertIn('0 baseline-eligible runs in window', page)
            self.assertEqual(page.count('<span>group runs</span><strong>1</strong>'), 3)
            self.assertIn('cover all 1 scheduled first attempts', page)
            for filename in ("history.json", "history/2026.json"):
                data = json.loads((site / filename).read_text())
                self.assertEqual([r["evaluation_run_id"] for r in data["runs"]], ["nightly-example"])
                self.assertNotIn("52445481894", str(data))
                self.assertNotIn("52424870507", str(data))
            self.assertFalse((site / "runs").exists())
            self.assertFalse((site / "legacy_results.json").exists())

    def test_legacy_data_rejects_untrusted_fields_and_inconsistent_values(self):
        manual, scheduled = json.loads((Path(__file__).parent / "legacy_results.json").read_text())
        for change in (
            {"actions_url": "https://example.org/run"}, {"workflow_run_id": "123?token=example"},
            {"workflow_run_id": 0}, {"event": "other"}, {"scoring_status": "unknown"},
            {"exit_code": 0}, {"workflow_conclusion": "success"}, {"task_status": "done"},
            {"solved": 20}, {"selected": 20}, {"turns": True}, {"input_tokens": -1},
            {"output_tokens": 1.5}, {"cache_read_tokens": 999999999}, {"task_timeout_sec": 0},
            {"wall_clock_sec": float("nan")}, {"wall_clock_sec": 10}, {"started_at": "yesterday"},
            {"unresolved": ["ssrfChallenge", "ssrfChallenge"]}, {"unresolved": ["<script>", "unknown"]},
        ):
            with self.subTest(change=change), patch.object(report, "safe_json_load", return_value=[{**manual, **change}]):
                with self.assertRaises(ValueError):
                    report.render_legacy_results()
        for data in ([], {}, [{}], [manual.copy(), manual.copy()], [{**scheduled, "goals_met": 2}]):
            with patch.object(report, "safe_json_load", return_value=data), self.assertRaises(ValueError):
                report.render_legacy_results()

    def test_history_and_detail_distinguish_score_from_execution(self):
        archive = report.render_all_runs_html([MANUAL])
        self.assertIn("Score and execution are independent", archive)
        self.assertIn("100.00%", archive)
        self.assertIn("Single challenge", archive)
        self.assertIn("Timeout · exit 4", archive)
        self.assertIn("Baseline-ineligible", archive)
        detail = report.render_public_detail_html({"summary": MANUAL})
        self.assertIn("Single-challenge run", detail)
        self.assertIn("Timeout · exit 4", detail)
        self.assertIn("Baseline-ineligible", detail)
        self.assertIn("Validity &amp; provenance", detail)
        self.assertEqual(report.site_detail_html(detail.encode(), MANUAL), detail.encode())

    def test_exit_four_alone_does_not_establish_timeout(self):
        failed = {**SCHEDULED, "task_status_counts": {"error": 1}, "exit_code": 4,
                  "baseline_eligible": False, "scoring_status": "invalid",
                  "newly_solved": None, "pass_rate": None}
        detail = report.render_public_detail_html({"summary": failed})
        self.assertIn("Failed · exit 4", detail)
        self.assertNotIn("Timeout · exit 4", detail)
        self.assertIn("Baseline-ineligible", detail)
        self.assertNotIn("scored 1/1", report.render_all_runs_html([failed]))

    def test_archived_layouts_keep_evidence_and_get_one_notice(self):
        headers = (
            '<header>Report · <a href="../../../../index.html">history home</a></header>',
            '<header class="hero">Report</header>',
        )
        for header in headers:
            with self.subTest(header=header):
                archived = f'<style></style>{header}<p>Original evidence</p>'.encode()
                page = report.site_detail_html(archived, MANUAL)
                self.assertEqual(page.count(b'id="run-notice"'), 1)
                self.assertIn("Timeout · exit 4", page.decode())
                self.assertTrue(page.endswith(b'<p>Original evidence</p>'))
                self.assertEqual(report.site_detail_html(page, MANUAL), page)

    def test_baseline_exclusion_does_not_imply_execution_failure(self):
        for event in ("schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                run = {**SCHEDULED, "event": event, "exit_code": 3, "newly_solved": 0,
                       "pass_rate": 0.0, "baseline_eligible": False}
                if event == "schedule":
                    run["truth_monitor_error_count"] = 1
                    run["truth_snapshot_status"] = "ok_with_monitor_errors"
                detail = report.render_public_detail_html({"summary": run})
                self.assertIn('id="run-notice"', detail)
                self.assertIn("Done · exit 3", detail)
                self.assertIn("Baseline-ineligible", detail)
                self.assertNotIn("Failed · exit 3", detail)

    def test_healthy_scheduled_run_stays_separate(self):
        page, _ = report.render_index_html([MANUAL, SCHEDULED], focus=MANUAL)
        self.assertIn("nightly-example", page)
        self.assertIn("Done · exit 0", page)
        self.assertNotIn("manual-example", page)
        self.assertNotIn("Timeout · exit 4", page)
        detail = report.render_public_detail_html({"summary": SCHEDULED})
        self.assertNotIn('id="run-notice"', detail)
        self.assertNotIn("Baseline-ineligible", detail)


if __name__ == "__main__":
    unittest.main()
