"""Regression tests for the public HTML views."""

import unittest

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
