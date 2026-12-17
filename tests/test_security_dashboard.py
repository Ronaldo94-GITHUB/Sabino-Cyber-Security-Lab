import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.security_risk_engine import demo_scenarios
from src.security_dashboard import (
    build_dashboard_data,
    render_dashboard,
    export_data,
    safe_csv_cell,
    write_dashboard,
)


class SecurityDashboardTests(unittest.TestCase):

    def setUp(self):
        self.scenarios = demo_scenarios()
        self.data = build_dashboard_data(
            self.scenarios
        )

    def test_scenario_count(self):
        self.assertEqual(self.data["scenarios"], 4)

    def test_findings_count(self):
        self.assertEqual(self.data["findings"], 8)

    def test_average_risk(self):
        self.assertEqual(
            self.data["average_risk"], 45
        )

    def test_distribution(self):
        self.assertEqual(
            self.data["distribution"],
            {
                "LOW": 1,
                "MEDIUM": 1,
                "HIGH": 1,
                "CRITICAL": 1,
            },
        )

    def test_empty_scenarios(self):
        data = build_dashboard_data({})
        self.assertEqual(data["average_risk"], 0)
        self.assertEqual(data["scenarios"], 0)

    def test_invalid_score(self):
        scenarios = demo_scenarios()
        scenarios["protected_scenario"]["risk_score"] = 101

        with self.assertRaises(ValueError):
            build_dashboard_data(scenarios)

    def test_invalid_risk(self):
        scenarios = demo_scenarios()
        scenarios["protected_scenario"]["risk_level"] = "INVALID"

        with self.assertRaises(ValueError):
            build_dashboard_data(scenarios)

    def test_html_structure(self):
        html = render_dashboard(self.data)
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("</html>", html)

    def test_filter_markup(self):
        html = render_dashboard(self.data)
        self.assertIn('id="risk-filter"', html)
        self.assertIn('data-risk="CRITICAL"', html)

    def test_language_controls(self):
        html = render_dashboard(self.data)
        self.assertIn('id="en-button"', html)
        self.assertIn('id="pt-button"', html)

    def test_html_escape(self):
        scenarios = {
            "<script>alert(1)</script>":
                self.scenarios["protected_scenario"]
        }

        html = render_dashboard(
            build_dashboard_data(scenarios)
        )

        self.assertNotIn(
            "<script>alert(1)</script>", html
        )

        self.assertIn(
            "&lt;script&gt;alert(1)&lt;/script&gt;",
            html,
        )

    def test_offline_policy(self):
        html = render_dashboard(self.data)
        self.assertIn("connect-src 'none'", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("http://", html)

    def test_csv_formula_protection(self):
        for value in ("=1+1", "+1", "-1", "@SUM(A1)"):
            self.assertTrue(
                safe_csv_cell(value).startswith("'")
            )

    def test_csv_json_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path, csv_path = export_data(
                self.data, tmp
            )

            parsed = json.loads(
                json_path.read_text(encoding="utf-8")
            )

            self.assertEqual(parsed["scenarios"], 4)

            with csv_path.open(
                encoding="utf-8-sig"
            ) as stream:
                rows = list(csv.DictReader(stream))

            self.assertEqual(len(rows), 4)

    def test_dashboard_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_dashboard(
                tmp, self.scenarios
            )

            self.assertTrue(path.exists())

            self.assertTrue(
                (Path(tmp) /
                 "security-dashboard.json").exists()
            )

            self.assertTrue(
                (Path(tmp) /
                 "security-dashboard.csv").exists()
            )


if __name__ == "__main__":
    unittest.main()
