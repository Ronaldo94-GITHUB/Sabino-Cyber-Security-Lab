import tempfile
import unittest
from pathlib import Path

from src.security_risk_engine import demo_scenarios
from src.security_report import (
    build_summary,
    render_report,
    write_report,
)


class SecurityReportTests(unittest.TestCase):

    def setUp(self):
        self.scenarios = demo_scenarios()

    def test_scenario_count(self):
        summary = build_summary(self.scenarios)
        self.assertEqual(summary["scenarios"], 4)

    def test_findings_count(self):
        summary = build_summary(self.scenarios)
        self.assertEqual(summary["findings"], 8)

    def test_risk_distribution(self):
        summary = build_summary(self.scenarios)

        self.assertEqual(
            summary["distribution"],
            {
                "LOW": 1,
                "MEDIUM": 1,
                "HIGH": 1,
                "CRITICAL": 1,
            },
        )

    def test_unique_recommendations(self):
        items = build_summary(
            self.scenarios
        )["recommendations"]

        self.assertEqual(
            len(items), len(set(items))
        )

    def test_html_structure(self):
        html = render_report(self.scenarios)
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("</html>", html)

    def test_project_identity(self):
        html = render_report(self.scenarios)
        self.assertIn(
            "SABINO CYBER SECURITY LAB", html
        )

    def test_risk_levels_present(self):
        html = render_report(self.scenarios)

        for level in (
            "LOW", "MEDIUM", "HIGH", "CRITICAL"
        ):
            self.assertIn(level, html)

    def test_password_not_exposed(self):
        html = render_report(self.scenarios)
        self.assertNotIn("Synthetic!Demo2026", html)

    def test_html_escape(self):
        scenarios = {
            "<script>alert(1)</script>":
                self.scenarios["protected_scenario"]
        }

        html = render_report(scenarios)

        self.assertNotIn("<script>", html)
        self.assertIn("&lt;Script&gt;", html)

    def test_offline_policy(self):
        html = render_report(self.scenarios)
        self.assertIn("default-src 'none'", html)
        self.assertNotIn("https://", html)
        self.assertNotIn("http://", html)

    def test_practical_lab_disclaimer(self):
        html = render_report(self.scenarios)
        self.assertIn(
            "Practical SMB laboratory: PENDING",
            html,
        )

    def test_write_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"

            result = write_report(
                path, self.scenarios
            )

            self.assertTrue(result.exists())
            self.assertGreater(
                result.stat().st_size, 1000
            )


if __name__ == "__main__":
    unittest.main()
