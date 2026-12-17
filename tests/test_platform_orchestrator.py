import json
import tempfile
import unittest
from pathlib import Path

from src.security_risk_engine import demo_scenarios
from src.security_report import build_summary
from src.security_dashboard import build_dashboard_data
from src.platform_orchestrator import (
    sha256_file,
    validate_consistency,
    run_authentication_demo,
    create_manifest,
    verify_manifest,
    validate_exports,
    run_platform,
)


class PlatformIntegrationTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()

        cls.directory, cls.report = run_platform(
            cls.temp.name
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_platform_status(self):
        self.assertEqual(self.report["status"], "PASS")

    def test_all_modules(self):
        self.assertEqual(len(self.report["modules"]), 5)

        self.assertTrue(all(
            value == "PASS"
            for value in self.report["modules"].values()
        ))

    def test_scenario_count(self):
        self.assertEqual(self.report["scenarios"], 4)

    def test_findings_count(self):
        self.assertEqual(self.report["findings"], 8)

    def test_average_risk(self):
        self.assertEqual(self.report["average_risk"], 45)

    def test_consistency(self):
        scenarios = demo_scenarios()

        self.assertTrue(validate_consistency(
            build_summary(scenarios),
            build_dashboard_data(scenarios),
        ))

    def test_consistency_mismatch(self):
        scenarios = demo_scenarios()
        summary = build_summary(scenarios)
        dashboard = build_dashboard_data(scenarios)

        dashboard["findings"] += 1

        with self.assertRaises(ValueError):
            validate_consistency(summary, dashboard)

    def test_authentication_events(self):
        events = self.report["authentication"]["events"]

        self.assertEqual(events["SUCCESS"], 2)
        self.assertEqual(events["LOCK_ACTIVATED"], 1)
        self.assertEqual(events["LOCKED"], 1)

    def test_artifact_count(self):
        self.assertEqual(
            len(self.report["artifacts"]), 4
        )

    def test_manifest_integrity(self):
        self.assertTrue(verify_manifest(
            self.directory,
            self.report["artifacts"],
        ))

    def test_tampering_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.txt"

            path.write_text("original", encoding="utf-8")

            manifest = create_manifest(
                tmp, ["sample.txt"]
            )

            path.write_text("modified", encoding="utf-8")

            self.assertFalse(
                verify_manifest(tmp, manifest)
            )

    def test_export_consistency(self):
        self.assertTrue(validate_exports(
            self.directory,
            build_dashboard_data(demo_scenarios()),
        ))

    def test_acceptance_report(self):
        path = self.directory / "platform-acceptance.json"

        parsed = json.loads(
            path.read_text(encoding="utf-8")
        )

        self.assertEqual(
            parsed["run_id"], self.report["run_id"]
        )

    def test_no_password_exposure(self):
        content = json.dumps(self.report)

        self.assertNotIn(
            "Synthetic!Integration2026", content
        )

    def test_practical_lab_pending(self):
        self.assertEqual(
            self.report["practical_lab"], "PENDING"
        )

    def test_no_real_credentials(self):
        self.assertFalse(
            self.report["real_credentials_used"]
        )

    def test_sha256_format(self):
        path = self.directory / "security-dashboard.html"

        self.assertEqual(len(sha256_file(path)), 64)

    def test_browser_validation_pending(self):
        self.assertEqual(
            self.report["browser_interaction"], "PENDING"
        )


if __name__ == "__main__":
    unittest.main()
