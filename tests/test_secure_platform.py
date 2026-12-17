import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.secure_platform import run_secure_platform
from src.security_hardening import (
    SecurityValidationError,
    reject_links,
    resolve_artifact,
)


class SecurePlatformTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()

        cls.directory, cls.report = (
            run_secure_platform(cls.temp.name)
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_secure_status(self):
        self.assertEqual(
            self.report["status"], "PASS"
        )

    def test_hardening_required(self):
        self.assertEqual(
            self.report["hardening"], "PASS"
        )

    def test_integrated_modules(self):
        self.assertEqual(
            self.report["integrated_modules"], 5
        )

    def test_verified_artifacts(self):
        self.assertEqual(
            len(self.report["verified_artifacts"]), 4
        )

    def test_report_exists(self):
        path = (
            self.directory /
            "secure-platform-acceptance.json"
        )

        self.assertTrue(path.is_file())

    def test_report_identity(self):
        path = (
            self.directory /
            "secure-platform-acceptance.json"
        )

        parsed = json.loads(
            path.read_text(encoding="utf-8")
        )

        self.assertEqual(
            parsed["run_id"],
            self.directory.name,
        )

    def test_scope_preserved(self):
        self.assertEqual(
            self.report["assessment_type"],
            "EDUCATIONAL_HEURISTIC",
        )

        self.assertFalse(
            self.report["real_credentials_used"]
        )

    def test_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "src.secure_platform.validate_acceptance",
                side_effect=SecurityValidationError(
                    "SYNTHETIC_VALIDATION_FAILURE"
                ),
            ):
                with self.assertRaises(
                    SecurityValidationError
                ):
                    run_secure_platform(tmp)

            reports = list(
                Path(tmp).rglob(
                    "secure-platform-acceptance.json"
                )
            )

            self.assertEqual(reports, [])

    def test_practical_lab_pending(self):
        self.assertEqual(
            self.report["practical_lab"], "PENDING"
        )

    def test_browser_pending(self):
        self.assertEqual(
            self.report["browser_interaction"],
            "PENDING",
        )

    def test_symlink_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            target = root / "synthetic.txt"

            target.write_text(
                "synthetic evidence",
                encoding="utf-8",
            )

            link = (
                root / "security-dashboard.json"
            )

            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError):
                self.skipTest(
                    "SYMLINK_PERMISSION_UNAVAILABLE"
                )

            with self.assertRaises(
                SecurityValidationError
            ):
                resolve_artifact(
                    root,
                    "security-dashboard.json",
                )

    def test_symlink_directory_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            target = root / "synthetic-directory"
            target.mkdir()

            link = root / "linked-directory"

            try:
                os.symlink(
                    target,
                    link,
                    target_is_directory=True,
                )
            except (OSError, NotImplementedError):
                self.skipTest(
                    "SYMLINK_PERMISSION_UNAVAILABLE"
                )

            with self.assertRaises(
                SecurityValidationError
            ):
                reject_links(link)


if __name__ == "__main__":
    unittest.main()
