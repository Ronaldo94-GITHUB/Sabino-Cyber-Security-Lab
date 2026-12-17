import hashlib
import tempfile
import unittest
from pathlib import Path

from src.security_hardening import (
    EXPECTED_ARTIFACTS,
    MAX_ARTIFACT_BYTES,
    SecurityValidationError,
    validate_filename,
    validate_manifest_schema,
    resolve_artifact,
    verify_evidence,
    bounded_sha256,
)


class SecurityHardeningTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.manifest = {}

        for filename in EXPECTED_ARTIFACTS:
            content = b"synthetic test evidence"

            (self.root / filename).write_bytes(
                content
            )

            self.manifest[filename] = {
                "sha256": hashlib.sha256(
                    content
                ).hexdigest(),
                "size_bytes": len(content),
            }

    def tearDown(self):
        self.temp.cleanup()

    def first_entry(self):
        return next(iter(self.manifest.values()))

    def test_valid_manifest(self):
        self.assertTrue(
            validate_manifest_schema(self.manifest)
        )

    def test_empty_manifest(self):
        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema({})

    def test_invalid_manifest_type(self):
        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema([])

    def test_missing_artifact_entry(self):
        self.manifest.pop(
            next(iter(self.manifest))
        )

        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema(self.manifest)

    def test_extra_artifact_entry(self):
        self.manifest["unexpected.txt"] = {}

        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema(self.manifest)

    def test_path_traversal(self):
        with self.assertRaises(SecurityValidationError):
            validate_filename("../outside.txt")

    def test_windows_path_traversal(self):
        with self.assertRaises(SecurityValidationError):
            validate_filename("..\\outside.txt")

    def test_absolute_path(self):
        with self.assertRaises(SecurityValidationError):
            validate_filename("C:\\outside.txt")

    def test_invalid_filename_type(self):
        with self.assertRaises(SecurityValidationError):
            validate_filename(None)

    def test_invalid_sha256(self):
        self.first_entry()["sha256"] = "invalid"

        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema(self.manifest)

    def test_invalid_sha256_type(self):
        self.first_entry()["sha256"] = 123

        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema(self.manifest)

    def test_negative_size(self):
        self.first_entry()["size_bytes"] = -1

        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema(self.manifest)

    def test_zero_size(self):
        self.first_entry()["size_bytes"] = 0

        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema(self.manifest)

    def test_boolean_size(self):
        self.first_entry()["size_bytes"] = True

        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema(self.manifest)

    def test_oversized_artifact(self):
        self.first_entry()["size_bytes"] = (
            MAX_ARTIFACT_BYTES + 1
        )

        with self.assertRaises(SecurityValidationError):
            validate_manifest_schema(self.manifest)

    def test_missing_file(self):
        filename = next(iter(self.manifest))

        (self.root / filename).unlink()

        with self.assertRaises(SecurityValidationError):
            resolve_artifact(self.root, filename)

    def test_valid_evidence(self):
        verified = verify_evidence(
            self.root, self.manifest
        )

        self.assertEqual(len(verified), 4)

    def test_size_tampering(self):
        filename = next(iter(self.manifest))

        (self.root / filename).write_bytes(
            b"modified"
        )

        with self.assertRaises(SecurityValidationError):
            verify_evidence(
                self.root, self.manifest
            )

    def test_same_size_tampering(self):
        filename = next(iter(self.manifest))

        size = self.manifest[filename]["size_bytes"]

        (self.root / filename).write_bytes(
            b"X" * size
        )

        with self.assertRaises(SecurityValidationError):
            verify_evidence(
                self.root, self.manifest
            )

    def test_bounded_read(self):
        filename = next(iter(self.manifest))

        with self.assertRaises(SecurityValidationError):
            bounded_sha256(
                self.root / filename, 1
            )


if __name__ == "__main__":
    unittest.main()
