import hashlib
import json
import re
import stat
from pathlib import Path
from datetime import datetime, timezone


EXPECTED_ARTIFACTS = frozenset({
    "security-assessment.html",
    "security-dashboard.html",
    "security-dashboard.csv",
    "security-dashboard.json",
})

MAX_ARTIFACT_BYTES = 10 * 1024 * 1024

SHA256_PATTERN = re.compile(
    r"[a-fA-F0-9]{64}"
)


class SecurityValidationError(ValueError):
    pass


def validate_filename(filename):
    if not isinstance(filename, str):
        raise SecurityValidationError(
            "INVALID_FILENAME_TYPE"
        )

    if filename not in EXPECTED_ARTIFACTS:
        raise SecurityValidationError(
            "ARTIFACT_NOT_ALLOWLISTED"
        )

    return filename


def reject_links(path):
    path = Path(path)

    metadata = path.lstat()

    if path.is_symlink():
        raise SecurityValidationError(
            "SYMLINK_REJECTED"
        )

    attributes = getattr(
        metadata, "st_file_attributes", 0
    )

    reparse_flag = getattr(
        stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400
    )

    if attributes & reparse_flag:
        raise SecurityValidationError(
            "REPARSE_POINT_REJECTED"
        )


def resolve_artifact(directory, filename):
    validate_filename(filename)

    root = Path(directory)

    reject_links(root)

    if not root.is_dir():
        raise SecurityValidationError(
            "INVALID_EVIDENCE_DIRECTORY"
        )

    root = root.resolve(strict=True)

    candidate = root / filename

    if not candidate.exists():
        raise SecurityValidationError(
            "ARTIFACT_NOT_FOUND"
        )

    reject_links(candidate)

    resolved = candidate.resolve(strict=True)

    if resolved.parent != root:
        raise SecurityValidationError(
            "PATH_ESCAPE_REJECTED"
        )

    if not resolved.is_file():
        raise SecurityValidationError(
            "INVALID_ARTIFACT_TYPE"
        )

    return resolved


def validate_manifest_schema(manifest):
    if not isinstance(manifest, dict):
        raise SecurityValidationError(
            "INVALID_MANIFEST_TYPE"
        )

    if set(manifest) != EXPECTED_ARTIFACTS:
        raise SecurityValidationError(
            "ARTIFACT_SET_MISMATCH"
        )

    for filename, metadata in manifest.items():
        validate_filename(filename)

        if not isinstance(metadata, dict):
            raise SecurityValidationError(
                "INVALID_METADATA"
            )

        if set(metadata) != {
            "sha256", "size_bytes"
        }:
            raise SecurityValidationError(
                "INVALID_METADATA_FIELDS"
            )

        digest = metadata["sha256"]
        size = metadata["size_bytes"]

        if not isinstance(digest, str):
            raise SecurityValidationError(
                "INVALID_SHA256_TYPE"
            )

        if not SHA256_PATTERN.fullmatch(digest):
            raise SecurityValidationError(
                "INVALID_SHA256_FORMAT"
            )

        if type(size) is not int:
            raise SecurityValidationError(
                "INVALID_SIZE_TYPE"
            )

        if not 0 < size <= MAX_ARTIFACT_BYTES:
            raise SecurityValidationError(
                "INVALID_ARTIFACT_SIZE"
            )

    return True


def bounded_sha256(path, expected_size):
    digest = hashlib.sha256()
    total = 0

    with Path(path).open("rb") as stream:
        while True:
            chunk = stream.read(65536)

            if not chunk:
                break

            total += len(chunk)

            if total > expected_size:
                raise SecurityValidationError(
                    "ARTIFACT_SIZE_CHANGED"
                )

            digest.update(chunk)

    if total != expected_size:
        raise SecurityValidationError(
            "ARTIFACT_SIZE_MISMATCH"
        )

    return digest.hexdigest()


def verify_evidence(directory, manifest):
    validate_manifest_schema(manifest)

    verified = {}

    for filename, metadata in manifest.items():
        path = resolve_artifact(
            directory, filename
        )

        expected_size = metadata["size_bytes"]

        if path.stat().st_size != expected_size:
            raise SecurityValidationError(
                "ARTIFACT_SIZE_MISMATCH"
            )

        actual_hash = bounded_sha256(
            path, expected_size
        )

        if actual_hash != metadata["sha256"].lower():
            raise SecurityValidationError(
                "ARTIFACT_HASH_MISMATCH"
            )

        verified[filename] = {
            "status": "PASS",
            "size_bytes": expected_size,
            "sha256": actual_hash,
        }

    return verified


def validate_acceptance(directory):
    root = Path(directory)

    reject_links(root)

    acceptance_path = (
        root / "platform-acceptance.json"
    )

    reject_links(acceptance_path)

    if not acceptance_path.is_file():
        raise SecurityValidationError(
            "INVALID_ACCEPTANCE_FILE"
        )

    with acceptance_path.open("rb") as stream:
        content = stream.read(1048577)

    if len(content) > 1048576:
        raise SecurityValidationError(
            "ACCEPTANCE_TOO_LARGE"
        )

    acceptance = json.loads(
        content.decode("utf-8")
    )

    if acceptance.get("status") != "PASS":
        raise SecurityValidationError(
            "INVALID_PLATFORM_STATUS"
        )

    if acceptance.get("run_id") != root.name:
        raise SecurityValidationError(
            "RUN_ID_MISMATCH"
        )

    if acceptance.get("real_credentials_used") is not False:
        raise SecurityValidationError(
            "REAL_CREDENTIALS_NOT_ALLOWED"
        )

    if acceptance.get("assessment_type") != (
        "EDUCATIONAL_HEURISTIC"
    ):
        raise SecurityValidationError(
            "INVALID_ASSESSMENT_SCOPE"
        )

    verified = verify_evidence(
        root, acceptance["artifacts"]
    )

    return {
        "project": "Sabino Cyber Security Lab",
        "stage": "4G",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "run_id": root.name,
        "verified_artifacts": verified,
        "manifest_validation": "PASS",
        "artifact_integrity": "PASS",
        "assessment_type": "EDUCATIONAL_HEURISTIC",
        "browser_interaction": "PENDING",
        "practical_lab": "PENDING",
        "status": "PASS",
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--run-directory", required=True
    )

    args = parser.parse_args()

    report = validate_acceptance(
        args.run_directory
    )

    print(json.dumps(report, indent=2))
