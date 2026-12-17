import json
from pathlib import Path
from datetime import datetime, timezone

from src.platform_orchestrator import run_platform
from src.security_hardening import (
    validate_acceptance,
    SecurityValidationError,
)


def run_secure_platform(output_root):
    directory, platform = run_platform(
        output_root
    )

    if platform["status"] != "PASS":
        raise SecurityValidationError(
            "PLATFORM_EXECUTION_FAILED"
        )

    hardening = validate_acceptance(directory)

    if hardening["status"] != "PASS":
        raise SecurityValidationError(
            "HARDENING_FAILED"
        )

    if hardening["run_id"] != platform["run_id"]:
        raise SecurityValidationError(
            "RUN_ID_MISMATCH"
        )

    if set(hardening["verified_artifacts"]) != set(
        platform["artifacts"]
    ):
        raise SecurityValidationError(
            "ARTIFACT_SET_MISMATCH"
        )

    for name, metadata in platform["artifacts"].items():
        verified = hardening["verified_artifacts"][name]

        if verified["sha256"] != metadata["sha256"]:
            raise SecurityValidationError(
                "ARTIFACT_HASH_MISMATCH"
            )

        if verified["size_bytes"] != metadata["size_bytes"]:
            raise SecurityValidationError(
                "ARTIFACT_SIZE_MISMATCH"
            )

    report = {
        "project": "Sabino Cyber Security Lab",
        "stage": "4G.2",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "run_id": platform["run_id"],
        "platform": "PASS",
        "hardening": "PASS",
        "integrated_modules": len(
            platform["modules"]
        ),
        "verified_artifacts": hardening[
            "verified_artifacts"
        ],
        "scenarios": platform["scenarios"],
        "findings": platform["findings"],
        "average_risk": platform["average_risk"],
        "assessment_type": "EDUCATIONAL_HEURISTIC",
        "real_credentials_used": False,
        "browser_interaction": "PENDING",
        "practical_lab": "PENDING",
        "status": "PASS",
    }

    destination = (
        Path(directory) /
        "secure-platform-acceptance.json"
    )

    with destination.open(
        "x", encoding="utf-8"
    ) as stream:
        json.dump(report, stream, indent=2)

    return directory, report


if __name__ == "__main__":
    directory, report = run_secure_platform(
        "reports/secure-runs"
    )

    print(json.dumps({
        "output_directory": str(
            directory.resolve()
        ),
        **report,
    }))
