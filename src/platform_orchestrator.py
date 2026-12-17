import csv
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from src.password_audit import analyze_password
from src.auth_simulator import AuthenticationSimulator
from src.security_risk_engine import demo_scenarios
from src.security_report import build_summary, write_report
from src.security_dashboard import (
    build_dashboard_data,
    write_dashboard,
)


def sha256_file(path):
    return hashlib.sha256(
        Path(path).read_bytes()
    ).hexdigest()


def validate_consistency(summary, dashboard):
    if summary["scenarios"] != dashboard["scenarios"]:
        raise ValueError("SCENARIO_COUNT_MISMATCH")

    if summary["findings"] != dashboard["findings"]:
        raise ValueError("FINDINGS_COUNT_MISMATCH")

    if summary["distribution"] != dashboard["distribution"]:
        raise ValueError("RISK_DISTRIBUTION_MISMATCH")

    return True


def run_authentication_demo():
    clock = [1000.0]

    auth = AuthenticationSimulator(
        clock=lambda: clock[0]
    )

    password = "Synthetic!Integration2026"

    auth.register("integration_lab", password)

    if not auth.authenticate(
        "integration_lab", password
    ):
        raise RuntimeError("VALID_AUTH_FAILED")

    for _ in range(3):
        if auth.authenticate(
            "integration_lab", "synthetic-invalid"
        ):
            raise RuntimeError("INVALID_AUTH_ACCEPTED")

    if auth.authenticate(
        "integration_lab", password
    ):
        raise RuntimeError("LOCKOUT_FAILED")

    clock[0] += 61

    if not auth.authenticate(
        "integration_lab", password
    ):
        raise RuntimeError("LOCKOUT_RECOVERY_FAILED")

    return {
        "status": "PASS",
        "events": auth.audit_summary(),
        "real_credentials_used": False,
    }


def create_manifest(directory, filenames):
    directory = Path(directory)
    manifest = {}

    for filename in filenames:
        path = directory / filename

        if not path.is_file():
            raise FileNotFoundError(filename)

        manifest[filename] = {
            "sha256": sha256_file(path),
            "size_bytes": path.stat().st_size,
        }

    return manifest


def verify_manifest(directory, manifest):
    directory = Path(directory)

    for filename, expected in manifest.items():
        path = directory / filename

        if not path.is_file():
            return False

        if path.stat().st_size != expected["size_bytes"]:
            return False

        if sha256_file(path) != expected["sha256"]:
            return False

    return True


def validate_exports(directory, dashboard):
    directory = Path(directory)

    json_data = json.loads(
        (directory / "security-dashboard.json")
        .read_text(encoding="utf-8")
    )

    if json_data != dashboard:
        raise ValueError("JSON_EXPORT_MISMATCH")

    with (directory / "security-dashboard.csv").open(
        encoding="utf-8-sig"
    ) as stream:
        rows = list(csv.DictReader(stream))

    expected = dashboard["rows"]

    if len(rows) != len(expected):
        raise ValueError("CSV_COUNT_MISMATCH")

    for actual, original in zip(rows, expected):
        if actual["scenario"] != original["scenario"]:
            raise ValueError("CSV_SCENARIO_MISMATCH")

        if int(actual["score"]) != original["score"]:
            raise ValueError("CSV_SCORE_MISMATCH")

        if actual["risk"] != original["risk"]:
            raise ValueError("CSV_RISK_MISMATCH")

        if int(actual["findings"]) != original["findings"]:
            raise ValueError("CSV_FINDINGS_MISMATCH")

    return True


def run_platform(output_root):
    output_root = Path(output_root)

    run_id = uuid.uuid4().hex

    directory = output_root / run_id

    directory.mkdir(
        parents=True,
        exist_ok=False,
    )

    password_result = analyze_password(
        "Synthetic!Integration2026"
    )

    if password_result["score"] != 5:
        raise RuntimeError("PASSWORD_AUDIT_FAILED")

    authentication = run_authentication_demo()

    scenarios = demo_scenarios()

    summary = build_summary(scenarios)

    dashboard = build_dashboard_data(scenarios)

    validate_consistency(summary, dashboard)

    write_report(
        directory / "security-assessment.html",
        scenarios,
    )

    write_dashboard(directory, scenarios)

    validate_exports(directory, dashboard)

    filenames = [
        "security-assessment.html",
        "security-dashboard.html",
        "security-dashboard.csv",
        "security-dashboard.json",
    ]

    manifest = create_manifest(directory, filenames)

    if not verify_manifest(directory, manifest):
        raise RuntimeError("ARTIFACT_INTEGRITY_FAILED")

    report = {
        "project": "Sabino Cyber Security Lab",
        "version": "1.0-development",
        "stage": "4F",
        "run_id": run_id,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "modules": {
            "password_audit": "PASS",
            "authentication": "PASS",
            "risk_engine": "PASS",
            "html_report": "PASS",
            "dashboard": "PASS",
        },
        "authentication": authentication,
        "scenarios": dashboard["scenarios"],
        "findings": dashboard["findings"],
        "average_risk": dashboard["average_risk"],
        "distribution": dashboard["distribution"],
        "consistency": "PASS",
        "exports": "PASS",
        "integrity": "PASS",
        "artifacts": manifest,
        "assessment_type": "EDUCATIONAL_HEURISTIC",
        "real_credentials_used": False,
        "network_access": "NONE",
        "browser_interaction": "PENDING",
        "practical_lab": "PENDING",
        "status": "PASS",
    }

    (directory / "platform-acceptance.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    return directory, report


if __name__ == "__main__":
    directory, report = run_platform(
        "reports/integrated-runs"
    )

    print(json.dumps({
        "output_directory": str(directory.resolve()),
        "status": report["status"],
        "modules": report["modules"],
        "scenarios": report["scenarios"],
        "findings": report["findings"],
        "average_risk": report["average_risk"],
        "integrity": report["integrity"],
    }))
