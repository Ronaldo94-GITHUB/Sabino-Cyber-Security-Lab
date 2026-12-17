from src.password_audit import analyze_password


def classify_risk(score):
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def evaluate_security(
    password,
    *,
    mfa_enabled,
    lockout_enabled,
    secure_hashing,
    audit_enabled,
):
    password_result = analyze_password(password)

    findings = []

    def add_finding(code, weight, recommendation):
        findings.append({
            "code": code,
            "weight": weight,
            "recommendation": recommendation,
        })

    if not password_result["checks"]["minimum_length"]:
        add_finding(
            "SHORT_PASSWORD",
            30,
            "Use a longer unique password.",
        )
    elif password_result["score"] <= 3:
        add_finding(
            "WEAK_PASSWORD_HEURISTIC",
            15,
            "Review password strength and uniqueness.",
        )

    if mfa_enabled is not True:
        add_finding(
            "MFA_MISSING",
            25,
            "Enable multifactor authentication.",
        )

    if lockout_enabled is not True:
        add_finding(
            "LOCKOUT_MISSING",
            20,
            "Implement rate limiting and safe lockout.",
        )

    if secure_hashing is not True:
        add_finding(
            "INSECURE_STORAGE",
            40,
            "Use a salted password hashing algorithm.",
        )

    if audit_enabled is not True:
        add_finding(
            "AUDIT_MISSING",
            15,
            "Enable security event monitoring.",
        )

    score = min(
        100,
        sum(item["weight"] for item in findings),
    )

    return {
        "risk_score": score,
        "risk_level": classify_risk(score),
        "findings_count": len(findings),
        "findings": findings,
        "password_analysis": password_result,
        "assessment_type": "EDUCATIONAL_HEURISTIC",
    }


def demo_scenarios():
    return {
        "protected_scenario": evaluate_security(
            "Synthetic!Demo2026",
            mfa_enabled=True,
            lockout_enabled=True,
            secure_hashing=True,
            audit_enabled=True,
        ),
        "missing_mfa": evaluate_security(
            "Synthetic!Demo2026",
            mfa_enabled=False,
            lockout_enabled=True,
            secure_hashing=True,
            audit_enabled=True,
        ),
        "weak_authentication": evaluate_security(
            "abc",
            mfa_enabled=False,
            lockout_enabled=True,
            secure_hashing=True,
            audit_enabled=True,
        ),
        "critical_scenario": evaluate_security(
            "123456",
            mfa_enabled=False,
            lockout_enabled=False,
            secure_hashing=False,
            audit_enabled=False,
        ),
    }


if __name__ == "__main__":
    import json

    print(json.dumps(
        demo_scenarios(),
        indent=2,
    ))
