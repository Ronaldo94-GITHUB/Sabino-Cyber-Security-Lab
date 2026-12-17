import re


def analyze_password(password):
    checks = {
        "minimum_length": len(password) >= 12,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "number": bool(re.search(r"[0-9]", password)),
        "special_character": bool(
            re.search(r"[^A-Za-z0-9]", password)
        ),
    }

    score = sum(checks.values())

    if score <= 2:
        risk = "HIGH"
    elif score <= 4:
        risk = "MEDIUM"
    else:
        risk = "LOW_HEURISTIC"

    return {
        "length": len(password),
        "score": score,
        "risk": risk,
        "checks": checks,
    }


if __name__ == "__main__":
    samples = [
        "abc",
        "123456",
        "Example2026",
        "Demo!Security2026",
    ]

    for index, password in enumerate(samples, 1):
        result = analyze_password(password)
        print(f"SAMPLE_{index}={result}")
