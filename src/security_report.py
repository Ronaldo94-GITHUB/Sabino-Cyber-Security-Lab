from datetime import datetime, timezone
from html import escape
from pathlib import Path

from src.security_risk_engine import demo_scenarios


RISK_COLORS = {
    "LOW": "#4ade80",
    "MEDIUM": "#facc15",
    "HIGH": "#fb923c",
    "CRITICAL": "#f87171",
}


def build_summary(scenarios):
    distribution = {
        level: 0 for level in RISK_COLORS
    }

    findings = 0
    recommendations = set()

    for result in scenarios.values():
        distribution[result["risk_level"]] += 1
        findings += result["findings_count"]

        for finding in result["findings"]:
            recommendations.add(
                finding["recommendation"]
            )

    return {
        "scenarios": len(scenarios),
        "findings": findings,
        "distribution": distribution,
        "recommendations": sorted(recommendations),
    }


def render_report(scenarios):
    summary = build_summary(scenarios)

    generated_at = datetime.now(
        timezone.utc
    ).isoformat()

    rows = []

    for name, result in scenarios.items():
        score = int(result["risk_score"])

        if not 0 <= score <= 100:
            raise ValueError("INVALID_RISK_SCORE")

        level = result["risk_level"]
        color = RISK_COLORS[level]

        label = escape(
            name.replace("_", " ").title()
        )

        findings = int(result["findings_count"])

        rows.append(f"""
        <tr>
            <td>{label}</td>
            <td>
                <div class="track">
                    <div class="bar"
                         style="width:{score}%;
                         background:{color}">
                    </div>
                </div>
                {score}/100
            </td>
            <td style="color:{color}">
                {escape(level)}
            </td>
            <td>{findings}</td>
        </tr>
        """)

    recommendations = "".join(
        f"<li>{escape(item)}</li>"
        for item in summary["recommendations"]
    )

    details = []

    for name, result in scenarios.items():
        items = "".join(
            "<li>"
            + escape(finding["code"])
            + " - "
            + escape(finding["recommendation"])
            + "</li>"
            for finding in result["findings"]
        )

        if not items:
            items = "<li>No findings in this scenario.</li>"

        details.append(
            "<section class='panel'>"
            + "<h3>"
            + escape(name.replace("_", " ").title())
            + "</h3><ul>"
            + items
            + "</ul></section>"
        )

    cards = [
        ("Scenarios", summary["scenarios"]),
        ("Findings", summary["findings"]),
        ("High risk", summary["distribution"]["HIGH"]),
        ("Critical", summary["distribution"]["CRITICAL"]),
    ]

    card_html = "".join(
        f'<div class="card"><span>{label}</span>'
        f'<strong>{value}</strong></div>'
        for label, value in cards
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline';
      base-uri 'none'; form-action 'none'">
<title>Sabino Cyber Security Lab</title>
<style>
* {{ box-sizing: border-box; }}
body {{
    background: #0b1220;
    color: #e2e8f0;
    font-family: Arial, sans-serif;
    margin: 0;
    line-height: 1.6;
}}
main {{
    max-width: 1100px;
    margin: auto;
    padding: 30px 20px;
}}
header {{
    border-bottom: 1px solid #334155;
    padding-bottom: 20px;
    margin-bottom: 24px;
}}
h1 {{
    color: #38bdf8;
    font-size: 28px;
    margin-bottom: 0;
}}
h2 {{ font-size: 21px; }}
h3 {{ font-size: 17px; }}
.muted {{ color: #94a3b8; }}
.grid {{
    display: grid;
    grid-template-columns: repeat(
        auto-fit, minmax(180px, 1fr)
    );
    gap: 15px;
}}
.card, .panel {{
    background: #162235;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 15px;
}}
.card strong {{
    display: block;
    color: #38bdf8;
    font-size: 34px;
}}
.card span {{ color: #94a3b8; }}
table {{
    width: 100%;
    border-collapse: collapse;
}}
th, td {{
    text-align: left;
    padding: 12px;
    border-bottom: 1px solid #334155;
}}
th {{ color: #94a3b8; }}
.track {{
    background: #334155;
    height: 8px;
    min-width: 70px;
    border-radius: 8px;
    overflow: hidden;
}}
.bar {{
    height: 8px;
    border-radius: 8px;
}}
.table-wrap {{ overflow-x: auto; }}
footer {{
    color: #94a3b8;
    border-top: 1px solid #334155;
    margin-top: 30px;
    padding-top: 15px;
    font-size: 13px;
}}
@media print {{
    body {{ background: white; color: black; }}
    .card, .panel {{ background: white; }}
    .muted, footer, th {{ color: #334155; }}
}}
</style>
</head>
<body>
<main>
<header>
    <h1>SABINO CYBER SECURITY LAB</h1>
    <p>Ethical Hacking | Security Assessment</p>
    <p class="muted">
        Security Assessment Report - V1.0
    </p>
</header>

<section class="grid">
    {card_html}
</section>

<section class="panel">
    <h2>Security Risk Assessment</h2>
    <div class="table-wrap">
    <table>
        <thead>
            <tr>
                <th>Scenario</th>
                <th>Risk score</th>
                <th>Severity</th>
                <th>Findings</th>
            </tr>
        </thead>
        <tbody>
            {"".join(rows)}
        </tbody>
    </table>
    </div>
</section>

<section class="panel">
    <h2>Security Recommendations</h2>
    <ul>{recommendations}</ul>
</section>

<h2>Detailed Findings</h2>
{"".join(details)}

<section class="panel">
    <h2>Assessment Scope</h2>
    <p>Educational heuristic assessment.</p>
    <p>Synthetic credentials and simulated controls.</p>
    <p>No external network access.</p>
    <p>Not a CVSS assessment or production audit.</p>
    <p>Practical SMB laboratory: PENDING.</p>
</section>

<footer>
    Sabino Cyber Security Lab - Ethical Hacking
    <br>Generated: {escape(generated_at)}
</footer>
</main>
</body>
</html>
"""


def write_report(path, scenarios):
    destination = Path(path)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    destination.write_text(
        render_report(scenarios),
        encoding="utf-8",
    )

    return destination


if __name__ == "__main__":
    output = write_report(
        "reports/security-assessment.html",
        demo_scenarios(),
    )

    print(f"HTML_REPORT={output.resolve()}")
