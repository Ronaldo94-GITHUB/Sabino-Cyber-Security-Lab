import csv
import json
from html import escape
from pathlib import Path

from src.security_risk_engine import demo_scenarios


LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

COLORS = {
    "LOW": "#4ade80",
    "MEDIUM": "#facc15",
    "HIGH": "#fb923c",
    "CRITICAL": "#f87171",
}

LABELS = {
    "protected_scenario": (
        "Protected Scenario", "Cenario protegido"
    ),
    "missing_mfa": (
        "Missing MFA", "Ausencia de MFA"
    ),
    "weak_authentication": (
        "Weak Authentication", "Autenticacao fraca"
    ),
    "critical_scenario": (
        "Critical Scenario", "Cenario critico"
    ),
}


def build_dashboard_data(scenarios):
    rows = []

    distribution = {
        level: 0 for level in LEVELS
    }

    for name, result in scenarios.items():
        score = result["risk_score"]
        level = result["risk_level"]
        findings = result["findings_count"]

        if type(score) is not int or not 0 <= score <= 100:
            raise ValueError("INVALID_RISK_SCORE")

        if level not in LEVELS:
            raise ValueError("INVALID_RISK_LEVEL")

        if type(findings) is not int or findings < 0:
            raise ValueError("INVALID_FINDINGS_COUNT")

        labels = LABELS.get(name, (name, name))

        rows.append({
            "scenario": name,
            "label_en": labels[0],
            "label_pt": labels[1],
            "score": score,
            "risk": level,
            "findings": findings,
        })

        distribution[level] += 1

    count = len(rows)

    return {
        "assessment_type": "EDUCATIONAL_HEURISTIC",
        "practical_lab": "PENDING",
        "scenarios": count,
        "findings": sum(r["findings"] for r in rows),
        "average_risk": round(
            sum(r["score"] for r in rows) / count, 2
        ) if count else 0,
        "distribution": distribution,
        "rows": rows,
    }


def safe_csv_cell(value):
    if isinstance(value, str):
        if value.lstrip().startswith(
            ("=", "+", "-", "@")
        ) or value.startswith(("\t", "\r", "\n")):
            return "'" + value

    return value


def export_data(data, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)

    json_path = directory / "security-dashboard.json"
    csv_path = directory / "security-dashboard.csv"

    json_path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    fields = [
        "scenario", "label_en", "label_pt",
        "score", "risk", "findings",
    ]

    with csv_path.open(
        "w", newline="", encoding="utf-8-sig"
    ) as stream:
        writer = csv.DictWriter(
            stream, fieldnames=fields
        )

        writer.writeheader()

        for row in data["rows"]:
            writer.writerow({
                key: safe_csv_cell(row[key])
                for key in fields
            })

    return json_path, csv_path


def render_dashboard(data):
    rows = []

    for row in data["rows"]:
        level = row["risk"]
        color = COLORS[level]
        score = row["score"]

        rows.append(f"""
        <tr data-risk="{level}">
          <td>
            <span class="en">
              {escape(row["label_en"])}
            </span>
            <span class="pt">
              {escape(row["label_pt"])}
            </span>
          </td>
          <td>
            <div class="track">
              <div class="bar"
                   style="width:{score}%;
                   background:{color}">
              </div>
            </div>
            {score}/100
          </td>
          <td style="color:{color}">{level}</td>
          <td>{row["findings"]}</td>
        </tr>
        """)

    total = data["scenarios"]
    distribution = data["distribution"]

    stops = []
    legend = []
    position = 0.0

    for level in LEVELS:
        count = distribution[level]
        percent = count / total * 100 if total else 0

        end = position + percent

        if percent > 0:
            stops.append(
                f"{COLORS[level]} {position:.6f}% {end:.6f}%"
            )

        legend.append(
            f'<p style="color:{COLORS[level]}">'
            f'{level}: {count} ({percent:.1f}%)</p>'
        )

        position = end

    gradient = (
        "conic-gradient(" + ",".join(stops) + ")"
        if stops else "#334155"
    )

    cards = [
        ("Scenarios", "Cenarios", total),
        ("Findings", "Achados", data["findings"]),
        ("Average risk", "Risco medio",
         data["average_risk"]),
        ("Critical", "Criticos",
         distribution["CRITICAL"]),
    ]

    card_html = "".join(
        f'<article class="card">'
        f'<span class="en">{en}</span>'
        f'<span class="pt">{pt}</span>'
        f'<strong>{value}</strong></article>'
        for en, pt, value in cards
    )

    options = (
        '<option value="ALL">ALL</option>'
        + "".join(
            f'<option value="{level}">{level}</option>'
            for level in LEVELS
        )
    )

    template = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none';
      style-src 'unsafe-inline';
      script-src 'unsafe-inline';
      connect-src 'none';
      base-uri 'none';
      form-action 'none'">
<title>Sabino Cyber Security Lab</title>
<style>
* {box-sizing:border-box}
body {
 background:#0b1220;color:#e2e8f0;
 font-family:Arial,sans-serif;margin:0;
 line-height:1.6
}
main {max-width:1150px;margin:auto;padding:24px}
header {
 display:flex;align-items:center;
 justify-content:space-between;
 flex-wrap:wrap;gap:12px;
 border-bottom:1px solid #334155;
 margin-bottom:24px;padding-bottom:20px
}
h1 {color:#38bdf8;font-size:26px;margin:0}
h2 {font-size:20px}
.grid {
 display:grid;gap:15px;
 grid-template-columns:repeat(
 auto-fit,minmax(180px,1fr))
}
.card,.panel {
 background:#162235;
 border:1px solid #334155;
 border-radius:12px;padding:20px;
 margin-bottom:15px
}
.card strong {
 display:block;font-size:32px;color:#38bdf8
}
.card span,.muted {color:#94a3b8}
.chart-layout {
 display:flex;align-items:center;
 flex-wrap:wrap;gap:30px
}
.donut {
 width:180px;height:180px;
 border-radius:50%;
 display:grid;place-items:center
}
.donut-center {
 width:125px;height:125px;
 border-radius:50%;background:#162235;
 display:grid;place-items:center;
 font-size:32px;font-weight:bold
}
table {width:100%;border-collapse:collapse}
td,th {
 text-align:left;padding:12px;
 border-bottom:1px solid #334155
}
th {color:#94a3b8}
.track {
 background:#334155;height:8px;
 min-width:80px;border-radius:8px;
 overflow:hidden
}
.bar {height:8px;border-radius:8px}
button,select,a.action {
 background:#243449;color:#e2e8f0;
 border:1px solid #475569;
 padding:9px 14px;border-radius:7px;
 cursor:pointer;text-decoration:none
}
.actions {
 display:flex;gap:10px;flex-wrap:wrap
}
.table-wrap {overflow-x:auto}
.pt {display:none}
body.portuguese .en {display:none}
body.portuguese .pt {display:inline}
footer {color:#94a3b8;font-size:13px}
[hidden] {display:none!important}
</style>
</head>
<body>
<main>
<header>
 <div>
  <h1>SABINO CYBER SECURITY LAB</h1>
  <p>Security Intelligence Dashboard</p>
  <p class="muted">Ethical Hacking | V1.0</p>
 </div>
 <div class="actions">
  <button id="en-button">EN</button>
  <button id="pt-button">PT-BR</button>
 </div>
</header>

<section class="grid">__CARDS__</section>

<section class="panel">
 <h2>
  <span class="en">Risk Distribution</span>
  <span class="pt">Distribuicao dos riscos</span>
 </h2>
 <div class="chart-layout">
  <div class="donut" style="background:__GRADIENT__">
   <div class="donut-center">__TOTAL__</div>
  </div>
  <div>__LEGEND__</div>
 </div>
</section>

<section class="panel">
 <h2>
  <span class="en">Risk Analysis</span>
  <span class="pt">Analise de riscos</span>
 </h2>
 <label for="risk-filter">
  <span class="en">Risk filter:</span>
  <span class="pt">Filtro de risco:</span>
 </label>
 <select id="risk-filter">__OPTIONS__</select>
 <p id="visible-count" class="muted"></p>
 <div class="table-wrap">
 <table>
  <thead>
   <tr>
    <th>
     <span class="en">Scenario</span>
     <span class="pt">Cenario</span>
    </th>
    <th>Score</th>
    <th>
     <span class="en">Risk</span>
     <span class="pt">Risco</span>
    </th>
    <th>
     <span class="en">Findings</span>
     <span class="pt">Achados</span>
    </th>
   </tr>
  </thead>
  <tbody>__ROWS__</tbody>
 </table>
 </div>
</section>

<section class="panel">
 <h2>
  <span class="en">Export Results</span>
  <span class="pt">Exportar resultados</span>
 </h2>
 <div class="actions">
  <a class="action"
     href="security-dashboard.csv"
     download>CSV</a>
  <a class="action"
     href="security-dashboard.json"
     download>JSON</a>
  <a class="action"
     href="security-assessment.html">
     Full Report
  </a>
 </div>
</section>

<section class="panel">
 <span class="en">
  Educational heuristic assessment.
  Synthetic data only.
  Practical SMB laboratory: PENDING.
 </span>
 <span class="pt">
  Avaliacao heuristica educacional.
  Somente dados sinteticos.
  Laboratorio pratico SMB: PENDENTE.
 </span>
</section>

<footer>
 Sabino Cyber Security Lab - Ethical Hacking
</footer>
</main>

<script>
"use strict";

const filter = document.getElementById("risk-filter");
const rows = document.querySelectorAll("tr[data-risk]");
const count = document.getElementById("visible-count");

let language = "en";

function applyFilter() {
 let visible = 0;

 rows.forEach(function(row) {
  const show = filter.value === "ALL"
   || row.dataset.risk === filter.value;

  row.hidden = !show;

  if (show) visible += 1;
 });

 count.textContent = language === "pt"
  ? "Cenarios exibidos: " + visible
  : "Visible scenarios: " + visible;
}

function setLanguage(value) {
 language = value;
 document.documentElement.lang =
  value === "pt" ? "pt-BR" : "en";

 document.body.classList.toggle(
  "portuguese", value === "pt"
 );

 applyFilter();
}

filter.addEventListener("change", applyFilter);

document.getElementById("en-button")
 .addEventListener("click", function() {
  setLanguage("en");
 });

document.getElementById("pt-button")
 .addEventListener("click", function() {
  setLanguage("pt");
 });

applyFilter();
</script>
</body>
</html>
"""

    replacements = {
        "__CARDS__": card_html,
        "__GRADIENT__": gradient,
        "__TOTAL__": str(total),
        "__LEGEND__": "".join(legend),
        "__OPTIONS__": options,
        "__ROWS__": "".join(rows),
    }

    import re

    return re.sub(
        r"__[A-Z]+__",
        lambda match: replacements[match.group()],
        template,
    )


def write_dashboard(directory, scenarios):
    directory = Path(directory)

    data = build_dashboard_data(scenarios)

    export_data(data, directory)

    output = directory / "security-dashboard.html"

    output.write_text(
        render_dashboard(data),
        encoding="utf-8",
    )

    return output


if __name__ == "__main__":
    output = write_dashboard(
        "reports", demo_scenarios()
    )

    print(f"DASHBOARD={output.resolve()}")
