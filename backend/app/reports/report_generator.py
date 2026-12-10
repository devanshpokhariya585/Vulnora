from html import escape


def generate_markdown_report(scan: dict) -> str:
    lines = [
        f"# Vulnora AI Security Audit Report: `{scan['filename']}`",
        "",
        f"- **Scan ID:** `{scan['id']}`",
        f"- **Date (UTC):** {scan['created_at']}",
        f"- **Static Engine:** `{scan['engine']}`",
        f"- **AI Model:** `{scan['ai_model']}`",
        f"- **Vulnora Risk Score:** **{scan['risk_score']} / 100 ({scan['risk_grade']})**",
        f"- **Total Findings:** {scan['total_findings']}",
        "",
        "## Executive Summary",
        scan.get("ai_executive_summary", ""),
        "",
        "> *Disclaimer: Vulnora's Risk Score is a static-analysis prioritization heuristic, not a scientifically proven measurement of real-world exploitability.*",
        "",
        "## Severity Breakdown",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for sev in ["Critical", "High", "Medium", "Low", "Informational"]:
        lines.append(f"| {sev} | {scan['severity_counts'].get(sev, 0)} |")

    lines.append("")
    lines.append("## Detailed Findings")
    lines.append("")

    if not scan["findings"]:
        lines.append("No vulnerabilities were detected.")
    else:
        for idx, f in enumerate(scan["findings"], start=1):
            lines.extend([
                f"### {idx}. {f['title']} (`{f['vulnora_severity']}`)",
                f"- **Source:** `{f['source']}` | **Review Status:** `{f['review_status']}` | **Lines:** {f['line_start']}-{f['line_end']}",
                f"- **Detector:** `{f['detector']}` | **Slither Impact:** `{f['slither_impact']}` | **AI Confidence:** {int(f['ai_confidence'] * 100)}%",
                f"- **Root Cause:** {f['root_cause']}",
                f"- **Remediation:** {f['remediation']}",
                "",
                "```solidity",
                f["secure_example"],
                "```",
                "",
            ])
    return "\n".join(lines)


def generate_html_report(scan: dict) -> str:
    rows = ""
    for f in scan["findings"]:
        title = escape(str(f.get("title", "")), quote=True)
        sev = escape(str(f.get("vulnora_severity", "")), quote=True)
        source = escape(str(f.get("source", "")), quote=True)
        detector = escape(str(f.get("detector", "")), quote=True)
        line_start = int(f.get("line_start", 1))
        line_end = int(f.get("line_end", 1))
        ai_conf = int(float(f.get("ai_confidence", 0.75)) * 100)
        root_cause = escape(str(f.get("root_cause", "")), quote=True)
        remediation = escape(str(f.get("remediation", "")), quote=True)
        secure_example = escape(str(f.get("secure_example", "")), quote=True)

        rows += f"""
        <div style="border:1px solid #cbd5e1;border-radius:8px;padding:16px;margin-bottom:16px;page-break-inside:avoid;">
            <h3 style="margin:0 0 6px 0;">{title} <span style="font-size:12px;padding:2px 8px;border-radius:999px;background:#fee2e2;color:#991b1b;">{sev}</span></h3>
            <p style="font-size:12px;color:#475569;margin:0 0 8px 0;"><strong>Source:</strong> {source} | <strong>Detector:</strong> {detector} | <strong>Lines:</strong> {line_start}-{line_end} | <strong>AI Confidence:</strong> {ai_conf}%</p>
            <p><strong>Root Cause:</strong> {root_cause}</p>
            <p><strong>Remediation:</strong> {remediation}</p>
            <pre style="background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto;"><code>{secure_example}</code></pre>
        </div>
        """
    if not rows:
        rows = "<p>No static vulnerabilities detected.</p>"

    filename = escape(str(scan.get("filename", "")), quote=True)
    engine = escape(str(scan.get("engine", "")), quote=True)
    ai_model = escape(str(scan.get("ai_model", "")), quote=True)
    risk_score = int(scan.get("risk_score", 0))
    risk_grade = escape(str(scan.get("risk_grade", "")), quote=True)
    summary = escape(str(scan.get("ai_executive_summary", "")), quote=True)
    total_findings = int(scan.get("total_findings", 0))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>Vulnora Audit Report - {filename}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 900px; margin: 32px auto; padding: 0 20px; color: #0f172a; }}
  .header {{ border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 20px; }}
  .score {{ font-size: 26px; font-weight: 700; color: #7c3aed; }}
  .summary {{ background: #f8fafc; border-left: 4px solid #7c3aed; padding: 12px 16px; margin-bottom: 24px; }}
</style>
</head>
<body>
  <div class="header">
    <h1>Vulnora AI Smart Contract Security Report</h1>
    <p><strong>Contract:</strong> {filename} | <strong>Engine:</strong> {engine} | <strong>AI Model:</strong> {ai_model}</p>
    <p class="score">Vulnora Risk Score: {risk_score} / 100 ({risk_grade})</p>
  </div>
  <div class="summary"><strong>AI Executive Summary:</strong> {summary}</div>
  <h2>Findings ({total_findings})</h2>
  {rows}
</body>
</html>"""
