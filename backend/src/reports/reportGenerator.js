function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

export function generateMarkdownReport(scan) {
  const lines = [
    `# Vulnora AI Security Audit Report: \`${scan.filename}\``,
    '',
    `- **Scan ID:** \`${scan.id}\``,
    `- **Date (UTC):** ${scan.created_at}`,
    `- **Static Engine:** \`${scan.engine}\``,
    `- **AI Model:** \`${scan.ai_model}\``,
    `- **Vulnora Risk Score:** **${scan.risk_score} / 100 (${scan.risk_grade})**`,
    `- **Total Findings:** ${scan.total_findings}`,
    '',
    '## Executive Summary',
    scan.ai_executive_summary || '',
    '',
    "> *Disclaimer: Vulnora's Risk Score is a static-analysis prioritization heuristic, not a scientifically proven measurement of real-world exploitability.*",
    '',
    '## Severity Breakdown',
    '| Severity | Count |',
    '| --- | ---: |',
  ];

  for (const sev of ['Critical', 'High', 'Medium', 'Low', 'Informational']) {
    lines.push(`| ${sev} | ${scan.severity_counts?.[sev] ?? 0} |`);
  }

  lines.push('', '## Detailed Findings', '');

  if (!scan.findings || scan.findings.length === 0) {
    lines.push('No vulnerabilities were detected.');
  } else {
    scan.findings.forEach((f, idx) => {
      lines.push(
        `### ${idx + 1}. ${f.title} (\`${f.vulnora_severity}\`)`,
        `- **Source:** \`${f.source}\` | **Review Status:** \`${f.review_status}\` | **Lines:** ${f.line_start}-${f.line_end}`,
        `- **Detector:** \`${f.detector}\` | **Slither Impact:** \`${f.slither_impact}\` | **AI Confidence:** ${Math.trunc((f.ai_confidence ?? 0.75) * 100)}%`,
        `- **Root Cause:** ${f.root_cause}`,
        `- **Remediation:** ${f.remediation}`,
        '',
        '```solidity',
        f.secure_example,
        '```',
        ''
      );
    });
  }

  return lines.join('\n');
}

export function generateHtmlReport(scan) {
  let rows = '';
  for (const f of scan.findings || []) {
    const title = escapeHtml(f.title || '');
    const sev = escapeHtml(f.vulnora_severity || '');
    const source = escapeHtml(f.source || '');
    const detector = escapeHtml(f.detector || '');
    const lineStart = Number.parseInt(f.line_start ?? 1, 10) || 1;
    const lineEnd = Number.parseInt(f.line_end ?? 1, 10) || 1;
    const aiConf = Math.trunc(Number(f.ai_confidence ?? 0.75) * 100);
    const rootCause = escapeHtml(f.root_cause || '');
    const remediation = escapeHtml(f.remediation || '');
    const secureExample = escapeHtml(f.secure_example || '');

    rows += `
        <div style="border:1px solid #cbd5e1;border-radius:8px;padding:16px;margin-bottom:16px;page-break-inside:avoid;">
            <h3 style="margin:0 0 6px 0;">${title} <span style="font-size:12px;padding:2px 8px;border-radius:999px;background:#fee2e2;color:#991b1b;">${sev}</span></h3>
            <p style="font-size:12px;color:#475569;margin:0 0 8px 0;"><strong>Source:</strong> ${source} | <strong>Detector:</strong> ${detector} | <strong>Lines:</strong> ${lineStart}-${lineEnd} | <strong>AI Confidence:</strong> ${aiConf}%</p>
            <p><strong>Root Cause:</strong> ${rootCause}</p>
            <p><strong>Remediation:</strong> ${remediation}</p>
            <pre style="background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto;"><code>${secureExample}</code></pre>
        </div>
        `;
  }

  if (!rows) {
    rows = '<p>No static vulnerabilities detected.</p>';
  }

  const filename = escapeHtml(scan.filename || '');
  const engine = escapeHtml(scan.engine || '');
  const aiModel = escapeHtml(scan.ai_model || '');
  const riskScore = Number.parseInt(scan.risk_score ?? 0, 10) || 0;
  const riskGrade = escapeHtml(scan.risk_grade || '');
  const summary = escapeHtml(scan.ai_executive_summary || '');
  const totalFindings = Number.parseInt(scan.total_findings ?? 0, 10) || 0;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>Vulnora Audit Report - ${filename}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; max-width: 900px; margin: 32px auto; padding: 0 20px; color: #0f172a; }
  .header { border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 20px; }
  .score { font-size: 26px; font-weight: 700; color: #7c3aed; }
  .summary { background: #f8fafc; border-left: 4px solid #7c3aed; padding: 12px 16px; margin-bottom: 24px; }
</style>
</head>
<body>
  <div class="header">
    <h1>Vulnora AI Smart Contract Security Report</h1>
    <p><strong>Contract:</strong> ${filename} | <strong>Engine:</strong> ${engine} | <strong>AI Model:</strong> ${aiModel}</p>
    <p class="score">Vulnora Risk Score: ${riskScore} / 100 (${riskGrade})</p>
  </div>
  <div class="summary"><strong>AI Executive Summary:</strong> ${summary}</div>
  <h2>Findings (${totalFindings})</h2>
  ${rows}
</body>
</html>`;
}
