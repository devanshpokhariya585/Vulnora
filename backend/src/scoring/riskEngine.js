export const SEVERITY_WEIGHTS = {
  Critical: 25.0,
  High: 18.0,
  Medium: 10.0,
  Low: 4.0,
  Informational: 1.0,
};

export const CONFIDENCE_MULTIPLIERS = {
  High: 1.0,
  Medium: 0.75,
  Low: 0.45,
};

export const SOURCE_MULTIPLIERS = {
  analyzer_reported: 1.0,
  hybrid: 1.0,
  verified: 1.0,
  ai_observation: 0.5,
};

export const SEVERITY_ORDER = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Informational: 4,
};

export function deduplicateFindings(findings) {
  const seen = new Map();
  for (const f of findings) {
    const key = `${f.detector}::${f.line_start}`;
    if (!seen.has(key)) {
      seen.set(key, f);
    } else {
      const existing = seen.get(key);
      if (existing.source === 'ai_observation' && f.source !== 'ai_observation') {
        seen.set(key, f);
      }
    }
  }

  return Array.from(seen.values()).sort((a, b) => {
    const sevDiff =
      (SEVERITY_ORDER[a.vulnora_severity] ?? 99) - (SEVERITY_ORDER[b.vulnora_severity] ?? 99);
    if (sevDiff !== 0) return sevDiff;
    return (a.line_start || 0) - (b.line_start || 0);
  });
}

export function calculateRiskScore(findings) {
  const counts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  let rawSum = 0.0;

  for (const f of findings) {
    if (f.review_status === 'false_positive') {
      continue;
    }
    const sev = f.vulnora_severity || 'Medium';
    const conf = f.confidence || 'Medium';
    const src = f.source || 'analyzer_reported';
    if (sev in counts) {
      counts[sev] += 1;
    }
    const weight = SEVERITY_WEIGHTS[sev] ?? 5.0;
    const cMult = CONFIDENCE_MULTIPLIERS[conf] ?? 0.75;
    const sMult = SOURCE_MULTIPLIERS[src] ?? 1.0;
    rawSum += weight * cMult * sMult;
  }

  let score;
  if (rawSum <= 0) {
    score = 0;
  } else {
    score = Math.round(100 * (1 - Math.exp(-rawSum / 50.0)));
    score = Math.max(1, Math.min(100, score));
  }

  let grade;
  if (score >= 80) grade = 'Critical Risk';
  else if (score >= 55) grade = 'High Risk';
  else if (score >= 30) grade = 'Medium Risk';
  else if (score >= 1) grade = 'Low Risk';
  else grade = 'Clean';

  return { score, grade, counts };
}
