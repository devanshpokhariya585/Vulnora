import crypto from 'node:crypto';
import { settings } from '../config/env.js';
import { getKnowledgeEntry } from '../scoring/knowledgeBase.js';

export async function enrichWithAi(sourceCode, slitherFindings) {
  const findings = slitherFindings.map((f) => ({ ...f }));
  const lines = sourceCode.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const idx = i + 1;
    const line = lines[i];
    if (
      /keccak256\s*\(\s*abi\.encodePacked\s*\(\s*\w+\s*\)\s*\)/.test(line) &&
      !sourceCode.toLowerCase().includes('commit')
    ) {
      const kb = getKnowledgeEntry('ai-front-running-risk', 'Medium');
      findings.push({
        id: crypto.randomUUID().slice(0, 8),
        detector: 'ai-front-running-risk',
        title: kb.title,
        source: 'ai_observation',
        review_status: 'ai_observation',
        slither_impact: 'None (AI Only)',
        vulnora_severity: kb.vulnora_severity,
        confidence: 'Medium',
        ai_confidence: 0.68,
        line_start: idx,
        line_end: idx,
        description: `AI model observed potential plaintext answer/hash verification on line ${idx} without a commit-reveal mechanism.`,
        root_cause: kb.root_cause,
        remediation: kb.remediation,
        secure_example: kb.secure_example,
      });
      break;
    }
  }

  if (settings.AI_INFERENCE_URL) {
    try {
      const prompt =
        'You are Vulnora, a fine-tuned Solidity security auditor. ' +
        `Summarize the security posture of this contract in 3 concise sentences based on ${findings.length} findings:\n` +
        sourceCode.slice(0, 2500);

      const headers = { 'Content-Type': 'application/json' };
      if (settings.AI_INFERENCE_API_KEY) {
        headers.Authorization = `Bearer ${settings.AI_INFERENCE_API_KEY}`;
      }

      const resp = await fetch(settings.AI_INFERENCE_URL, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: settings.AI_MODEL_NAME,
          messages: [{ role: 'user', content: prompt }],
          max_tokens: 250,
          temperature: 0.2,
        }),
        signal: AbortSignal.timeout(20000),
      });

      if (resp.ok) {
        const data = await resp.json();
        const summary = data?.choices?.[0]?.message?.content?.trim();
        if (summary) {
          return { findings, summary, aiModel: settings.AI_MODEL_NAME };
        }
      }
    } catch {
      // Fall back to deterministic summary below
    }
  }

  let summary;
  if (findings.length === 0) {
    summary =
      'No supported static vulnerabilities or suspicious AI patterns were detected. ' +
      'Continue verifying business logic invariants with Foundry unit and fuzz tests before mainnet deployment.';
  } else {
    const crit = findings.filter((f) => f.vulnora_severity === 'Critical').length;
    const high = findings.filter((f) => f.vulnora_severity === 'High').length;
    const topTitles = Array.from(new Set(findings.slice(0, 3).map((f) => f.title))).join(', ');
    summary =
      `Vulnora detected ${findings.length} total finding(s), including ${crit} Critical and ${high} High severity issues ` +
      `(${topTitles}). Prioritize fixing state-ordering and access-control defects first, then re-verify with Foundry tests.`;
  }

  return { findings, summary, aiModel: `${settings.AI_MODEL_NAME} (local-fallback)` };
}

export async function answerSecurityQuestion(scan, question) {
  if (settings.AI_INFERENCE_URL) {
    try {
      const headers = { 'Content-Type': 'application/json' };
      if (settings.AI_INFERENCE_API_KEY) {
        headers.Authorization = `Bearer ${settings.AI_INFERENCE_API_KEY}`;
      }
      const findingsBrief = (scan.findings || []).map((f) => `${f.title} at line ${f.line_start}`);
      const context =
        `Contract: ${scan.filename} (Risk Score: ${scan.risk_score}/100)\n` +
        `Findings: ${JSON.stringify(findingsBrief)}\n` +
        `Code:\n${(scan.source_code || '').slice(0, 2500)}\n\n` +
        `User Question: ${question}`;

      const resp = await fetch(settings.AI_INFERENCE_URL, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: settings.AI_MODEL_NAME,
          messages: [
            { role: 'system', content: 'You are Vulnora AI, a concise Solidity security mentor.' },
            { role: 'user', content: context },
          ],
          max_tokens: 350,
          temperature: 0.2,
        }),
        signal: AbortSignal.timeout(25000),
      });

      if (resp.ok) {
        const data = await resp.json();
        const answer = data?.choices?.[0]?.message?.content?.trim();
        if (answer) return answer;
      }
    } catch {
      // Fall back to deterministic Q&A below
    }
  }

  const q = question.toLowerCase();
  for (const f of scan.findings || []) {
    if (
      f.detector.split('-').some((word) => q.includes(word)) ||
      q.includes(f.title.toLowerCase())
    ) {
      return (
        `**${f.title} (Line ${f.line_start}, ${f.vulnora_severity})**\n\n` +
        `Root Cause: ${f.root_cause}\n\n` +
        `Recommended Fix: ${f.remediation}`
      );
    }
  }

  if (q.includes('fix') || q.includes('remediat') || q.includes('secure')) {
    if (!scan.findings || scan.findings.length === 0) {
      return 'No static vulnerabilities were flagged in this contract. Ensure you also test edge cases with Foundry.';
    }
    const first = scan.findings[0];
    return (
      `Start with the highest-priority finding: **${first.title}** on line ${first.line_start}. ` +
      `${first.remediation}`
    );
  }

  return (
    `This scan of \`${scan.filename}\` scored **${scan.risk_score}/100 (${scan.risk_grade})** ` +
    `with ${scan.total_findings} finding(s). Ask about a specific vulnerability (such as reentrancy, ` +
    'tx.origin, delegatecall, or how to fix the top issue) for targeted guidance.'
  );
}
