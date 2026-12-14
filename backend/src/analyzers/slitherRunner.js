import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { getKnowledgeEntry } from '../scoring/knowledgeBase.js';
import { deduplicateFindings } from '../scoring/riskEngine.js';
import { findWorkingSolc, whichBinary } from './compiler.js';

function shortId() {
  return crypto.randomUUID().slice(0, 8);
}

export function runStaticFallback(sourceCode) {
  const lines = sourceCode.split(/\r?\n/);
  const raw = [];

  const add = (detector, slitherImpact, confidence, lineNo, desc) => {
    const kb = getKnowledgeEntry(detector, slitherImpact);
    raw.push({
      id: shortId(),
      detector,
      title: kb.title,
      source: 'analyzer_reported',
      review_status: 'analyzer_reported',
      slither_impact: slitherImpact,
      vulnora_severity: kb.vulnora_severity,
      confidence,
      ai_confidence: confidence === 'High' ? 0.9 : 0.75,
      line_start: lineNo,
      line_end: lineNo,
      description: desc,
      root_cause: kb.root_cause,
      remediation: kb.remediation,
      secure_example: kb.secure_example,
    });
  };

  let inLoop = false;
  let braceDepth = 0;
  let loopStartDepth = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const idx = i + 1;
    const stripped = lines[i].trim();
    if (stripped.startsWith('//') || stripped.startsWith('*')) {
      continue;
    }

    if (/\b(for|while)\s*\(/.test(stripped)) {
      inLoop = true;
      loopStartDepth = braceDepth;
    }

    const opens = (stripped.match(/\{/g) || []).length;
    const closes = (stripped.match(/\}/g) || []).length;
    braceDepth += opens - closes;
    if (inLoop && braceDepth <= loopStartDepth && stripped.includes('}')) {
      inLoop = false;
    }

    if (stripped.includes('tx.origin')) {
      add('tx-origin', 'Medium', 'High', idx, `Use of tx.origin detected on line ${idx}.`);
    }
    if (stripped.includes('.delegatecall(')) {
      const prevContext = lines.slice(Math.max(0, idx - 5), idx).join('\n');
      const isTrusted =
        stripped.includes('trustedImplementation.delegatecall(') ||
        (prevContext.includes('trustedImplementation') && prevContext.includes('require('));
      if (!isTrusted) {
        add(
          'controlled-delegatecall',
          'High',
          'High',
          idx,
          `Low-level delegatecall detected on line ${idx}.`
        );
      }
    }
    if (stripped.includes('selfdestruct(') || stripped.includes('suicide(')) {
      add('suicidal', 'High', 'High', idx, `Unprotected selfdestruct call on line ${idx}.`);
    }
    if (
      stripped.includes('block.timestamp') &&
      ['%', '==', '<', '>', 'require', 'if'].some((op) => stripped.includes(op))
    ) {
      add('timestamp', 'Low', 'Medium', idx, `block.timestamp used in logic on line ${idx}.`);
    }
    if (stripped.includes('.call{value:') || stripped.includes('.call.value(')) {
      const lookahead = lines.slice(idx, Math.min(lines.length, idx + 6)).join('\n');
      if (/balances\s*\[.*\]\s*=\s*0|-=\s*/.test(lookahead)) {
        add(
          'reentrancy-eth',
          'High',
          'High',
          idx,
          `External ETH transfer on line ${idx} precedes state balance update.`
        );
      }
    }
    if (/\.send\s*\(/.test(stripped) && !/(require|if|bool\s+\w+\s*=)/.test(stripped)) {
      add('unchecked-send', 'Medium', 'High', idx, `Unchecked .send() return value on line ${idx}.`);
    }
    if (inLoop && ['.transfer(', '.send(', '.call{'].some((tok) => stripped.includes(tok))) {
      add('calls-loop', 'Low', 'Medium', idx, `External ETH transfer inside loop on line ${idx}.`);
    }
    if (
      stripped.startsWith('pragma solidity') &&
      ['0.4.', '0.5.', '0.6.', '0.7.'].some((v) => stripped.includes(v))
    ) {
      add(
        'solc-version',
        'Informational',
        'High',
        idx,
        `Compiler pragma <0.8.0 on line ${idx} lacks built-in overflow checks.`
      );
    }
    if (/function\s+(setOwner|changeOwner|transferOwnership)\s*\(/.test(stripped)) {
      const fnBody = lines.slice(idx, Math.min(lines.length, idx + 6)).join('\n');
      if (!fnBody.includes('address(0)')) {
        add(
          'missing-zero-check',
          'Low',
          'Medium',
          idx,
          `Owner update function on line ${idx} lacks a zero-address check.`
        );
      }
    }
  }

  return deduplicateFindings(raw);
}

export function runSlitherAnalysis(sourceCode) {
  const slitherBin = whichBinary('slither');
  const { solcBin } = findWorkingSolc();
  if (!slitherBin || !solcBin) {
    return { findings: runStaticFallback(sourceCode), engine: 'vulnora-static-fallback' };
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnora_scan_'));
  const tempFile = path.join(tempDir, `${crypto.randomUUID().replace(/-/g, '')}.sol`);

  try {
    fs.writeFileSync(tempFile, sourceCode, 'utf8');
    let stdout = '';
    try {
      stdout = execFileSync(slitherBin, [tempFile, '--json', '-'], {
        encoding: 'utf8',
        timeout: 30000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      stdout = String(err.stdout || '');
    }

    if (!stdout.trim()) {
      return { findings: runStaticFallback(sourceCode), engine: 'vulnora-static-fallback' };
    }

    const data = JSON.parse(stdout);
    if (!data?.success) {
      return { findings: runStaticFallback(sourceCode), engine: 'vulnora-static-fallback' };
    }

    const detectors = data?.results?.detectors || [];
    const parsed = detectors.map((det) => {
      const check = det.check || 'unknown-detector';
      const impact = det.impact || 'Medium';
      const confidence = det.confidence || 'Medium';
      const description = (det.description || '').trim();

      let lineStart = 1;
      let lineEnd = 1;
      const elements = det.elements || [];
      if (elements.length > 0) {
        const linesList = elements[0]?.source_mapping?.lines || [];
        if (linesList.length > 0) {
          lineStart = Math.min(...linesList);
          lineEnd = Math.max(...linesList);
        }
      }

      const kb = getKnowledgeEntry(check, impact);
      return {
        id: shortId(),
        detector: check,
        title: kb.title,
        source: 'analyzer_reported',
        review_status: 'analyzer_reported',
        slither_impact: impact,
        vulnora_severity: kb.vulnora_severity,
        confidence,
        ai_confidence: confidence === 'High' ? 0.92 : 0.78,
        line_start: lineStart,
        line_end: lineEnd,
        description: description || kb.root_cause,
        root_cause: kb.root_cause,
        remediation: kb.remediation,
        secure_example: kb.secure_example,
      };
    });

    return { findings: deduplicateFindings(parsed), engine: 'slither' };
  } catch {
    return { findings: runStaticFallback(sourceCode), engine: 'vulnora-static-fallback' };
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
}
