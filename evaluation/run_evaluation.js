/**
 * Vulnora Academic Evaluation Runner (Node.js):
 * Evaluates Precision, Recall, F1-Score, and Risk Score Drop on ground-truth labeled contracts.
 * Run from project root: node evaluation/run_evaluation.js
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { runSlitherAnalysis } from '../backend/src/analyzers/slitherRunner.js';
import { calculateRiskScore } from '../backend/src/scoring/riskEngine.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const GROUND_TRUTH = [
  [
    'contracts/vulnerable/VulnerableVault.sol',
    new Set(['reentrancy-eth', 'tx-origin', 'unchecked-send', 'missing-zero-check']),
  ],
  ['contracts/vulnerable/LotteryTimestamp.sol', new Set(['timestamp', 'calls-loop'])],
  ['contracts/vulnerable/DelegateProxyBug.sol', new Set(['controlled-delegatecall'])],
  ['contracts/secure/SecureVault.sol', new Set()],
];

function main() {
  let tp = 0;
  let fp = 0;
  let fn = 0;

  console.log(`${'Contract'.padEnd(45)} | ${'Score'.padStart(5)} | TP | FP | FN`);
  console.log('-'.repeat(72));

  for (const [relPath, expected] of GROUND_TRUTH) {
    const code = fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8');
    const { findings } = runSlitherAnalysis(code);
    const { score } = calculateRiskScore(findings);
    const detected = new Set(findings.map((f) => f.detector));

    let cTp = 0;
    let cFp = 0;
    let cFn = 0;
    for (const d of detected) {
      if (expected.has(d)) cTp += 1;
      else cFp += 1;
    }
    for (const e of expected) {
      if (!detected.has(e)) cFn += 1;
    }

    tp += cTp;
    fp += cFp;
    fn += cFn;
    console.log(
      `${relPath.padEnd(45)} | ${String(score).padStart(5)} | ${String(cTp).padStart(2)} | ${String(cFp).padStart(2)} | ${String(cFn).padStart(2)}`
    );
  }

  const precision = tp + fp ? tp / (tp + fp) : 0.0;
  const recall = tp + fn ? tp / (tp + fn) : 0.0;
  const f1 = precision + recall ? (2 * precision * recall) / (precision + recall) : 0.0;

  console.log('-'.repeat(72));
  console.log(
    `Precision: ${precision.toFixed(3)} | Recall: ${recall.toFixed(3)} | F1-Score: ${f1.toFixed(3)}`
  );
}

main();
