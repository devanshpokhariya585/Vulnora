import { settings } from '../config/env.js';
import { validateSolidityCompilation } from '../analyzers/compiler.js';
import { runSlitherAnalysis } from '../analyzers/slitherRunner.js';
import { deduplicateFindings, calculateRiskScore } from '../scoring/riskEngine.js';

export function computeLineDiff(originalCode, patchedCode) {
  const origLines = originalCode.split(/\r?\n/);
  const patchLines = patchedCode.split(/\r?\n/);
  const n = origLines.length;
  const m = patchLines.length;

  // Build LCS table using flat Int32Array for memory & speed efficiency
  const dp = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      if (origLines[i] === patchLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const diffLines = [];
  const changedLines = [];
  let i = 0;
  let j = 0;

  while (i < n && j < m) {
    if (origLines[i] === patchLines[j]) {
      diffLines.push({
        type: 'context',
        original_line: i + 1,
        patched_line: j + 1,
        content: origLines[i],
      });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diffLines.push({
        type: 'removed',
        original_line: i + 1,
        patched_line: null,
        content: origLines[i],
      });
      i += 1;
    } else {
      const pLn = j + 1;
      changedLines.push(pLn);
      diffLines.push({
        type: 'added',
        original_line: null,
        patched_line: pLn,
        content: patchLines[j],
      });
      j += 1;
    }
  }

  while (i < n) {
    diffLines.push({
      type: 'removed',
      original_line: i + 1,
      patched_line: null,
      content: origLines[i],
    });
    i += 1;
  }

  while (j < m) {
    const pLn = j + 1;
    changedLines.push(pLn);
    diffLines.push({
      type: 'added',
      original_line: null,
      patched_line: pLn,
      content: patchLines[j],
    });
    j += 1;
  }

  return { diffLines, changedLines };
}

function findEnclosingFunctionBounds(lines, targetLine) {
  const idx = Math.max(0, Math.min(lines.length - 1, targetLine - 1));
  let startIdx = null;
  for (let i = idx; i >= 0; i -= 1) {
    if (/\bfunction\s+\w*\s*\(/.test(lines[i])) {
      startIdx = i;
      break;
    }
  }
  if (startIdx === null) {
    return [Math.max(0, idx - 5), Math.min(lines.length - 1, idx + 5)];
  }

  let depth = 0;
  let seenBrace = false;
  for (let j = startIdx; j < lines.length; j += 1) {
    const opens = (lines[j].match(/\{/g) || []).length;
    const closes = (lines[j].match(/\}/g) || []).length;
    depth += opens - closes;
    if (lines[j].includes('{')) {
      seenBrace = true;
    }
    if (seenBrace && depth <= 0) {
      return [startIdx, j];
    }
  }
  return [startIdx, lines.length - 1];
}

function findContractOpenLine(lines, beforeLine) {
  for (let i = Math.min(lines.length - 1, beforeLine); i >= 0; i -= 1) {
    if (/\bcontract\s+\w+/.test(lines[i]) && lines[i].includes('{')) {
      return i;
    }
  }
  for (let i = 0; i < lines.length; i += 1) {
    if (/\bcontract\s+\w+/.test(lines[i]) && lines[i].includes('{')) {
      return i;
    }
  }
  return null;
}

function leadingWhitespace(line) {
  const m = line.match(/^\s*/);
  return m ? m[0] : '';
}

export function applyDeterministicPatch(sourceCode, finding) {
  const detector = finding.detector || '';
  const lineStart = Number.parseInt(finding.line_start ?? 1, 10) || 1;
  const lines = sourceCode.split(/\r?\n/);
  const rootCause = finding.root_cause || 'Unsafe Solidity pattern detected.';

  // 1. Reentrancy (ETH drain or state manipulation)
  if (detector === 'reentrancy-eth' || detector === 'reentrancy-no-eth') {
    const [fnStart, fnEnd] = findEnclosingFunctionBounds(lines, lineStart);
    let newLines = [...lines];

    let callIdx = null;
    let effectIdx = null;
    for (let k = fnStart; k <= fnEnd; k += 1) {
      if (
        callIdx === null &&
        (newLines[k].includes('.call{value:') || newLines[k].includes('.call.value('))
      ) {
        callIdx = k;
      } else if (callIdx !== null && /(balances\s*\[.*\]\s*=\s*0|-=\s*)/.test(newLines[k])) {
        effectIdx = k;
        break;
      }
    }

    if (callIdx !== null && effectIdx !== null) {
      const [effectLine] = newLines.splice(effectIdx, 1);
      newLines.splice(callIdx, 0, effectLine);
    }

    if (!newLines[fnStart].includes('nonReentrant')) {
      newLines[fnStart] = newLines[fnStart].replace(
        /\)\s*(external|public)(\s+payable)?\s*\{/,
        (_, vis, pay) => `) ${vis}${pay || ''} nonReentrant {`
      );
    }

    if (!newLines.join('\n').includes('modifier nonReentrant')) {
      const contractIdx = findContractOpenLine(newLines, fnStart);
      if (contractIdx !== null) {
        const guardBlock = [
          '    bool private _locked;',
          '',
          '    modifier nonReentrant() {',
          '        require(!_locked, "Reentrant call");',
          '        _locked = true;',
          '        _;',
          '        _locked = false;',
          '    }',
        ];
        newLines = [
          ...newLines.slice(0, contractIdx + 1),
          ...guardBlock,
          ...newLines.slice(contractIdx + 1),
        ];
      }
    }

    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Moved the state balance update ahead of the external `.call{value: ...}` interaction ' +
        '(Checks-Effects-Interactions pattern) and added a `nonReentrant` mutex guard to block ' +
        'recursive reentry during Ether transfers.',
      confidence: 0.92,
    };
  }

  // 2. Unsafe tx.origin
  if (detector === 'tx-origin') {
    let newLines = [...lines];
    const idx = Math.max(0, Math.min(newLines.length - 1, lineStart - 1));
    if (newLines[idx].includes('tx.origin')) {
      newLines[idx] = newLines[idx].replaceAll('tx.origin', 'msg.sender');
    } else {
      newLines = newLines.map((ln) => ln.replaceAll('tx.origin', 'msg.sender'));
    }
    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Replaced `tx.origin` with `msg.sender` so authorization checks verify the immediate ' +
        'caller rather than the transaction originator, preventing phishing contract relay attacks.',
      confidence: 0.94,
    };
  }

  // 3. Unchecked .send()
  if (detector === 'unchecked-send') {
    let newLines = [...lines];
    const idx = Math.max(0, Math.min(newLines.length - 1, lineStart - 1));
    const targetLine = newLines[idx];
    const indent = leadingWhitespace(targetLine);
    const m = targetLine.trim().match(/(.+?)\.send\s*\((.+)\)\s*;/);
    if (m) {
      const recipient = m[1].trim();
      const amount = m[2].trim();
      const replacement = [
        `${indent}(bool sent, ) = payable(${recipient}).call{value: ${amount}}("");`,
        `${indent}require(sent, "ETH transfer failed");`,
      ];
      newLines = [...newLines.slice(0, idx), ...replacement, ...newLines.slice(idx + 1)];
    }
    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Replaced `.send(...)` with `.call{value: ...}("")` and enforced the boolean return ' +
        'value with `require(sent, ...)` so failed Ether transfers revert deterministically.',
      confidence: 0.91,
    };
  }

  // 4. Unchecked low-level call
  if (detector === 'unchecked-lowlevel') {
    const newLines = [...lines];
    const idx = Math.max(0, Math.min(newLines.length - 1, lineStart - 1));
    const targetLine = newLines[idx];
    const indent = leadingWhitespace(targetLine);
    const stripped = targetLine.trim();
    if (stripped.includes('.call') && !stripped.startsWith('(bool')) {
      const expr = stripped.replace(/;+$/, '');
      newLines.splice(
        idx,
        1,
        `${indent}(bool ok, ) = ${expr};`,
        `${indent}require(ok, "External call failed");`
      );
    }
    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Captured the boolean success flag returned by the low-level `.call` and added ' +
        '`require(ok, ...)` to prevent silent execution after failed external calls.',
      confidence: 0.88,
    };
  }

  // 5. Missing zero-address validation
  if (detector === 'missing-zero-check') {
    const [fnStart, fnEnd] = findEnclosingFunctionBounds(lines, lineStart);
    const newLines = [...lines];
    const paramMatch = newLines[fnStart].match(/address\s+(\w+)/);
    const paramName = paramMatch ? paramMatch[1] : 'newOwner';
    let insertPos = fnStart + 1;
    for (let k = fnStart + 1; k <= fnEnd; k += 1) {
      if (newLines[k].includes('require(')) {
        insertPos = k + 1;
      }
    }
    let indent = '        ';
    if (insertPos < newLines.length) {
      const leading = leadingWhitespace(newLines[insertPos]);
      if (leading) indent = leading;
    }
    newLines.splice(insertPos, 0, `${indent}require(${paramName} != address(0), "Zero address not allowed");`);
    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        `Added an explicit \`require(${paramName} != address(0), ...)\` validation check before ` +
        'updating the address state variable so ownership or critical roles cannot be burned.',
      confidence: 0.93,
    };
  }

  // 6. Controlled delegatecall
  if (detector === 'controlled-delegatecall') {
    let [fnStart, fnEnd] = findEnclosingFunctionBounds(lines, lineStart);
    let newLines = [...lines];
    const contractIdx = findContractOpenLine(newLines, fnStart);

    const callLine = newLines[Math.max(0, Math.min(newLines.length - 1, lineStart - 1))];
    const targetVarMatch = callLine.match(/(\w+)\.delegatecall\(/);
    const targetVar = targetVarMatch ? targetVarMatch[1] : 'target';

    if (contractIdx !== null && !newLines.join('\n').includes('trustedImplementation')) {
      const implFields = ['    address public immutable trustedImplementation;'];
      if (!newLines.join('\n').includes('address public owner')) {
        implFields.push('    address public owner;');
      }
      newLines = [
        ...newLines.slice(0, contractIdx + 1),
        ...implFields,
        ...newLines.slice(contractIdx + 1),
      ];
      fnStart += implFields.length;
      fnEnd += implFields.length;

      const ctorIdx = newLines.findIndex((ln) => ln.includes('constructor('));
      if (ctorIdx !== -1 && !newLines.join('\n').includes('trustedImplementation =')) {
        newLines[ctorIdx] = newLines[ctorIdx].replace(/constructor\s*\(([^)]*)\)/, (_, params) =>
          params.trim()
            ? `constructor(${params}, address _trustedImplementation)`
            : 'constructor(address _trustedImplementation)'
        );
        newLines.splice(ctorIdx + 1, 0, '        trustedImplementation = _trustedImplementation;');
        if (ctorIdx < fnStart) {
          fnStart += 1;
          fnEnd += 1;
        }
      }
    }

    const indent = '        ';
    const guardLines = [];
    if (newLines.join('\n').includes('owner')) {
      guardLines.push(`${indent}require(msg.sender == owner, "Not authorized");`);
    }
    guardLines.push(
      `${indent}require(${targetVar} == trustedImplementation && trustedImplementation != address(0), "Untrusted implementation");`
    );
    newLines = [
      ...newLines.slice(0, fnStart + 1),
      ...guardLines,
      ...newLines.slice(fnStart + 1),
    ];

    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Constrained `delegatecall` to an immutable `trustedImplementation` address and enforced ' +
        'caller authorization (`msg.sender == owner`), preventing arbitrary storage-context hijacking.',
      confidence: 0.87,
    };
  }

  // 7. External calls inside loop (Pull-over-Push)
  if (detector === 'calls-loop') {
    let [fnStart, fnEnd] = findEnclosingFunctionBounds(lines, lineStart);
    let newLines = [...lines];
    const contractIdx = findContractOpenLine(newLines, fnStart);
    if (contractIdx !== null && !newLines.join('\n').includes('pendingWithdrawals')) {
      newLines.splice(contractIdx + 1, 0, '    mapping(address => uint256) public pendingWithdrawals;');
      fnStart += 1;
      fnEnd += 1;
    }

    for (let k = fnStart; k <= fnEnd; k += 1) {
      const m = newLines[k].match(/payable\(([^)]+)\)\.transfer\(([^)]+)\)\s*;/);
      if (m) {
        const indent = leadingWhitespace(newLines[k]);
        const recip = m[1].trim();
        const amt = m[2].trim();
        newLines[k] = `${indent}pendingWithdrawals[${recip}] += ${amt};`;
      }
    }

    if (!newLines.join('\n').includes('function claimRefund')) {
      const pullFn = [
        '',
        '    function claimRefund() external {',
        '        uint256 amount = pendingWithdrawals[msg.sender];',
        '        require(amount > 0, "Nothing to claim");',
        '        pendingWithdrawals[msg.sender] = 0;',
        '        (bool ok, ) = payable(msg.sender).call{value: amount}("");',
        '        require(ok, "Transfer failed");',
        '    }',
      ];
      newLines = [...newLines.slice(0, fnEnd + 1), ...pullFn, ...newLines.slice(fnEnd + 1)];
    }

    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Replaced push-based Ether transfers inside the loop with the Pull-over-Push pattern ' +
        '(`pendingWithdrawals` + `claimRefund()`), eliminating loop griefing and gas-limit DoS.',
      confidence: 0.88,
    };
  }

  // 8. Outdated Solidity compiler pragma
  if (detector === 'solc-version') {
    const newLines = [...lines];
    const idx = Math.max(0, Math.min(newLines.length - 1, lineStart - 1));
    newLines[idx] = 'pragma solidity 0.8.20;';
    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Upgraded the compiler pragma to `pragma solidity 0.8.20;` to enable built-in checked ' +
        'arithmetic and modern compiler safety guarantees.',
      confidence: 0.95,
    };
  }

  // 9. Unprotected selfdestruct
  if (detector === 'suicidal') {
    const [fnStart] = findEnclosingFunctionBounds(lines, lineStart);
    const newLines = [...lines];
    if (
      newLines.join('\n').includes('owner') &&
      !(newLines[fnStart + 1] || '').includes('msg.sender == owner')
    ) {
      newLines.splice(fnStart + 1, 0, '        require(msg.sender == owner, "Only owner");');
    }
    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Added `require(msg.sender == owner, ...)` access control before `selfdestruct`. ' +
        'Note: `selfdestruct` is deprecated under EIP-6780 and should be replaced with Pausable logic.',
      confidence: 0.82,
    };
  }

  // 10. Block timestamp dependence
  if (detector === 'timestamp') {
    const newLines = [...lines];
    const idx = Math.max(0, Math.min(newLines.length - 1, lineStart - 1));
    if (newLines[idx].includes('block.timestamp')) {
      newLines[idx] = newLines[idx].replaceAll('block.timestamp', 'block.number');
      newLines.splice(
        idx,
        0,
        '        // Note: Replaced block.timestamp; integrate Chainlink VRF for production randomness.'
      );
    }
    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Removed direct `block.timestamp` modulo usage to avoid miner timestamp manipulation. ' +
        'For production lotteries, integrate verifiable off-chain randomness (e.g., Chainlink VRF).',
      confidence: 0.72,
    };
  }

  // 11. Front-running AI observation
  if (detector === 'ai-front-running-risk') {
    const [fnStart] = findEnclosingFunctionBounds(lines, lineStart);
    let newLines = [...lines];
    const contractIdx = findContractOpenLine(newLines, fnStart);
    if (contractIdx !== null && !newLines.join('\n').includes('commits')) {
      const commitBlock = [
        '    mapping(address => bytes32) public commits;',
        '',
        '    function commitAnswer(bytes32 commitment) external {',
        '        commits[msg.sender] = commitment;',
        '    }',
      ];
      newLines = [
        ...newLines.slice(0, contractIdx + 1),
        ...commitBlock,
        ...newLines.slice(contractIdx + 1),
      ];
    }
    return {
      patchedCode: newLines.join('\n'),
      rootCauseExpl: rootCause,
      fixExpl:
        'Added a `commits` mapping and `commitAnswer(bytes32)` step to support a two-phase ' +
        'Commit-Reveal workflow instead of exposing plaintext answers in the public mempool.',
      confidence: 0.75,
    };
  }

  // Fallback comment
  const newLines = [...lines];
  const idx = Math.max(0, Math.min(newLines.length - 1, lineStart - 1));
  const indent = leadingWhitespace(newLines[idx]);
  newLines.splice(
    idx,
    0,
    `${indent}// TODO(Vulnora AutoFix): Manual review required for ${detector} - ${finding.remediation || ''}`
  );
  return {
    patchedCode: newLines.join('\n'),
    rootCauseExpl: rootCause,
    fixExpl: `No automated AST transformation exists for detector \`${detector}\`. Added an inline review marker; verify manually before accepting.`,
    confidence: 0.45,
  };
}

export async function generateAutofixPatch(scan, finding) {
  const originalCode = scan.source_code;
  let patchedCode = null;
  let rootCauseExpl = finding.root_cause || '';
  let fixExpl = finding.remediation || '';
  let confidence = 0.85;
  let aiModel = `${settings.AI_MODEL_NAME} (local-fallback)`;
  let isAiFallback = true;

  if (settings.AI_INFERENCE_URL) {
    try {
      const prompt =
        'You are Vulnora AI, a Solidity security remediation assistant.\n' +
        `Vulnerability: ${finding.title} (detector: ${finding.detector}, severity: ${finding.vulnora_severity}, line ${finding.line_start}).\n` +
        `Description: ${finding.description}\n` +
        'Return ONLY valid JSON with keys: patched_code (complete Solidity file), ' +
        'root_cause_explanation, fix_explanation, confidence (0..1).\n\n' +
        `Contract:\n${originalCode}`;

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
          max_tokens: 1800,
          temperature: 0.1,
        }),
        signal: AbortSignal.timeout(30000),
      });

      if (resp.ok) {
        const data = await resp.json();
        const rawText = (data?.choices?.[0]?.message?.content || '').trim();
        const jsonMatch = rawText.match(/\{[\s\S]*\}/);
        if (jsonMatch) {
          const parsed = JSON.parse(jsonMatch[0]);
          const candidateCode = (parsed.patched_code || '').trim();
          if (candidateCode && candidateCode.includes('contract ')) {
            patchedCode = candidateCode;
            rootCauseExpl = parsed.root_cause_explanation || rootCauseExpl;
            fixExpl = parsed.fix_explanation || fixExpl;
            confidence = Number(parsed.confidence ?? 0.85);
            aiModel = settings.AI_MODEL_NAME;
            isAiFallback = false;
          }
        }
      }
    } catch {
      // Fallback to deterministic patcher below
    }
  }

  if (patchedCode === null) {
    const det = applyDeterministicPatch(originalCode, finding);
    patchedCode = det.patchedCode;
    rootCauseExpl = det.rootCauseExpl;
    fixExpl = det.fixExpl;
    confidence = det.confidence;
  }

  const { diffLines, changedLines } = computeLineDiff(originalCode, patchedCode);
  const compilerValidation = validateSolidityCompilation(patchedCode);

  const targetDetector = finding.detector;
  const activeFindings = (scan.findings || []).filter((f) => f.review_status !== 'false_positive');
  const origMatchingCount = activeFindings.filter((f) => f.detector === targetDetector).length;
  const origDetectors = new Set(activeFindings.map((f) => f.detector));

  let postPatchAnalysis;
  if (compilerValidation.status === 'compile_failed') {
    postPatchAnalysis = {
      executed: false,
      engine: 'none',
      risk_score: scan.risk_score ?? 0,
      risk_grade: scan.risk_grade || 'Unknown',
      total_findings: scan.total_findings ?? 0,
      original_finding_status: 'validation_failed',
      remaining_matching_findings: origMatchingCount,
      newly_introduced_findings: [],
      summary:
        'Patched code failed Solidity compilation validation; security verification ' +
        'cannot claim the vulnerability is resolved.',
    };
  } else {
    const { findings: postFindingsRaw, engine: postEngine } = runSlitherAnalysis(patchedCode);
    const postFindings = deduplicateFindings(postFindingsRaw);
    const { score: postScore, grade: postGrade } = calculateRiskScore(postFindings);

    const remainingMatching = postFindings.filter((f) => f.detector === targetDetector).length;
    const newFindings = postFindings
      .filter((f) => !origDetectors.has(f.detector))
      .map((f) => ({
        detector: f.detector,
        title: f.title,
        severity: f.vulnora_severity,
        line_start: f.line_start,
      }));

    let status;
    let summary;
    if (patchedCode.trim() === originalCode.trim()) {
      status = 'unresolved';
      summary = 'Patch made no effective changes to the contract source.';
    } else if (remainingMatching === 0 && newFindings.length === 0) {
      status = 'resolved';
      summary =
        `Post-patch re-analysis (${postEngine}) found 0 remaining \`${targetDetector}\` ` +
        `issues. Risk score moved from ${scan.risk_score} to ${postScore}/100.`;
    } else if (
      remainingMatching < origMatchingCount ||
      (remainingMatching === 0 && newFindings.length > 0)
    ) {
      status = 'partially_resolved';
      summary =
        `Post-patch re-analysis (${postEngine}) reduced \`${targetDetector}\` occurrences ` +
        `from ${origMatchingCount} to ${remainingMatching}, with ${newFindings.length} ` +
        `new observation(s). Risk score: ${postScore}/100.`;
    } else {
      status = 'unresolved';
      summary =
        `Post-patch re-analysis (${postEngine}) still reports ${remainingMatching} ` +
        `\`${targetDetector}\` finding(s). Risk score: ${postScore}/100.`;
    }

    if (compilerValidation.status === 'compiler_unavailable') {
      summary += ' (Compilation check skipped because solc binary is unavailable on host.)';
    }

    postPatchAnalysis = {
      executed: true,
      engine: postEngine,
      risk_score: postScore,
      risk_grade: postGrade,
      total_findings: postFindings.length,
      original_finding_status: status,
      remaining_matching_findings: remainingMatching,
      newly_introduced_findings: newFindings,
      summary,
    };
  }

  return {
    original_code: originalCode,
    patched_code: patchedCode,
    changed_lines: changedLines,
    diff_lines: diffLines,
    root_cause_explanation: rootCauseExpl,
    fix_explanation: fixExpl,
    confidence: Math.round(confidence * 100) / 100,
    ai_model: aiModel,
    is_ai_fallback: isAiFallback,
    compiler_validation: compilerValidation,
    post_patch_analysis: postPatchAnalysis,
  };
}
