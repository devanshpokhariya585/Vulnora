import crypto from 'node:crypto';
import { settings } from '../config/env.js';

const STATE_KEYWORDS = new Set([
  'owner',
  'admin',
  'governance',
  'balances',
  'balance',
  'locked',
  'paused',
  'players',
  'implementation',
  'trustedimplementation',
  'pendingwithdrawals',
  'commits',
  'totalsupply',
  'allowance',
]);

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function countChars(str, ch) {
  let count = 0;
  for (let i = 0; i < str.length; i += 1) {
    if (str[i] === ch) count += 1;
  }
  return count;
}

export function parseSolidityStructure(sourceCode) {
  const lines = sourceCode.split(/\r?\n/);
  const stateVars = [];
  const modifiers = new Map();
  const functions = [];

  let inFunction = false;
  let fnBraceDepth = 0;
  let currentFn = null;
  let inModifier = false;
  let modBraceDepth = 0;
  let currentMod = null;

  for (let i = 0; i < lines.length; i += 1) {
    const idx = i + 1;
    const stripped = lines[i].trim();
    if (
      !stripped ||
      stripped.startsWith('//') ||
      stripped.startsWith('/*') ||
      stripped.startsWith('*')
    ) {
      continue;
    }

    const modMatch = !inFunction ? stripped.match(/^modifier\s+(\w+)\s*\([^)]*\)\s*\{?/) : null;
    if (modMatch) {
      inModifier = true;
      modBraceDepth = countChars(stripped, '{') - countChars(stripped, '}');
      currentMod = {
        name: modMatch[1],
        line_start: idx,
        line_end: idx,
        checks: [],
      };
      if (stripped.includes('msg.sender')) currentMod.checks.push('msg.sender');
      if (stripped.includes('tx.origin')) currentMod.checks.push('tx.origin');
      if (modBraceDepth <= 0 && stripped.includes('}')) {
        inModifier = false;
        modifiers.set(currentMod.name, currentMod);
        currentMod = null;
      }
      continue;
    }

    if (inModifier && currentMod) {
      modBraceDepth += countChars(stripped, '{') - countChars(stripped, '}');
      if (stripped.includes('msg.sender')) currentMod.checks.push('msg.sender');
      if (stripped.includes('tx.origin')) currentMod.checks.push('tx.origin');
      currentMod.line_end = idx;
      if (modBraceDepth <= 0) {
        inModifier = false;
        modifiers.set(currentMod.name, currentMod);
        currentMod = null;
      }
      continue;
    }

    const fnMatch = !inFunction
      ? stripped.match(/^(function\s+(\w+)|receive\s*\(\)|fallback\s*\(\)|constructor)\s*\([^)]*\)\s*(.*)/)
      : null;

    if (fnMatch) {
      const sigFull = stripped;
      let fnName = fnMatch[2];
      if (!fnName) {
        if (stripped.startsWith('receive')) fnName = 'receive()';
        else if (stripped.startsWith('fallback')) fnName = 'fallback()';
        else fnName = 'constructor';
      }

      let visibility = 'public';
      if (/\bexternal\b/.test(sigFull)) visibility = 'external';
      else if (/\bpublic\b/.test(sigFull)) visibility = 'public';
      else if (/\binternal\b/.test(sigFull)) visibility = 'internal';
      else if (/\bprivate\b/.test(sigFull)) visibility = 'private';

      const isPayable = /\bpayable\b/.test(sigFull);
      const isView = /\b(view|pure)\b/.test(sigFull);
      const appliedMods = [];
      for (const mName of modifiers.keys()) {
        if (new RegExp(`\\b${escapeRegExp(mName)}\\b`).test(sigFull)) {
          appliedMods.push(mName);
        }
      }

      inFunction = true;
      fnBraceDepth = countChars(stripped, '{') - countChars(stripped, '}');
      currentFn = {
        name: fnName,
        visibility,
        is_payable: isPayable,
        is_view: isView,
        is_entry_point: (visibility === 'external' || visibility === 'public') && fnName !== 'constructor',
        modifiers: appliedMods,
        access_checks: [],
        writes_state: [],
        reads_state: [],
        external_calls: [],
        dangerous_ops: [],
        line_start: idx,
        line_end: idx,
      };
      for (const modName of appliedMods) {
        for (const chk of modifiers.get(modName).checks) {
          currentFn.access_checks.push(`${modName} (${chk})`);
        }
      }

      if (stripped.includes('{') && fnBraceDepth <= 0) {
        inFunction = false;
        functions.push(currentFn);
        currentFn = null;
      }
      continue;
    }

    if (inFunction && currentFn) {
      fnBraceDepth += countChars(stripped, '{') - countChars(stripped, '}');
      currentFn.line_end = idx;

      if (stripped.includes('require(') && stripped.includes('msg.sender')) {
        currentFn.access_checks.push(`require(msg.sender) @L${idx}`);
      }
      if (stripped.includes('tx.origin')) {
        currentFn.access_checks.push(`tx.origin @L${idx}`);
        currentFn.dangerous_ops.push({ op: 'tx.origin', line: idx, code: stripped });
      }
      if (stripped.includes('.call')) {
        currentFn.external_calls.push({ type: 'low-level call', line: idx, code: stripped });
      }
      if (stripped.includes('.delegatecall(')) {
        currentFn.external_calls.push({ type: 'delegatecall', line: idx, code: stripped });
        currentFn.dangerous_ops.push({ op: 'delegatecall', line: idx, code: stripped });
      }
      if (stripped.includes('.send(')) {
        currentFn.external_calls.push({ type: 'send', line: idx, code: stripped });
      }
      if (stripped.includes('.transfer(')) {
        currentFn.external_calls.push({ type: 'transfer', line: idx, code: stripped });
      }
      if (stripped.includes('selfdestruct(') || stripped.includes('suicide(')) {
        currentFn.dangerous_ops.push({ op: 'selfdestruct', line: idx, code: stripped });
      }
      if (stripped.includes('block.timestamp')) {
        currentFn.dangerous_ops.push({ op: 'block.timestamp', line: idx, code: stripped });
      }
      if (/\b(for|while)\s*\(/.test(stripped)) {
        currentFn.dangerous_ops.push({ op: 'unbounded-loop', line: idx, code: stripped });
      }

      for (const sv of stateVars) {
        const svName = sv.name;
        const writeRe = new RegExp(`\\b${escapeRegExp(svName)}\\b(\\[[^\\]]+\\])?\\s*(\\+|-|\\*|/)?=`);
        const readRe = new RegExp(`\\b${escapeRegExp(svName)}\\b`);
        if (writeRe.test(stripped) && !stripped.includes('==')) {
          if (!currentFn.writes_state.includes(svName)) {
            currentFn.writes_state.push(svName);
          }
        } else if (readRe.test(stripped)) {
          if (!currentFn.reads_state.includes(svName)) {
            currentFn.reads_state.push(svName);
          }
        }
      }

      if (fnBraceDepth <= 0 && stripped.includes('}')) {
        inFunction = false;
        functions.push(currentFn);
        currentFn = null;
      }
      continue;
    }

    if (!inFunction && !inModifier && stripped.includes(';')) {
      const svMatch = stripped.match(
        /^(mapping\s*\([^;]+\)|address(?:\s+payable)?|uint\d*|int\d*|bool|bytes\d*|string)\s+(?:public\s+|private\s+|internal\s+|immutable\s+|constant\s+)*(\w+)/
      );
      if (svMatch) {
        const svType = svMatch[1];
        const svName = svMatch[2];
        const lowerName = svName.toLowerCase();
        const isSensitive =
          STATE_KEYWORDS.has(lowerName) ||
          svType.includes('mapping') ||
          svType.includes('address') ||
          lowerName.includes('owner') ||
          lowerName.includes('balance');
        stateVars.push({
          name: svName,
          type: svType,
          line: idx,
          sensitive: isSensitive,
        });
      }
    }
  }

  return {
    state_variables: stateVars,
    modifiers: Array.from(modifiers.values()),
    functions,
  };
}

function derivePreconditions(detector, fn) {
  const fnLabel = fn ? `\`${fn.name}()\`` : 'the target function';
  const mapping = {
    'reentrancy-eth': `Attacker deposits a nonzero balance and invokes ${fnLabel} from a contract with a malicious \`receive()\`/\`fallback()\`.`,
    'tx-origin': `Authorized owner interacts with a malicious phishing contract that forwards a call to ${fnLabel}.`,
    'controlled-delegatecall': `Unprivileged caller supplies a malicious implementation contract address and calldata to ${fnLabel}.`,
    'unchecked-send': `Recipient is a contract whose fallback reverts or exceeds 2300 gas when receiving ETH from ${fnLabel}.`,
    'calls-loop': `At least one recipient address in the loop reverts on ETH transfer, blocking ${fnLabel} for everyone.`,
    timestamp: `Block proposer subtly manipulates \`block.timestamp\` within protocol rules when ${fnLabel} executes.`,
    'missing-zero-check': `Authorized caller accidentally or maliciously passes \`address(0)\` into ${fnLabel}.`,
    suicidal: `Any external caller invokes ${fnLabel} to execute \`selfdestruct\`.`,
    'ai-front-running-risk': `Attacker monitors the public mempool for plaintext answers submitted to ${fnLabel} and submits a higher-gas transaction first.`,
  };
  return mapping[detector] || `External caller invokes ${fnLabel} under the flagged state conditions.`;
}

function deriveImpact(detector, severity) {
  const mapping = {
    'reentrancy-eth': 'Complete or partial Ether drain from the contract balance via recursive reentrant withdrawals.',
    'tx-origin': 'Unauthorized privilege bypass allowing attackers to execute owner-restricted actions.',
    'controlled-delegatecall': 'Arbitrary storage overwrite (e.g., hijacking `owner`) and full contract compromise.',
    'unchecked-send': 'Silent transfer failure resulting in inconsistent accounting or lost user funds.',
    'calls-loop': 'Permanent Denial of Service (DoS) preventing legitimate users from receiving refunds or payouts.',
    timestamp: 'Predictable or biased lottery/randomness outcome exploitable by block proposers.',
    'missing-zero-check': 'Permanent loss of administrative ownership if `owner` is set to `address(0)`.',
    suicidal: 'Irreversible contract destruction and forced Ether transfer.',
    'ai-front-running-risk': 'Reward theft via transaction ordering / mempool front-running.',
  };
  return mapping[detector] || `${severity}-impact security compromise on contract state or funds.`;
}

export async function generateThreatModel(scan) {
  const sourceCode = scan.source_code;
  const findings = (scan.findings || []).filter((f) => f.review_status !== 'false_positive');
  const parsed = parseSolidityStructure(sourceCode);

  const entryPoints = parsed.functions.filter((fn) => fn.is_entry_point);
  const privilegedFunctions = parsed.functions.filter(
    (fn) => fn.access_checks.length > 0 || fn.modifiers.length > 0
  );
  const sensitiveVars = parsed.state_variables.filter((sv) => sv.sensitive);
  const sensitiveStateVariables =
    sensitiveVars.length > 0 ? sensitiveVars : parsed.state_variables;

  const externalCalls = [];
  const dangerousOperations = [];
  for (const fn of parsed.functions) {
    for (const ec of fn.external_calls) {
      externalCalls.push({ ...ec, function: fn.name });
    }
    for (const dop of fn.dangerous_ops) {
      dangerousOperations.push({ ...dop, function: fn.name });
    }
  }

  const nodes = [
    {
      id: 'actor_external',
      label: 'External Caller',
      node_type: 'actor',
      line_start: 1,
      line_end: 1,
      visibility: 'untrusted',
      risk_level: 'Info',
      details:
        'Any unprivileged EOA or malicious smart contract interacting with public/external entry points.',
    },
  ];

  if (privilegedFunctions.length > 0) {
    nodes.push({
      id: 'actor_owner',
      label: 'Privileged Admin / Owner',
      node_type: 'actor',
      line_start: 1,
      line_end: 1,
      visibility: 'privileged',
      risk_level: 'Info',
      details: 'Authorized account controlling admin modifiers or ownership checks.',
    });
  }

  const edges = [];
  const addEdge = (source, target, label, edgeType = 'flow') => {
    edges.push({
      id: `e_${edges.length + 1}`,
      source,
      target,
      label,
      edge_type: edgeType,
    });
  };

  const fnNodeIds = {};
  for (const fn of entryPoints) {
    const nid = `fn_${fn.name}`;
    fnNodeIds[fn.name] = nid;
    const matchingFindings = findings.filter(
      (f) => fn.line_start <= (f.line_start || 0) && (f.line_start || 0) <= fn.line_end
    );
    const highestSev =
      matchingFindings.length > 0
        ? matchingFindings[0].vulnora_severity
        : fn.external_calls.length > 0 || fn.dangerous_ops.length > 0
          ? 'Medium'
          : 'Low';

    nodes.push({
      id: nid,
      label: `${fn.name}()`,
      node_type: 'entry_point',
      line_start: fn.line_start,
      line_end: fn.line_end,
      visibility: fn.visibility + (fn.is_payable ? ' payable' : ''),
      risk_level: highestSev,
      details: `Lines ${fn.line_start}-${fn.line_end} | Checks: ${fn.access_checks.join(', ') || 'None'}`,
    });

    if (fn.access_checks.length > 0) {
      const guardId = `guard_${fn.name}`;
      const hasTxOrigin = fn.access_checks.some((c) => c.includes('tx.origin'));
      nodes.push({
        id: guardId,
        label: fn.access_checks[0],
        node_type: 'access_control',
        line_start: fn.line_start,
        line_end: fn.line_end,
        risk_level: hasTxOrigin ? 'High' : 'Low',
        details: `Access-control mechanism protecting ${fn.name}().`,
      });
      addEdge('actor_owner', guardId, 'authorized', 'control');
      if (hasTxOrigin) {
        addEdge('actor_external', guardId, 'phishing relay', 'attack');
      }
      addEdge(guardId, nid, 'gates', 'control');
    } else {
      addEdge('actor_external', nid, 'calls', 'flow');
    }

    fn.external_calls.forEach((ec, idxEc) => {
      const ecId = `ext_${fn.name}_${idxEc}`;
      nodes.push({
        id: ecId,
        label: `${ec.type} @L${ec.line}`,
        node_type: 'external_call',
        line_start: ec.line,
        line_end: ec.line,
        risk_level: ec.type === 'delegatecall' ? 'Critical' : 'High',
        details: ec.code,
      });
      addEdge(nid, ecId, 'invokes', 'interaction');
    });

    fn.dangerous_ops.forEach((dop, idxOp) => {
      if (dop.op === 'delegatecall') return;
      const opId = `op_${fn.name}_${idxOp}`;
      nodes.push({
        id: opId,
        label: `${dop.op} @L${dop.line}`,
        node_type: 'external_call',
        line_start: dop.line,
        line_end: dop.line,
        risk_level: dop.op === 'selfdestruct' ? 'Critical' : 'Medium',
        details: dop.code,
      });
      addEdge(nid, opId, 'executes', 'interaction');
    });
  }

  const stateNodeIds = {};
  for (const sv of sensitiveStateVariables) {
    const sid = `state_${sv.name}`;
    stateNodeIds[sv.name] = sid;
    nodes.push({
      id: sid,
      label: sv.name,
      node_type: 'state_var',
      line_start: sv.line,
      line_end: sv.line,
      risk_level: sv.sensitive ? 'Medium' : 'Info',
      details: `${sv.type} ${sv.name} (line ${sv.line})`,
    });
    for (const fn of entryPoints) {
      const nid = fnNodeIds[fn.name];
      if (fn.writes_state.includes(sv.name)) {
        addEdge(nid, sid, 'mutates', 'state_write');
      } else if (fn.reads_state.includes(sv.name)) {
        addEdge(nid, sid, 'reads', 'state_read');
      }
    }
  }

  const findingNodeIds = {};
  for (const f of findings) {
    const fid = `finding_${f.id}`;
    findingNodeIds[f.id] = fid;
    nodes.push({
      id: fid,
      label: `${f.detector} (L${f.line_start})`,
      node_type: 'finding',
      line_start: f.line_start,
      line_end: f.line_end,
      risk_level: f.vulnora_severity,
      details: f.title,
    });
    const linkedFn = entryPoints.find(
      (fn) => fn.line_start <= (f.line_start || 0) && (f.line_start || 0) <= fn.line_end
    );
    if (linkedFn) {
      addEdge(fnNodeIds[linkedFn.name], fid, 'triggers', 'finding');
    }
  }

  const attackPaths = [];
  for (const f of findings) {
    const fLine = Number.parseInt(f.line_start ?? 1, 10) || 1;
    const enclosingFn = entryPoints.find((fn) => fn.line_start <= fLine && fLine <= fn.line_end);
    const srcType = f.source || 'analyzer_reported';
    const classification =
      srcType === 'ai_observation' ? 'ai_observation' : 'confirmed_finding_backed';

    const seq = ['actor_external'];
    const codeLines = [fLine];
    if (enclosingFn) {
      if (enclosingFn.access_checks.length > 0 && f.detector === 'tx-origin') {
        seq.push(`guard_${enclosingFn.name}`);
      }
      seq.push(fnNodeIds[enclosingFn.name]);
      codeLines.push(enclosingFn.line_start, enclosingFn.line_end);
      if (enclosingFn.external_calls.length > 0) {
        seq.push(`ext_${enclosingFn.name}_0`);
      }
      if (enclosingFn.writes_state.length > 0) {
        const svName = enclosingFn.writes_state[0];
        if (svName in stateNodeIds) {
          seq.push(stateNodeIds[svName]);
        }
      }
    }
    seq.push(findingNodeIds[f.id]);

    const evidenceTag =
      classification === 'confirmed_finding_backed'
        ? `Confirmed by static detector \`${f.detector}\` at line ${fLine} (confidence: ${f.confidence || 'Medium'}).`
        : `AI heuristic observation \`${f.detector}\` at line ${fLine}; requires manual verification.`;

    attackPaths.push({
      id: crypto.randomUUID().slice(0, 8),
      title: `${f.title} via ${enclosingFn ? `${enclosingFn.name}()` : 'contract entry'}`,
      risk_level: f.vulnora_severity !== 'Informational' ? f.vulnora_severity : 'Low',
      classification,
      confidence: Number(f.ai_confidence ?? 0.85),
      node_sequence: Array.from(new Set(seq)),
      code_lines: Array.from(new Set(codeLines)).sort((a, b) => a - b),
      preconditions: derivePreconditions(f.detector, enclosingFn),
      impact: deriveImpact(f.detector, f.vulnora_severity),
      supporting_evidence: evidenceTag,
      mitigation: f.remediation || 'Apply secure Solidity remediation pattern.',
      linked_finding_ids: [f.id],
    });
  }

  for (const fn of entryPoints) {
    const alreadyFlagged = findings.some(
      (f) => fn.line_start <= (f.line_start || 0) && (f.line_start || 0) <= fn.line_end
    );
    if (alreadyFlagged) continue;

    if (fn.access_checks.length > 0 && fn.writes_state.length > 0) {
      const svName = fn.writes_state[0];
      const seq = ['actor_owner', `guard_${fn.name}`, fnNodeIds[fn.name]];
      if (svName in stateNodeIds) {
        seq.push(stateNodeIds[svName]);
      }
      attackPaths.push({
        id: crypto.randomUUID().slice(0, 8),
        title: `Theoretical Privilege Abuse in ${fn.name}()`,
        risk_level: 'Low',
        classification: 'theoretical_attack_path',
        confidence: 0.4,
        node_sequence: seq,
        code_lines: [fn.line_start, fn.line_end],
        preconditions:
          'Only reachable if the authorized owner/admin private key is compromised ' +
          'or governance controls fail. Static analysis found no broken access control.',
        impact: `Authorized caller can mutate sensitive state variable \`${svName}\`.`,
        supporting_evidence:
          `Structural analysis only: \`${fn.name}()\` modifies \`${svName}\` under guard ` +
          `\`${fn.access_checks.join(', ')}\`. Not a confirmed vulnerability.`,
        mitigation: 'Use a multi-sig wallet or TimelockController for privileged state changes.',
        linked_finding_ids: [],
      });
    } else if (fn.is_payable || fn.external_calls.length > 0) {
      const seq = ['actor_external', fnNodeIds[fn.name]];
      if (fn.writes_state.length > 0 && fn.writes_state[0] in stateNodeIds) {
        seq.push(stateNodeIds[fn.writes_state[0]]);
      }
      attackPaths.push({
        id: crypto.randomUUID().slice(0, 8),
        title: `Public Entry Point Surface: ${fn.name}()`,
        risk_level: 'Low',
        classification: 'theoretical_attack_path',
        confidence: 0.35,
        node_sequence: seq,
        code_lines: [fn.line_start, fn.line_end],
        preconditions:
          'Callable by any external account; no static vulnerability was detected on this path.',
        impact: 'Exposed public attack surface for value deposit or state interaction.',
        supporting_evidence:
          `Structural mapping of \`${fn.name}()\` (lines ${fn.line_start}-${fn.line_end}). ` +
          'Theoretical surface only; no exploit evidence found.',
        mitigation: 'Maintain invariant and fuzz tests (Foundry) covering edge inputs.',
        linked_finding_ids: [],
      });
    }
  }

  let aiModel = `${settings.AI_MODEL_NAME} (local-fallback)`;
  let isAiFallback = true;
  const confirmedCount = attackPaths.filter(
    (ap) => ap.classification === 'confirmed_finding_backed'
  ).length;
  const theoreticalCount = attackPaths.filter(
    (ap) => ap.classification === 'theoretical_attack_path'
  ).length;

  let summary =
    `Mapped ${entryPoints.length} external/public entry point(s), ${privilegedFunctions.length} ` +
    `access-controlled function(s), ${sensitiveStateVariables.length} sensitive state variable(s), ` +
    `and ${externalCalls.length} external call site(s). Identified ${confirmedCount} finding-backed ` +
    `attack path(s) and ${theoreticalCount} theoretical surface path(s).`;

  if (settings.AI_INFERENCE_URL) {
    try {
      const prompt =
        'Summarize the primary attack surface and privilege boundaries of this Solidity contract ' +
        `in 2 concise sentences. Confirmed findings: ${confirmedCount}. Code:\n${sourceCode.slice(0, 2000)}`;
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
          max_tokens: 180,
          temperature: 0.2,
        }),
        signal: AbortSignal.timeout(20000),
      });
      if (resp.ok) {
        const data = await resp.json();
        const text = data?.choices?.[0]?.message?.content?.trim();
        if (text) {
          summary = text;
          aiModel = settings.AI_MODEL_NAME;
          isAiFallback = false;
        }
      }
    } catch {
      // Keep deterministic summary
    }
  }

  return {
    summary,
    entry_points: entryPoints.map((fn) => ({
      name: fn.name,
      visibility: fn.visibility,
      payable: fn.is_payable,
      line_start: fn.line_start,
      line_end: fn.line_end,
      access_checks: fn.access_checks,
    })),
    privileged_functions: privilegedFunctions.map((fn) => ({
      name: fn.name,
      modifiers: fn.modifiers,
      access_checks: fn.access_checks,
      line_start: fn.line_start,
      line_end: fn.line_end,
    })),
    sensitive_state_variables: sensitiveStateVariables,
    external_calls: externalCalls,
    dangerous_operations: dangerousOperations,
    nodes,
    edges,
    attack_paths: attackPaths,
    ai_model: aiModel,
    is_ai_fallback: isAiFallback,
  };
}
