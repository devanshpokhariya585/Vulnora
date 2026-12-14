import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { createApp } from '../src/app.js';
import { validateSolidityCompilation, whichBinary } from '../src/analyzers/compiler.js';
import { closeMongoConnection, connectToMongo } from '../src/db/mongo.js';
import { createAccessToken } from '../src/middleware/auth.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_DIR = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(BACKEND_DIR, '..');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitForPort(port, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await new Promise((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port });
        sock.once('connect', () => {
          sock.destroy();
          resolve();
        });
        sock.once('error', (err) => {
          sock.destroy();
          reject(err);
        });
      });
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  throw new Error(`Timed out waiting for temporary mongod on port ${port}`);
}

describe('Vulnora End-to-End Integration Tests (Express + MongoDB)', () => {
  let mongodProc = null;
  let dbDir = null;
  let httpServer = null;
  let baseUrl = '';

  async function apiRequest(method, urlPath, { headers = {}, jsonBody = undefined } = {}) {
    const reqHeaders = { ...headers };
    let body;
    if (jsonBody !== undefined) {
      reqHeaders['Content-Type'] = 'application/json';
      body = JSON.stringify(jsonBody);
    }
    const resp = await fetch(`${baseUrl}${urlPath}`, {
      method,
      headers: reqHeaders,
      body,
    });
    const text = await resp.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
    return { status: resp.status, headers: resp.headers, text, json: data };
  }

  before(async () => {
    const mongodBin = whichBinary('mongod');
    if (!mongodBin) {
      throw new Error('mongod binary is required to run end-to-end MongoDB tests.');
    }

    const mongoPort = await getFreePort();
    dbDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnora_e2e_mongo_'));
    const logPath = path.join(dbDir, 'mongod.log');

    mongodProc = spawn(
      mongodBin,
      [
        '--dbpath',
        dbDir,
        '--port',
        String(mongoPort),
        '--bind_ip',
        '127.0.0.1',
        '--logpath',
        logPath,
      ],
      { stdio: 'ignore' }
    );

    await waitForPort(mongoPort, 15000);
    await connectToMongo(`mongodb://127.0.0.1:${mongoPort}`, 'vulnora_e2e_test_db');

    const app = createApp();
    await new Promise((resolve) => {
      httpServer = app.listen(0, '127.0.0.1', () => {
        const { port } = httpServer.address();
        baseUrl = `http://127.0.0.1:${port}`;
        resolve();
      });
    });
  });

  after(async () => {
    if (httpServer) {
      await new Promise((resolve) => httpServer.close(resolve));
    }
    await closeMongoConnection();
    if (mongodProc) {
      mongodProc.kill('SIGTERM');
      await new Promise((resolve) => {
        const timer = setTimeout(() => {
          mongodProc.kill('SIGKILL');
          resolve();
        }, 8000);
        mongodProc.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    if (dbDir) {
      fs.rmSync(dbDir, { recursive: true, force: true });
    }
  });

  test('full capstone workflows: auth, scan, AutoFix, versioning, threat model, analytics', async () => {
    const vaultCode = fs.readFileSync(
      path.join(REPO_ROOT, 'contracts', 'vulnerable', 'VulnerableVault.sol'),
      'utf8'
    );

    // 1. Auth: Register Alice & Bob
    const rAlice = await apiRequest('POST', '/api/auth/register', {
      jsonBody: { name: 'Alice Auditor', email: 'alice@example.com', password: 'password123' },
    });
    assert.equal(rAlice.status, 201, rAlice.text);
    const aliceHeaders = { Authorization: `Bearer ${rAlice.json.access_token}` };

    const rBob = await apiRequest('POST', '/api/auth/register', {
      jsonBody: { name: 'Bob Reviewer', email: 'bob@example.com', password: 'password123' },
    });
    assert.equal(rBob.status, 201, rBob.text);
    const bobHeaders = { Authorization: `Bearer ${rBob.json.access_token}` };

    // Unauthenticated access must fail
    const unauth = await apiRequest('GET', '/api/dashboard/analytics');
    assert.ok([401, 403].includes(unauth.status));

    // Empty state analytics for Alice
    const emptyAnalytics = await apiRequest('GET', '/api/dashboard/analytics', {
      headers: aliceHeaders,
    });
    assert.equal(emptyAnalytics.status, 200);
    assert.equal(emptyAnalytics.json.summary.total_scans, 0);
    assert.equal(emptyAnalytics.json.summary.total_vulnerabilities, 0);

    // 2. Scan VulnerableVault.sol as Alice
    const scanRes = await apiRequest('POST', '/api/scans/paste', {
      headers: aliceHeaders,
      jsonBody: { filename: 'VulnerableVault.sol', source_code: vaultCode },
    });
    assert.equal(scanRes.status, 200, scanRes.text);
    const scan = scanRes.json;
    const scanId = scan.id;
    assert.ok(scan.risk_score > 0);
    assert.ok(scan.findings.length >= 3);

    const detectors = Object.fromEntries(scan.findings.map((f) => [f.detector, f]));
    assert.ok('reentrancy-eth' in detectors);
    assert.ok('tx-origin' in detectors);

    // Bob cannot access Alice's scan, AutoFix, or Threat Model
    assert.equal((await apiRequest('GET', `/api/scans/${scanId}`, { headers: bobHeaders })).status, 404);
    assert.equal(
      (
        await apiRequest('POST', '/api/autofix/generate', {
          headers: bobHeaders,
          jsonBody: { scan_id: scanId, finding_id: detectors['reentrancy-eth'].id },
        })
      ).status,
      404
    );
    assert.equal(
      (await apiRequest('POST', `/api/threat-model/generate/${scanId}`, { headers: bobHeaders })).status,
      404
    );

    // 3. Feature 1: AI AutoFix - Generate, Inspect, Reject, Accept & New Version
    const reentFinding = detectors['reentrancy-eth'];
    const patchRes = await apiRequest('POST', '/api/autofix/generate', {
      headers: aliceHeaders,
      jsonBody: { scan_id: scanId, finding_id: reentFinding.id },
    });
    assert.equal(patchRes.status, 200, patchRes.text);
    const patch = patchRes.json;
    assert.equal(patch.decision_status, 'pending');
    assert.ok(patch.patched_code.includes('nonReentrant'));
    assert.ok(patch.changed_lines.length > 0);
    assert.equal(patch.post_patch_analysis.original_finding_status, 'resolved');
    assert.ok(patch.post_patch_analysis.risk_score < scan.risk_score);
    assert.ok(['compiled', 'compiler_unavailable'].includes(patch.compiler_validation.status));

    // Verify original scan remains untouched before & after decision
    const origCheck = await apiRequest('GET', `/api/scans/${scanId}`, { headers: aliceHeaders });
    assert.equal(origCheck.json.source_code, vaultCode);

    // Generate second patch (tx-origin) and reject it
    const txPatchRes = await apiRequest('POST', '/api/autofix/generate', {
      headers: aliceHeaders,
      jsonBody: { scan_id: scanId, finding_id: detectors['tx-origin'].id },
    });
    assert.equal(txPatchRes.status, 200, txPatchRes.text);
    const txPatchId = txPatchRes.json.id;

    const rejectRes = await apiRequest('POST', `/api/autofix/${txPatchId}/decision`, {
      headers: aliceHeaders,
      jsonBody: { decision: 'rejected' },
    });
    assert.equal(rejectRes.status, 200);
    assert.equal(rejectRes.json.decision_status, 'rejected');
    assert.equal(rejectRes.json.new_scan_id, null);

    // Accept the reentrancy patch -> creates new scan & new contract version v2
    const acceptRes = await apiRequest('POST', `/api/autofix/${patch.id}/decision`, {
      headers: aliceHeaders,
      jsonBody: { decision: 'accepted' },
    });
    assert.equal(acceptRes.status, 200, acceptRes.text);
    const acceptedPatch = acceptRes.json;
    assert.equal(acceptedPatch.decision_status, 'accepted');
    assert.ok(acceptedPatch.new_scan_id);
    assert.ok(acceptedPatch.new_version_id);

    const newScan = (
      await apiRequest('GET', `/api/scans/${acceptedPatch.new_scan_id}`, { headers: aliceHeaders })
    ).json;
    assert.equal(newScan.version_number, 2);
    assert.ok(newScan.risk_score < scan.risk_score);

    // Original scan is still completely preserved
    const origAfter = (await apiRequest('GET', `/api/scans/${scanId}`, { headers: aliceHeaders })).json;
    assert.equal(origAfter.source_code, vaultCode);
    assert.equal(origAfter.risk_score, scan.risk_score);

    // Remediation history & versions endpoints
    const hist = (await apiRequest('GET', '/api/autofix/history', { headers: aliceHeaders })).json;
    assert.equal(hist.length, 2);
    const versions = (await apiRequest('GET', '/api/autofix/versions', { headers: aliceHeaders })).json;
    assert.equal(versions.length, 2);
    assert.deepEqual(
      new Set(versions.map((v) => v.version_number)),
      new Set([1, 2])
    );

    // Broken Solidity must honestly report compile_failed
    const brokenCompile = validateSolidityCompilation('contract Broken { function x() {');
    assert.equal(brokenCompile.compiled, false);
    assert.equal(brokenCompile.status, 'compile_failed');

    // 4. Feature 2: Threat Modeling & Attack Paths
    assert.equal(
      (await apiRequest('GET', `/api/threat-model/${scanId}`, { headers: aliceHeaders })).status,
      404
    );

    const tmRes = await apiRequest('POST', `/api/threat-model/generate/${scanId}`, {
      headers: aliceHeaders,
    });
    assert.equal(tmRes.status, 200, tmRes.text);
    const tm = tmRes.json;
    const entryNames = new Set(tm.entry_points.map((ep) => ep.name));
    for (const expectedFn of ['deposit', 'withdraw', 'emergencyWithdraw', 'setOwner']) {
      assert.ok(entryNames.has(expectedFn), `Missing entry point ${expectedFn}`);
    }
    const stateNames = new Set(tm.sensitive_state_variables.map((sv) => sv.name));
    assert.ok(stateNames.has('owner'));
    assert.ok(stateNames.has('balances'));
    assert.ok(tm.nodes.length > 4);
    assert.ok(tm.edges.length > 3);
    const classifications = new Set(tm.attack_paths.map((ap) => ap.classification));
    assert.ok(classifications.has('confirmed_finding_backed'));
    assert.ok(classifications.has('theoretical_attack_path'));

    // Persisted retrieval matches
    const tmGet = await apiRequest('GET', `/api/threat-model/${scanId}`, {
      headers: aliceHeaders,
    });
    assert.equal(tmGet.status, 200);
    assert.equal(tmGet.json.id, tm.id);

    // 5. Feature 3: Advanced Security Analytics Dashboard
    const fpFinding = detectors['missing-zero-check'];
    const fpRes = await apiRequest('PATCH', `/api/scans/${scanId}/findings/${fpFinding.id}`, {
      headers: aliceHeaders,
      jsonBody: { status: 'false_positive' },
    });
    assert.equal(fpRes.status, 200);

    const analyticsRes = await apiRequest('GET', '/api/dashboard/analytics', {
      headers: aliceHeaders,
    });
    assert.equal(analyticsRes.status, 200, analyticsRes.text);
    const data = analyticsRes.json;
    assert.equal(data.summary.total_contracts_analyzed, 1);
    assert.equal(data.summary.total_scans, 2);
    assert.equal(data.summary.false_positives, 1);
    assert.equal(data.summary.fixed_findings, 1);
    assert.equal(data.remediation_stats.total_patches, 2);
    assert.equal(data.remediation_stats.accepted, 1);
    assert.equal(data.remediation_stats.rejected, 1);
    assert.equal(data.contract_comparison.length, 1);
    assert.ok(data.contract_comparison[0].risk_delta < 0);
    assert.equal(data.risk_score_trends.length, 2);

    // Filter by severity=Critical
    const critOnly = (
      await apiRequest('GET', '/api/dashboard/analytics?severity=Critical', {
        headers: aliceHeaders,
      })
    ).json;
    assert.ok(critOnly.summary.critical_count >= 1);
    const nonCritSum = critOnly.severity_breakdown
      .filter((x) => x.name !== 'Critical')
      .reduce((acc, x) => acc + x.count, 0);
    assert.equal(nonCritSum, 0);

    // Filter by future date -> clean empty result
    const futureOnly = (
      await apiRequest('GET', '/api/dashboard/analytics?start_date=2099-01-01', {
        headers: aliceHeaders,
      })
    ).json;
    assert.equal(futureOnly.summary.total_scans, 0);

    // Bob's analytics remain completely isolated (0)
    const bobAnalytics = (
      await apiRequest('GET', '/api/dashboard/analytics', { headers: bobHeaders })
    ).json;
    assert.equal(bobAnalytics.summary.total_scans, 0);

    // Invalid ID error handling
    assert.equal(
      (await apiRequest('GET', '/api/threat-model/not-an-id', { headers: aliceHeaders })).status,
      400
    );
    assert.equal(
      (
        await apiRequest('POST', '/api/autofix/generate', {
          headers: aliceHeaders,
          jsonBody: { scan_id: 'bad-id', finding_id: '123' },
        })
      ).status,
      400
    );

    // 6. Additional endpoints: upload (.sol multipart), compare, ask-ai, markdown report, stats, delete
    const form = new FormData();
    form.append('file', new Blob([vaultCode], { type: 'text/plain' }), 'UploadedVault.sol');
    const uploadResp = await fetch(`${baseUrl}/api/scans/upload`, {
      method: 'POST',
      headers: aliceHeaders,
      body: form,
    });
    assert.equal(uploadResp.status, 200);
    const uploadedScan = await uploadResp.json();
    assert.equal(uploadedScan.filename, 'UploadedVault.sol');

    const askRes = await apiRequest('POST', '/api/scans/ask-ai', {
      headers: aliceHeaders,
      jsonBody: { scan_id: scanId, question: 'How do I fix reentrancy?' },
    });
    assert.equal(askRes.status, 200);
    assert.ok(askRes.json.answer.length > 10);

    const cmpRes = await apiRequest('POST', '/api/scans/compare', {
      headers: aliceHeaders,
      jsonBody: {
        base_filename: 'VulnerableVault.sol',
        base_code: vaultCode,
        target_filename: 'VulnerableVault_v2.sol',
        target_code: newScan.source_code,
      },
    });
    assert.equal(cmpRes.status, 200);
    assert.ok(cmpRes.json.score_delta < 0);
    assert.ok(cmpRes.json.resolved_findings.some((f) => f.detector === 'reentrancy-eth'));

    const mdRep = await apiRequest('GET', `/api/scans/${scanId}/report?format=md`, {
      headers: aliceHeaders,
    });
    assert.equal(mdRep.status, 200);
    assert.ok(mdRep.text.includes('Vulnora AI Security Audit Report'));

    const statsRes = await apiRequest('GET', '/api/dashboard/stats', { headers: aliceHeaders });
    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.json.total_scans, 3);

    const delRes = await apiRequest('DELETE', `/api/scans/${uploadedScan.id}`, {
      headers: aliceHeaders,
    });
    assert.equal(delRes.status, 200);
  });

  test('delegate, lottery, and secure contracts', async () => {
    const delegateCode = fs.readFileSync(
      path.join(REPO_ROOT, 'contracts', 'vulnerable', 'DelegateProxyBug.sol'),
      'utf8'
    );
    const lotteryCode = fs.readFileSync(
      path.join(REPO_ROOT, 'contracts', 'vulnerable', 'LotteryTimestamp.sol'),
      'utf8'
    );
    const secureCode = fs.readFileSync(
      path.join(REPO_ROOT, 'contracts', 'secure', 'SecureVault.sol'),
      'utf8'
    );

    const reg = await apiRequest('POST', '/api/auth/register', {
      jsonBody: { name: 'Charlie Tester', email: 'charlie@example.com', password: 'password123' },
    });
    assert.equal(reg.status, 201, reg.text);
    const headers = { Authorization: `Bearer ${reg.json.access_token}` };

    // DelegateProxyBug -> AutoFix controlled-delegatecall + Threat Model
    const dScan = (
      await apiRequest('POST', '/api/scans/paste', {
        headers,
        jsonBody: { filename: 'DelegateProxyBug.sol', source_code: delegateCode },
      })
    ).json;
    const dDetectors = Object.fromEntries(dScan.findings.map((f) => [f.detector, f]));
    assert.ok('controlled-delegatecall' in dDetectors);
    const dPatch = (
      await apiRequest('POST', '/api/autofix/generate', {
        headers,
        jsonBody: { scan_id: dScan.id, finding_id: dDetectors['controlled-delegatecall'].id },
      })
    ).json;
    assert.ok(dPatch.patched_code.includes('trustedImplementation'));
    assert.equal(dPatch.post_patch_analysis.original_finding_status, 'resolved');

    // LotteryTimestamp -> AutoFix calls-loop + Threat Model
    const lScan = (
      await apiRequest('POST', '/api/scans/paste', {
        headers,
        jsonBody: { filename: 'LotteryTimestamp.sol', source_code: lotteryCode },
      })
    ).json;
    const lDetectors = Object.fromEntries(lScan.findings.map((f) => [f.detector, f]));
    assert.ok('calls-loop' in lDetectors);
    const lPatch = (
      await apiRequest('POST', '/api/autofix/generate', {
        headers,
        jsonBody: { scan_id: lScan.id, finding_id: lDetectors['calls-loop'].id },
      })
    ).json;
    assert.ok(lPatch.patched_code.includes('pendingWithdrawals'));
    assert.equal(lPatch.post_patch_analysis.original_finding_status, 'resolved');

    // SecureVault -> Threat Model should contain zero confirmed finding paths
    const sScan = (
      await apiRequest('POST', '/api/scans/paste', {
        headers,
        jsonBody: { filename: 'SecureVault.sol', source_code: secureCode },
      })
    ).json;
    assert.equal(sScan.risk_score, 0);
    const sTm = (
      await apiRequest('POST', `/api/threat-model/generate/${sScan.id}`, { headers })
    ).json;
    assert.ok(sTm.attack_paths.every((p) => p.classification === 'theoretical_attack_path'));
  });

  test('security hardening: headers, JWT validation, password limits, XSS/CSP, ReDoS, rate limit', async () => {
    // 1. Security headers on API responses
    const health = await apiRequest('GET', '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(health.headers.get('x-frame-options'), 'DENY');
    assert.equal(health.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.equal(health.headers.get('cache-control'), 'no-store');

    // 2. Crafted JWT with non-ObjectId sub must return 401 (never 500)
    const badSubToken = createAccessToken({ sub: 'not-a-valid-objectid' });
    const rBadJwt = await apiRequest('GET', '/api/auth/me', {
      headers: { Authorization: `Bearer ${badSubToken}` },
    });
    assert.equal(rBadJwt.status, 401);

    // 3. >72 byte password must fail cleanly with 422
    const rLongPw = await apiRequest('POST', '/api/auth/register', {
      jsonBody: { name: 'Long PW', email: 'longpw@example.com', password: 'A'.repeat(80) },
    });
    assert.equal(rLongPw.status, 422);

    // 4. Register clean user & test HTML report XSS escaping + CSP
    const reg = await apiRequest('POST', '/api/auth/register', {
      jsonBody: { name: 'Sec Tester', email: 'sectest@example.com', password: 'password123' },
    });
    assert.equal(reg.status, 201, reg.text);
    const headers = { Authorization: `Bearer ${reg.json.access_token}` };

    const xssContract =
      "// <script>alert('xss')</script>\n" +
      'pragma solidity ^0.7.0;\n' +
      'contract XssTest { function bad() external { tx.origin; } }\n';
    const scan = await apiRequest('POST', '/api/scans/paste', {
      headers,
      jsonBody: { filename: '<img src=x onerror=alert(1)>.sol', source_code: xssContract },
    });
    assert.equal(scan.status, 200, scan.text);
    const scanId = scan.json.id;
    assert.ok(!scan.json.filename.includes('<'));

    const htmlRep = await apiRequest('GET', `/api/scans/${scanId}/report?format=html`, {
      headers,
    });
    assert.equal(htmlRep.status, 200);
    assert.ok((htmlRep.headers.get('content-security-policy') || '').includes("default-src 'none'"));
    assert.ok(!htmlRep.text.includes("<script>alert('xss')</script>"));

    // 5. ReDoS / regex metacharacters in analytics contract filter & invalid history scan_id
    const redosRes = await apiRequest('GET', '/api/dashboard/analytics?contract=(a+)+$', {
      headers,
    });
    assert.equal(redosRes.status, 200);
    assert.equal(
      (await apiRequest('GET', '/api/autofix/history?scan_id=bad', { headers })).status,
      400
    );

    // 6. Login rate limiting triggers 429 after threshold
    const statuses = [];
    for (let i = 0; i < 18; i += 1) {
      const resp = await apiRequest('POST', '/api/auth/login', {
        jsonBody: { email: 'sectest@example.com', password: 'wrongpassword' },
      });
      statuses.push(resp.status);
    }
    assert.ok(statuses.includes(429));
  });
});
