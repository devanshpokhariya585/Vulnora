import { getDatabase } from '../db/mongo.js';
import { runSlitherAnalysis } from '../analyzers/slitherRunner.js';
import { enrichWithAi } from '../aiClient/inferenceClient.js';
import { deduplicateFindings, calculateRiskScore } from '../scoring/riskEngine.js';
import { createContractVersion, normalizeContractFamily } from './versionService.js';

export function sanitizeSolFilename(rawName) {
  const base = String(rawName || '')
    .split('/')
    .pop()
    .split('\\')
    .pop()
    .trim();
  let cleaned = base.replace(/[^A-Za-z0-9._-]/g, '_');
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    cleaned = 'Contract.sol';
  }
  if (!cleaned.endsWith('.sol')) {
    cleaned = `${cleaned}.sol`;
  }
  return cleaned.slice(0, 120);
}

export async function runHybridPipeline({
  filename,
  sourceCode,
  userId,
  parentScanId = null,
  contractFamily = null,
  patchId = null,
}) {
  const { findings: slitherFindings, engine } = runSlitherAnalysis(sourceCode);
  const {
    findings: combinedFindings,
    summary: aiSummary,
    aiModel,
  } = await enrichWithAi(sourceCode, slitherFindings);
  const finalFindings = deduplicateFindings(combinedFindings);
  const {
    score: riskScore,
    grade: riskGrade,
    counts: severityCounts,
  } = calculateRiskScore(finalFindings);

  const family = contractFamily || normalizeContractFamily(filename);
  const db = getDatabase();

  const latestVersion = await db
    .collection('contract_versions')
    .findOne({ user_id: userId, contract_family: family }, { sort: { version_number: -1 } });
  const nextVer = latestVersion ? latestVersion.version_number + 1 : 1;

  const doc = {
    user_id: userId,
    filename,
    contract_family: family,
    version_number: nextVer,
    parent_scan_id: parentScanId,
    source_code: sourceCode,
    engine,
    ai_model: aiModel,
    ai_executive_summary: aiSummary,
    risk_score: riskScore,
    risk_grade: riskGrade,
    total_findings: finalFindings.length,
    severity_counts: severityCounts,
    findings: finalFindings,
    created_at: new Date().toISOString(),
  };

  const result = await db.collection('scans').insertOne(doc);
  const scanId = result.insertedId.toString();

  const versionDoc = await createContractVersion(db, {
    userId,
    filename,
    sourceCode,
    scanId,
    riskScore,
    riskGrade,
    totalFindings: finalFindings.length,
    patchId,
    contractFamily: family,
  });

  const { _id, ...rest } = doc;
  return {
    id: scanId,
    version_id: versionDoc.id,
    ...rest,
  };
}
