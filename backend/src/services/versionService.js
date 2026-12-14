export function normalizeContractFamily(filename) {
  const parts = filename.split('.');
  const stem = parts.length > 1 ? parts.slice(0, -1).join('.') : filename;
  const normalized = stem.replace(/_v\d+$/i, '');
  return `${normalized}.sol`;
}

export async function createContractVersion(
  db,
  {
    userId,
    filename,
    sourceCode,
    scanId,
    riskScore,
    riskGrade,
    totalFindings,
    parentVersionId = null,
    patchId = null,
    contractFamily = null,
  }
) {
  const family = contractFamily || normalizeContractFamily(filename);
  const latest = await db
    .collection('contract_versions')
    .findOne({ user_id: userId, contract_family: family }, { sort: { version_number: -1 } });

  const nextVersion = latest ? latest.version_number + 1 : 1;
  const resolvedParent = parentVersionId || (latest ? latest._id.toString() : null);

  const versionDoc = {
    user_id: userId,
    contract_family: family,
    version_number: nextVersion,
    filename,
    source_code: sourceCode,
    scan_id: scanId,
    patch_id: patchId,
    parent_version_id: resolvedParent,
    risk_score: riskScore,
    risk_grade: riskGrade,
    total_findings: totalFindings,
    created_at: new Date().toISOString(),
  };

  const res = await db.collection('contract_versions').insertOne(versionDoc);
  const { _id, ...rest } = versionDoc;
  return {
    id: res.insertedId.toString(),
    ...rest,
  };
}
