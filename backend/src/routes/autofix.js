import { Router } from 'express';
import { ObjectId } from 'mongodb';
import { z } from 'zod';
import { getDatabase } from '../db/mongo.js';
import { requireAuth } from '../middleware/auth.js';
import { checkRateLimit } from '../middleware/rateLimit.js';
import { generateAutofixPatch } from '../services/autofixService.js';
import { runHybridPipeline } from '../services/scanPipeline.js';
import { normalizeContractFamily } from '../services/versionService.js';
import { HttpError, asyncHandler, validateSchema } from '../utils/errors.js';

const router = Router();

const generatePatchSchema = z.object({
  scan_id: z.string(),
  finding_id: z.string(),
});

const decidePatchSchema = z.object({
  decision: z.enum(['accepted', 'rejected']),
});

const historyQuerySchema = z.object({
  scan_id: z.string().optional(),
  decision_status: z.enum(['pending', 'accepted', 'rejected']).optional(),
});

function serializePatch(doc) {
  const { _id, ...rest } = doc;
  return { id: _id.toString(), ...rest };
}

router.use(requireAuth);

router.post(
  '/generate',
  asyncHandler(async (req, res) => {
    checkRateLimit(req.user.id);
    const payload = validateSchema(generatePatchSchema, req.body);

    if (!ObjectId.isValid(payload.scan_id)) {
      throw new HttpError(400, 'Invalid scan ID');
    }

    const db = getDatabase();
    const scan = await db
      .collection('scans')
      .findOne({ _id: new ObjectId(payload.scan_id), user_id: req.user.id });
    if (!scan) {
      throw new HttpError(404, 'Scan not found');
    }

    const finding = (scan.findings || []).find((f) => f.id === payload.finding_id);
    if (!finding) {
      throw new HttpError(404, 'Finding not found in this scan');
    }

    const generated = await generateAutofixPatch(scan, finding);
    const patchDoc = {
      user_id: req.user.id,
      scan_id: payload.scan_id,
      filename: scan.filename,
      finding_id: finding.id,
      finding_detector: finding.detector,
      finding_title: finding.title,
      finding_severity: finding.vulnora_severity,
      finding_source: finding.source || 'analyzer_reported',
      finding_line_start: finding.line_start ?? 1,
      finding_line_end: finding.line_end ?? 1,
      decision_status: 'pending',
      new_version_id: null,
      new_scan_id: null,
      created_at: new Date().toISOString(),
      decided_at: null,
      ...generated,
    };

    const result = await db.collection('remediation_patches').insertOne(patchDoc);
    const { _id, ...rest } = patchDoc;
    res.json({ id: result.insertedId.toString(), ...rest });
  })
);

router.post(
  '/:patchId/decision',
  asyncHandler(async (req, res) => {
    const { patchId } = req.params;
    if (!ObjectId.isValid(patchId)) {
      throw new HttpError(400, 'Invalid patch ID');
    }
    const payload = validateSchema(decidePatchSchema, req.body);

    const db = getDatabase();
    const patch = await db
      .collection('remediation_patches')
      .findOne({ _id: new ObjectId(patchId), user_id: req.user.id });
    if (!patch) {
      throw new HttpError(404, 'Remediation patch not found');
    }

    if (patch.decision_status !== 'pending') {
      throw new HttpError(400, `Patch has already been ${patch.decision_status}.`);
    }

    const now = new Date().toISOString();
    if (payload.decision === 'rejected') {
      await db
        .collection('remediation_patches')
        .updateOne(
          { _id: new ObjectId(patchId) },
          { $set: { decision_status: 'rejected', decided_at: now } }
        );
      return res.json(serializePatch({ ...patch, decision_status: 'rejected', decided_at: now }));
    }

    if (patch.compiler_validation?.status === 'compile_failed') {
      throw new HttpError(
        400,
        'Cannot accept a patch that failed Solidity compilation validation.'
      );
    }

    const family = normalizeContractFamily(patch.filename);
    const latestVer = await db
      .collection('contract_versions')
      .findOne({ user_id: req.user.id, contract_family: family }, { sort: { version_number: -1 } });
    const nextNum = latestVer ? latestVer.version_number + 1 : 2;
    const stem = family.split('.').slice(0, -1).join('.');
    const newFilename = `${stem}_v${nextNum}.sol`;

    const newScan = await runHybridPipeline({
      filename: newFilename,
      sourceCode: patch.patched_code,
      userId: req.user.id,
      parentScanId: patch.scan_id,
      contractFamily: family,
      patchId,
    });

    const updateFields = {
      decision_status: 'accepted',
      decided_at: now,
      new_scan_id: newScan.id,
      new_version_id: newScan.version_id || null,
    };
    await db
      .collection('remediation_patches')
      .updateOne({ _id: new ObjectId(patchId) }, { $set: updateFields });

    return res.json(serializePatch({ ...patch, ...updateFields }));
  })
);

router.get(
  '/history',
  asyncHandler(async (req, res) => {
    const queryParams = validateSchema(historyQuerySchema, {
      scan_id: req.query.scan_id || undefined,
      decision_status: req.query.decision_status || undefined,
    });

    const db = getDatabase();
    const query = { user_id: req.user.id };
    if (queryParams.scan_id) {
      if (!ObjectId.isValid(queryParams.scan_id)) {
        throw new HttpError(400, 'Invalid scan ID');
      }
      query.scan_id = queryParams.scan_id;
    }
    if (queryParams.decision_status) {
      query.decision_status = queryParams.decision_status;
    }

    const docs = await db
      .collection('remediation_patches')
      .find(query)
      .sort({ created_at: -1 })
      .toArray();

    res.json(docs.map(serializePatch));
  })
);

router.get(
  '/versions',
  asyncHandler(async (req, res) => {
    const contractFamily = req.query.contract_family ? String(req.query.contract_family) : null;
    const db = getDatabase();
    const query = { user_id: req.user.id };
    if (contractFamily) {
      query.contract_family = contractFamily;
    }

    const docs = await db
      .collection('contract_versions')
      .find(query)
      .sort({ created_at: -1, version_number: -1 })
      .toArray();

    const versions = docs.map((doc) => {
      const { _id, source_code, ...rest } = doc;
      return { id: _id.toString(), ...rest };
    });

    res.json(versions);
  })
);

export default router;
