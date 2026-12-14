import { Router } from 'express';
import { ObjectId } from 'mongodb';
import { getDatabase } from '../db/mongo.js';
import { requireAuth } from '../middleware/auth.js';
import { checkRateLimit } from '../middleware/rateLimit.js';
import { generateThreatModel } from '../services/threatModelService.js';
import { HttpError, asyncHandler } from '../utils/errors.js';

const router = Router();

router.use(requireAuth);

router.post(
  '/generate/:scanId',
  asyncHandler(async (req, res) => {
    checkRateLimit(req.user.id);
    const { scanId } = req.params;
    if (!ObjectId.isValid(scanId)) {
      throw new HttpError(400, 'Invalid scan ID');
    }

    const db = getDatabase();
    const scan = await db
      .collection('scans')
      .findOne({ _id: new ObjectId(scanId), user_id: req.user.id });
    if (!scan) {
      throw new HttpError(404, 'Scan not found');
    }

    const generated = await generateThreatModel(scan);
    const attackPathsData = generated.attack_paths || [];
    const { attack_paths: _unused, ...tmRest } = generated;
    const now = new Date().toISOString();

    await db.collection('threat_models').deleteMany({ scan_id: scanId, user_id: req.user.id });
    await db.collection('attack_paths').deleteMany({ scan_id: scanId, user_id: req.user.id });

    const tmDoc = {
      user_id: req.user.id,
      scan_id: scanId,
      filename: scan.filename,
      created_at: now,
      ...tmRest,
    };
    const tmRes = await db.collection('threat_models').insertOne(tmDoc);
    const tmId = tmRes.insertedId.toString();

    const storedPaths = [];
    for (const ap of attackPathsData) {
      const apDoc = {
        user_id: req.user.id,
        threat_model_id: tmId,
        scan_id: scanId,
        created_at: now,
        ...ap,
      };
      const apRes = await db.collection('attack_paths').insertOne(apDoc);
      const { _id, ...apRest } = apDoc;
      storedPaths.push({ id: apRes.insertedId.toString(), ...apRest });
    }

    const { _id, ...tmOut } = tmDoc;
    res.json({
      id: tmId,
      ...tmOut,
      attack_paths: storedPaths,
    });
  })
);

router.get(
  '/:scanId',
  asyncHandler(async (req, res) => {
    const { scanId } = req.params;
    if (!ObjectId.isValid(scanId)) {
      throw new HttpError(400, 'Invalid scan ID');
    }

    const db = getDatabase();
    const tmDoc = await db
      .collection('threat_models')
      .findOne({ scan_id: scanId, user_id: req.user.id }, { sort: { created_at: -1 } });
    if (!tmDoc) {
      throw new HttpError(404, 'Threat model not generated for this scan yet');
    }

    const tmId = tmDoc._id.toString();
    const pathDocs = await db
      .collection('attack_paths')
      .find({ threat_model_id: tmId, user_id: req.user.id })
      .toArray();

    const attackPaths = pathDocs.map((ap) => {
      const { _id, ...apRest } = ap;
      return { id: _id.toString(), ...apRest };
    });

    const { _id, ...tmOut } = tmDoc;
    res.json({
      id: tmId,
      ...tmOut,
      attack_paths: attackPaths,
    });
  })
);

export default router;
