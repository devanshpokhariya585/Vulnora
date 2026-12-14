import { Router } from 'express';
import { ObjectId } from 'mongodb';
import multer from 'multer';
import { z } from 'zod';
import { getDatabase } from '../db/mongo.js';
import { requireAuth } from '../middleware/auth.js';
import { checkRateLimit } from '../middleware/rateLimit.js';
import { runSlitherAnalysis } from '../analyzers/slitherRunner.js';
import { answerSecurityQuestion } from '../aiClient/inferenceClient.js';
import { calculateRiskScore } from '../scoring/riskEngine.js';
import { generateHtmlReport, generateMarkdownReport } from '../reports/reportGenerator.js';
import { runHybridPipeline, sanitizeSolFilename } from '../services/scanPipeline.js';
import { HttpError, asyncHandler, validateSchema } from '../utils/errors.js';

const router = Router();
const MAX_FILE_SIZE = 500 * 1024;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_SIZE },
});

const pasteScanSchema = z.object({
  filename: z.string().min(1).max(120).default('Contract.sol'),
  source_code: z.string().min(10).max(512000),
});

const compareSchema = z.object({
  base_filename: z.string().min(1).max(120).default('Contract_v1.sol'),
  base_code: z.string().min(10).max(512000),
  target_filename: z.string().min(1).max(120).default('Contract_v2.sol'),
  target_code: z.string().min(10).max(512000),
});

const askAiSchema = z.object({
  scan_id: z.string(),
  question: z.string().min(3).max(1000),
});

const findingReviewSchema = z.object({
  status: z.enum([
    'analyzer_reported',
    'ai_observation',
    'verified',
    'human_reviewed',
    'false_positive',
  ]),
});

const reportFormatSchema = z.object({
  format: z.enum(['md', 'html']).default('md'),
});

function handleUploadMiddleware(req, res, next) {
  upload.single('file')(req, res, (err) => {
    if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
      return next(new HttpError(400, 'File exceeds the 500 KB limit.'));
    }
    if (err) {
      return next(new HttpError(400, err.message || 'Invalid file upload.'));
    }
    return next();
  });
}

router.use(requireAuth);

router.post(
  '/upload',
  handleUploadMiddleware,
  asyncHandler(async (req, res) => {
    checkRateLimit(req.user.id);
    const file = req.file;
    if (!file || !file.originalname || !file.originalname.endsWith('.sol')) {
      throw new HttpError(400, 'Only Solidity (.sol) files are allowed.');
    }
    if (file.buffer.length > MAX_FILE_SIZE) {
      throw new HttpError(400, 'File exceeds the 500 KB limit.');
    }

    let sourceCode;
    try {
      const decoder = new TextDecoder('utf-8', { fatal: true });
      sourceCode = decoder.decode(file.buffer);
    } catch {
      throw new HttpError(400, 'Uploaded file must be valid UTF-8 Solidity code.');
    }

    const safeFilename = sanitizeSolFilename(file.originalname);
    const result = await runHybridPipeline({
      filename: safeFilename,
      sourceCode,
      userId: req.user.id,
    });
    res.json(result);
  })
);

router.post(
  '/paste',
  asyncHandler(async (req, res) => {
    checkRateLimit(req.user.id);
    const payload = validateSchema(pasteScanSchema, req.body);
    const filename = sanitizeSolFilename(payload.filename);
    const result = await runHybridPipeline({
      filename,
      sourceCode: payload.source_code,
      userId: req.user.id,
    });
    res.json(result);
  })
);

router.post(
  '/compare',
  asyncHandler(async (req, res) => {
    checkRateLimit(req.user.id);
    const payload = validateSchema(compareSchema, req.body);

    const { findings: baseFindings } = runSlitherAnalysis(payload.base_code);
    const { findings: targetFindings } = runSlitherAnalysis(payload.target_code);

    const { score: baseScore, grade: baseGrade } = calculateRiskScore(baseFindings);
    const { score: targetScore, grade: targetGrade } = calculateRiskScore(targetFindings);

    const baseDetectors = new Set(baseFindings.map((f) => f.detector));
    const targetDetectors = new Set(targetFindings.map((f) => f.detector));

    const resolved = baseFindings.filter((f) => !targetDetectors.has(f.detector));
    const newlyIntroduced = targetFindings.filter((f) => !baseDetectors.has(f.detector));
    const persisting = targetFindings.filter((f) => baseDetectors.has(f.detector));

    res.json({
      base: {
        filename: payload.base_filename,
        risk_score: baseScore,
        risk_grade: baseGrade,
        count: baseFindings.length,
      },
      target: {
        filename: payload.target_filename,
        risk_score: targetScore,
        risk_grade: targetGrade,
        count: targetFindings.length,
      },
      score_delta: targetScore - baseScore,
      resolved_findings: resolved,
      newly_introduced_findings: newlyIntroduced,
      persisting_findings: persisting,
    });
  })
);

router.post(
  '/ask-ai',
  asyncHandler(async (req, res) => {
    checkRateLimit(`ask:${req.user.id}`, 30, 60);
    const payload = validateSchema(askAiSchema, req.body);

    if (!ObjectId.isValid(payload.scan_id)) {
      throw new HttpError(400, 'Invalid scan ID');
    }

    const db = getDatabase();
    const doc = await db
      .collection('scans')
      .findOne({ _id: new ObjectId(payload.scan_id), user_id: req.user.id });
    if (!doc) {
      throw new HttpError(404, 'Scan not found');
    }

    const answer = await answerSecurityQuestion(doc, payload.question);
    res.json({ answer, ai_model: doc.ai_model || 'vulnora-ai' });
  })
);

router.patch(
  '/:scanId/findings/:findingId',
  asyncHandler(async (req, res) => {
    const { scanId, findingId } = req.params;
    if (!ObjectId.isValid(scanId)) {
      throw new HttpError(400, 'Invalid scan ID');
    }
    const payload = validateSchema(findingReviewSchema, req.body);

    const db = getDatabase();
    const doc = await db
      .collection('scans')
      .findOne({ _id: new ObjectId(scanId), user_id: req.user.id });
    if (!doc) {
      throw new HttpError(404, 'Scan not found');
    }

    let updated = false;
    const findings = (doc.findings || []).map((f) => {
      if (f.id === findingId) {
        updated = true;
        return { ...f, review_status: payload.status };
      }
      return f;
    });

    if (!updated) {
      throw new HttpError(404, 'Finding not found');
    }

    const {
      score: riskScore,
      grade: riskGrade,
      counts: severityCounts,
    } = calculateRiskScore(findings);

    await db.collection('scans').updateOne(
      { _id: new ObjectId(scanId) },
      {
        $set: {
          findings,
          risk_score: riskScore,
          risk_grade: riskGrade,
          severity_counts: severityCounts,
        },
      }
    );

    res.json({ risk_score: riskScore, risk_grade: riskGrade, findings });
  })
);

router.get(
  '/',
  asyncHandler(async (req, res) => {
    const db = getDatabase();
    const docs = await db
      .collection('scans')
      .find({ user_id: req.user.id })
      .sort({ created_at: -1 })
      .toArray();

    const scans = docs.map((doc) => ({
      id: doc._id.toString(),
      filename: doc.filename,
      engine: doc.engine,
      ai_model: doc.ai_model || 'vulnora-ai',
      risk_score: doc.risk_score,
      risk_grade: doc.risk_grade,
      total_findings: doc.total_findings,
      severity_counts: doc.severity_counts,
      created_at: doc.created_at,
    }));

    res.json(scans);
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
    const doc = await db
      .collection('scans')
      .findOne({ _id: new ObjectId(scanId), user_id: req.user.id });
    if (!doc) {
      throw new HttpError(404, 'Scan not found');
    }

    const { _id, ...rest } = doc;
    res.json({ id: _id.toString(), ...rest });
  })
);

router.delete(
  '/:scanId',
  asyncHandler(async (req, res) => {
    const { scanId } = req.params;
    if (!ObjectId.isValid(scanId)) {
      throw new HttpError(400, 'Invalid scan ID');
    }

    const db = getDatabase();
    const result = await db
      .collection('scans')
      .deleteOne({ _id: new ObjectId(scanId), user_id: req.user.id });
    if (result.deletedCount === 0) {
      throw new HttpError(404, 'Scan not found');
    }

    await db.collection('threat_models').deleteMany({ scan_id: scanId, user_id: req.user.id });
    await db.collection('attack_paths').deleteMany({ scan_id: scanId, user_id: req.user.id });

    res.json({ message: 'Scan deleted successfully' });
  })
);

router.get(
  '/:scanId/report',
  asyncHandler(async (req, res) => {
    const { scanId } = req.params;
    if (!ObjectId.isValid(scanId)) {
      throw new HttpError(400, 'Invalid scan ID');
    }
    const { format } = validateSchema(reportFormatSchema, {
      format: req.query.format ?? 'md',
    });

    const db = getDatabase();
    const doc = await db
      .collection('scans')
      .findOne({ _id: new ObjectId(scanId), user_id: req.user.id });
    if (!doc) {
      throw new HttpError(404, 'Scan not found');
    }

    const { _id, ...rest } = doc;
    const scan = { id: _id.toString(), ...rest };
    const baseName = sanitizeSolFilename(scan.filename).replace(/\.sol$/, '');

    if (format === 'html') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="${baseName}_vulnora_report.html"`
      );
      res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline';");
      res.send(generateHtmlReport(scan));
      return;
    }

    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${baseName}_vulnora_report.md"`);
    res.send(generateMarkdownReport(scan));
  })
);

export default router;
