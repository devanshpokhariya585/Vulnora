import { Router } from 'express';
import { z } from 'zod';
import { getDatabase } from '../db/mongo.js';
import { requireAuth } from '../middleware/auth.js';
import { normalizeContractFamily } from '../services/versionService.js';
import { asyncHandler, validateSchema } from '../utils/errors.js';

const router = Router();

const SEVERITY_KEYS = ['Critical', 'High', 'Medium', 'Low', 'Informational'];

const analyticsQuerySchema = z.object({
  start_date: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .optional(),
  end_date: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .optional(),
  severity: z.enum(['Critical', 'High', 'Medium', 'Low', 'Informational']).optional(),
  contract: z.string().max(120).optional(),
  category: z.string().max(80).optional(),
});

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

router.use(requireAuth);

router.get(
  '/stats',
  asyncHandler(async (req, res) => {
    const db = getDatabase();
    const scans = await db
      .collection('scans')
      .find({ user_id: req.user.id })
      .sort({ created_at: -1 })
      .toArray();

    const totalScans = scans.length;
    const avgRisk = totalScans
      ? Math.round(scans.reduce((acc, s) => acc + (s.risk_score || 0), 0) / totalScans)
      : 0;
    const severityTotals = Object.fromEntries(SEVERITY_KEYS.map((k) => [k, 0]));

    for (const s of scans) {
      for (const [k, v] of Object.entries(s.severity_counts || {})) {
        if (k in severityTotals) {
          severityTotals[k] += v;
        }
      }
    }

    const recent = scans.slice(0, 8).map((s) => ({
      id: s._id.toString(),
      filename: s.filename,
      risk_score: s.risk_score,
      risk_grade: s.risk_grade,
      total_findings: s.total_findings,
      created_at: s.created_at,
    }));

    const totalVulns = Object.values(severityTotals).reduce((a, b) => a + b, 0);

    res.json({
      total_scans: totalScans,
      average_risk_score: avgRisk,
      total_vulnerabilities: totalVulns,
      critical_count: severityTotals.Critical,
      severity_breakdown: Object.entries(severityTotals).map(([name, count]) => ({ name, count })),
      recent_scans: recent,
    });
  })
);

router.get(
  '/analytics',
  asyncHandler(async (req, res) => {
    const params = validateSchema(analyticsQuerySchema, {
      start_date: req.query.start_date || undefined,
      end_date: req.query.end_date || undefined,
      severity: req.query.severity || undefined,
      contract: req.query.contract || undefined,
      category: req.query.category || undefined,
    });

    const db = getDatabase();
    const userId = req.user.id;

    // 1. Distinct available filter values across all user's scans
    const filterMetaDocs = await db
      .collection('scans')
      .aggregate([
        { $match: { user_id: userId } },
        { $project: { filename: 1, 'findings.detector': 1 } },
      ])
      .toArray();

    const allContractsSet = new Set();
    const allCategoriesSet = new Set();
    for (const doc of filterMetaDocs) {
      if (doc.filename) {
        allContractsSet.add(normalizeContractFamily(doc.filename));
      }
      for (const f of doc.findings || []) {
        if (f.detector) {
          allCategoriesSet.add(f.detector);
        }
      }
    }

    // 2. Build MongoDB match stage for scans
    const scanMatch = { user_id: userId };
    if (params.start_date || params.end_date) {
      const dateCond = {};
      if (params.start_date) dateCond.$gte = `${params.start_date}T00:00:00`;
      if (params.end_date) dateCond.$lte = `${params.end_date}T23:59:59.999999`;
      scanMatch.created_at = dateCond;
    }

    if (params.contract) {
      const parts = params.contract.split('.');
      const rawStem = parts.length > 1 ? parts.slice(0, -1).join('.') : params.contract;
      const stem = escapeRegExp(rawStem);
      scanMatch.$or = [
        { contract_family: params.contract },
        { filename: params.contract },
        { filename: { $regex: `^${stem}(_v\\d+)?\\.sol$`, $options: 'i' } },
      ];
    }

    // 3. Chronological scans
    const scans = await db
      .collection('scans')
      .find(scanMatch)
      .sort({ created_at: 1 })
      .toArray();

    // Patch aggregation stats
    const patchMatch = { user_id: userId };
    if (params.start_date || params.end_date) {
      patchMatch.created_at = scanMatch.created_at;
    }

    const patchAggDocs = await db
      .collection('remediation_patches')
      .aggregate([
        { $match: patchMatch },
        {
          $group: {
            _id: null,
            total_patches: { $sum: 1 },
            accepted: { $sum: { $cond: [{ $eq: ['$decision_status', 'accepted'] }, 1, 0] } },
            rejected: { $sum: { $cond: [{ $eq: ['$decision_status', 'rejected'] }, 1, 0] } },
            pending: { $sum: { $cond: [{ $eq: ['$decision_status', 'pending'] }, 1, 0] } },
            resolved: {
              $sum: {
                $cond: [
                  { $eq: ['$post_patch_analysis.original_finding_status', 'resolved'] },
                  1,
                  0,
                ],
              },
            },
            partially_resolved: {
              $sum: {
                $cond: [
                  { $eq: ['$post_patch_analysis.original_finding_status', 'partially_resolved'] },
                  1,
                  0,
                ],
              },
            },
            unresolved: {
              $sum: {
                $cond: [
                  { $eq: ['$post_patch_analysis.original_finding_status', 'unresolved'] },
                  1,
                  0,
                ],
              },
            },
            validation_failed: {
              $sum: {
                $cond: [
                  { $eq: ['$post_patch_analysis.original_finding_status', 'validation_failed'] },
                  1,
                  0,
                ],
              },
            },
          },
        },
      ])
      .toArray();

    const rawPatchStats = patchAggDocs[0] || {};
    const totalPatches = rawPatchStats.total_patches || 0;
    const acceptedPatches = rawPatchStats.accepted || 0;
    const resolvedPatches = rawPatchStats.resolved || 0;

    const remediatedFindingPairs = new Set();
    const acceptedPatchCountByFamily = {};
    const acceptedPatchDocs = await db
      .collection('remediation_patches')
      .find({ user_id: userId, decision_status: 'accepted' })
      .toArray();

    for (const p of acceptedPatchDocs) {
      const fam = normalizeContractFamily(p.filename || '');
      acceptedPatchCountByFamily[fam] = (acceptedPatchCountByFamily[fam] || 0) + 1;
      if (p.post_patch_analysis?.original_finding_status === 'resolved') {
        remediatedFindingPairs.add(`${p.scan_id}::${p.finding_id}`);
      }
    }

    // 4. Category unwind aggregation
    const findingMatch = {};
    if (params.severity) findingMatch['findings.vulnora_severity'] = params.severity;
    if (params.category) findingMatch['findings.detector'] = params.category;

    const categoryPipeline = [{ $match: scanMatch }, { $unwind: '$findings' }];
    if (Object.keys(findingMatch).length > 0) {
      categoryPipeline.push({ $match: findingMatch });
    }
    categoryPipeline.push(
      {
        $group: {
          _id: '$findings.detector',
          title: { $first: '$findings.title' },
          severity: { $first: '$findings.vulnora_severity' },
          count: { $sum: 1 },
          sample_scan_id: { $last: { $toString: '$_id' } },
          sample_finding_id: { $last: '$findings.id' },
          sample_filename: { $last: '$filename' },
        },
      },
      { $sort: { count: -1 } }
    );

    const categoryAggDocs = await db.collection('scans').aggregate(categoryPipeline).toArray();
    const categoryRows = categoryAggDocs.map((doc) => ({
      category: doc._id,
      title: doc.title,
      severity: doc.severity,
      count: doc.count,
      sample_scan_id: doc.sample_scan_id,
      sample_finding_id: doc.sample_finding_id,
      sample_filename: doc.sample_filename,
    }));

    // Activity by date
    const activityAggDocs = await db
      .collection('scans')
      .aggregate([
        { $match: scanMatch },
        {
          $group: {
            _id: { $substrCP: ['$created_at', 0, 10] },
            scans: { $sum: 1 },
            findings: { $sum: '$total_findings' },
            avg_risk: { $avg: '$risk_score' },
          },
        },
        { $sort: { _id: 1 } },
      ])
      .toArray();

    const scanActivityTrends = activityAggDocs.map((doc) => ({
      date: doc._id,
      scans: doc.scans,
      findings: doc.findings,
      avg_risk: Math.round(doc.avg_risk || 0),
    }));

    // Finding-level & contract-level filtered computation
    const severityTotals = Object.fromEntries(SEVERITY_KEYS.map((k) => [k, 0]));
    const reviewCounts = {
      analyzer_reported: 0,
      ai_observation: 0,
      verified: 0,
      human_reviewed: 0,
      false_positive: 0,
    };
    const sourceCounts = {
      analyzer_reported: 0,
      ai_observation: 0,
      hybrid: 0,
    };

    let fixedCount = 0;
    let unresolvedCount = 0;
    let totalFilteredFindings = 0;
    const contractGroups = {};
    const riskScoreTrends = [];
    const recentScans = [];
    let filteredScanCount = 0;
    let riskSum = 0;

    for (const s of scans) {
      const scanId = s._id.toString();
      const fam = s.contract_family || normalizeContractFamily(s.filename);
      const matchingFindings = [];

      for (const f of s.findings || []) {
        if (params.severity && f.vulnora_severity !== params.severity) continue;
        if (params.category && f.detector !== params.category) continue;
        matchingFindings.push(f);
      }

      if ((params.severity || params.category) && matchingFindings.length === 0) {
        continue;
      }

      filteredScanCount += 1;
      riskSum += s.risk_score || 0;

      riskScoreTrends.push({
        scan_id: scanId,
        label: `${s.filename} (${s.created_at.slice(0, 10)})`,
        date: s.created_at.slice(0, 10),
        filename: s.filename,
        risk_score: s.risk_score || 0,
        risk_grade: s.risk_grade || 'Clean',
        findings: matchingFindings.length,
      });

      for (const f of matchingFindings) {
        totalFilteredFindings += 1;
        const sev = f.vulnora_severity || 'Medium';
        if (sev in severityTotals) severityTotals[sev] += 1;

        const rStat = f.review_status || 'analyzer_reported';
        if (rStat in reviewCounts) reviewCounts[rStat] += 1;

        const src = f.source || 'analyzer_reported';
        if (src in sourceCounts) sourceCounts[src] += 1;

        if (rStat === 'false_positive') continue;
        if (remediatedFindingPairs.has(`${scanId}::${f.id}`)) {
          fixedCount += 1;
        } else {
          unresolvedCount += 1;
        }
      }

      if (!(fam in contractGroups)) {
        contractGroups[fam] = {
          contract_family: fam,
          scan_count: 0,
          first_risk_score: s.risk_score || 0,
          latest_risk_score: s.risk_score || 0,
          latest_risk_grade: s.risk_grade || 'Clean',
          latest_scan_id: scanId,
          latest_filename: s.filename,
          latest_findings: matchingFindings.length,
          accepted_patches: acceptedPatchCountByFamily[fam] || 0,
          last_scanned_at: s.created_at,
        };
      }

      const grp = contractGroups[fam];
      grp.scan_count += 1;
      grp.latest_risk_score = s.risk_score || 0;
      grp.latest_risk_grade = s.risk_grade || 'Clean';
      grp.latest_scan_id = scanId;
      grp.latest_filename = s.filename;
      grp.latest_findings = matchingFindings.length;
      grp.last_scanned_at = s.created_at;

      recentScans.push({
        id: scanId,
        filename: s.filename,
        risk_score: s.risk_score || 0,
        risk_grade: s.risk_grade || 'Clean',
        total_findings: matchingFindings.length,
        created_at: s.created_at,
        version_number: s.version_number ?? 1,
      });
    }

    const contractComparison = Object.values(contractGroups)
      .map((grp) => ({
        ...grp,
        risk_delta: grp.latest_risk_score - grp.first_risk_score,
      }))
      .sort((a, b) => b.last_scanned_at.localeCompare(a.last_scanned_at));

    recentScans.reverse();

    const acceptanceRate = totalPatches ? Math.round((acceptedPatches / totalPatches) * 100) : 0;
    const resolutionRate = totalPatches ? Math.round((resolvedPatches / totalPatches) * 100) : 0;

    res.json({
      summary: {
        total_contracts_analyzed: Object.keys(contractGroups).length,
        total_scans: filteredScanCount,
        total_vulnerabilities: totalFilteredFindings,
        average_risk_score: filteredScanCount ? Math.round(riskSum / filteredScanCount) : 0,
        critical_count: severityTotals.Critical,
        fixed_findings: fixedCount,
        unresolved_findings: unresolvedCount,
        false_positives: reviewCounts.false_positive,
        human_reviewed: reviewCounts.human_reviewed + reviewCounts.verified,
      },
      severity_breakdown: Object.entries(severityTotals).map(([name, count]) => ({ name, count })),
      fixed_vs_unresolved: [
        { name: 'Fixed (AutoFix Verified)', count: fixedCount },
        { name: 'Unresolved', count: unresolvedCount },
        { name: 'False Positive', count: reviewCounts.false_positive },
      ],
      review_status_breakdown: Object.entries(reviewCounts).map(([name, count]) => ({
        name,
        count,
      })),
      source_breakdown: [
        {
          name: 'Analyzer Reported',
          key: 'analyzer_reported',
          count: sourceCounts.analyzer_reported,
        },
        { name: 'AI Observation', key: 'ai_observation', count: sourceCounts.ai_observation },
        { name: 'Hybrid', key: 'hybrid', count: sourceCounts.hybrid },
      ],
      category_distribution: categoryRows,
      top_vulnerability_types: categoryRows.slice(0, 6),
      risk_score_trends: riskScoreTrends,
      contract_comparison: contractComparison,
      scan_activity_trends: scanActivityTrends,
      remediation_stats: {
        total_patches: totalPatches,
        accepted: acceptedPatches,
        rejected: rawPatchStats.rejected || 0,
        pending: rawPatchStats.pending || 0,
        resolved: resolvedPatches,
        partially_resolved: rawPatchStats.partially_resolved || 0,
        unresolved: rawPatchStats.unresolved || 0,
        validation_failed: rawPatchStats.validation_failed || 0,
        acceptance_rate: acceptanceRate,
        resolution_rate: resolutionRate,
      },
      recent_scans: recentScans.slice(0, 8),
      available_filters: {
        contracts: Array.from(allContractsSet).sort(),
        categories: Array.from(allCategoriesSet).sort(),
        severities: SEVERITY_KEYS,
      },
    });
  })
);

export default router;
