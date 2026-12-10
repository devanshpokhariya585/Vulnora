import { useEffect, useMemo, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import {
  Wrench,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Sparkles,
  GitBranch,
  History,
  ExternalLink,
  ShieldCheck,
  RefreshCw,
} from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';
import DiffViewer from '../components/DiffViewer';

export default function AutoFixWorkspace() {
  const { scanId: routeScanId } = useParams();
  const [searchParams] = useSearchParams();
  const initialFindingParam = searchParams.get('findingId') || '';

  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(routeScanId || '');
  const [scanDetail, setScanDetail] = useState(null);
  const [selectedFindingId, setSelectedFindingId] = useState(initialFindingParam);

  const [activePatch, setActivePatch] = useState(null);
  const [history, setHistory] = useState([]);
  const [versions, setVersions] = useState([]);
  const [historyFilter, setHistoryFilter] = useState('all');
  const [bottomTab, setBottomTab] = useState('history');

  const [loadingScans, setLoadingScans] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [deciding, setDeciding] = useState(false);
  const [error, setError] = useState('');

  const loadHistoryAndVersions = async () => {
    const [histRes, verRes] = await Promise.all([
      api.get('/api/autofix/history'),
      api.get('/api/autofix/versions'),
    ]);
    setHistory(histRes.data);
    setVersions(verRes.data);
  };

  useEffect(() => {
    Promise.all([api.get('/api/scans'), loadHistoryAndVersions()])
      .then(([scansRes]) => {
        const list = scansRes.data || [];
        setScans(list);
        if (!routeScanId && list.length > 0) {
          setSelectedScanId(list[0].id);
        }
      })
      .catch(() => setError('Failed to load scans or remediation history.'))
      .finally(() => setLoadingScans(false));
  }, [routeScanId]);

  useEffect(() => {
    if (routeScanId) {
      setSelectedScanId(routeScanId);
    }
  }, [routeScanId]);

  useEffect(() => {
    if (!selectedScanId) {
      setScanDetail(null);
      return;
    }
    setError('');
    api
      .get(`/api/scans/${selectedScanId}`)
      .then((res) => {
        setScanDetail(res.data);
        const findings = res.data.findings || [];
        if (initialFindingParam && findings.some((f) => f.id === initialFindingParam)) {
          setSelectedFindingId(initialFindingParam);
        } else if (findings.length > 0) {
          setSelectedFindingId(findings[0].id);
        } else {
          setSelectedFindingId('');
        }
      })
      .catch(() => setError('Failed to load selected scan details.'));
  }, [selectedScanId, initialFindingParam]);

  const selectedFinding = useMemo(
    () => (scanDetail?.findings || []).find((f) => f.id === selectedFindingId) || null,
    [scanDetail, selectedFindingId]
  );

  const handleGeneratePatch = async () => {
    if (!selectedScanId || !selectedFindingId) return;
    setError('');
    setGenerating(true);
    try {
      const { data } = await api.post('/api/autofix/generate', {
        scan_id: selectedScanId,
        finding_id: selectedFindingId,
      });
      setActivePatch(data);
      await loadHistoryAndVersions();
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to generate AutoFix patch.');
    } finally {
      setGenerating(false);
    }
  };

  const handleDecision = async (decision) => {
    if (!activePatch) return;
    setError('');
    setDeciding(true);
    try {
      const { data } = await api.post(`/api/autofix/${activePatch.id}/decision`, { decision });
      setActivePatch(data);
      await loadHistoryAndVersions();
      // Refresh scans list if a new versioned scan was created
      if (decision === 'accepted') {
        const scansRes = await api.get('/api/scans');
        setScans(scansRes.data || []);
      }
    } catch (err) {
      setError(err.response?.data?.detail || `Failed to ${decision} patch.`);
    } finally {
      setDeciding(false);
    }
  };

  const filteredHistory = useMemo(() => {
    if (historyFilter === 'all') return history;
    return history.filter((item) => item.decision_status === historyFilter);
  }, [history, historyFilter]);

  if (loadingScans) {
    return <div className="text-slate-400">Loading AI AutoFix workspace...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold flex items-center gap-2.5">
            <Wrench className="w-6 h-6 text-brand-400" /> AI AutoFix &amp; Secure Remediation
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Generate Solidity security patches, validate compilation, re-scan for resolution, and save accepted fixes as new contract versions.
          </p>
        </div>
        <Link
          to="/upload"
          className="inline-flex items-center justify-center px-4 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-sm text-slate-200 transition"
        >
          + Scan New Contract
        </Link>
      </div>

      {error && (
        <div className="p-3.5 rounded-xl bg-red-500/15 border border-red-500/30 text-red-300 text-sm flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {!scans.length ? (
        <div className="p-10 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-3">
          <p className="text-slate-300 font-medium">No scanned contracts found yet.</p>
          <p className="text-sm text-slate-400">
            Scan a Solidity contract first to detect findings and generate AutoFix patches.
          </p>
          <Link
            to="/upload"
            className="inline-flex items-center px-4 py-2 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white"
          >
            Run First Scan
          </Link>
        </div>
      ) : (
        <>
          {/* Target Scan & Finding Selection */}
          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
              <div className="md:col-span-5">
                <label className="block text-xs font-medium text-slate-400 mb-1.5">
                  Select Contract Scan
                </label>
                <select
                  value={selectedScanId}
                  onChange={(e) => {
                    setSelectedScanId(e.target.value);
                    setActivePatch(null);
                  }}
                  className="w-full px-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
                >
                  {scans.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.filename} — Risk {s.risk_score}/100 ({s.total_findings} findings)
                    </option>
                  ))}
                </select>
              </div>

              <div className="md:col-span-5">
                <label className="block text-xs font-medium text-slate-400 mb-1.5">
                  Select Detected Vulnerability
                </label>
                <select
                  value={selectedFindingId}
                  onChange={(e) => setSelectedFindingId(e.target.value)}
                  disabled={!scanDetail?.findings?.length}
                  className="w-full px-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 disabled:opacity-50"
                >
                  {!scanDetail?.findings?.length ? (
                    <option value="">No findings in this scan</option>
                  ) : (
                    scanDetail.findings.map((f) => (
                      <option key={f.id} value={f.id}>
                        [{f.vulnora_severity}] {f.title} (Line {f.line_start})
                      </option>
                    ))
                  )}
                </select>
              </div>

              <div className="md:col-span-2">
                <button
                  type="button"
                  onClick={handleGeneratePatch}
                  disabled={generating || !selectedFindingId}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white transition disabled:opacity-50"
                >
                  <Sparkles className="w-4 h-4" />
                  {generating ? 'Generating...' : 'Generate Fix'}
                </button>
              </div>
            </div>

            {selectedFinding && (
              <div className="p-3.5 rounded-lg bg-slate-950/70 border border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <RiskBadge label={selectedFinding.vulnora_severity} />
                  <RiskBadge label={selectedFinding.source} />
                  <span className="font-mono text-slate-300">{selectedFinding.detector}</span>
                  <span className="text-slate-400">
                    Lines {selectedFinding.line_start}–{selectedFinding.line_end}
                  </span>
                </div>
                <Link
                  to={`/scans/${selectedScanId}`}
                  className="text-brand-400 hover:underline inline-flex items-center gap-1"
                >
                  Inspect Full Scan <ExternalLink className="w-3 h-3" />
                </Link>
              </div>
            )}
          </div>

          {/* Active Patch Review Workbench */}
          {activePatch && (
            <div className="p-5 sm:p-6 rounded-xl bg-slate-900 border border-slate-800 space-y-5">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-lg font-semibold text-white">
                      Patch for {activePatch.finding_title}
                    </h3>
                    <RiskBadge label={activePatch.finding_severity} />
                    <RiskBadge label={activePatch.decision_status} />
                  </div>
                  <p className="text-xs text-slate-400">
                    Contract: <span className="font-mono text-slate-200">{activePatch.filename}</span> ·
                    Generator: <span className="font-mono text-slate-200">{activePatch.ai_model}</span> ·
                    Confidence: <span className="text-slate-200">{Math.round(activePatch.confidence * 100)}%</span>
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  {activePatch.decision_status === 'pending' ? (
                    <>
                      <button
                        type="button"
                        onClick={() => handleDecision('rejected')}
                        disabled={deciding}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-xs font-medium text-slate-300 disabled:opacity-50"
                      >
                        <XCircle className="w-4 h-4 text-slate-400" />
                        Reject Patch
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDecision('accepted')}
                        disabled={deciding || activePatch.compiler_validation?.status === 'compile_failed'}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-brand-500 hover:bg-brand-600 text-xs font-medium text-white disabled:opacity-50"
                      >
                        <CheckCircle2 className="w-4 h-4" />
                        {deciding ? 'Saving Version...' : 'Accept & Save New Version'}
                      </button>
                    </>
                  ) : activePatch.new_scan_id ? (
                    <Link
                      to={`/scans/${activePatch.new_scan_id}`}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-xs font-medium text-white"
                    >
                      <GitBranch className="w-4 h-4" />
                      Open Saved Patched Version
                    </Link>
                  ) : null}
                </div>
              </div>

              {/* Root Cause & Fix Explanation */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Vulnerability &amp; Root Cause
                  </p>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    {activePatch.root_cause_explanation}
                  </p>
                </div>
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                  <p className="text-xs font-semibold uppercase tracking-wider text-brand-400">
                    Why This Patch Resolves the Issue
                  </p>
                  <p className="text-sm text-slate-300 leading-relaxed">
                    {activePatch.fix_explanation}
                  </p>
                </div>
              </div>

              {/* Validation & Post-Patch Re-Analysis Results */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Compiler Validation
                    </span>
                    <RiskBadge label={activePatch.compiler_validation.status} />
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {activePatch.compiler_validation.message}
                  </p>
                  {activePatch.compiler_validation.errors?.length > 0 && (
                    <pre className="p-2.5 rounded bg-red-950/40 border border-red-500/30 text-[11px] font-mono text-red-200 overflow-x-auto">
                      {activePatch.compiler_validation.errors.join('\n')}
                    </pre>
                  )}
                  {activePatch.compiler_validation.warnings?.length > 0 && (
                    <p className="text-[11px] text-amber-300/90">
                      {activePatch.compiler_validation.warnings[0]}
                    </p>
                  )}
                </div>

                <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                      <RefreshCw className="w-3.5 h-3.5" /> Post-Patch Security Re-Scan
                    </span>
                    <RiskBadge label={activePatch.post_patch_analysis.original_finding_status} />
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {activePatch.post_patch_analysis.summary}
                  </p>
                  <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400 pt-1">
                    <span>
                      Engine: <strong className="text-slate-200 font-mono">{activePatch.post_patch_analysis.engine}</strong>
                    </span>
                    <span>
                      Post-Patch Risk:{' '}
                      <strong className="text-slate-200">
                        {activePatch.post_patch_analysis.risk_score}/100 ({activePatch.post_patch_analysis.risk_grade})
                      </strong>
                    </span>
                    <span>
                      Total Findings: <strong className="text-slate-200">{activePatch.post_patch_analysis.total_findings}</strong>
                    </span>
                  </div>
                </div>
              </div>

              {/* Side-by-Side / Unified Diff Viewer */}
              <DiffViewer
                originalCode={activePatch.original_code}
                patchedCode={activePatch.patched_code}
                diffLines={activePatch.diff_lines}
                changedLines={activePatch.changed_lines}
              />
            </div>
          )}

          {/* Remediation History & Contract Versions */}
          <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setBottomTab('history')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                    bottomTab === 'history' ? 'bg-brand-500 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <History className="w-3.5 h-3.5" /> Remediation History ({history.length})
                </button>
                <button
                  type="button"
                  onClick={() => setBottomTab('versions')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                    bottomTab === 'versions' ? 'bg-brand-500 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <GitBranch className="w-3.5 h-3.5" /> Contract Versions ({versions.length})
                </button>
              </div>

              {bottomTab === 'history' && (
                <select
                  value={historyFilter}
                  onChange={(e) => setHistoryFilter(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
                >
                  <option value="all">All Decisions</option>
                  <option value="pending">Pending</option>
                  <option value="accepted">Accepted</option>
                  <option value="rejected">Rejected</option>
                </select>
              )}
            </div>

            {bottomTab === 'history' ? (
              !filteredHistory.length ? (
                <div className="p-8 text-center text-sm text-slate-400">
                  No remediation patches recorded yet. Select a finding above and click Generate Fix.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950/60 text-slate-400 uppercase">
                      <tr>
                        <th className="px-4 py-3">Contract</th>
                        <th className="px-4 py-3">Finding</th>
                        <th className="px-4 py-3">Compilation</th>
                        <th className="px-4 py-3">Verification</th>
                        <th className="px-4 py-3">Decision</th>
                        <th className="px-4 py-3 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800">
                      {filteredHistory.map((item) => (
                        <tr key={item.id} className="hover:bg-slate-800/40">
                          <td className="px-4 py-3 font-mono text-slate-200">{item.filename}</td>
                          <td className="px-4 py-3">
                            <span className="font-medium text-slate-200">{item.finding_title}</span>
                            <span className="block text-slate-400">Line {item.finding_line_start}</span>
                          </td>
                          <td className="px-4 py-3">
                            <RiskBadge label={item.compiler_validation?.status} />
                          </td>
                          <td className="px-4 py-3">
                            <RiskBadge label={item.post_patch_analysis?.original_finding_status} />
                          </td>
                          <td className="px-4 py-3">
                            <RiskBadge label={item.decision_status} />
                          </td>
                          <td className="px-4 py-3 text-right space-x-3">
                            <button
                              type="button"
                              onClick={() => setActivePatch(item)}
                              className="text-brand-400 hover:underline font-medium"
                            >
                              Inspect Diff
                            </button>
                            {item.new_scan_id && (
                              <Link
                                to={`/scans/${item.new_scan_id}`}
                                className="text-emerald-400 hover:underline inline-flex items-center gap-1"
                              >
                                <ShieldCheck className="w-3.5 h-3.5" /> New Scan
                              </Link>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            ) : !versions.length ? (
              <div className="p-8 text-center text-sm text-slate-400">
                No contract versions recorded yet.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-950/60 text-slate-400 uppercase">
                    <tr>
                      <th className="px-4 py-3">Contract Family</th>
                      <th className="px-4 py-3">Version</th>
                      <th className="px-4 py-3">Filename</th>
                      <th className="px-4 py-3">Risk Score</th>
                      <th className="px-4 py-3">Findings</th>
                      <th className="px-4 py-3 text-right">Scan</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {versions.map((ver) => (
                      <tr key={ver.id} className="hover:bg-slate-800/40">
                        <td className="px-4 py-3 font-medium text-slate-200">{ver.contract_family}</td>
                        <td className="px-4 py-3 font-mono text-brand-400">v{ver.version_number}</td>
                        <td className="px-4 py-3 font-mono text-slate-300">{ver.filename}</td>
                        <td className="px-4 py-3">
                          <span className="font-semibold mr-2">{ver.risk_score}/100</span>
                          <RiskBadge label={ver.risk_grade} />
                        </td>
                        <td className="px-4 py-3">{ver.total_findings}</td>
                        <td className="px-4 py-3 text-right">
                          {ver.scan_id && (
                            <Link
                              to={`/scans/${ver.scan_id}`}
                              className="text-brand-400 hover:underline inline-flex items-center gap-1"
                            >
                              Open <ExternalLink className="w-3 h-3" />
                            </Link>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
