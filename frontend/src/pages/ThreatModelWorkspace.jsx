import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  Network,
  ShieldAlert,
  Lock,
  Database,
  ExternalLink,
  RefreshCw,
  AlertTriangle,
  Info,
} from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';
import CodeViewer from '../components/CodeViewer';
import AttackGraph from '../components/AttackGraph';

export default function ThreatModelWorkspace() {
  const { scanId: routeScanId } = useParams();

  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState(routeScanId || '');
  const [scanDetail, setScanDetail] = useState(null);
  const [threatModel, setThreatModel] = useState(null);
  const [selectedPathId, setSelectedPathId] = useState(null);
  const [selectedNode, setSelectedNode] = useState(null);
  const [activeLine, setActiveLine] = useState(null);

  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .get('/api/scans')
      .then((res) => {
        const list = res.data || [];
        setScans(list);
        if (!routeScanId && list.length > 0) {
          setSelectedScanId(list[0].id);
        }
      })
      .catch(() => setError('Failed to load scans.'))
      .finally(() => setLoading(false));
  }, [routeScanId]);

  useEffect(() => {
    if (routeScanId) setSelectedScanId(routeScanId);
  }, [routeScanId]);

  useEffect(() => {
    if (!selectedScanId) return;
    setError('');
    setSelectedNode(null);
    setActiveLine(null);

    api
      .get(`/api/scans/${selectedScanId}`)
      .then((res) => setScanDetail(res.data))
      .catch(() => setError('Failed to load contract scan.'));

    api
      .get(`/api/threat-model/${selectedScanId}`)
      .then((res) => {
        setThreatModel(res.data);
        const firstPath = res.data.attack_paths?.[0] || null;
        setSelectedPathId(firstPath ? firstPath.id : null);
      })
      .catch((err) => {
        if (err.response?.status === 404) {
          setThreatModel(null);
          setSelectedPathId(null);
        } else {
          setError('Failed to retrieve threat model.');
        }
      });
  }, [selectedScanId]);

  const handleGenerate = async () => {
    if (!selectedScanId) return;
    setError('');
    setGenerating(true);
    try {
      const { data } = await api.post(`/api/threat-model/generate/${selectedScanId}`);
      setThreatModel(data);
      const firstPath = data.attack_paths?.[0] || null;
      setSelectedPathId(firstPath ? firstPath.id : null);
      if (firstPath?.code_lines?.length) {
        setActiveLine(firstPath.code_lines[0]);
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to generate threat model.');
    } finally {
      setGenerating(false);
    }
  };

  const activePath =
    threatModel?.attack_paths?.find((p) => p.id === selectedPathId) || null;

  const handleSelectNode = (node) => {
    setSelectedNode(node);
    if (node?.line_start) {
      setActiveLine(node.line_start);
    }
  };

  const handleSelectPath = (path) => {
    setSelectedPathId(path.id);
    setSelectedNode(null);
    if (path?.code_lines?.length) {
      setActiveLine(path.code_lines[0]);
    }
  };

  if (loading) {
    return <div className="text-slate-400">Loading Threat Modeling workspace...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold flex items-center gap-2.5">
            <Network className="w-6 h-6 text-brand-400" /> Threat Modeling &amp; Attack Path Explorer
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Inspect contract entry points, privilege boundaries, sensitive state variables, and evidence-backed attack paths.
          </p>
        </div>
        {selectedScanId && (
          <Link
            to={`/scans/${selectedScanId}`}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-xs font-medium text-slate-200"
          >
            View Scan Detail <ExternalLink className="w-3.5 h-3.5" />
          </Link>
        )}
      </div>

      {error && (
        <div className="p-3.5 rounded-xl bg-red-500/15 border border-red-500/30 text-red-300 text-sm flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {!scans.length ? (
        <div className="p-10 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-3">
          <p className="text-slate-300 font-medium">No contract scans available.</p>
          <p className="text-sm text-slate-400">
            Run a security scan first to model attack surfaces and trace attack paths.
          </p>
          <Link
            to="/upload"
            className="inline-flex items-center px-4 py-2 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white"
          >
            New AI Scan
          </Link>
        </div>
      ) : (
        <>
          {/* Scan Selector + Generate */}
          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 flex flex-col md:flex-row md:items-end justify-between gap-4">
            <div className="flex-1">
              <label className="block text-xs font-medium text-slate-400 mb-1.5">
                Target Smart Contract Scan
              </label>
              <select
                value={selectedScanId}
                onChange={(e) => setSelectedScanId(e.target.value)}
                className="w-full px-3 py-2.5 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100"
              >
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.filename} — Risk {s.risk_score}/100 ({s.total_findings} findings)
                  </option>
                ))}
              </select>
            </div>
            <button
              type="button"
              onClick={handleGenerate}
              disabled={generating || !selectedScanId}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white transition disabled:opacity-50"
            >
              <RefreshCw className={`w-4 h-4 ${generating ? 'animate-spin' : ''}`} />
              {generating
                ? 'Building Threat Model...'
                : threatModel
                  ? 'Regenerate Threat Model'
                  : 'Generate Threat Model'}
            </button>
          </div>

          {!threatModel ? (
            <div className="p-10 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-3">
              <p className="text-slate-200 font-medium">
                No threat model generated for this scan yet.
              </p>
              <p className="text-sm text-slate-400 max-w-lg mx-auto">
                Click <strong>Generate Threat Model</strong> to map entry points, access controls,
                sensitive state mutations, external calls, and evidence-backed attack paths.
              </p>
            </div>
          ) : (
            <>
              {/* Executive Threat Summary */}
              <div className="p-4 rounded-xl bg-slate-900 border border-brand-500/30 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold uppercase tracking-wider text-brand-400">
                    Threat Model Summary
                  </span>
                  <span className="text-xs font-mono text-slate-400">
                    Model: {threatModel.ai_model}
                  </span>
                </div>
                <p className="text-sm text-slate-200 leading-relaxed">{threatModel.summary}</p>
              </div>

              {/* Attack Surface Breakdown */}
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Entry Points</span>
                    <ShieldAlert className="w-4 h-4 text-sky-400" />
                  </div>
                  <p className="text-2xl font-bold">{threatModel.entry_points.length}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {threatModel.entry_points.map((ep) => (
                      <button
                        key={`${ep.name}-${ep.line_start}`}
                        type="button"
                        onClick={() => setActiveLine(ep.line_start)}
                        className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-brand-400 text-[11px] font-mono text-sky-300"
                      >
                        {ep.name}() L{ep.line_start}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Privileged Functions</span>
                    <Lock className="w-4 h-4 text-brand-400" />
                  </div>
                  <p className="text-2xl font-bold">{threatModel.privileged_functions.length}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {threatModel.privileged_functions.length === 0 ? (
                      <span className="text-xs text-slate-500">None detected</span>
                    ) : (
                      threatModel.privileged_functions.map((pf) => (
                        <button
                          key={`${pf.name}-${pf.line_start}`}
                          type="button"
                          onClick={() => setActiveLine(pf.line_start)}
                          className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-brand-400 text-[11px] font-mono text-brand-300"
                        >
                          {pf.name}() L{pf.line_start}
                        </button>
                      ))
                    )}
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>Sensitive State Vars</span>
                    <Database className="w-4 h-4 text-indigo-400" />
                  </div>
                  <p className="text-2xl font-bold">{threatModel.sensitive_state_variables.length}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {threatModel.sensitive_state_variables.map((sv) => (
                      <button
                        key={`${sv.name}-${sv.line}`}
                        type="button"
                        onClick={() => setActiveLine(sv.line)}
                        className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-brand-400 text-[11px] font-mono text-indigo-300"
                      >
                        {sv.name} L{sv.line}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between text-xs text-slate-400">
                    <span>External / Dangerous Ops</span>
                    <AlertTriangle className="w-4 h-4 text-orange-400" />
                  </div>
                  <p className="text-2xl font-bold">
                    {threatModel.external_calls.length + threatModel.dangerous_operations.length}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {[...threatModel.external_calls, ...threatModel.dangerous_operations].map((op, idx) => (
                      <button
                        key={`${op.line}-${idx}`}
                        type="button"
                        onClick={() => setActiveLine(op.line)}
                        className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 hover:border-brand-400 text-[11px] font-mono text-orange-300"
                      >
                        {op.type || op.op} L{op.line}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Interactive Graph */}
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-semibold text-slate-200">
                    Interactive Attack Surface &amp; Path Graph
                  </h3>
                  <span className="text-xs text-slate-400">
                    Click any node to jump to its Solidity lines · Select a path below to highlight
                  </span>
                </div>
                <AttackGraph
                  nodes={threatModel.nodes}
                  edges={threatModel.edges}
                  activePath={activePath}
                  selectedNodeId={selectedNode?.id}
                  onSelectNode={handleSelectNode}
                />
                {selectedNode && (
                  <div className="p-3.5 rounded-xl bg-slate-900 border border-brand-500/40 flex flex-wrap items-center justify-between gap-3 text-xs">
                    <div>
                      <span className="font-mono font-semibold text-brand-300">{selectedNode.label}</span>
                      <span className="text-slate-400 ml-2">({selectedNode.node_type.replace('_', ' ')})</span>
                      <p className="text-slate-300 mt-1">{selectedNode.details}</p>
                    </div>
                    <span className="font-mono text-slate-400">
                      Lines {selectedNode.line_start}–{selectedNode.line_end}
                    </span>
                  </div>
                )}
              </div>

              {/* Attack Paths + Monaco Code Viewer */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-5 space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-200">
                      Attack Paths ({threatModel.attack_paths.length})
                    </h3>
                    {activePath && (
                      <button
                        type="button"
                        onClick={() => setSelectedPathId(null)}
                        className="text-xs text-slate-400 hover:text-white"
                      >
                        Show All Nodes
                      </button>
                    )}
                  </div>

                  {!threatModel.attack_paths.length ? (
                    <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-400">
                      No attack paths derived for this contract.
                    </div>
                  ) : (
                    <div className="space-y-3 max-h-[540px] overflow-y-auto pr-1">
                      {threatModel.attack_paths.map((path) => {
                        const isSelected = path.id === selectedPathId;
                        return (
                          <div
                            key={path.id}
                            onClick={() => handleSelectPath(path)}
                            className={`p-4 rounded-xl border cursor-pointer transition space-y-2.5 ${
                              isSelected
                                ? 'bg-slate-900 border-brand-400/70'
                                : 'bg-slate-900/60 border-slate-800 hover:border-slate-700'
                            }`}
                          >
                            <div className="flex items-start justify-between gap-2">
                              <h4 className="font-semibold text-sm text-white">{path.title}</h4>
                              <RiskBadge label={path.risk_level} />
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <RiskBadge label={path.classification} />
                              <span className="text-[11px] font-mono text-slate-400">
                                Lines: {path.code_lines.join(', ')}
                              </span>
                              <span className="text-[11px] text-slate-400">
                                Conf: {Math.round(path.confidence * 100)}%
                              </span>
                            </div>

                            {path.classification === 'theoretical_attack_path' && (
                              <div className="p-2 rounded bg-slate-950 border border-slate-800 text-[11px] text-slate-400 flex items-start gap-1.5">
                                <Info className="w-3.5 h-3.5 text-slate-400 shrink-0 mt-0.5" />
                                <span>
                                  Theoretical path only — not a confirmed exploitable vulnerability.
                                </span>
                              </div>
                            )}

                            <div className="space-y-1.5 text-xs text-slate-300">
                              <p>
                                <strong className="text-slate-100">Preconditions:</strong> {path.preconditions}
                              </p>
                              <p>
                                <strong className="text-slate-100">Impact:</strong> {path.impact}
                              </p>
                              <p>
                                <strong className="text-slate-100">Evidence:</strong> {path.supporting_evidence}
                              </p>
                              <p className="text-emerald-300/90">
                                <strong>Mitigation:</strong> {path.mitigation}
                              </p>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                <div className="lg:col-span-7 space-y-2">
                  <div className="flex items-center justify-between">
                    <h3 className="text-sm font-semibold text-slate-200">
                      Source Code Inspector {activeLine ? `(Focused Line ${activeLine})` : ''}
                    </h3>
                  </div>
                  {scanDetail && (
                    <CodeViewer
                      code={scanDetail.source_code}
                      findings={scanDetail.findings}
                      activeLine={activeLine}
                    />
                  )}
                </div>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
