import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Download, AlertCircle, CheckCircle2, Sparkles, Send, Wrench, Network } from 'lucide-react';
import api from '../services/api';
import CodeViewer from '../components/CodeViewer';
import RiskBadge from '../components/RiskBadge';

export default function ScanDetail() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [activeLine, setActiveLine] = useState(null);
  const [loading, setLoading] = useState(true);
  const [question, setQuestion] = useState('');
  const [aiAnswer, setAiAnswer] = useState('');
  const [asking, setAsking] = useState(false);

  useEffect(() => {
    api.get(`/api/scans/${id}`).then((res) => setScan(res.data)).finally(() => setLoading(false));
  }, [id]);

  const handleDownload = async (format) => {
    const res = await api.get(`/api/scans/${id}/report?format=${format}`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `${scan.filename.replace('.sol', '')}_vulnora_report.${format}`);
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  };

  const handleStatusChange = async (findingId, status) => {
    const { data } = await api.patch(`/api/scans/${id}/findings/${findingId}`, { status });
    setScan((prev) => ({
      ...prev,
      risk_score: data.risk_score,
      risk_grade: data.risk_grade,
      findings: data.findings,
    }));
  };

  const handleAskAi = async (e) => {
    e.preventDefault();
    if (!question.trim()) return;
    setAsking(true);
    try {
      const { data } = await api.post('/api/scans/ask-ai', { scan_id: id, question });
      setAiAnswer(data.answer);
    } finally {
      setAsking(false);
    }
  };

  if (loading) return <div className="text-slate-400">Loading scan results...</div>;
  if (!scan) return <div className="text-red-400">Scan not found.</div>;

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-5 rounded-xl bg-slate-900 border border-slate-800">
        <div>
          <div className="flex items-center gap-3">
            <h2 className="text-xl font-bold">{scan.filename}</h2>
            <RiskBadge label={scan.risk_grade} />
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Static Engine: <span className="font-mono text-slate-300">{scan.engine}</span> | AI Model:{' '}
            <span className="font-mono text-slate-300">{scan.ai_model}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="text-right mr-2">
            <p className="text-xs text-slate-400">Vulnora Risk Score</p>
            <p className="text-2xl font-bold text-brand-400">{scan.risk_score} / 100</p>
          </div>
          <Link
            to={`/autofix/${scan.id}`}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-100"
          >
            <Wrench className="w-3.5 h-3.5 text-brand-400" /> AI AutoFix
          </Link>
          <Link
            to={`/threat-model/${scan.id}`}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-100"
          >
            <Network className="w-3.5 h-3.5 text-brand-400" /> Threat Model
          </Link>
          <button onClick={() => handleDownload('md')} className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium">
            <Download className="w-3.5 h-3.5" /> Markdown
          </button>
          <button onClick={() => handleDownload('html')} className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-brand-500 hover:bg-brand-600 text-xs font-medium text-white">
            <Download className="w-3.5 h-3.5" /> HTML / PDF
          </button>
        </div>
      </div>

      <div className="p-4 rounded-xl bg-slate-900/90 border border-brand-500/30 flex gap-3 items-start">
        <Sparkles className="w-5 h-5 text-brand-500 shrink-0 mt-0.5" />
        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wider text-brand-500 mb-1">AI Executive Summary</h3>
          <p className="text-sm text-slate-200 leading-relaxed">{scan.ai_executive_summary}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 space-y-4">
          <h3 className="text-sm font-semibold text-slate-300">Source Code Evidence</h3>
          <CodeViewer code={scan.source_code} findings={scan.findings} activeLine={activeLine} />

          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
            <h3 className="text-sm font-semibold flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-brand-500" /> Vulnora AI Security Assistant
            </h3>
            <form onSubmit={handleAskAi} className="flex gap-2">
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask about reentrancy, root causes, or how to fix the top vulnerability..."
                className="flex-1 px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm focus:border-brand-500 focus:outline-none"
              />
              <button type="submit" disabled={asking} className="px-4 py-2 rounded-lg bg-brand-500 hover:bg-brand-600 text-white text-sm font-medium flex items-center gap-1.5 disabled:opacity-50">
                <Send className="w-3.5 h-3.5" /> {asking ? '...' : 'Ask'}
              </button>
            </form>
            {aiAnswer && (
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 whitespace-pre-line leading-relaxed">
                {aiAnswer}
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-5 space-y-3 max-h-[700px] overflow-y-auto pr-1">
          <h3 className="text-sm font-semibold text-slate-300">Detected Findings ({scan.findings.length})</h3>
          {!scan.findings.length ? (
            <div className="p-6 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center gap-3 text-emerald-400">
              <CheckCircle2 className="w-6 h-6 shrink-0" />
              <div>
                <p className="font-semibold text-sm">No Static Vulnerabilities Detected</p>
                <p className="text-xs text-emerald-300/80">Contract passed all configured static checks.</p>
              </div>
            </div>
          ) : (
            scan.findings.map((f) => (
              <div
                key={f.id}
                onClick={() => setActiveLine(f.line_start)}
                className="p-4 rounded-xl bg-slate-900 border border-slate-800 hover:border-brand-500/60 cursor-pointer transition space-y-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <AlertCircle className="w-4 h-4 text-brand-500 shrink-0" />
                    <h4 className="font-semibold text-sm">{f.title}</h4>
                  </div>
                  <RiskBadge label={f.vulnora_severity} />
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                  <RiskBadge label={f.source} />
                  <span>Line {f.line_start}</span>
                  <span>AI Conf: {Math.round((f.ai_confidence || 0.75) * 100)}%</span>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">
                  <strong className="text-slate-100">Root Cause:</strong> {f.root_cause}
                </p>

                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <p className="text-xs font-semibold text-emerald-400 mb-1">Recommended Fix</p>
                  <p className="text-xs text-slate-300 mb-2">{f.remediation}</p>
                  <pre className="text-[11px] font-mono text-slate-200 overflow-x-auto bg-slate-900 p-2 rounded">
                    <code>{f.secure_example}</code>
                  </pre>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1" onClick={(e) => e.stopPropagation()}>
                  <div className="flex items-center gap-2">
                    <span className="text-[11px] text-slate-400">Review:</span>
                    <select
                      value={f.review_status}
                      onChange={(e) => handleStatusChange(f.id, e.target.value)}
                      className="text-xs bg-slate-950 border border-slate-700 rounded px-2 py-1 text-slate-200"
                    >
                      <option value="analyzer_reported">Analyzer Reported</option>
                      <option value="ai_observation">AI Observation</option>
                      <option value="verified">Verified</option>
                      <option value="human_reviewed">Human Reviewed</option>
                      <option value="false_positive">Dismiss (False Positive)</option>
                    </select>
                  </div>
                  <Link
                    to={`/autofix/${scan.id}?findingId=${f.id}`}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-brand-500/15 border border-brand-400/30 hover:bg-brand-500/25 text-xs font-medium text-brand-300 transition"
                  >
                    <Wrench className="w-3 h-3" /> Fix with AutoFix
                  </Link>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
