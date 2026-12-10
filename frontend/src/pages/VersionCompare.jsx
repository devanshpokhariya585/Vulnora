import { useState } from 'react';
import { GitCompare } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function VersionCompare() {
  const [baseCode, setBaseCode] = useState('');
  const [targetCode, setTargetCode] = useState('');
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const handleCompare = async (e) => {
    e.preventDefault();
    if (!baseCode.trim() || !targetCode.trim()) return;
    setLoading(true);
    try {
      const { data } = await api.post('/api/scans/compare', {
        base_filename: 'Version_1.sol',
        base_code: baseCode,
        target_filename: 'Version_2.sol',
        target_code: targetCode,
      });
      setResult(data);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold flex items-center gap-2">
          <GitCompare className="w-6 h-6 text-brand-500" /> Contract Version Comparison
        </h2>
        <p className="text-sm text-slate-400">
          Compare a vulnerable contract (v1) against its remediated version (v2) to verify resolved and newly introduced findings.
        </p>
      </div>

      <form onSubmit={handleCompare} className="space-y-4">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
            <label className="text-sm font-semibold text-slate-200">Version 1 (Base Contract)</label>
            <textarea
              rows={10}
              value={baseCode}
              onChange={(e) => setBaseCode(e.target.value)}
              placeholder="Paste original Solidity contract..."
              className="w-full p-3 rounded-lg bg-slate-950 border border-slate-700 font-mono text-xs"
            />
          </div>
          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2">
            <label className="text-sm font-semibold text-slate-200">Version 2 (Updated Contract)</label>
            <textarea
              rows={10}
              value={targetCode}
              onChange={(e) => setTargetCode(e.target.value)}
              placeholder="Paste updated/fixed Solidity contract..."
              className="w-full p-3 rounded-lg bg-slate-950 border border-slate-700 font-mono text-xs"
            />
          </div>
        </div>
        <button type="submit" disabled={loading} className="px-6 py-2.5 rounded-lg bg-brand-500 hover:bg-brand-600 text-white text-sm font-medium disabled:opacity-50">
          {loading ? 'Comparing Versions...' : 'Compare Security Posture'}
        </button>
      </form>

      {result && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
            <p className="text-xs text-slate-400">Version 1 Risk Score</p>
            <p className="text-2xl font-bold mt-1">{result.base.risk_score} / 100</p>
            <div className="mt-2"><RiskBadge label={result.base.risk_grade} /></div>
          </div>
          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
            <p className="text-xs text-slate-400">Version 2 Risk Score</p>
            <p className="text-2xl font-bold mt-1">{result.target.risk_score} / 100</p>
            <div className="mt-2"><RiskBadge label={result.target.risk_grade} /></div>
          </div>
          <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
            <p className="text-xs text-slate-400">Risk Score Change</p>
            <p className={`text-2xl font-bold mt-1 ${result.score_delta <= 0 ? 'text-emerald-400' : 'text-red-400'}`}>
              {result.score_delta > 0 ? `+${result.score_delta}` : result.score_delta}
            </p>
            <p className="text-xs text-slate-400 mt-2">
              Resolved: {result.resolved_findings.length} | New: {result.newly_introduced_findings.length}
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
