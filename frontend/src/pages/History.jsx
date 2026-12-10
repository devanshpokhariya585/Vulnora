import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Trash2, ExternalLink } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function History() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.get('/api/scans').then((res) => setScans(res.data)).finally(() => setLoading(false));
  }, []);

  const handleDelete = async (id) => {
    await api.delete(`/api/scans/${id}`);
    setScans((prev) => prev.filter((s) => s.id !== id));
  };

  if (loading) return <div className="text-slate-400">Loading scan history...</div>;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold">Scan History</h2>
        <p className="text-sm text-slate-400">Previously audited smart contracts</p>
      </div>
      {!scans.length ? (
        <div className="p-8 rounded-xl bg-slate-900 border border-slate-800 text-center text-slate-400">No scans yet.</div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-950/60 text-slate-400 text-xs uppercase">
              <tr>
                <th className="px-5 py-3">Contract</th>
                <th className="px-5 py-3">Engine</th>
                <th className="px-5 py-3">Risk Score</th>
                <th className="px-5 py-3">Grade</th>
                <th className="px-5 py-3">Findings</th>
                <th className="px-5 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-800/40">
                  <td className="px-5 py-3.5 font-medium">{s.filename}</td>
                  <td className="px-5 py-3.5 font-mono text-xs text-slate-400">{s.engine}</td>
                  <td className="px-5 py-3.5 font-semibold">{s.risk_score}/100</td>
                  <td className="px-5 py-3.5"><RiskBadge label={s.risk_grade} /></td>
                  <td className="px-5 py-3.5">{s.total_findings}</td>
                  <td className="px-5 py-3.5 text-right space-x-3">
                    <Link to={`/scans/${s.id}`} className="inline-flex items-center gap-1 text-brand-500 hover:underline text-xs">
                      View <ExternalLink className="w-3.5 h-3.5" />
                    </Link>
                    <button onClick={() => handleDelete(s.id)} className="inline-flex items-center text-slate-400 hover:text-red-400">
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
