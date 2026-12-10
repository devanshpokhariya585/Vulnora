import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  BarChart,
  Bar,
  LineChart,
  Line,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
  CartesianGrid,
} from 'recharts';
import {
  ShieldCheck,
  AlertTriangle,
  FileCode,
  Activity,
  Wrench,
  CheckCircle2,
  Bot,
  Filter,
  RotateCcw,
  ExternalLink,
  Network,
} from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

const BAR_COLORS = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#38bdf8',
  Informational: '#64748b',
};

const TOOLTIP_STYLE = {
  backgroundColor: '#14132b',
  borderColor: '#353266',
  borderRadius: '8px',
  fontSize: '12px',
};

export default function Dashboard() {
  const navigate = useNavigate();
  const [analytics, setAnalytics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [filters, setFilters] = useState({
    start_date: '',
    end_date: '',
    severity: '',
    contract: '',
    category: '',
  });

  const fetchAnalytics = useCallback(async (activeFilters) => {
    setLoading(true);
    setError('');
    try {
      const params = {};
      Object.entries(activeFilters).forEach(([k, v]) => {
        if (v) params[k] = v;
      });
      const { data } = await api.get('/api/dashboard/analytics', { params });
      setAnalytics(data);
    } catch {
      setError('Failed to load security analytics from server.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAnalytics(filters);
  }, [fetchAnalytics, filters]);

  const resetFilters = () => {
    setFilters({
      start_date: '',
      end_date: '',
      severity: '',
      contract: '',
      category: '',
    });
  };

  const hasActiveFilters = Object.values(filters).some(Boolean);
  const summary = analytics?.summary || {};
  const remStats = analytics?.remediation_stats || {};
  const sourceList = analytics?.source_breakdown || [];
  const analyzerCount = sourceList.find((s) => s.key === 'analyzer_reported')?.count || 0;
  const aiObsCount = sourceList.find((s) => s.key === 'ai_observation')?.count || 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold">Security Analytics Dashboard</h2>
          <p className="text-sm text-slate-400">
            Real-time smart contract posture, remediation metrics, and vulnerability trends backed by MongoDB aggregations.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            to="/autofix"
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-lg border border-slate-700 hover:bg-slate-800 text-sm font-medium text-slate-200 transition"
          >
            <Wrench className="w-4 h-4 text-brand-400" /> AutoFix
          </Link>
          <Link
            to="/threat-model"
            className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-lg border border-slate-700 hover:bg-slate-800 text-sm font-medium text-slate-200 transition"
          >
            <Network className="w-4 h-4 text-brand-400" /> Threat Model
          </Link>
          <Link
            to="/upload"
            className="inline-flex items-center justify-center px-4 py-2.5 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white transition"
          >
            + New AI Scan
          </Link>
        </div>
      </div>

      {/* Filters Bar */}
      <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
            <Filter className="w-3.5 h-3.5 text-brand-400" /> Analytics Filters
          </span>
          {hasActiveFilters && (
            <button
              type="button"
              onClick={resetFilters}
              className="inline-flex items-center gap-1 text-xs text-brand-400 hover:underline"
            >
              <RotateCcw className="w-3 h-3" /> Reset Filters
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Start Date</label>
            <input
              type="date"
              value={filters.start_date}
              onChange={(e) => setFilters((p) => ({ ...p, start_date: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">End Date</label>
            <input
              type="date"
              value={filters.end_date}
              onChange={(e) => setFilters((p) => ({ ...p, end_date: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Severity</label>
            <select
              value={filters.severity}
              onChange={(e) => setFilters((p) => ({ ...p, severity: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Severities</option>
              {(analytics?.available_filters?.severities || ['Critical', 'High', 'Medium', 'Low', 'Informational']).map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Contract</label>
            <select
              value={filters.contract}
              onChange={(e) => setFilters((p) => ({ ...p, contract: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Contracts</option>
              {(analytics?.available_filters?.contracts || []).map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Vulnerability Category</label>
            <select
              value={filters.category}
              onChange={(e) => setFilters((p) => ({ ...p, category: e.target.value }))}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-200"
            >
              <option value="">All Categories</option>
              {(analytics?.available_filters?.categories || []).map((cat) => (
                <option key={cat} value={cat}>{cat}</option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-500/15 border border-red-500/30 text-red-300 text-sm">
          {error}
        </div>
      )}

      {loading ? (
        <div className="text-slate-400 py-8">Loading security analytics...</div>
      ) : !analytics || (summary.total_scans === 0 && !hasActiveFilters) ? (
        <div className="p-10 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-3">
          <p className="text-lg font-semibold text-white">No security scans recorded yet</p>
          <p className="text-sm text-slate-400 max-w-md mx-auto">
            Upload or paste a Solidity contract to populate real vulnerability analytics, risk score trends, and remediation statistics.
          </p>
          <Link
            to="/upload"
            className="inline-flex items-center px-5 py-2.5 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white"
          >
            + Start First Security Scan
          </Link>
        </div>
      ) : (
        <>
          {/* Primary KPI Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
              <div className="flex items-center justify-between text-slate-400 text-xs mb-1.5">
                <span>Contracts Analyzed</span>
                <FileCode className="w-4 h-4 text-brand-400" />
              </div>
              <p className="text-2xl font-bold">{summary.total_contracts_analyzed ?? 0}</p>
              <p className="text-[11px] text-slate-400 mt-1">{summary.total_scans ?? 0} total scans</p>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
              <div className="flex items-center justify-between text-slate-400 text-xs mb-1.5">
                <span>Avg Risk Score</span>
                <Activity className="w-4 h-4 text-orange-400" />
              </div>
              <p className="text-2xl font-bold">{summary.average_risk_score ?? 0} / 100</p>
              <p className="text-[11px] text-red-400 mt-1">{summary.critical_count ?? 0} critical findings</p>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
              <div className="flex items-center justify-between text-slate-400 text-xs mb-1.5">
                <span>Findings (Fixed / Open)</span>
                <AlertTriangle className="w-4 h-4 text-yellow-400" />
              </div>
              <p className="text-2xl font-bold">{summary.total_vulnerabilities ?? 0}</p>
              <p className="text-[11px] text-slate-400 mt-1">
                <span className="text-emerald-400">{summary.fixed_findings ?? 0} fixed</span> ·{' '}
                <span className="text-amber-300">{summary.unresolved_findings ?? 0} open</span>
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
              <div className="flex items-center justify-between text-slate-400 text-xs mb-1.5">
                <span>Remediation Success</span>
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              </div>
              <p className="text-2xl font-bold">{remStats.resolution_rate ?? 0}%</p>
              <p className="text-[11px] text-slate-400 mt-1">
                {remStats.accepted ?? 0} accepted / {remStats.total_patches ?? 0} patches
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
              <div className="flex items-center justify-between text-slate-400 text-xs mb-1.5">
                <span>Triage &amp; False Positives</span>
                <ShieldCheck className="w-4 h-4 text-sky-400" />
              </div>
              <p className="text-2xl font-bold">{summary.human_reviewed ?? 0}</p>
              <p className="text-[11px] text-slate-400 mt-1">
                {summary.false_positives ?? 0} marked false positive
              </p>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-800">
              <div className="flex items-center justify-between text-slate-400 text-xs mb-1.5">
                <span>Analyzer vs AI Obs</span>
                <Bot className="w-4 h-4 text-purple-400" />
              </div>
              <p className="text-2xl font-bold">
                {analyzerCount} <span className="text-slate-500 text-base">/</span>{' '}
                <span className="text-purple-300">{aiObsCount}</span>
              </p>
              <p className="text-[11px] text-slate-400 mt-1">Static vs AI-only findings</p>
            </div>
          </div>

          {summary.total_scans === 0 && hasActiveFilters ? (
            <div className="p-8 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-2">
              <p className="text-sm font-medium text-slate-200">No scans match the selected filters.</p>
              <button
                type="button"
                onClick={resetFilters}
                className="text-xs text-brand-400 hover:underline"
              >
                Clear filters to view all data
              </button>
            </div>
          ) : (
            <>
              {/* Row 1 Charts: Risk Score Trend + Severity Breakdown */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
                  <div className="flex items-center justify-between mb-4">
                    <h3 className="text-sm font-semibold">Risk Score Trend Across Scans</h3>
                    <span className="text-[11px] text-slate-400">Click a point to open scan</span>
                  </div>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart
                        data={analytics.risk_score_trends || []}
                        onClick={(state) => {
                          const payload = state?.activePayload?.[0]?.payload;
                          if (payload?.scan_id) navigate(`/scans/${payload.scan_id}`);
                        }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="filename" stroke="#94a3b8" fontSize={11} />
                        <YAxis stroke="#94a3b8" fontSize={11} domain={[0, 100]} />
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                        <Line
                          type="monotone"
                          dataKey="risk_score"
                          name="Risk Score"
                          stroke="#a78bfa"
                          strokeWidth={2.2}
                          dot={{ r: 4, fill: '#a78bfa', cursor: 'pointer' }}
                          activeDot={{ r: 6 }}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
                  <h3 className="text-sm font-semibold mb-4">Findings by Severity</h3>
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={analytics.severity_breakdown || []}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                        <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                        <Bar dataKey="count" name="Findings" radius={[6, 6, 0, 0]}>
                          {(analytics.severity_breakdown || []).map((entry) => (
                            <Cell key={entry.name} fill={BAR_COLORS[entry.name] || '#64748b'} />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {/* Row 2 Charts: Category Distribution + Daily Scan Activity */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
                  <h3 className="text-sm font-semibold mb-4">Vulnerability Distribution by Category</h3>
                  {!analytics.category_distribution?.length ? (
                    <div className="h-56 flex items-center justify-center text-xs text-slate-400">
                      No vulnerabilities recorded for the current filter.
                    </div>
                  ) : (
                    <div className="h-64">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={analytics.category_distribution}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                          <XAxis dataKey="category" stroke="#94a3b8" fontSize={11} />
                          <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                          <Tooltip contentStyle={TOOLTIP_STYLE} />
                          <Bar dataKey="count" name="Occurrences" fill="#a78bfa" radius={[6, 6, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>

                <div className="p-5 rounded-xl bg-slate-900 border border-slate-800">
                  <h3 className="text-sm font-semibold mb-4">Scan Activity &amp; Finding Volume</h3>
                  {!analytics.scan_activity_trends?.length ? (
                    <div className="h-56 flex items-center justify-center text-xs text-slate-400">
                      No activity points available.
                    </div>
                  ) : (
                    <div className="h-64">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={analytics.scan_activity_trends}>
                          <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                          <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
                          <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                          <Tooltip contentStyle={TOOLTIP_STYLE} />
                          <Bar dataKey="scans" name="Scans" fill="#a78bfa" radius={[6, 6, 0, 0]} />
                          <Bar dataKey="findings" name="Findings" fill="#7dd3fc" radius={[6, 6, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </div>

              {/* Contract-Wise Security Comparison */}
              <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold">Contract-Wise Security Comparison</h3>
                  <span className="text-xs text-slate-400">
                    Tracks initial vs latest version risk score across each contract family
                  </span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-950/60 text-slate-400 uppercase">
                      <tr>
                        <th className="px-4 py-3">Contract</th>
                        <th className="px-4 py-3">Scans</th>
                        <th className="px-4 py-3">Initial → Latest Risk</th>
                        <th className="px-4 py-3">Delta</th>
                        <th className="px-4 py-3">Latest Findings</th>
                        <th className="px-4 py-3">Accepted Patches</th>
                        <th className="px-4 py-3 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800">
                      {(analytics.contract_comparison || []).map((row) => (
                        <tr key={row.contract_family} className="hover:bg-slate-800/40">
                          <td className="px-4 py-3 font-medium text-white">
                            {row.contract_family}
                            <span className="block text-[11px] font-mono text-slate-400">
                              Latest: {row.latest_filename}
                            </span>
                          </td>
                          <td className="px-4 py-3">{row.scan_count}</td>
                          <td className="px-4 py-3">
                            <span className="font-mono text-slate-300">
                              {row.first_risk_score} → {row.latest_risk_score}/100
                            </span>
                            <span className="ml-2"><RiskBadge label={row.latest_risk_grade} /></span>
                          </td>
                          <td
                            className={`px-4 py-3 font-mono font-semibold ${
                              row.risk_delta < 0
                                ? 'text-emerald-400'
                                : row.risk_delta > 0
                                  ? 'text-red-400'
                                  : 'text-slate-400'
                            }`}
                          >
                            {row.risk_delta > 0 ? `+${row.risk_delta}` : row.risk_delta}
                          </td>
                          <td className="px-4 py-3">{row.latest_findings}</td>
                          <td className="px-4 py-3">{row.accepted_patches}</td>
                          <td className="px-4 py-3 text-right space-x-3">
                            <Link
                              to={`/scans/${row.latest_scan_id}`}
                              className="text-brand-400 hover:underline inline-flex items-center gap-1"
                            >
                              Scan <ExternalLink className="w-3 h-3" />
                            </Link>
                            <Link
                              to={`/autofix/${row.latest_scan_id}`}
                              className="text-slate-300 hover:text-white"
                            >
                              AutoFix
                            </Link>
                            <Link
                              to={`/threat-model/${row.latest_scan_id}`}
                              className="text-slate-300 hover:text-white"
                            >
                              Threats
                            </Link>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Bottom Grid: Top Vulnerability Types + Remediation & Recent Scans */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-3">
                  <h3 className="text-sm font-semibold">Most Frequent Vulnerability Types</h3>
                  {!analytics.top_vulnerability_types?.length ? (
                    <p className="text-xs text-slate-400">No vulnerability types detected.</p>
                  ) : (
                    <div className="space-y-2.5">
                      {analytics.top_vulnerability_types.map((item) => (
                        <Link
                          key={item.category}
                          to={`/scans/${item.sample_scan_id}`}
                          className="flex items-center justify-between p-3 rounded-lg bg-slate-950/70 border border-slate-800 hover:border-brand-500/60 transition"
                        >
                          <div>
                            <p className="text-xs font-semibold text-white">{item.title}</p>
                            <p className="text-[11px] font-mono text-slate-400 mt-0.5">
                              {item.category} · e.g. {item.sample_filename}
                            </p>
                          </div>
                          <div className="flex items-center gap-2.5">
                            <RiskBadge label={item.severity} />
                            <span className="font-mono text-sm font-bold text-brand-400">
                              {item.count}x
                            </span>
                          </div>
                        </Link>
                      ))}
                    </div>
                  )}
                </div>

                <div className="p-5 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
                  <div>
                    <h3 className="text-sm font-semibold mb-2">Remediation &amp; Triage Summary</h3>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                      <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                        <span className="text-slate-400 block">Resolved</span>
                        <span className="font-bold text-emerald-400 text-base">{remStats.resolved ?? 0}</span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                        <span className="text-slate-400 block">Partial</span>
                        <span className="font-bold text-yellow-300 text-base">{remStats.partially_resolved ?? 0}</span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                        <span className="text-slate-400 block">Accepted</span>
                        <span className="font-bold text-brand-400 text-base">{remStats.accepted ?? 0}</span>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                        <span className="text-slate-400 block">Rejected</span>
                        <span className="font-bold text-slate-300 text-base">{remStats.rejected ?? 0}</span>
                      </div>
                    </div>
                  </div>

                  <div>
                    <h3 className="text-sm font-semibold mb-2">Recent Audits</h3>
                    <div className="space-y-2">
                      {(analytics.recent_scans || []).slice(0, 5).map((scan) => (
                        <Link
                          key={scan.id}
                          to={`/scans/${scan.id}`}
                          className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/60 border border-slate-800 hover:border-brand-500/60 transition"
                        >
                          <div>
                            <p className="font-medium text-xs text-slate-100">{scan.filename}</p>
                            <p className="text-[11px] text-slate-400">{scan.total_findings} findings</p>
                          </div>
                          <div className="flex items-center gap-2.5">
                            <span className="text-xs font-semibold">{scan.risk_score}/100</span>
                            <RiskBadge label={scan.risk_grade} />
                          </div>
                        </Link>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
