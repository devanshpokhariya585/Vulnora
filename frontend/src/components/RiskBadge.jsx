export default function RiskBadge({ label }) {
  const styles = {
    Critical: 'bg-red-500/20 text-red-400 border-red-500/40',
    'Critical Risk': 'bg-red-500/20 text-red-400 border-red-500/40',
    High: 'bg-orange-500/20 text-orange-400 border-orange-500/40',
    'High Risk': 'bg-orange-500/20 text-orange-400 border-orange-500/40',
    Medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40',
    'Medium Risk': 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40',
    Low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
    'Low Risk': 'bg-sky-500/20 text-sky-300 border-sky-500/40',
    Informational: 'bg-slate-500/20 text-slate-300 border-slate-500/40',
    Clean: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    analyzer_reported: 'bg-indigo-500/20 text-indigo-300 border-indigo-500/40',
    ai_observation: 'bg-purple-500/20 text-purple-300 border-purple-500/40',
    verified: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    human_reviewed: 'bg-teal-500/20 text-teal-300 border-teal-500/40',
    false_positive: 'bg-slate-700/40 text-slate-400 border-slate-600',
    resolved: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    partially_resolved: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40',
    unresolved: 'bg-red-500/20 text-red-300 border-red-500/40',
    validation_failed: 'bg-red-500/20 text-red-300 border-red-500/40',
    accepted: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    rejected: 'bg-slate-700/50 text-slate-400 border-slate-600',
    pending: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    confirmed_finding_backed: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    theoretical_attack_path: 'bg-slate-600/30 text-slate-300 border-slate-500/40',
    compiled: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    compile_failed: 'bg-red-500/20 text-red-300 border-red-500/40',
    compiler_unavailable: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  };

  const displayText = {
    confirmed_finding_backed: 'Confirmed Finding-Backed',
    theoretical_attack_path: 'Theoretical Attack Path',
    ai_observation: 'AI Observation',
    analyzer_reported: 'Analyzer Reported',
    partially_resolved: 'Partially Resolved',
    validation_failed: 'Validation Failed',
    compiler_unavailable: 'Compiler Unavailable',
    compile_failed: 'Compile Failed',
    human_reviewed: 'Human Reviewed',
    false_positive: 'False Positive',
  };

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${
        styles[label] || styles.Informational
      }`}
    >
      {displayText[label] || label}
    </span>
  );
}
