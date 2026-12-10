import { useState } from 'react';

export default function DiffViewer({ originalCode = '', patchedCode = '', diffLines = [], changedLines = [] }) {
  const [viewMode, setViewMode] = useState('side-by-side');

  const origLines = originalCode.splitlines ? originalCode.splitlines() : originalCode.split('\n');
  const patchLines = patchedCode.split('\n');
  const changedSet = new Set(changedLines);
  const removedLineSet = new Set(
    diffLines.filter((d) => d.type === 'removed' && d.original_line).map((d) => d.original_line)
  );

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
      <div className="px-4 py-2.5 border-b border-slate-800 bg-slate-900/70 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-3 text-xs text-slate-400">
          <span className="font-medium text-slate-200">Code Comparison</span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2.5 h-2.5 rounded-sm bg-red-500/40 border border-red-400" /> Removed
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500/40 border border-emerald-400" /> Added / Modified
          </span>
        </div>

        <div className="inline-flex p-0.5 rounded-lg bg-slate-950 border border-slate-800 text-xs">
          <button
            type="button"
            onClick={() => setViewMode('side-by-side')}
            className={`px-2.5 py-1 rounded-md transition ${
              viewMode === 'side-by-side' ? 'bg-brand-500 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Side-by-Side
          </button>
          <button
            type="button"
            onClick={() => setViewMode('unified')}
            className={`px-2.5 py-1 rounded-md transition ${
              viewMode === 'unified' ? 'bg-brand-500 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Unified Diff
          </button>
        </div>
      </div>

      {viewMode === 'side-by-side' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
          <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
            <div className="px-3 py-1.5 bg-slate-900/50 border-b border-slate-800 text-[11px] font-medium text-slate-400">
              Original Contract
            </div>
            <pre className="font-mono text-xs leading-5 py-2">
              {origLines.map((line, i) => {
                const ln = i + 1;
                const isRemoved = removedLineSet.has(ln);
                return (
                  <div
                    key={ln}
                    className={`flex px-3 ${
                      isRemoved
                        ? 'bg-red-500/15 border-l-2 border-red-400 text-red-100'
                        : 'text-slate-300 border-l-2 border-transparent'
                    }`}
                  >
                    <span className="w-8 shrink-0 text-right pr-3 select-none text-slate-600">{ln}</span>
                    <code className="whitespace-pre">{line || ' '}</code>
                  </div>
                );
              })}
            </pre>
          </div>

          <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
            <div className="px-3 py-1.5 bg-slate-900/50 border-b border-slate-800 text-[11px] font-medium text-emerald-300">
              Patched Contract
            </div>
            <pre className="font-mono text-xs leading-5 py-2">
              {patchLines.map((line, i) => {
                const ln = i + 1;
                const isAdded = changedSet.has(ln);
                return (
                  <div
                    key={ln}
                    className={`flex px-3 ${
                      isAdded
                        ? 'bg-emerald-500/15 border-l-2 border-emerald-400 text-emerald-100'
                        : 'text-slate-300 border-l-2 border-transparent'
                    }`}
                  >
                    <span className="w-8 shrink-0 text-right pr-3 select-none text-slate-600">{ln}</span>
                    <code className="whitespace-pre">{line || ' '}</code>
                  </div>
                );
              })}
            </pre>
          </div>
        </div>
      ) : (
        <div className="overflow-x-auto max-h-[420px] overflow-y-auto py-2">
          <pre className="font-mono text-xs leading-5">
            {diffLines.map((row, idx) => {
              const cls =
                row.type === 'added'
                  ? 'bg-emerald-500/15 border-l-2 border-emerald-400 text-emerald-100'
                  : row.type === 'removed'
                    ? 'bg-red-500/15 border-l-2 border-red-400 text-red-100'
                    : 'text-slate-400 border-l-2 border-transparent';
              const prefix = row.type === 'added' ? '+' : row.type === 'removed' ? '-' : ' ';
              return (
                <div key={idx} className={`flex px-3 ${cls}`}>
                  <span className="w-8 shrink-0 text-right pr-2 select-none text-slate-600">
                    {row.original_line || ''}
                  </span>
                  <span className="w-8 shrink-0 text-right pr-3 select-none text-slate-600">
                    {row.patched_line || ''}
                  </span>
                  <span className="w-4 shrink-0 select-none opacity-75">{prefix}</span>
                  <code className="whitespace-pre">{row.content || ' '}</code>
                </div>
              );
            })}
          </pre>
        </div>
      )}
    </div>
  );
}
