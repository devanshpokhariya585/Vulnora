import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Check,
  Wrench,
  Network,
  BarChart3,
  ShieldCheck,
  GitBranch,
  Terminal,
  Menu,
  X,
  Lock,
  FileText,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const DIFF_PREVIEW = [
  { num: '16', type: 'context', text: 'function withdraw() external nonReentrant {' },
  { num: '17', type: 'context', text: '    uint256 bal = balances[msg.sender];' },
  { num: '18', type: 'context', text: '    require(bal > 0, "Nothing to withdraw");' },
  { num: '19', type: 'removed', text: '-   (bool ok, ) = msg.sender.call{value: bal}("");' },
  { num: '19', type: 'added', text: '+   balances[msg.sender] = 0; // Effect before call' },
  { num: '20', type: 'added', text: '+   (bool ok, ) = msg.sender.call{value: bal}("");' },
  { num: '21', type: 'context', text: '    require(ok, "Transfer failed");' },
  { num: '22', type: 'removed', text: '-   balances[msg.sender] = 0;' },
  { num: '23', type: 'context', text: '}' },
];

const CAPABILITIES = [
  {
    icon: Wrench,
    tag: 'AutoFix',
    title: 'Patch generation & compiler checks',
    description:
      'Generate a Solidity fix for any flagged issue, review the side-by-side diff, check compilation with solc, and save accepted patches as new versions.',
    highlights: ['Side-by-side diff view', 'Post-patch re-scan', 'Keeps v1 untouched'],
  },
  {
    icon: Network,
    tag: 'Threat Model',
    title: 'Interactive attack path graph',
    description:
      'See how public functions, access checks, external calls, and state variables connect—and click any node to jump straight to that line in the code.',
    highlights: ['Confirmed vs theoretical paths', 'Preconditions & impact', 'Line-linked graph nodes'],
  },
  {
    icon: BarChart3,
    tag: 'Analytics',
    title: 'Security metrics from real scans',
    description:
      'Track risk score trends, severity counts, false positives, and fix rates across your contracts with filters for date, severity, and category.',
    highlights: ['Backed by MongoDB records', 'Contract-by-contract delta', 'Click charts to open scans'],
  },
];

const WORKFLOW_STEPS = [
  {
    num: '01',
    icon: Terminal,
    title: 'Upload your .sol file',
    text: 'Run Slither static checks alongside Qwen2.5-Coder analysis to get line-level findings and a 0–100 risk score.',
  },
  {
    num: '02',
    icon: Network,
    title: 'Inspect attack paths',
    text: 'Review entry points, owner guards, and state writes so you can separate real bugs from theoretical paths.',
  },
  {
    num: '03',
    icon: GitBranch,
    title: 'Fix, re-scan, export',
    text: 'Apply an AutoFix patch, verify that the issue is resolved, save v2, and download a Markdown or PDF report.',
  },
];

export default function Landing() {
  const { user } = useAuth();
  const [activeTab, setActiveTab] = useState('autofix');
  const [menuOpen, setMenuOpen] = useState(false);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 antialiased relative overflow-x-hidden">
      {/* Soft lavender & sky backdrop + translucent Vulnora emblem watermark */}
      <div aria-hidden="true" className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute inset-0 bg-subtle-grid opacity-60 [mask-image:radial-gradient(ellipse_at_top,black_30%,transparent_78%)]" />
        <div className="absolute -top-48 left-1/2 -translate-x-1/2 w-[780px] h-[440px] rounded-full bg-brand-400/15 blur-[140px]" />
        <div className="absolute top-28 right-1/5 w-[360px] h-[360px] rounded-full bg-accent-400/10 blur-[130px]" />
        <img
          src="/logo-emblem-alpha.png"
          alt=""
          className="absolute top-24 left-1/2 -translate-x-1/2 w-[440px] sm:w-[540px] h-auto opacity-[0.18] brightness-90 select-none [mask-image:radial-gradient(circle,black_50%,transparent_88%)]"
        />
      </div>

      {/* Header */}
      <header className="sticky top-0 z-40 border-b border-white/[0.08] bg-slate-950/80 backdrop-blur-xl">
        <div className="max-w-6xl mx-auto px-5 sm:px-6 h-16 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-3 group">
            <img
              src="/logo-mark.png"
              alt="Vulnora AI logo"
              className="w-9 h-9 rounded-xl object-cover ring-1 ring-white/15 group-hover:ring-brand-400/50 transition"
            />
            <div>
              <span className="font-display font-semibold tracking-tight text-white block leading-tight">
                Vulnora AI
              </span>
              <span className="text-[11px] text-slate-400 block leading-none mt-0.5">
                Smart Contract Security
              </span>
            </div>
          </Link>

          <nav className="hidden md:flex items-center gap-8 text-sm text-slate-300">
            <a href="#preview" className="hover:text-white transition">
              Workbench
            </a>
            <a href="#capabilities" className="hover:text-white transition">
              Features
            </a>
            <a href="#workflow" className="hover:text-white transition">
              How it works
            </a>
          </nav>

          <div className="hidden md:flex items-center gap-3">
            {user ? (
              <>
                <Link
                  to="/dashboard"
                  className="px-4 py-2 rounded-lg text-sm font-medium text-slate-300 hover:text-white hover:bg-white/[0.05] transition"
                >
                  Dashboard
                </Link>
                <Link
                  to="/upload"
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white shadow-lg shadow-indigo-500/20 transition"
                >
                  + New Scan
                </Link>
              </>
            ) : (
              <>
                <Link
                  to="/login"
                  className="px-4 py-2 rounded-lg text-sm font-medium text-slate-300 hover:text-white hover:bg-white/[0.05] transition"
                >
                  Sign in
                </Link>
                <Link
                  to="/register"
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white shadow-lg shadow-indigo-500/20 transition"
                >
                  Get started
                  <ArrowRight className="w-4 h-4" />
                </Link>
              </>
            )}
          </div>

          <button
            type="button"
            onClick={() => setMenuOpen((v) => !v)}
            aria-label="Toggle menu"
            className="md:hidden p-2 rounded-lg text-slate-300 hover:text-white hover:bg-white/[0.06]"
          >
            {menuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>

        {menuOpen && (
          <div className="md:hidden border-t border-white/[0.08] bg-slate-950/95 px-5 py-4 space-y-3">
            <div className="flex flex-col space-y-2 text-sm text-slate-300">
              <a href="#preview" onClick={() => setMenuOpen(false)} className="py-1.5">
                Workbench
              </a>
              <a href="#capabilities" onClick={() => setMenuOpen(false)} className="py-1.5">
                Features
              </a>
              <a href="#workflow" onClick={() => setMenuOpen(false)} className="py-1.5">
                How it works
              </a>
            </div>
            <div className="pt-3 border-t border-white/[0.08] flex gap-2.5">
              {user ? (
                <>
                  <Link
                    to="/dashboard"
                    className="flex-1 text-center py-2.5 rounded-lg border border-white/10 text-sm text-slate-200"
                  >
                    Dashboard
                  </Link>
                  <Link
                    to="/upload"
                    className="flex-1 text-center py-2.5 rounded-lg bg-brand-500 text-sm font-medium text-white"
                  >
                    + New Scan
                  </Link>
                </>
              ) : (
                <>
                  <Link
                    to="/login"
                    className="flex-1 text-center py-2.5 rounded-lg border border-white/10 text-sm text-slate-200"
                  >
                    Sign in
                  </Link>
                  <Link
                    to="/register"
                    className="flex-1 text-center py-2.5 rounded-lg bg-brand-500 text-sm font-medium text-white"
                  >
                    Get started
                  </Link>
                </>
              )}
            </div>
          </div>
        )}
      </header>

      <main className="relative z-10">
        {/* Hero */}
        <section className="max-w-4xl mx-auto px-5 sm:px-6 pt-16 pb-14 sm:pt-24 sm:pb-16 text-center">
          <p className="text-xs sm:text-sm italic text-brand-300/90 tracking-wide mb-5">
            &ldquo;Trust in Web3 is earned in code&mdash;verify every line before mainnet.&rdquo;
          </p>

          <h1 className="font-display text-4xl sm:text-[3.5rem] font-semibold tracking-tight text-white leading-[1.12]">
            Catch Solidity bugs before{' '}
            <span className="text-gradient-brand block sm:inline">
              you deploy them
            </span>
          </h1>

          <p className="mt-6 text-base sm:text-lg text-slate-300/90 max-w-2xl mx-auto leading-relaxed">
            Vulnora pairs static analysis with AI code fixes and attack path graphs. Inspect every
            finding on the exact line, test patches before saving, and track risk across versions.
          </p>

          <div className="mt-8 flex flex-col sm:flex-row items-center justify-center gap-3.5">
            <Link
              to={user ? '/upload' : '/register'}
              className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-6 py-3.5 rounded-xl bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white shadow-xl shadow-indigo-500/25 transition"
            >
              {user ? 'Run a new scan' : 'Start free audit'}
              <ArrowRight className="w-4 h-4" />
            </Link>
            <Link
              to={user ? '/dashboard' : '/login'}
              className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-6 py-3.5 rounded-xl bg-slate-900/80 hover:bg-slate-800 border border-white/10 text-sm font-medium text-slate-200 transition"
            >
              {user ? 'Open dashboard' : 'Sign in'}
            </Link>
          </div>

          <div className="mt-10 flex flex-wrap items-center justify-center gap-3 text-xs text-slate-300">
            <div className="inline-flex items-center gap-2 px-3.5 py-2 rounded-full bg-slate-900/80 border border-white/[0.08]">
              <ShieldCheck className="w-3.5 h-3.5 text-accent-400" />
              <span>Separates static findings from AI notes</span>
            </div>
            <div className="inline-flex items-center gap-2 px-3.5 py-2 rounded-full bg-slate-900/80 border border-white/[0.08]">
              <Lock className="w-3.5 h-3.5 text-brand-400" />
              <span>Saves fixes as new versions</span>
            </div>
            <div className="inline-flex items-center gap-2 px-3.5 py-2 rounded-full bg-slate-900/80 border border-white/[0.08]">
              <FileText className="w-3.5 h-3.5 text-brand-300" />
              <span>Exports Markdown &amp; PDF reports</span>
            </div>
          </div>
        </section>

        {/* Interactive 3-Tab Showcase */}
        <section id="preview" className="max-w-5xl mx-auto px-5 sm:px-6 pb-20">
          <div className="rounded-2xl border border-white/[0.1] bg-slate-900/85 backdrop-blur-md shadow-2xl shadow-indigo-500/10 overflow-hidden">
            <div className="px-5 py-3.5 border-b border-white/[0.08] bg-slate-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-red-400/75" />
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-400/75" />
                  <span className="w-2.5 h-2.5 rounded-full bg-emerald-400/75" />
                </div>
                <span className="text-xs font-mono text-slate-400 ml-1">
                  Vulnora Workbench
                </span>
              </div>

              <div className="inline-flex p-1 rounded-xl bg-slate-950 border border-white/[0.08] text-xs">
                <button
                  type="button"
                  onClick={() => setActiveTab('autofix')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition ${
                    activeTab === 'autofix'
                      ? 'bg-brand-500 text-white shadow-sm'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <Wrench className="w-3.5 h-3.5" /> AutoFix
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('threat')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition ${
                    activeTab === 'threat'
                      ? 'bg-brand-500 text-white shadow-sm'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <Network className="w-3.5 h-3.5" /> Attack Graph
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab('analytics')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition ${
                    activeTab === 'analytics'
                      ? 'bg-brand-500 text-white shadow-sm'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <BarChart3 className="w-3.5 h-3.5" /> Analytics
                </button>
              </div>
            </div>

            {activeTab === 'autofix' && (
              <div className="grid grid-cols-1 lg:grid-cols-12">
                <div className="lg:col-span-7 p-5 sm:p-6 bg-slate-950/75 border-b lg:border-b-0 lg:border-r border-white/[0.08] overflow-x-auto">
                  <div className="flex items-center justify-between text-xs text-slate-400 mb-3">
                    <span className="font-mono text-slate-200">VulnerableVault.sol → v2</span>
                    <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-400/30 text-emerald-300 font-medium">
                      reentrancy-eth · Resolved
                    </span>
                  </div>
                  <pre className="font-mono text-xs sm:text-[13px] leading-6">
                    {DIFF_PREVIEW.map((line, i) => (
                      <div
                        key={i}
                        className={`flex items-center px-2.5 rounded ${
                          line.type === 'added'
                            ? 'bg-emerald-500/15 border-l-2 border-emerald-400 text-emerald-100'
                            : line.type === 'removed'
                              ? 'bg-red-500/15 border-l-2 border-red-400 text-red-200'
                              : 'text-slate-400 border-l-2 border-transparent'
                        }`}
                      >
                        <span className="w-6 shrink-0 select-none text-slate-600 text-right pr-2.5">
                          {line.num}
                        </span>
                        <code className="whitespace-pre">{line.text}</code>
                      </div>
                    ))}
                  </pre>
                </div>

                <div className="lg:col-span-5 p-6 flex flex-col justify-between space-y-4">
                  <div className="space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-brand-300">
                        Post-patch check
                      </span>
                      <span className="text-xs font-mono text-emerald-300">67 → 36 / 100</span>
                    </div>
                    <h3 className="font-display text-base font-semibold text-white">
                      Checks-Effects-Interactions + nonReentrant
                    </h3>
                    <p className="text-sm text-slate-300 leading-relaxed">
                      Zeroes the caller balance before transferring ETH and adds a mutex lock.
                      Re-running static analysis confirms the reentrancy issue is gone.
                    </p>
                  </div>

                  <div className="space-y-2 pt-3 border-t border-white/[0.08] text-xs">
                    <div className="flex items-center justify-between text-slate-300">
                      <span>Original scan</span>
                      <span className="font-mono text-slate-400">Saved untouched (v1)</span>
                    </div>
                    <div className="flex items-center justify-between text-slate-300">
                      <span>Accepted patch</span>
                      <span className="font-mono text-accent-400">Stored as v2 scan</span>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'threat' && (
              <div className="p-6 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="font-display text-sm font-semibold text-white">
                      Attack path chain · VulnerableVault.sol
                    </h3>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Traces entry points to external calls, state variables, and confirmed bugs
                    </p>
                  </div>
                  <span className="px-2.5 py-1 rounded-full text-xs font-medium bg-amber-500/15 border border-amber-400/30 text-amber-200">
                    Finding-backed path
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-5 gap-3 items-center">
                  {[
                    { role: 'Actor', title: 'External Caller', sub: 'Any address' },
                    { role: 'Entry Point', title: 'withdraw()', sub: 'Line 16 · external' },
                    { role: 'External Call', title: '.call{value: bal}', sub: 'Line 19 · ETH transfer' },
                    { role: 'State Write', title: 'balances[]', sub: 'Line 21 · updated late' },
                    { role: 'Finding', title: 'reentrancy-eth', sub: 'Critical · Confirmed' },
                  ].map((node, idx) => (
                    <div
                      key={node.title}
                      className={`p-3.5 rounded-xl border text-left ${
                        idx === 4
                          ? 'bg-red-500/10 border-red-400/40'
                          : 'bg-slate-950/80 border-brand-400/25'
                      }`}
                    >
                      <span className="text-[11px] text-brand-300 font-medium block">
                        {node.role}
                      </span>
                      <span className="text-xs font-mono font-semibold text-white block mt-1">
                        {node.title}
                      </span>
                      <span className="text-[11px] text-slate-400 block mt-0.5">{node.sub}</span>
                    </div>
                  ))}
                </div>

                <div className="p-3.5 rounded-xl bg-slate-950/70 border border-white/[0.07] text-xs text-slate-300 flex flex-wrap items-center justify-between gap-2">
                  <span>
                    Confirmed analyzer paths stay separated from theoretical attack surface paths.
                  </span>
                  <span className="font-mono text-accent-400">Click any node → highlights code</span>
                </div>
              </div>
            )}

            {activeTab === 'analytics' && (
              <div className="p-6 space-y-5">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div className="p-4 rounded-xl bg-slate-950/80 border border-white/[0.08]">
                    <span className="text-[11px] text-slate-400">Data source</span>
                    <p className="text-lg font-semibold text-white mt-1">MongoDB</p>
                    <span className="text-[11px] text-brand-300">Live user aggregations</span>
                  </div>
                  <div className="p-4 rounded-xl bg-slate-950/80 border border-white/[0.08]">
                    <span className="text-[11px] text-slate-400">Risk delta</span>
                    <p className="text-lg font-semibold text-emerald-300 mt-1">67 → 36 → 0</p>
                    <span className="text-[11px] text-slate-400">Across versions</span>
                  </div>
                  <div className="p-4 rounded-xl bg-slate-950/80 border border-white/[0.08]">
                    <span className="text-[11px] text-slate-400">Human review</span>
                    <p className="text-lg font-semibold text-white mt-1">Verified / FP</p>
                    <span className="text-[11px] text-slate-400">Tracks false positives</span>
                  </div>
                  <div className="p-4 rounded-xl bg-slate-950/80 border border-white/[0.08]">
                    <span className="text-[11px] text-slate-400">Filters</span>
                    <p className="text-lg font-semibold text-accent-400 mt-1">Date &amp; Type</p>
                    <span className="text-[11px] text-slate-400">Severity, contract, category</span>
                  </div>
                </div>

                <div className="p-4 rounded-xl bg-slate-950/70 border border-white/[0.08] flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
                  <span>
                    Click any chart point, vulnerability type, or contract row to jump straight to
                    the scan or patch.
                  </span>
                  <Link
                    to={user ? '/dashboard' : '/register'}
                    className="text-accent-400 font-medium hover:underline shrink-0"
                  >
                    Open analytics →
                  </Link>
                </div>
              </div>
            )}
          </div>
        </section>

        {/* Capabilities */}
        <section id="capabilities" className="max-w-6xl mx-auto px-5 sm:px-6 py-16 border-t border-white/[0.07]">
          <div className="max-w-2xl mb-12">
            <span className="text-xs font-medium text-brand-300">What&apos;s inside</span>
            <h2 className="font-display mt-2 text-2xl sm:text-4xl font-semibold tracking-tight text-white">
              Everything you need for a full audit workflow
            </h2>
            <p className="mt-3 text-sm sm:text-base text-slate-400">
              Built end-to-end with FastAPI, MongoDB, Slither, and Monaco Editor.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {CAPABILITIES.map(({ icon: Icon, tag, title, description, highlights }) => (
              <div
                key={title}
                className="p-6 rounded-2xl bg-slate-900/75 border border-white/[0.08] hover:border-brand-400/40 transition flex flex-col justify-between space-y-5"
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="w-10 h-10 rounded-xl bg-brand-500/20 border border-brand-400/25 flex items-center justify-center text-brand-300">
                      <Icon className="w-5 h-5" />
                    </div>
                    <span className="text-xs font-mono text-slate-400">{tag}</span>
                  </div>
                  <h3 className="font-display text-lg font-semibold text-white">{title}</h3>
                  <p className="text-sm text-slate-400 leading-relaxed">{description}</p>
                </div>

                <ul className="space-y-2 pt-4 border-t border-white/[0.07] text-xs text-slate-300">
                  {highlights.map((item) => (
                    <li key={item} className="flex items-center gap-2">
                      <Check className="w-3.5 h-3.5 text-accent-400 shrink-0" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </section>

        {/* Workflow */}
        <section id="workflow" className="max-w-6xl mx-auto px-5 sm:px-6 py-16 border-t border-white/[0.07]">
          <div className="mb-10">
            <span className="text-xs font-medium text-brand-300">How it works</span>
            <h2 className="font-display mt-2 text-2xl sm:text-3xl font-semibold tracking-tight text-white">
              Three steps from upload to verified patch
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {WORKFLOW_STEPS.map(({ num, icon: Icon, title, text }) => (
              <div
                key={num}
                className="p-6 rounded-2xl bg-slate-900/50 border border-white/[0.07] space-y-3"
              >
                <div className="flex items-center justify-between">
                  <span className="px-2.5 py-1 rounded-lg bg-brand-500/20 border border-brand-400/25 font-mono text-xs font-medium text-brand-300">
                    Step {num}
                  </span>
                  <Icon className="w-4 h-4 text-slate-400" />
                </div>
                <h3 className="font-display text-base font-semibold text-white">{title}</h3>
                <p className="text-sm text-slate-400 leading-relaxed">{text}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Closing CTA */}
        <section className="max-w-5xl mx-auto px-5 sm:px-6 py-16">
          <div className="rounded-2xl border border-white/10 bg-gradient-to-br from-slate-900 via-slate-900 to-indigo-950/60 p-8 sm:p-12 text-center shadow-2xl shadow-indigo-500/10">
            <h2 className="font-display text-2xl sm:text-4xl font-semibold tracking-tight text-white">
              Ready to test your smart contracts?
            </h2>
            <p className="mt-3 text-sm sm:text-base text-slate-300 max-w-xl mx-auto">
              Create an account to scan Solidity files, inspect attack paths, generate AutoFix
              patches, and download audit reports.
            </p>
            <div className="mt-7 flex flex-col sm:flex-row items-center justify-center gap-3.5">
              <Link
                to={user ? '/upload' : '/register'}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-6 py-3.5 rounded-xl bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white shadow-lg shadow-indigo-500/25 transition"
              >
                {user ? 'Open scan workbench' : 'Create free account'}
                <ArrowRight className="w-4 h-4" />
              </Link>
              <Link
                to={user ? '/dashboard' : '/login'}
                className="w-full sm:w-auto inline-flex items-center justify-center px-6 py-3.5 rounded-xl border border-white/15 hover:bg-white/[0.05] text-sm font-medium text-slate-200 transition"
              >
                {user ? 'Go to dashboard' : 'Sign in'}
              </Link>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-white/[0.08] bg-slate-950/90 py-10">
        <div className="max-w-6xl mx-auto px-5 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-400">
          <div className="flex items-center gap-2.5">
            <img
              src="/logo-mark.png"
              alt="Vulnora AI logo"
              className="w-6 h-6 rounded-md object-cover"
            />
            <span className="font-semibold text-slate-200">Vulnora AI</span>
            <span>· Smart Contract Security &amp; Risk Analysis</span>
          </div>
          <div className="flex flex-wrap items-center gap-5">
            <a href="#preview" className="hover:text-white transition">
              Workbench
            </a>
            <a href="#capabilities" className="hover:text-white transition">
              Features
            </a>
            <Link to="/about" className="hover:text-white transition">
              About the Developer
            </Link>
            <Link to="/login" className="hover:text-white transition">
              Sign in
            </Link>
            <Link to="/register" className="hover:text-white transition">
              Register
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
