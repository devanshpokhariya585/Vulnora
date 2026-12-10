import { Link } from 'react-router-dom';
import {
  ShieldCheck,
  Bot,
  GitCompare,
  ArrowLeft,
} from 'lucide-react';

const HIGHLIGHTS = [
  {
    icon: ShieldCheck,
    title: 'Hybrid Slither + QLoRA Engine',
    desc: 'Deterministic Solidity static detectors paired with fine-tuned AI root-cause analysis.',
  },
  {
    icon: Bot,
    title: 'Vulnora AI Security Assistant',
    desc: 'Ask context-aware follow-up questions and review minimal remediation patches per scan.',
  },
  {
    icon: GitCompare,
    title: 'Version Compare & Exportable Reports',
    desc: 'Track risk score drops from v1 to v2 and export Markdown or print-ready audit PDFs.',
  },
];

export function formatApiError(err, fallbackMessage) {
  const detail = err?.response?.data?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    return detail.map((item) => item?.msg || JSON.stringify(item)).join(' ');
  }
  if (err?.message && !err?.response) {
    return 'Unable to reach the Vulnora API server. Please ensure the backend is running.';
  }
  return fallbackMessage;
}

export default function AuthLayout({ mode, children }) {
  const isLogin = mode === 'login';

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col relative overflow-x-hidden">
      {/* Soft ambient mist: Midnight Indigo & Lavender */}
      <div aria-hidden="true" className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -top-48 left-1/3 w-[680px] h-[420px] rounded-full bg-brand-400/[0.11] blur-[140px]" />
        <div className="absolute bottom-0 right-1/4 w-[420px] h-[420px] rounded-full bg-accent-400/[0.06] blur-[130px]" />
      </div>

      {/* Minimal Header */}
      <header className="relative z-20 border-b border-white/[0.06] bg-slate-950/85 backdrop-blur-md">
        <div className="max-w-5xl mx-auto px-5 sm:px-6 h-16 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-2.5">
            <img
              src="/logo-mark.png"
              alt="Vulnora AI logo"
              className="w-8 h-8 rounded-lg object-cover ring-1 ring-white/10"
            />
            <span className="font-semibold tracking-tight text-slate-100">Vulnora AI</span>
          </Link>

          <div className="flex items-center gap-3">
            <Link
              to="/"
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-sm text-slate-400 hover:text-white transition"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              Home
            </Link>
            <Link
              to={isLogin ? '/register' : '/login'}
              className="px-4 py-1.5 rounded-full border border-white/10 hover:bg-white/[0.04] text-sm font-medium text-slate-200 transition"
            >
              {isLogin ? 'Create account' : 'Sign in'}
            </Link>
          </div>
        </div>
      </header>

      {/* Main Split Content */}
      <main className="relative z-10 flex-1 flex items-center justify-center px-5 sm:px-6 py-12">
        <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
          {/* Left Quiet Product Overview */}
          <div className="hidden lg:flex lg:col-span-6 flex-col space-y-8 pr-6">
            <div>
              <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-white/[0.04] border border-white/[0.08] text-brand-300 text-xs mb-5">
                <span className="w-1.5 h-1.5 rounded-full bg-brand-400" />
                Smart Contract Security Platform
              </span>
              <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-white leading-tight">
                {isLogin
                  ? 'Welcome back to your audit workspace'
                  : 'Start auditing Solidity contracts with clarity'}
              </h1>
              <p className="mt-3 text-slate-400 text-sm sm:text-base leading-relaxed">
                Inspect deterministic Slither findings, review AI root-cause explanations
                with strict provenance tags, and track risk across versions.
              </p>
            </div>

            <div className="space-y-5 pt-2 border-t border-white/[0.06]">
              {HIGHLIGHTS.map(({ icon: Icon, title, desc }) => (
                <div key={title} className="flex items-start gap-3.5">
                  <div className="w-8 h-8 rounded-lg bg-brand-400/10 border border-brand-400/20 text-brand-300 flex items-center justify-center shrink-0 mt-0.5">
                    <Icon className="w-4 h-4" />
                  </div>
                  <div>
                    <h2 className="text-sm font-medium text-white">{title}</h2>
                    <p className="text-xs text-slate-400 mt-0.5 leading-relaxed">{desc}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Right Auth Form Card */}
          <div className="lg:col-span-6 w-full max-w-md mx-auto">
            <div className="bg-white/[0.025] border border-white/[0.08] rounded-2xl p-6 sm:p-8 shadow-2xl shadow-black/40 backdrop-blur-sm">
              <div className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-black/30 border border-white/[0.06] mb-6">
                <Link
                  to="/login"
                  className={`text-center py-2 rounded-lg text-sm font-medium transition ${
                    isLogin
                      ? 'bg-brand-500 text-white shadow-sm'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Sign In
                </Link>
                <Link
                  to="/register"
                  className={`text-center py-2 rounded-lg text-sm font-medium transition ${
                    !isLogin
                      ? 'bg-brand-500 text-white shadow-sm'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Create Account
                </Link>
              </div>

              {children}
            </div>
          </div>
        </div>
      </main>

      {/* Minimal Footer */}
      <footer className="relative z-10 border-t border-white/[0.06] py-6 text-xs text-slate-500">
        <div className="max-w-5xl mx-auto px-5 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>Vulnora AI · Smart Contract Security &amp; Risk Analysis</span>
          <div className="flex items-center gap-5">
            <Link to="/" className="hover:text-slate-300 transition">
              Home
            </Link>
            <Link to="/about" className="hover:text-slate-300 transition">
              About the Developer
            </Link>
            <Link to="/login" className="hover:text-slate-300 transition">
              Sign In
            </Link>
            <Link to="/register" className="hover:text-slate-300 transition">
              Register
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
