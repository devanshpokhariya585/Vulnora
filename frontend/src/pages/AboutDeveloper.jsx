import { Link } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRight,
  Mail,
  Code2,
  ShieldCheck,
  Wrench,
  Network,
  BarChart3,
  Terminal,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const TECH_STACK = [
  'React & Vite',
  'Tailwind CSS',
  'Monaco Editor',
  'Python FastAPI',
  'MongoDB',
  'Slither Static Analyzer',
  'Solidity & Foundry',
  'Qwen2.5-Coder QLoRA',
];

const PROJECT_PILLARS = [
  {
    icon: ShieldCheck,
    title: 'Strict Finding Provenance',
    text: 'Separates deterministic analyzer findings from AI observations and theoretical attack paths so nothing is misrepresented as a confirmed exploit.',
  },
  {
    icon: Wrench,
    title: 'AI AutoFix & Versioning',
    text: 'Generates Solidity patches with side-by-side diffs, runs honest compiler checks and post-patch re-scans, and saves accepted fixes as v2+ without altering v1.',
  },
  {
    icon: Network,
    title: 'Threat Modeling & Attack Graph',
    text: 'Maps entry points, access controls, sensitive state variables, and external calls into an interactive graph synced with the code editor.',
  },
  {
    icon: BarChart3,
    title: 'MongoDB Security Analytics',
    text: 'Aggregates real scan history, risk score trends, false-positive triage, and remediation rates with date, severity, and contract filters.',
  },
];

export default function AboutDeveloper() {
  const { user } = useAuth();

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 antialiased relative overflow-x-hidden flex flex-col">
      {/* Background atmosphere */}
      <div aria-hidden="true" className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute inset-0 bg-subtle-grid opacity-50 [mask-image:radial-gradient(ellipse_at_top,black_30%,transparent_78%)]" />
        <div className="absolute -top-48 left-1/2 -translate-x-1/2 w-[760px] h-[420px] rounded-full bg-brand-400/15 blur-[140px]" />
        <img
          src="/logo-emblem-alpha.png"
          alt=""
          className="absolute top-28 left-1/2 -translate-x-1/2 w-[420px] h-auto opacity-[0.12] brightness-90 select-none [mask-image:radial-gradient(circle,black_45%,transparent_85%)]"
        />
      </div>

      {/* Header */}
      <header className="sticky top-0 z-40 border-b border-white/[0.08] bg-slate-950/80 backdrop-blur-xl">
        <div className="max-w-5xl mx-auto px-5 sm:px-6 h-16 flex items-center justify-between">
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

          <div className="flex items-center gap-3">
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-sm text-slate-300 hover:text-white hover:bg-white/[0.05] transition"
            >
              <ArrowLeft className="w-4 h-4" />
              Home
            </Link>
            <Link
              to={user ? '/dashboard' : '/register'}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white shadow-lg shadow-indigo-500/20 transition"
            >
              {user ? 'Dashboard' : 'Get started'}
            </Link>
          </div>
        </div>
      </header>

      <main className="relative z-10 flex-1 max-w-5xl w-full mx-auto px-5 sm:px-6 py-14 sm:py-20 space-y-12">
        {/* Developer Profile Card */}
        <section className="rounded-2xl border border-white/[0.1] bg-slate-900/80 backdrop-blur-md p-6 sm:p-10 shadow-2xl shadow-indigo-500/10">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-6">
            <div className="flex items-start sm:items-center gap-5">
              <div className="w-16 h-16 sm:w-20 sm:h-20 rounded-2xl bg-brand-500 flex items-center justify-center text-white font-display text-2xl font-bold shrink-0 shadow-lg shadow-indigo-500/25">
                DP
              </div>
              <div>
                <p className="text-xs font-medium text-brand-300 mb-1">
                  About the Developer · Final-Year BCA Capstone
                </p>
                <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight text-white">
                  Devansh Pokhariya
                </h1>
                <p className="text-sm text-slate-400 mt-1 font-mono">
                  @devanshpokhariya585
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <a
                href="mailto:devanshpokhariya2027@gmail.com"
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-950 hover:bg-slate-800 border border-white/10 text-xs sm:text-sm font-medium text-slate-200 transition"
              >
                <Mail className="w-4 h-4 text-accent-400" />
                devanshpokhariya2027@gmail.com
              </a>
            </div>
          </div>

          <p className="mt-6 text-sm sm:text-base text-slate-300 leading-relaxed max-w-3xl">
            Vulnora AI was designed and built as a final-year BCA capstone project focused on
            making Solidity smart contract auditing practical, transparent, and verifiable. Instead
            of relying on unverified black-box AI guesses, the platform pairs deterministic static
            analysis with a fine-tuned Qwen2.5-Coder pipeline, compiler validation, interactive
            attack path modeling, and real MongoDB-backed security analytics.
          </p>

          <div className="mt-6 pt-6 border-t border-white/[0.08]">
            <p className="text-xs font-medium text-slate-400 mb-3 flex items-center gap-1.5">
              <Code2 className="w-3.5 h-3.5 text-brand-400" />
              Technologies &amp; Tooling Used
            </p>
            <div className="flex flex-wrap gap-2">
              {TECH_STACK.map((tech) => (
                <span
                  key={tech}
                  className="px-3 py-1 rounded-full bg-slate-950/90 border border-white/[0.08] text-xs text-slate-300"
                >
                  {tech}
                </span>
              ))}
            </div>
          </div>
        </section>

        {/* Engineering Highlights */}
        <section className="space-y-6">
          <div>
            <h2 className="font-display text-xl sm:text-2xl font-semibold text-white">
              What was built in Vulnora AI
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Core engineering modules implemented across backend, AI/ML scripts, and frontend.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            {PROJECT_PILLARS.map(({ icon: Icon, title, text }) => (
              <div
                key={title}
                className="p-6 rounded-2xl bg-slate-900/70 border border-white/[0.08] space-y-2.5"
              >
                <div className="w-9 h-9 rounded-xl bg-brand-500/20 border border-brand-400/25 flex items-center justify-center text-brand-300">
                  <Icon className="w-4 h-4" />
                </div>
                <h3 className="font-display text-base font-semibold text-white">{title}</h3>
                <p className="text-sm text-slate-400 leading-relaxed">{text}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Bottom CTA */}
        <section className="rounded-2xl border border-white/10 bg-slate-900/70 p-6 sm:p-8 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <Terminal className="w-5 h-5 text-accent-400 shrink-0 mt-0.5" />
            <div>
              <h3 className="font-display text-base font-semibold text-white">
                Try the live security workbench
              </h3>
              <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
                Upload a Solidity contract, generate AutoFix patches, and inspect attack paths.
              </p>
            </div>
          </div>
          <Link
            to={user ? '/upload' : '/register'}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-brand-500 hover:bg-brand-600 text-sm font-medium text-white shrink-0 transition"
          >
            {user ? 'Open New Scan' : 'Create Account'}
            <ArrowRight className="w-4 h-4" />
          </Link>
        </section>
      </main>

      {/* Footer */}
      <footer className="relative z-10 border-t border-white/[0.08] bg-slate-950/90 py-8">
        <div className="max-w-5xl mx-auto px-5 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-400">
          <div className="flex items-center gap-2.5">
            <img
              src="/logo-mark.png"
              alt="Vulnora AI logo"
              className="w-6 h-6 rounded-md object-cover"
            />
            <span className="font-semibold text-slate-200">Vulnora AI</span>
            <span>· Built by Devansh Pokhariya</span>
          </div>
          <div className="flex flex-wrap items-center gap-5">
            <Link to="/" className="hover:text-white transition">
              Home
            </Link>
            <Link to="/about" className="text-brand-300 font-medium">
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
