import { Link } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';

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

export default function AuthLayout({ children }) {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Minimal Header */}
      <header className="border-b border-white/[0.06]">
        <div className="max-w-5xl mx-auto px-5 sm:px-6 h-14 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-2.5">
            <img
              src="/logo-mark.png"
              alt="Vulnora AI logo"
              className="w-7 h-7 rounded-lg object-cover ring-1 ring-white/10"
            />
            <span className="font-medium text-sm tracking-tight text-slate-100">
              Vulnora AI
            </span>
          </Link>

          <Link
            to="/"
            className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-100 transition"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Home
          </Link>
        </div>
      </header>

      {/* Centered Auth Card */}
      <main className="flex-1 flex items-center justify-center px-5 py-12">
        <div className="w-full max-w-[380px]">
          <div className="bg-slate-900/50 border border-white/[0.08] rounded-xl p-6 sm:p-7">
            {children}
          </div>
        </div>
      </main>

      {/* Minimal Footer */}
      <footer className="border-t border-white/[0.06] py-5 text-xs text-slate-500">
        <div className="max-w-5xl mx-auto px-5 sm:px-6 flex items-center justify-between gap-4">
          <span>Vulnora AI</span>
          <div className="flex items-center gap-5">
            <Link to="/" className="hover:text-slate-300 transition">
              Home
            </Link>
            <Link to="/about" className="hover:text-slate-300 transition">
              About
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
