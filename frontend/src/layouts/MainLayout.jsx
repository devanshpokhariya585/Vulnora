import { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  LayoutDashboard,
  UploadCloud,
  GitCompare,
  History,
  LogOut,
  Globe,
  Menu,
  X,
  Wrench,
  Network,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function MainLayout({ children }) {
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const navItems = [
    { to: '/dashboard', label: 'Analytics Dashboard', icon: LayoutDashboard },
    { to: '/upload', label: 'New AI Scan', icon: UploadCloud },
    { to: '/autofix', label: 'AI AutoFix', icon: Wrench },
    { to: '/threat-model', label: 'Threat Model', icon: Network },
    { to: '/compare', label: 'Version Compare', icon: GitCompare },
    { to: '/history', label: 'Scan History', icon: History },
  ];

  const handleLogout = () => {
    setMobileOpen(false);
    logout();
    navigate('/login');
  };

  return (
    <div className="min-h-screen flex flex-col md:flex-row bg-slate-950 text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="w-64 border-r border-slate-800 bg-slate-900/60 hidden md:flex flex-col justify-between p-5 shrink-0">
        <div>
          <Link to="/" className="flex items-center gap-2.5 mb-8 group">
            <img
              src="/logo-mark.png"
              alt="Vulnora AI logo"
              className="w-9 h-9 rounded-lg object-cover ring-1 ring-white/10 group-hover:ring-brand-400/40 transition"
            />
            <div>
              <h1 className="font-bold text-lg tracking-tight">Vulnora AI</h1>
              <p className="text-xs text-slate-400">Hybrid Security Auditor</p>
            </div>
          </Link>

          <nav className="space-y-1.5">
            {navItems.map(({ to, label, icon: Icon }) => {
              const active = location.pathname === to;
              return (
                <Link
                  key={to}
                  to={to}
                  className={`flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-sm font-medium transition ${
                    active
                      ? 'bg-brand-500 text-white'
                      : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                  }`}
                >
                  <Icon className="w-4 h-4" />
                  {label}
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="pt-4 border-t border-slate-800 space-y-2">
          <Link
            to="/"
            className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-xs text-slate-400 hover:bg-slate-800 hover:text-slate-200 transition"
          >
            <Globe className="w-3.5 h-3.5" />
            Public Landing Page
          </Link>
          <div className="px-2 pt-1">
            <p className="text-sm font-medium truncate">{user?.name}</p>
            <p className="text-xs text-slate-400 truncate">{user?.email}</p>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-sm text-slate-300 hover:bg-slate-800 hover:text-red-400 transition"
          >
            <LogOut className="w-4 h-4" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Mobile Header */}
      <header className="md:hidden sticky top-0 z-40 border-b border-slate-800 bg-slate-900/90 backdrop-blur-md">
        <div className="px-4 h-14 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-2.5">
            <img
              src="/logo-mark.png"
              alt="Vulnora AI logo"
              className="w-8 h-8 rounded-lg object-cover ring-1 ring-white/10"
            />
            <span className="font-bold text-base tracking-tight">Vulnora AI</span>
          </Link>

          <button
            type="button"
            onClick={() => setMobileOpen((prev) => !prev)}
            aria-label="Toggle workspace menu"
            className="p-2 rounded-lg text-slate-300 hover:bg-slate-800 hover:text-white"
          >
            {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>

        {mobileOpen && (
          <div className="border-t border-slate-800 bg-slate-950/95 px-4 py-3 space-y-2">
            <nav className="space-y-1">
              {navItems.map(({ to, label, icon: Icon }) => {
                const active = location.pathname === to;
                return (
                  <Link
                    key={to}
                    to={to}
                    onClick={() => setMobileOpen(false)}
                    className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                      active
                        ? 'bg-brand-500 text-white'
                        : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    {label}
                  </Link>
                );
              })}
              <Link
                to="/"
                onClick={() => setMobileOpen(false)}
                className="flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm text-slate-400 hover:bg-slate-800 hover:text-white transition"
              >
                <Globe className="w-4 h-4" />
                Public Landing Page
              </Link>
            </nav>

            <div className="pt-3 border-t border-slate-800 flex items-center justify-between">
              <div className="min-w-0 pr-3">
                <p className="text-sm font-medium truncate">{user?.name}</p>
                <p className="text-xs text-slate-400 truncate">{user?.email}</p>
              </div>
              <button
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-slate-900 border border-slate-700 text-red-400 hover:bg-slate-800 transition shrink-0"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign Out
              </button>
            </div>
          </div>
        )}
      </header>

      <main className="flex-1 overflow-y-auto p-6 md:p-8">{children}</main>
    </div>
  );
}
