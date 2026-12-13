import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Eye, EyeOff, AlertCircle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import AuthLayout, { formatApiError } from '../components/AuthLayout';

const SAVED_EMAIL_KEY = 'vulnora_remembered_email';

export default function Login() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const savedEmail = localStorage.getItem(SAVED_EMAIL_KEY) || '';

  const [email, setEmail] = useState(savedEmail);
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberEmail, setRememberEmail] = useState(Boolean(savedEmail));
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      if (rememberEmail) {
        localStorage.setItem(SAVED_EMAIL_KEY, email.trim());
      } else {
        localStorage.removeItem(SAVED_EMAIL_KEY);
      }
      await login(email.trim(), password);
      navigate('/dashboard');
    } catch (err) {
      setError(formatApiError(err, 'Invalid email or password.'));
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout mode="login">
      <div className="mb-6">
        <h1 className="text-xl font-semibold tracking-tight text-white">Sign in</h1>
        <p className="text-sm text-slate-400 mt-1">
          Sign in to your Vulnora AI account.
        </p>
      </div>

      {error && (
        <div
          role="alert"
          className="mb-5 p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-start gap-2.5"
        >
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor="login-email" className="block text-xs font-medium text-slate-300 mb-1.5">
            Email
          </label>
          <input
            id="login-email"
            type="email"
            autoComplete="email"
            required
            placeholder="you@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950 border border-white/10 focus:border-brand-500 focus:outline-none text-sm text-slate-100 placeholder:text-slate-600 transition"
          />
        </div>

        <div>
          <label htmlFor="login-password" className="block text-xs font-medium text-slate-300 mb-1.5">
            Password
          </label>
          <div className="relative">
            <input
              id="login-password"
              type={showPassword ? 'text' : 'password'}
              autoComplete="current-password"
              required
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full pl-3.5 pr-10 py-2.5 rounded-lg bg-slate-950 border border-white/10 focus:border-brand-500 focus:outline-none text-sm text-slate-100 placeholder:text-slate-600 transition"
            />
            <button
              type="button"
              onClick={() => setShowPassword((prev) => !prev)}
              aria-label={showPassword ? 'Hide password' : 'Show password'}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-200 transition"
            >
              {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-400 cursor-pointer select-none pt-0.5">
          <input
            type="checkbox"
            checked={rememberEmail}
            onChange={(e) => setRememberEmail(e.target.checked)}
            className="rounded border-white/15 bg-slate-950 text-brand-500 focus:ring-brand-500"
          />
          Remember my email
        </label>

        <button
          type="submit"
          disabled={loading}
          className="w-full py-2.5 rounded-lg bg-brand-500 hover:bg-brand-600 font-medium text-sm text-white transition disabled:opacity-50"
        >
          {loading ? 'Signing in...' : 'Sign in'}
        </button>
      </form>

      <p className="mt-6 text-xs text-slate-400 text-center">
        Don&apos;t have an account?{' '}
        <Link to="/register" className="text-brand-400 hover:text-brand-300 font-medium transition">
          Create one
        </Link>
      </p>
    </AuthLayout>
  );
}
