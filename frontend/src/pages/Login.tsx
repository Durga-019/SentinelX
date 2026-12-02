import React, { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import toast from 'react-hot-toast';
import {
  AlertTriangle,
  ArrowRight,
  Eye,
  EyeOff,
  Lock,
  Mail,
  Shield,
  Terminal,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { getErrorMessage, isNetworkError } from '../services/api';

export const Login: React.FC = () => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [backendOffline, setBackendOffline] = useState(false);

  const { login, enterDemoSession } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: { pathname?: string } })?.from?.pathname || '/dashboard';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setBackendOffline(false);

    if (!email.trim() || !password) {
      setErrorMsg('Please enter both email and password.');
      return;
    }

    setIsSubmitting(true);
    try {
      await login({ email: email.trim(), password });
      toast.success('Authenticated with SentinelX SOC');
      navigate(from, { replace: true });
    } catch (err) {
      const msg = getErrorMessage(err, 'Invalid credentials');
      setErrorMsg(msg);
      if (isNetworkError(err)) {
        setBackendOffline(true);
      }
      toast.error(msg);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDemoPreview = () => {
    enterDemoSession();
    toast.success('Entered offline UI preview mode');
    navigate(from, { replace: true });
  };

  return (
    <div className="min-h-screen bg-[#070b14] cyber-grid-bg flex items-center justify-center p-4 relative overflow-hidden">
      {/* Ambient Glow Orbs */}
      <div className="absolute -top-32 -left-32 w-96 h-96 bg-emerald-500/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute -bottom-32 -right-32 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />

      <div className="w-full max-w-md relative z-10">
        {/* Logo & Brand */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-emerald-500/15 border border-emerald-500/40 shadow-glow-emerald mb-4">
            <Shield className="w-8 h-8 text-emerald-400" />
          </div>
          <h1 className="text-3xl font-bold tracking-wider text-white">
            SENTINEL<span className="text-emerald-400">X</span>
          </h1>
          <p className="text-sm text-gray-400 mt-1.5 font-mono">
            AI-Powered Security Operations Platform
          </p>
        </div>

        {/* Auth Card */}
        <div className="cyber-card p-6 sm:p-8 border-gray-800/90 shadow-2xl">
          <div className="flex items-center justify-between mb-6">
            <div>
              <h2 className="text-xl font-semibold text-white">Operator Sign In</h2>
              <p className="text-xs text-gray-400 mt-0.5">
                Authenticate to access live SOC telemetry
              </p>
            </div>
            <Terminal className="w-5 h-5 text-emerald-400/70" />
          </div>

          {errorMsg && (
            <div className="mb-5 p-3.5 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-300 flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 text-red-400 flex-shrink-0 mt-0.5" />
              <div className="space-y-2">
                <p>{errorMsg}</p>
                {backendOffline && (
                  <button
                    type="button"
                    onClick={handleDemoPreview}
                    className="inline-flex items-center gap-1.5 text-emerald-400 hover:text-emerald-300 font-semibold underline"
                  >
                    Launch Offline UI Preview
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
                Email Address
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-gray-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@sentinelx.sec"
                  className="cyber-input pl-10"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium uppercase tracking-wider text-gray-400 mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-gray-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="cyber-input pl-10 pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-gray-500 hover:text-gray-300"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? (
                    <EyeOff className="w-4 h-4" />
                  ) : (
                    <Eye className="w-4 h-4" />
                  )}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={isSubmitting}
              className="cyber-btn-primary w-full py-2.5 mt-2"
            >
              {isSubmitting ? 'Authenticating...' : 'Sign In to Console'}
              {!isSubmitting && <ArrowRight className="w-4 h-4" />}
            </button>
          </form>

          <div className="mt-6 pt-5 border-t border-gray-800/80 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-gray-400">
            <span>
              Need an analyst account?{' '}
              <Link
                to="/register"
                className="text-emerald-400 hover:text-emerald-300 font-medium"
              >
                Register here
              </Link>
            </span>
            <button
              type="button"
              onClick={handleDemoPreview}
              className="text-cyan-400/80 hover:text-cyan-300 font-mono"
            >
              UI Preview &rarr;
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Login;
