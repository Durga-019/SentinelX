import React, { useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  ChevronLeft,
  ChevronRight,
  Flame,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  UploadCloud,
  User as UserIcon,
  X,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';

interface NavItem {
  label: string;
  path: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { label: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
  { label: 'Events', path: '/events', icon: Activity },
  { label: 'Alerts', path: '/alerts', icon: ShieldAlert },
  { label: 'Incidents', path: '/incidents', icon: Flame },
  { label: 'Threat Intel', path: '/threat-intel', icon: Radar },
  { label: 'Log Upload', path: '/log-upload', icon: UploadCloud },
  { label: 'Settings', path: '/settings', icon: Settings },
];

export const Layout: React.FC = () => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const { user, logout, token } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const isDemoMode = token === 'demo-session-token';

  const currentTitle =
    NAV_ITEMS.find((item) => location.pathname.startsWith(item.path))?.label ||
    'Security Operations';

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div className="min-h-screen bg-[#070b14] text-gray-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-50 h-screen flex flex-col bg-gray-900/95 border-r border-gray-800/90 backdrop-blur-xl transition-all duration-300 ${
          collapsed ? 'lg:w-20' : 'lg:w-64'
        } ${
          mobileMenuOpen ? 'translate-x-0 w-64' : '-translate-x-full lg:translate-x-0'
        }`}
      >
        {/* Brand Header */}
        <div className="h-16 flex items-center justify-between px-4 border-b border-gray-800/80">
          <NavLink
            to="/dashboard"
            className="flex items-center gap-3 overflow-hidden"
          >
            <div className="flex-shrink-0 w-9 h-9 rounded-lg bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center shadow-glow-emerald">
              <Shield className="w-5 h-5 text-emerald-400" />
            </div>
            {!collapsed && (
              <div className="flex flex-col leading-tight">
                <span className="text-base font-bold tracking-wider text-white">
                  SENTINEL<span className="text-emerald-400">X</span>
                </span>
                <span className="text-[10px] font-mono uppercase tracking-widest text-cyan-400/80">
                  AI SecOps
                </span>
              </div>
            )}
          </NavLink>

          <button
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1.5 rounded-lg text-gray-400 hover:text-white hover:bg-gray-800"
            aria-label="Close navigation menu"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-3 py-4 space-y-1.5 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                onClick={() => setMobileMenuOpen(false)}
                className={({ isActive }) =>
                  `group flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all duration-150 ${
                    isActive
                      ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 shadow-glow-emerald'
                      : 'text-gray-400 hover:text-gray-100 hover:bg-gray-800/70 border border-transparent'
                  }`
                }
                title={collapsed ? item.label : undefined}
              >
                <Icon className="w-5 h-5 flex-shrink-0" />
                {!collapsed && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>

        {/* Sidebar Footer / Collapse Toggle */}
        <div className="p-3 border-t border-gray-800/80 space-y-2">
          {!collapsed && (
            <div className="px-3 py-2 rounded-lg bg-gray-950/70 border border-gray-800/80 flex items-center gap-2.5">
              <span className="relative flex h-2.5 w-2.5">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-500" />
              </span>
              <div className="min-w-0">
                <p className="text-xs font-medium text-gray-200 truncate">
                  {isDemoMode ? 'Offline Preview' : 'SOC Telemetry Active'}
                </p>
                <p className="text-[11px] text-gray-500 font-mono truncate">
                  AI Engine Ready
                </p>
              </div>
            </div>
          )}

          <button
            onClick={() => setCollapsed((prev) => !prev)}
            className="hidden lg:flex w-full items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-gray-400 hover:text-gray-200 hover:bg-gray-800/80 transition-colors"
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? (
              <ChevronRight className="w-4 h-4" />
            ) : (
              <>
                <ChevronLeft className="w-4 h-4" />
                <span>Collapse Sidebar</span>
              </>
            )}
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="sticky top-0 z-30 h-16 bg-gray-900/80 backdrop-blur-md border-b border-gray-800/90 px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 rounded-lg text-gray-400 hover:text-white hover:bg-gray-800"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div>
              <h1 className="text-lg font-semibold text-white tracking-tight">
                {currentTitle}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {isDemoMode && (
              <span className="hidden sm:inline-flex items-center px-2.5 py-1 rounded-full text-xs font-medium bg-amber-500/15 text-amber-300 border border-amber-500/30">
                Demo Preview Mode
              </span>
            )}

            {/* Notification Bell */}
            <div className="relative">
              <button
                onClick={() => setNotificationsOpen((prev) => !prev)}
                className="relative p-2 rounded-lg text-gray-400 hover:text-white hover:bg-gray-800 transition-colors"
                aria-label="Notifications"
              >
                <Bell className="w-5 h-5" />
                <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-emerald-400 ring-2 ring-gray-900" />
              </button>

              {notificationsOpen && (
                <>
                  <div
                    className="fixed inset-0 z-40"
                    onClick={() => setNotificationsOpen(false)}
                  />
                  <div className="absolute right-0 mt-2 w-80 z-50 cyber-card p-4 shadow-2xl border border-gray-700/80">
                    <div className="flex items-center justify-between pb-2.5 mb-2.5 border-b border-gray-800">
                      <span className="text-sm font-semibold text-white">
                        SOC Notifications
                      </span>
                      <span className="text-xs font-mono text-emerald-400">
                        Live Feed
                      </span>
                    </div>
                    <p className="text-xs text-gray-400 leading-relaxed">
                      Real-time alert notifications appear here when connected to
                      the SentinelX backend event stream. Check the{' '}
                      <button
                        onClick={() => {
                          setNotificationsOpen(false);
                          navigate('/alerts');
                        }}
                        className="text-emerald-400 hover:underline font-medium"
                      >
                        Alerts Queue
                      </button>{' '}
                      for active detections.
                    </p>
                  </div>
                </>
              )}
            </div>

            {/* User Profile Pill */}
            <div className="flex items-center gap-3 pl-3 border-l border-gray-800">
              <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-emerald-500/20 to-cyan-500/20 border border-emerald-500/40 flex items-center justify-center">
                <UserIcon className="w-4 h-4 text-emerald-400" />
              </div>
              <div className="hidden md:block text-left leading-tight">
                <p className="text-sm font-medium text-gray-100">
                  {user?.full_name || 'SOC Analyst'}
                </p>
                <p className="text-xs text-gray-400 font-mono uppercase">
                  {user?.role || 'analyst'}
                </p>
              </div>
              <button
                onClick={handleLogout}
                className="p-2 rounded-lg text-gray-400 hover:text-red-400 hover:bg-red-500/10 transition-colors"
                title="Sign out"
                aria-label="Sign out"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 p-4 sm:p-6 overflow-x-hidden">
          <Outlet />
        </main>
      </div>
    </div>
  );
};

export default Layout;
