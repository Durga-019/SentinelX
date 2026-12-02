import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Flame,
  Gauge,
  RefreshCw,
  ShieldAlert,
  UploadCloud,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { format } from 'date-fns';
import AlertBadge, { StatusBadge } from '../components/AlertBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import StatsCard from '../components/StatsCard';
import { getErrorMessage } from '../services/api';
import {
  getAlertTrends,
  getRecentAlerts,
  getSeverityDistribution,
  getStats,
  getTopSources,
} from '../services/dashboard';
import type {
  Alert,
  AlertTrend,
  DashboardStats,
  Severity,
  SeverityDistribution,
  TopSource,
} from '../types';

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#3b82f6',
  info: '#6b7280',
};

export const Dashboard: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [trends, setTrends] = useState<AlertTrend[]>([]);
  const [severityDist, setSeverityDist] = useState<SeverityDistribution[]>([]);
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);
  const [topSources, setTopSources] = useState<TopSource[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const navigate = useNavigate();

  const loadDashboard = useCallback(async () => {
    setIsLoading(true);
    setError(null);
    try {
      const [statsRes, trendsRes, distRes, alertsRes, sourcesRes] =
        await Promise.all([
          getStats(),
          getAlertTrends(7),
          getSeverityDistribution(),
          getRecentAlerts(6),
          getTopSources(6),
        ]);

      setStats(statsRes);
      setTrends(Array.isArray(trendsRes) ? trendsRes : []);
      setSeverityDist(Array.isArray(distRes) ? distRes : []);
      setRecentAlerts(Array.isArray(alertsRes) ? alertsRes : []);
      setTopSources(Array.isArray(sourcesRes) ? sourcesRes : []);
    } catch (err) {
      setError(getErrorMessage(err, 'Failed to load SOC dashboard telemetry.'));
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  if (isLoading) {
    return (
      <div className="py-24">
        <LoadingSpinner size="lg" label="Aggregating SOC Telemetry..." />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Top Action Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">
            Security Operations Overview
          </h2>
          <p className="text-sm text-gray-400">
            Real-time threat detection, alert trends, and incident posture
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <Link to="/log-upload" className="cyber-btn-secondary">
            <UploadCloud className="w-4 h-4 text-cyan-400" />
            Ingest Logs
          </Link>
          <button onClick={loadDashboard} className="cyber-btn-primary">
            <RefreshCw className="w-4 h-4" />
            Refresh
          </button>
        </div>
      </div>

      {/* API Error Banner */}
      {error && (
        <div className="cyber-card p-4 border-amber-500/40 bg-amber-500/5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 flex-shrink-0 mt-0.5" />
            <div>
              <p className="text-sm font-semibold text-amber-200">
                Telemetry Backend Unavailable
              </p>
              <p className="text-xs text-gray-400 mt-0.5">{error}</p>
            </div>
          </div>
          <button onClick={loadDashboard} className="cyber-btn-secondary text-xs py-1.5">
            Retry Connection
          </button>
        </div>
      )}

      {/* KPI Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <StatsCard
          label="Total Events"
          value={stats?.total_events ?? 0}
          icon={Activity}
          trend={stats?.events_trend}
          accent="cyan"
        />
        <StatsCard
          label="Active Alerts"
          value={stats?.active_alerts ?? 0}
          icon={ShieldAlert}
          trend={stats?.alerts_trend}
          accent="amber"
          invertTrendColor
        />
        <StatsCard
          label="Open Incidents"
          value={stats?.open_incidents ?? 0}
          icon={Flame}
          trend={stats?.incidents_trend}
          accent="red"
          invertTrendColor
        />
        <StatsCard
          label="Org Risk Score"
          value={stats?.risk_score ?? 0}
          suffix="/100"
          icon={Gauge}
          trend={stats?.risk_trend}
          accent="emerald"
          invertTrendColor
        />
      </div>

      {/* Charts Row: Alert Trend + Severity Distribution */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Alert Trend Line Chart (Last 7 Days) */}
        <div className="cyber-card p-5 xl:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-base font-semibold text-white">
                Alert Trend (Last 7 Days)
              </h3>
              <p className="text-xs text-gray-400">
                Daily volume segmented by threat severity
              </p>
            </div>
          </div>

          {trends.length === 0 ? (
            <div className="h-72 flex flex-col items-center justify-center text-center border border-dashed border-gray-800 rounded-xl px-4">
              <Activity className="w-8 h-8 text-gray-600 mb-2" />
              <p className="text-sm font-medium text-gray-300">
                No trend telemetry available yet
              </p>
              <p className="text-xs text-gray-500 mt-1">
                Upload security logs or connect an ingestion source to populate 7-day alert curves.
              </p>
            </div>
          ) : (
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="date"
                    stroke="#64748b"
                    fontSize={12}
                    tickLine={false}
                  />
                  <YAxis stroke="#64748b" fontSize={12} tickLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0d1424',
                      borderColor: '#1e293b',
                      borderRadius: '0.75rem',
                      color: '#f1f5f9',
                      fontSize: '12px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                  <Line
                    type="monotone"
                    dataKey="critical"
                    name="Critical"
                    stroke="#ef4444"
                    strokeWidth={2.5}
                    dot={{ r: 3 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="high"
                    name="High"
                    stroke="#f97316"
                    strokeWidth={2}
                    dot={{ r: 3 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="medium"
                    name="Medium"
                    stroke="#f59e0b"
                    strokeWidth={2}
                    dot={{ r: 2 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="low"
                    name="Low"
                    stroke="#3b82f6"
                    strokeWidth={2}
                    dot={{ r: 2 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* Severity Distribution Donut Chart */}
        <div className="cyber-card p-5">
          <div className="mb-4">
            <h3 className="text-base font-semibold text-white">
              Severity Distribution
            </h3>
            <p className="text-xs text-gray-400">
              Breakdown of active alert posture
            </p>
          </div>

          {severityDist.length === 0 ? (
            <div className="h-72 flex flex-col items-center justify-center text-center border border-dashed border-gray-800 rounded-xl px-4">
              <ShieldAlert className="w-8 h-8 text-gray-600 mb-2" />
              <p className="text-sm font-medium text-gray-300">
                No severity breakdown data
              </p>
              <p className="text-xs text-gray-500 mt-1">
                Distribution appears automatically as detections trigger.
              </p>
            </div>
          ) : (
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityDist}
                    dataKey="count"
                    nameKey="severity"
                    cx="50%"
                    cy="46%"
                    innerRadius={55}
                    outerRadius={86}
                    paddingAngle={4}
                  >
                    {severityDist.map((entry, idx) => (
                      <Cell
                        key={`cell-${idx}`}
                        fill={SEVERITY_COLORS[entry.severity] || '#6b7280'}
                        stroke="#070b14"
                        strokeWidth={2}
                      />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0d1424',
                      borderColor: '#1e293b',
                      borderRadius: '0.75rem',
                      color: '#f1f5f9',
                      fontSize: '12px',
                    }}
                  />
                  <Legend
                    wrapperStyle={{ fontSize: '12px', textTransform: 'capitalize' }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Bottom Row: Recent Alerts Table + Top Event Sources Bar Chart */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Recent Alerts Table */}
        <div className="cyber-card p-5 xl:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-base font-semibold text-white">
                Recent Alerts
              </h3>
              <p className="text-xs text-gray-400">
                Latest detections awaiting analyst triage
              </p>
            </div>
            <Link
              to="/alerts"
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300"
            >
              View All Alerts &rarr;
            </Link>
          </div>

          {recentAlerts.length === 0 ? (
            <div className="py-12 text-center border border-dashed border-gray-800 rounded-xl">
              <ShieldAlert className="w-8 h-8 text-gray-600 mx-auto mb-2" />
              <p className="text-sm font-medium text-gray-300">
                No recent alerts detected
              </p>
              <p className="text-xs text-gray-500 mt-1">
                All monitored endpoints are currently clear or awaiting telemetry.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-gray-800 text-xs uppercase text-gray-400">
                    <th className="py-2.5 pr-4">Alert</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Source IP</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 pl-3 text-right">Detected</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-gray-800/70 text-sm">
                  {recentAlerts.map((alert) => (
                    <tr
                      key={alert.id}
                      onClick={() => navigate(`/alerts/${alert.id}`)}
                      className="cursor-pointer hover:bg-gray-800/40 transition-colors"
                    >
                      <td className="py-3 pr-4 font-medium text-gray-100">
                        {alert.title}
                      </td>
                      <td className="py-3 px-3">
                        <AlertBadge severity={alert.severity} pulse />
                      </td>
                      <td className="py-3 px-3 font-mono text-xs text-cyan-300">
                        {alert.source_ip || '—'}
                      </td>
                      <td className="py-3 px-3">
                        <StatusBadge status={alert.status} />
                      </td>
                      <td className="py-3 pl-3 text-right font-mono text-xs text-gray-400">
                        {(() => {
                          try {
                            return format(new Date(alert.created_at), 'MMM dd, HH:mm');
                          } catch {
                            return alert.created_at;
                          }
                        })()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Top Event Sources Bar Chart */}
        <div className="cyber-card p-5">
          <div className="mb-4">
            <h3 className="text-base font-semibold text-white">
              Top Event Sources
            </h3>
            <p className="text-xs text-gray-400">
              Highest-volume source IP addresses
            </p>
          </div>

          {topSources.length === 0 ? (
            <div className="h-64 flex flex-col items-center justify-center text-center border border-dashed border-gray-800 rounded-xl px-4">
              <Activity className="w-8 h-8 text-gray-600 mb-2" />
              <p className="text-sm font-medium text-gray-300">
                No source IP telemetry
              </p>
              <p className="text-xs text-gray-500 mt-1">
                Top talkers and noisy sources will render here once events are ingested.
              </p>
            </div>
          ) : (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={topSources} layout="vertical" margin={{ left: 12 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                  <XAxis type="number" stroke="#64748b" fontSize={11} />
                  <YAxis
                    type="category"
                    dataKey="source_ip"
                    stroke="#94a3b8"
                    fontSize={11}
                    width={105}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0d1424',
                      borderColor: '#1e293b',
                      borderRadius: '0.75rem',
                      color: '#f1f5f9',
                      fontSize: '12px',
                    }}
                  />
                  <Bar
                    dataKey="event_count"
                    name="Events"
                    fill="#10b981"
                    radius={[0, 6, 6, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default Dashboard;
