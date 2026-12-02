import api from './api';
import type {
  Alert,
  AlertTrend,
  DashboardStats,
  SeverityDistribution,
  ThreatIntelResult,
  TopSource,
} from '../types';

export async function getStats(): Promise<DashboardStats> {
  const response = await api.get<DashboardStats>('/dashboard/stats');
  return response.data;
}

export async function getAlertTrends(days = 7): Promise<AlertTrend[]> {
  const response = await api.get<AlertTrend[]>('/dashboard/alert-trends', {
    params: { days },
  });
  return response.data;
}

export async function getSeverityDistribution(): Promise<SeverityDistribution[]> {
  const response = await api.get<SeverityDistribution[]>(
    '/dashboard/severity-distribution'
  );
  return response.data;
}

export async function getRecentAlerts(limit = 5): Promise<Alert[]> {
  const response = await api.get<Alert[]>('/dashboard/recent-alerts', {
    params: { limit },
  });
  return response.data;
}

export async function getTopSources(limit = 6): Promise<TopSource[]> {
  const response = await api.get<TopSource[]>('/dashboard/top-sources', {
    params: { limit },
  });
  return response.data;
}

export async function lookupThreatIntelIp(
  ipAddress: string
): Promise<ThreatIntelResult> {
  const response = await api.get<ThreatIntelResult>(
    `/threat-intel/ip/${encodeURIComponent(ipAddress)}`
  );
  return response.data;
}
