import api from './api';
import type {
  AIExplanationData,
  Alert,
  AlertStatus,
  PaginatedResponse,
  Severity,
} from '../types';

export interface AlertFilterParams {
  page?: number;
  page_size?: number;
  severity?: Severity | '';
  status?: AlertStatus | '';
  search?: string;
  start_date?: string;
  end_date?: string;
  sort_by?: string;
  sort_order?: 'asc' | 'desc';
}

export interface AlertUpdatePayload {
  status?: AlertStatus;
  assigned_to?: string;
  severity?: Severity;
  notes?: string;
}

function normalizePaginatedAlerts(
  data: PaginatedResponse<Alert> | Alert[],
  page = 1,
  pageSize = 20
): PaginatedResponse<Alert> {
  if (Array.isArray(data)) {
    return {
      items: data,
      total: data.length,
      page,
      page_size: pageSize,
      total_pages: Math.max(1, Math.ceil(data.length / pageSize)),
    };
  }
  return data;
}

export async function getAlerts(
  params: AlertFilterParams = {}
): Promise<PaginatedResponse<Alert>> {
  const cleanParams = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '')
  );
  const response = await api.get<PaginatedResponse<Alert> | Alert[]>('/alerts', {
    params: cleanParams,
  });
  return normalizePaginatedAlerts(response.data, params.page, params.page_size);
}

export async function getAlert(alertId: string): Promise<Alert> {
  const response = await api.get<Alert>(`/alerts/${alertId}`);
  return response.data;
}

export async function updateAlert(
  alertId: string,
  payload: AlertUpdatePayload
): Promise<Alert> {
  const response = await api.patch<Alert>(`/alerts/${alertId}`, payload);
  return response.data;
}

export async function bulkUpdateAlerts(
  alertIds: string[],
  payload: AlertUpdatePayload
): Promise<void> {
  await api.post('/alerts/bulk-update', { alert_ids: alertIds, ...payload });
}

export async function getAlertExplanation(
  alertId: string,
  regenerate = false
): Promise<AIExplanationData> {
  const response = await api.post<AIExplanationData>(
    `/alerts/${alertId}/explain`,
    { regenerate }
  );
  return response.data;
}
