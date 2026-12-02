import api from './api';
import type {
  Incident,
  IncidentStatus,
  PaginatedResponse,
  ResponseAction,
  Severity,
} from '../types';

export interface IncidentFilterParams {
  page?: number;
  page_size?: number;
  status?: IncidentStatus | '';
  severity?: Severity | '';
  search?: string;
}

export interface CreateIncidentPayload {
  title: string;
  description: string;
  severity: Severity;
  assigned_to?: string;
  event_ids?: string[];
  alert_ids?: string[];
  tags?: string[];
}

export interface UpdateIncidentPayload {
  title?: string;
  description?: string;
  severity?: Severity;
  status?: IncidentStatus;
  assigned_to?: string;
}

export interface CreateActionPayload {
  action_type: string;
  title: string;
  description: string;
  target?: string;
}

function normalizePaginatedIncidents(
  data: PaginatedResponse<Incident> | Incident[],
  page = 1,
  pageSize = 20
): PaginatedResponse<Incident> {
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

export async function getIncidents(
  params: IncidentFilterParams = {}
): Promise<PaginatedResponse<Incident>> {
  const cleanParams = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '')
  );
  const response = await api.get<PaginatedResponse<Incident> | Incident[]>(
    '/incidents',
    { params: cleanParams }
  );
  return normalizePaginatedIncidents(response.data, params.page, params.page_size);
}

export async function getIncident(incidentId: string): Promise<Incident> {
  const response = await api.get<Incident>(`/incidents/${incidentId}`);
  return response.data;
}

export async function createIncident(
  payload: CreateIncidentPayload
): Promise<Incident> {
  const response = await api.post<Incident>('/incidents', payload);
  return response.data;
}

export async function updateIncident(
  incidentId: string,
  payload: UpdateIncidentPayload
): Promise<Incident> {
  const response = await api.patch<Incident>(`/incidents/${incidentId}`, payload);
  return response.data;
}

export async function deleteIncident(incidentId: string): Promise<void> {
  await api.delete(`/incidents/${incidentId}`);
}

export async function linkEventsToIncident(
  incidentId: string,
  eventIds: string[]
): Promise<Incident> {
  const response = await api.post<Incident>(`/incidents/${incidentId}/events`, {
    event_ids: eventIds,
  });
  return response.data;
}

export async function createResponseAction(
  incidentId: string,
  payload: CreateActionPayload
): Promise<ResponseAction> {
  const response = await api.post<ResponseAction>(
    `/incidents/${incidentId}/actions`,
    payload
  );
  return response.data;
}

export async function approveResponseAction(
  incidentId: string,
  actionId: string
): Promise<ResponseAction> {
  const response = await api.post<ResponseAction>(
    `/incidents/${incidentId}/actions/${actionId}/approve`
  );
  return response.data;
}
