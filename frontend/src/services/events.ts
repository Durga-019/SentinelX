import api from './api';
import type {
  LogFormat,
  LogUploadResult,
  PaginatedResponse,
  SecurityEvent,
  Severity,
  UploadHistoryItem,
} from '../types';

export interface EventFilterParams {
  page?: number;
  page_size?: number;
  event_type?: string;
  severity?: Severity | '';
  source_ip?: string;
  start_date?: string;
  end_date?: string;
  search?: string;
}

function normalizePaginatedEvents(
  data: PaginatedResponse<SecurityEvent> | SecurityEvent[],
  page = 1,
  pageSize = 20
): PaginatedResponse<SecurityEvent> {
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

export async function getEvents(
  params: EventFilterParams = {}
): Promise<PaginatedResponse<SecurityEvent>> {
  const cleanParams = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '')
  );
  const response = await api.get<PaginatedResponse<SecurityEvent> | SecurityEvent[]>(
    '/events',
    { params: cleanParams }
  );
  return normalizePaginatedEvents(response.data, params.page, params.page_size);
}

export async function getEvent(eventId: string): Promise<SecurityEvent> {
  const response = await api.get<SecurityEvent>(`/events/${eventId}`);
  return response.data;
}

export async function uploadLogs(
  file: File,
  format: LogFormat
): Promise<LogUploadResult> {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('log_format', format);

  const response = await api.post<LogUploadResult>('/events/upload', formData, {
    headers: {
      'Content-Type': 'multipart/form-data',
    },
  });
  return response.data;
}

export async function getUploadHistory(): Promise<UploadHistoryItem[]> {
  const response = await api.get<UploadHistoryItem[]>('/events/uploads');
  return response.data;
}
