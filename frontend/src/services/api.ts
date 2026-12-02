import axios, { AxiosError, InternalAxiosRequestConfig } from 'axios';

export const TOKEN_STORAGE_KEY = 'sentinelx_access_token';
export const USER_STORAGE_KEY = 'sentinelx_user';

export const API_BASE_URL =
  import.meta.env.VITE_API_URL || 'http://localhost:8000/api/v1';

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use(
  (config: InternalAxiosRequestConfig) => {
    const token = localStorage.getItem(TOKEN_STORAGE_KEY);
    if (token && config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

api.interceptors.response.use(
  (response) => response,
  (error: AxiosError) => {
    if (error.response?.status === 401) {
      const currentPath = window.location.pathname;
      const isAuthRoute =
        currentPath.startsWith('/login') || currentPath.startsWith('/register');

      if (!isAuthRoute) {
        localStorage.removeItem(TOKEN_STORAGE_KEY);
        localStorage.removeItem(USER_STORAGE_KEY);
        window.dispatchEvent(new CustomEvent('sentinelx:unauthorized'));
      }
    }
    return Promise.reject(error);
  }
);

export function isNetworkError(error: unknown): boolean {
  if (!axios.isAxiosError(error)) return false;
  return !error.response || error.code === 'ERR_NETWORK' || error.code === 'ECONNABORTED';
}

export function getErrorMessage(error: unknown, fallback = 'An unexpected error occurred'): string {
  if (axios.isAxiosError(error)) {
    if (!error.response) {
      return 'Unable to connect to the SentinelX backend API. Ensure the server is running at ' + API_BASE_URL;
    }
    const data = error.response.data as { detail?: string | Array<{ msg?: string }>; message?: string } | undefined;
    if (typeof data?.detail === 'string') {
      return data.detail;
    }
    if (Array.isArray(data?.detail) && data.detail.length > 0) {
      return data.detail.map((d) => d.msg || JSON.stringify(d)).join(', ');
    }
    if (typeof data?.message === 'string') {
      return data.message;
    }
    return `Request failed with status ${error.response.status}`;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return fallback;
}

export default api;
