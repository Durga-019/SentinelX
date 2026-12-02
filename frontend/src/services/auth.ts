import api, { TOKEN_STORAGE_KEY, USER_STORAGE_KEY } from './api';
import type { AuthResponse, LoginRequest, RegisterRequest, User } from '../types';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string): void {
  localStorage.setItem(TOKEN_STORAGE_KEY, token);
}

export function removeStoredToken(): void {
  localStorage.removeItem(TOKEN_STORAGE_KEY);
  localStorage.removeItem(USER_STORAGE_KEY);
}

export function getStoredUser(): User | null {
  try {
    const raw = localStorage.getItem(USER_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as User) : null;
  } catch {
    return null;
  }
}

export function setStoredUser(user: User): void {
  localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
}

export async function login(credentials: LoginRequest): Promise<AuthResponse> {
  const response = await api.post<AuthResponse>('/auth/login', credentials);
  const data = response.data;
  if (data.access_token) {
    setStoredToken(data.access_token);
  }
  if (data.user) {
    setStoredUser(data.user);
  }
  return data;
}

export async function register(payload: RegisterRequest): Promise<User> {
  const response = await api.post<User>('/auth/register', payload);
  return response.data;
}

export async function getProfile(): Promise<User> {
  const response = await api.get<User>('/auth/me');
  setStoredUser(response.data);
  return response.data;
}

export async function updateProfile(payload: Partial<Pick<User, 'full_name' | 'username' | 'department'>>): Promise<User> {
  const response = await api.patch<User>('/auth/me', payload);
  setStoredUser(response.data);
  return response.data;
}

export function logout(): void {
  removeStoredToken();
}
