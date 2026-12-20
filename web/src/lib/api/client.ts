import axios from 'axios';
import type { Incident } from '@/types/incident';
import type { Threat, ThreatStats } from '@/types/threat';

export type QueryParams = Record<string, string | number | boolean | undefined>;

export type UserRole = 'admin' | 'analyst' | 'viewer' | 'auditor';

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: UserRole;
}

export interface LoginResponse {
  token?: string;
  access_token?: string;
  expires_in?: number;
  user?: AuthUser;
}

export const TOKEN_STORAGE_KEY = 'token';

export const apiClient = axios.create({
  // По умолчанию используем same-origin `/api` (rewrite из next.config.js),
  // чтобы не зашивать адрес бэкенда в клиентский бандл.
  baseURL: process.env.NEXT_PUBLIC_API_URL || '',
  headers: {
    'Content-Type': 'application/json',
  },
});

apiClient.interceptors.request.use((config) => {
  if (typeof window !== 'undefined') {
    const token = localStorage.getItem(TOKEN_STORAGE_KEY);
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
  }
  return config;
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    if (
      typeof window !== 'undefined' &&
      axios.isAxiosError(error) &&
      error.response?.status === 401 &&
      !String(error.config?.url ?? '').includes('/auth/login')
    ) {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      if (window.location.pathname !== '/login') {
        window.location.assign('/login');
      }
    }
    return Promise.reject(error);
  }
);

export const api = {
  incidents: {
    list: (filters?: QueryParams) =>
      apiClient
        .get<Incident[]>('/api/v1/incidents', { params: filters })
        .then((r) => r.data),
    get: (id: string) =>
      apiClient.get<Incident>(`/api/v1/incidents/${encodeURIComponent(id)}`).then((r) => r.data),
    create: (data: Partial<Incident>) =>
      apiClient.post<Incident>('/api/v1/incidents', data).then((r) => r.data),
  },
  threats: {
    list: (filters?: QueryParams) =>
      apiClient.get<Threat[]>('/api/v1/threats', { params: filters }).then((r) => r.data),
    stats: () => apiClient.get<ThreatStats>('/api/v1/threats/stats').then((r) => r.data),
  },
  auth: {
    login: (email: string, password: string) =>
      apiClient
        .post<LoginResponse>('/api/v1/auth/login', { email, password })
        .then((r) => r.data),
    me: () => apiClient.get<AuthUser>('/api/v1/auth/me').then((r) => r.data),
    logout: () => apiClient.post('/api/v1/auth/logout').catch(() => undefined),
  },
};
