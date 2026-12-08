import axios from 'axios';

const TOKEN_STORAGE_KEY = 'sw_access_token';

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: () => void): void {
  unauthorizedHandler = handler;
}

export function getStoredToken(): string | null {
  return (
    localStorage.getItem(TOKEN_STORAGE_KEY) ||
    localStorage.getItem('access_token') ||
    localStorage.getItem('token')
  );
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem('access_token');
    localStorage.removeItem('token');
  }
}

export const api = axios.create({
  baseURL: '/api',
  timeout: 25000,
});

api.interceptors.request.use((config) => {
  const token = getStoredToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
    config.headers['X-Auth-Token'] = token;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error?.response?.status;
    const reqUrl: string = error?.config?.url || '';
    const method = (error?.config?.method || 'get').toLowerCase();
    // Do not auto-logout on explicit password verification failures inside modals or login form
    const isPasswordCheckEndpoint =
      reqUrl.includes('/auth/login') ||
      reqUrl.includes('/decide') ||
      (reqUrl.includes('/admin/users') && method !== 'get') ||
      reqUrl.includes('/firewall/unblock');

    if (status === 401 && !isPasswordCheckEndpoint && unauthorizedHandler) {
      unauthorizedHandler();
    }
    return Promise.reject(error);
  }
);

export function extractErrorMessage(err: unknown, fallback = 'An unexpected error occurred.'): string {
  if (axios.isAxiosError(err)) {
    const detail = err.response?.data?.detail;
    if (typeof detail === 'string' && detail.trim()) {
      return detail;
    }
    if (err.message) {
      return err.message;
    }
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return fallback;
}
