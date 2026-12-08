import { api } from './api';
import { AdminStatsResponse, BlockedIPRecord, LoginAuditRecord, User } from '../types';

export const authService = {
  async getAdminStats(): Promise<AdminStatsResponse> {
    const res = await api.get<AdminStatsResponse>('/admin/stats');
    return res.data;
  },

  async listAnalysts(): Promise<User[]> {
    const res = await api.get<{ users: User[] }>('/admin/users');
    return res.data.users;
  },

  async createAnalyst(payload: {
    name?: string;
    email: string;
    password: string;
    admin_password: string;
  }): Promise<User> {
    const res = await api.post<{ user: User }>('/admin/users', payload);
    return res.data.user;
  },

  async deleteAnalyst(userId: number, adminPassword: string): Promise<void> {
    await api.delete(`/admin/users/${userId}`, {
      data: { admin_password: adminPassword },
    });
  },

  async listAdminBlockedIPs(): Promise<BlockedIPRecord[]> {
    const res = await api.get<{ blocked_ips: BlockedIPRecord[] }>('/admin/firewall/blocked');
    return res.data.blocked_ips;
  },

  async unblockIP(ipAddress: string, adminPassword: string): Promise<void> {
    await api.post('/admin/firewall/unblock', {
      ip_address: ipAddress,
      admin_password: adminPassword,
    });
  },

  async listGlobalLogins(params: {
    search?: string;
    role?: string;
    status?: string;
    date_from?: string;
    date_to?: string;
    page?: number;
    page_size?: number;
  }): Promise<{
    items: LoginAuditRecord[];
    total: number;
    page: number;
    page_size: number;
    total_pages: number;
  }> {
    const res = await api.get('/admin/logins', { params });
    return res.data;
  },

  async listMyLogins(): Promise<{ analyst_email: string; items: LoginAuditRecord[] }> {
    const res = await api.get('/analyst/my-logins');
    return res.data;
  },
};
