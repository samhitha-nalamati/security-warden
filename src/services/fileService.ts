import { api } from './api';
import { FileExplorerStats, InterceptedCase, NarrationLog } from '../types';

export const fileService = {
  async getFileStats(): Promise<FileExplorerStats> {
    const res = await api.get<FileExplorerStats>('/files/stats');
    return res.data;
  },

  async listFiles(params?: {
    filter_type?: string;
    search?: string;
  }): Promise<InterceptedCase[]> {
    const res = await api.get<{ files: InterceptedCase[] }>('/files', { params });
    return res.data.files;
  },

  async getFileDetail(
    caseId: string
  ): Promise<{ case: InterceptedCase; narration_logs: NarrationLog[] }> {
    const res = await api.get<{ case: InterceptedCase; narration_logs: NarrationLog[] }>(
      `/files/${caseId}`
    );
    return res.data;
  },
};
