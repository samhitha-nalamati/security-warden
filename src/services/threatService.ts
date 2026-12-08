import { api } from './api';
import {
  InterceptedCase,
  NarrationLog,
  ProxyStatusResponse,
  ThreatDecisionAction,
} from '../types';

export const threatService = {
  async listThreats(params?: {
    decision_status?: string;
    severity?: string;
    search?: string;
  }): Promise<InterceptedCase[]> {
    const res = await api.get<{ threats: InterceptedCase[] }>('/threats', { params });
    return res.data.threats;
  },

  async getCaseDetail(
    caseId: string
  ): Promise<{ case: InterceptedCase; narration_logs: NarrationLog[] }> {
    const res = await api.get<{ case: InterceptedCase; narration_logs: NarrationLog[] }>(
      `/threats/${caseId}`
    );
    return res.data;
  },

  async decideThreat(
    caseId: string,
    decision: ThreatDecisionAction,
    password: string
  ): Promise<InterceptedCase> {
    const res = await api.post<{ case: InterceptedCase }>(`/threats/${caseId}/decide`, {
      decision,
      password,
    });
    return res.data.case;
  },

  async getProxyStatus(): Promise<ProxyStatusResponse> {
    const res = await api.get<ProxyStatusResponse>('/proxy/status');
    return res.data;
  },

  async getAgentLogs(afterId = 0): Promise<NarrationLog[]> {
    const res = await api.get<{ logs: NarrationLog[] }>('/agent/logs', {
      params: { after_id: afterId },
    });
    return res.data.logs;
  },

  async ingestFile(formData: FormData, idempotencyKey?: string): Promise<InterceptedCase> {
    const res = await api.post<{ case: InterceptedCase }>('/proxy/ingest', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
        ...(idempotencyKey ? { 'X-Idempotency-Key': idempotencyKey } : {}),
      },
    });
    return res.data.case;
  },
};
