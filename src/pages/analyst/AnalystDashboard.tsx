import { useCallback, useEffect, useRef, useState } from 'react';
import { Radio, RefreshCw, Terminal } from 'lucide-react';
import { DashboardLayout } from '../../components/StickySidebar';
import { ReportGenerator } from '../../components/ReportGenerator';
import { ThreatCard } from '../../components/ThreatCard';
import { PasswordVerifyModal } from '../../components/PasswordVerifyModal';
import { threatService } from '../../services/threatService';
import { reportService } from '../../services/reportService';
import { extractErrorMessage, getStoredToken } from '../../services/api';
import {
  InterceptedCase,
  NarrationLog,
  ProxyStatusResponse,
  ThreatDecisionAction,
} from '../../types';
import { useToast } from '../../context/ToastContext';

const TABS = [
  { key: 'PENDING', label: 'Pending Action' },
  { key: 'APPROVED', label: 'Approved' },
  { key: 'REJECTED_ALLOWED', label: 'Rejected' },
  { key: 'POSTPONED', label: 'Postponed' },
] as const;

export function AnalystDashboard() {
  const { showToast } = useToast();
  const [activeTab, setActiveTab] = useState<string>('PENDING');
  const [threats, setThreats] = useState<InterceptedCase[]>([]);
  const [loading, setLoading] = useState(true);
  const [proxyStatus, setProxyStatus] = useState<ProxyStatusResponse | null>(null);
  const [statusError, setStatusError] = useState(false);
  const [narrations, setNarrations] = useState<NarrationLog[]>([]);
  const lastLogIdRef = useRef<number>(0);

  const [pendingDecision, setPendingDecision] = useState<{
    item: InterceptedCase;
    action: ThreatDecisionAction;
  } | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadStatusAndThreats = useCallback(async () => {
    setLoading(true);
    try {
      const [statusRes, threatsRes] = await Promise.all([
        threatService.getProxyStatus(),
        threatService.listThreats({ decision_status: activeTab }),
      ]);
      setProxyStatus(statusRes);
      setStatusError(false);
      setThreats(threatsRes);
    } catch (err) {
      setStatusError(true);
      showToast('error', 'Command Center Sync Error', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [activeTab, showToast]);

  useEffect(() => {
    void loadStatusAndThreats();
  }, [loadStatusAndThreats]);

  // SSE Live Agent Narration with Polling Fallback
  useEffect(() => {
    let closed = false;
    let pollTimer: number | null = null;
    let eventSource: EventSource | null = null;

    const pollLogs = async () => {
      try {
        const logs = await threatService.getAgentLogs(lastLogIdRef.current);
        if (!closed && logs.length > 0) {
          lastLogIdRef.current = logs[logs.length - 1].id;
          setNarrations((prev) => [...prev, ...logs].slice(-12));
        }
      } catch {
        // Ignore transient poll errors
      }
    };

    void pollLogs();

    const token = getStoredToken();
    if (token && typeof EventSource !== 'undefined') {
      try {
        eventSource = new EventSource(`/api/agent/stream?token=${encodeURIComponent(token)}`);
        eventSource.addEventListener('narration', (evt) => {
          try {
            const parsed = JSON.parse((evt as MessageEvent).data) as NarrationLog;
            if (parsed.id > lastLogIdRef.current) {
              lastLogIdRef.current = parsed.id;
              setNarrations((prev) => [...prev, parsed].slice(-12));
            }
          } catch {
            // Ignore malformed SSE frame
          }
        });
        eventSource.onerror = () => {
          eventSource?.close();
          if (!closed && pollTimer === null) {
            pollTimer = window.setInterval(() => {
              void pollLogs();
            }, 5000);
          }
        };
      } catch {
        pollTimer = window.setInterval(() => {
          void pollLogs();
        }, 5000);
      }
    } else {
      pollTimer = window.setInterval(() => {
        void pollLogs();
      }, 5000);
    }

    return () => {
      closed = true;
      eventSource?.close();
      if (pollTimer !== null) window.clearInterval(pollTimer);
    };
  }, []);

  const handleConfirmDecision = async (password: string) => {
    if (!pendingDecision) return;
    setSubmitting(true);
    setModalError(null);
    try {
      const updated = await threatService.decideThreat(
        pendingDecision.item.case_id,
        pendingDecision.action,
        password
      );
      showToast(
        'success',
        `Action ${pendingDecision.action} Verified`,
        `Case ${updated.case_id} is now ${updated.decision_status} (File state: ${updated.file_state}).`
      );
      setPendingDecision(null);
      await loadStatusAndThreats();
    } catch (err) {
      setModalError(extractErrorMessage(err, 'Password verification failed.'));
    } finally {
      setSubmitting(false);
    }
  };

  const agentOnline = Boolean(!statusError && proxyStatus?.agent_active && proxyStatus?.gateway_online);

  return (
    <DashboardLayout>
      <div className="space-y-6">
        {/* Top Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-3 flex-wrap">
              <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
                Threat Command Center
              </h1>
              <span
                className={`inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold border ${
                  agentOnline
                    ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30'
                    : 'bg-rose-500/10 text-rose-500 border-rose-500/30'
                }`}
              >
                <span
                  className={`w-2 h-2 rounded-full ${
                    agentOnline ? 'bg-emerald-500 animate-pulse' : 'bg-rose-500'
                  }`}
                />
                {agentOnline ? 'LIVE AGENT ACTIVE' : 'AGENT UNREACHABLE'}
              </span>
              {proxyStatus && (
                <span className="text-[11px] font-mono px-2.5 py-0.5 rounded-lg bg-slate-100 dark:bg-[#1E293B] text-slate-600 dark:text-slate-300">
                  Mode: {proxyStatus.ai_mode} • Pending: {proxyStatus.pending_threats}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Review quarantined threats and authorize firewall containment with password verification.
            </p>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => void loadStatusAndThreats()}
              className="p-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] hover:border-cyan-500/40"
              title="Refresh threat queue"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-500' : ''}`} />
            </button>
            <ReportGenerator
              onExportPdf={() => reportService.exportAnalystThreatsPdf(threats, `Tab: ${activeTab}`)}
              onExportCsv={() => reportService.exportAnalystThreatsCsv(threats)}
            />
          </div>
        </div>

        {/* Live Agent Narration Stream */}
        <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-4 shadow-xs">
          <div className="flex items-center justify-between mb-2">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-cyan-500">
              <Terminal className="w-4 h-4" />
              <span>Live Agentic AI Narration Feed (SSE / Polling)</span>
            </div>
            <Radio className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="max-h-28 overflow-y-auto space-y-1 font-mono text-[11px] bg-slate-50 dark:bg-[#0B1120] rounded-xl p-3 border border-slate-200 dark:border-[#1E293B]">
            {narrations.length === 0 ? (
              <p className="text-slate-400">
                Waiting for proxy transfer events... Use In-Line Proxy Workflow to simulate a file transfer.
              </p>
            ) : (
              narrations.map((n) => (
                <div key={n.id} className="flex items-start gap-2">
                  <span className="text-slate-400 shrink-0">
                    [{new Date(n.timestamp).toLocaleTimeString()}]
                  </span>
                  <span className="text-cyan-500 shrink-0">{n.case_id}</span>
                  <span className="text-amber-500 shrink-0">[{n.stage}]</span>
                  <span className="text-slate-700 dark:text-slate-300">{n.message}</span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Filter Tabs */}
        <div className="flex flex-wrap gap-2 border-b border-slate-200 dark:border-[#1E293B] pb-3">
          {TABS.map((tab) => {
            const active = activeTab === tab.key;
            return (
              <button
                key={tab.key}
                type="button"
                onClick={() => setActiveTab(tab.key)}
                className={`px-4 py-2 rounded-xl text-xs font-bold transition-colors ${
                  active
                    ? 'bg-cyan-600 text-white'
                    : 'bg-white dark:bg-[#111827] border border-slate-200 dark:border-[#1E293B] text-slate-600 dark:text-slate-300 hover:border-cyan-500/40'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* Threat Cards */}
        <div className="space-y-5">
          {loading ? (
            <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-12 text-center text-sm text-slate-400">
              Loading {activeTab} threat cases...
            </div>
          ) : threats.length === 0 ? (
            <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-12 text-center text-sm text-slate-400">
              No cases found in <strong>{activeTab}</strong>. Send transfers through the In-Line
              Proxy Workflow simulator to populate live detections.
            </div>
          ) : (
            threats.map((item) => (
              <ThreatCard
                key={item.case_id}
                item={item}
                onAction={(target, action) => {
                  setModalError(null);
                  setPendingDecision({ item: target, action });
                }}
              />
            ))
          )}
        </div>
      </div>

      <PasswordVerifyModal
        open={Boolean(pendingDecision)}
        title={`Analyst Verification: ${pendingDecision?.action ?? ''}`}
        description={
          pendingDecision?.action === 'APPROVE'
            ? `Approving will permanently block source IP ${pendingDecision.item.src_ip} (HTTP 403 on future transfers) and purge '${pendingDecision.item.filename}' from quarantine.`
            : pendingDecision?.action === 'REJECT'
            ? `Rejecting will add SHA-256 to known_good_hashes, release '${pendingDecision?.item.filename}' from quarantine, and deliver it to ${pendingDecision?.item.dest_ip}.`
            : `Postponing will keep '${pendingDecision?.item.filename ?? ''}' isolated in quarantine with no firewall block for later forensic review.`
        }
        confirmLabel={
          pendingDecision?.action === 'APPROVE'
            ? 'Verify & Block IP'
            : pendingDecision?.action === 'REJECT'
            ? 'Verify & Deliver Safe'
            : 'Verify & Postpone'
        }
        confirmVariant={
          pendingDecision?.action === 'APPROVE'
            ? 'danger'
            : pendingDecision?.action === 'REJECT'
            ? 'success'
            : 'warning'
        }
        passwordLabel="Current Analyst Password"
        errorMessage={modalError}
        submitting={submitting}
        onClose={() => setPendingDecision(null)}
        onConfirm={handleConfirmDecision}
      />
    </DashboardLayout>
  );
}
