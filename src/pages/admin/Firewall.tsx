import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, ShieldCheck, ShieldOff } from 'lucide-react';
import { DashboardLayout } from '../../components/StickySidebar';
import { PasswordVerifyModal } from '../../components/PasswordVerifyModal';
import { authService } from '../../services/authService';
import { extractErrorMessage } from '../../services/api';
import { BlockedIPRecord } from '../../types';
import { useToast } from '../../context/ToastContext';

export function Firewall() {
  const { showToast } = useToast();
  const [records, setRecords] = useState<BlockedIPRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedIP, setSelectedIP] = useState<BlockedIPRecord | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadBlocked = useCallback(async () => {
    setLoading(true);
    try {
      const list = await authService.listAdminBlockedIPs();
      setRecords(list);
    } catch (err) {
      showToast('error', 'Failed to Load Firewall', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    void loadBlocked();
  }, [loadBlocked]);

  const handleConfirmUnblock = async (adminPassword: string) => {
    if (!selectedIP) return;
    setSubmitting(true);
    setVerifyError(null);
    try {
      await authService.unblockIP(selectedIP.ip_address, adminPassword);
      showToast(
        'success',
        'IP Unblocked',
        `${selectedIP.ip_address} unblocked; historical record preserved for audit.`
      );
      setSelectedIP(null);
      await loadBlocked();
    } catch (err) {
      setVerifyError(extractErrorMessage(err, 'Admin password verification failed.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DashboardLayout>
      <div className="space-y-6">
        <div className="flex items-center justify-between gap-4">
          <div>
            <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
              Gateway Containment Policy
            </p>
            <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
              Blocked Firewall IPs
            </h1>
          </div>
          <button
            type="button"
            onClick={() => void loadBlocked()}
            className="p-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] hover:border-cyan-500/40"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-500' : ''}`} />
          </button>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] overflow-hidden shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs sm:text-sm">
              <thead className="bg-slate-50 dark:bg-[#0B1120] border-b border-slate-200 dark:border-[#1E293B] text-slate-500 dark:text-slate-400 uppercase text-[11px] tracking-wider">
                <tr>
                  <th className="px-4 py-3.5">IP Address</th>
                  <th className="px-4 py-3.5">Case ID</th>
                  <th className="px-4 py-3.5">Threat Reason</th>
                  <th className="px-4 py-3.5">Approved By</th>
                  <th className="px-4 py-3.5">Blocked At</th>
                  <th className="px-4 py-3.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-[#1E293B]">
                {loading && records.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                      Loading firewall blocklist...
                    </td>
                  </tr>
                ) : records.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                      No blocked source IPs recorded.
                    </td>
                  </tr>
                ) : (
                  records.map((rec) => (
                    <tr key={rec.id}>
                      <td className="px-4 py-3.5 font-mono font-bold text-slate-900 dark:text-white">
                        {rec.ip_address}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-cyan-500">
                        {rec.case_id || 'MANUAL'}
                      </td>
                      <td className="px-4 py-3.5 text-xs max-w-xs">{rec.threat_reason}</td>
                      <td className="px-4 py-3.5 text-xs">{rec.approved_by_email}</td>
                      <td className="px-4 py-3.5 text-xs font-mono text-slate-500">
                        <div>{new Date(rec.blocked_at).toLocaleString()}</div>
                        {rec.is_active === 0 && rec.unblocked_at && (
                          <div className="text-emerald-500 text-[10px]">
                            Unblocked by {rec.unblocked_by_email} at{' '}
                            {new Date(rec.unblocked_at).toLocaleString()}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3.5 text-right">
                        {rec.is_active === 1 ? (
                          <button
                            type="button"
                            onClick={() => {
                              setVerifyError(null);
                              setSelectedIP(rec);
                            }}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-600 hover:bg-amber-500 text-white"
                          >
                            <ShieldOff className="w-3.5 h-3.5" />
                            <span>Unblock IP</span>
                          </button>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-xs font-semibold text-slate-400">
                            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                            Historical
                          </span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <PasswordVerifyModal
        open={Boolean(selectedIP)}
        title="Verify Admin Password to Unblock IP"
        description={`Confirm your current Admin password to lift the active firewall block for ${
          selectedIP?.ip_address ?? ''
        }. The historical block record will be preserved for audit compliance.`}
        confirmLabel="Verify & Unblock"
        confirmVariant="warning"
        passwordLabel="Current Admin Password"
        errorMessage={verifyError}
        submitting={submitting}
        onClose={() => setSelectedIP(null)}
        onConfirm={handleConfirmUnblock}
      />
    </DashboardLayout>
  );
}
