import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { DashboardLayout } from '../../components/StickySidebar';
import { authService } from '../../services/authService';
import { extractErrorMessage } from '../../services/api';
import { LoginAuditRecord } from '../../types';
import { useToast } from '../../context/ToastContext';

export function MyLogins() {
  const { showToast } = useToast();
  const [items, setItems] = useState<LoginAuditRecord[]>([]);
  const [analystEmail, setAnalystEmail] = useState('');
  const [loading, setLoading] = useState(true);

  const loadMyLogins = async () => {
    setLoading(true);
    try {
      const res = await authService.listMyLogins();
      setItems(res.items);
      setAnalystEmail(res.analyst_email);
    } catch (err) {
      showToast('error', 'Failed to Load History', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadMyLogins();
  }, []);

  return (
    <DashboardLayout>
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <div>
            <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
              JWT-Scoped Authentication Audit
            </p>
            <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
              My Login History
            </h1>
            {analystEmail && (
              <p className="text-xs text-slate-500 mt-1">
                Showing login records strictly for <span className="font-mono">{analystEmail}</span>.
              </p>
            )}
          </div>

          <button
            type="button"
            onClick={() => void loadMyLogins()}
            className="p-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] hover:border-cyan-500/40"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-500' : ''}`} />
          </button>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] overflow-hidden shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-[#0B1120] border-b border-slate-200 dark:border-[#1E293B] text-slate-500 uppercase text-[11px] tracking-wider">
                <tr>
                  <th className="px-4 py-3.5">Timestamp</th>
                  <th className="px-4 py-3.5">IP Address</th>
                  <th className="px-4 py-3.5">Browser / Device</th>
                  <th className="px-4 py-3.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-[#1E293B]">
                {loading ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-10 text-center text-slate-400">
                      Loading your authentication logs...
                    </td>
                  </tr>
                ) : items.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-10 text-center text-slate-400">
                      No login events found for your account.
                    </td>
                  </tr>
                ) : (
                  items.map((log) => (
                    <tr key={log.id}>
                      <td className="px-4 py-3 font-mono text-slate-500">
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 font-mono">{log.ip_address}</td>
                      <td className="px-4 py-3 max-w-md truncate text-slate-600 dark:text-slate-300">
                        {log.user_agent}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${
                            log.status === 'SUCCESS'
                              ? 'bg-emerald-500/15 text-emerald-500 border-emerald-500/30'
                              : 'bg-rose-500/15 text-rose-500 border-rose-500/30'
                          }`}
                        >
                          {log.status}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </DashboardLayout>
  );
}
