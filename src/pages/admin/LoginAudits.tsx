import { useCallback, useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Search } from 'lucide-react';
import { DashboardLayout } from '../../components/StickySidebar';
import { authService } from '../../services/authService';
import { extractErrorMessage } from '../../services/api';
import { LoginAuditRecord } from '../../types';
import { useToast } from '../../context/ToastContext';

export function LoginAudits() {
  const { showToast } = useToast();
  const [items, setItems] = useState<LoginAuditRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [role, setRole] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [total, setTotal] = useState(0);

  const loadAudits = useCallback(async () => {
    setLoading(true);
    try {
      const res = await authService.listGlobalLogins({
        search,
        role,
        status: statusFilter,
        date_from: dateFrom,
        date_to: dateTo,
        page,
        page_size: 12,
      });
      setItems(res.items);
      setTotalPages(res.total_pages);
      setTotal(res.total);
    } catch (err) {
      showToast('error', 'Audit Load Failed', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [search, role, statusFilter, dateFrom, dateTo, page, showToast]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadAudits();
    }, 180);
    return () => window.clearTimeout(timer);
  }, [loadAudits]);

  return (
    <DashboardLayout>
      <div className="space-y-6">
        <div>
          <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
            Authentication Telemetry
          </p>
          <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
            Global Login Audits
          </h1>
        </div>

        {/* Filters */}
        <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setPage(1);
                setSearch(e.target.value);
              }}
              placeholder="Search email..."
              className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-xs"
            />
          </div>

          <select
            value={role}
            onChange={(e) => {
              setPage(1);
              setRole(e.target.value);
            }}
            className="px-3 py-2 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-xs"
          >
            <option value="ALL">All Roles</option>
            <option value="ADMIN">ADMIN</option>
            <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
            <option value="UNKNOWN">UNKNOWN</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => {
              setPage(1);
              setStatusFilter(e.target.value);
            }}
            className="px-3 py-2 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-xs"
          >
            <option value="ALL">All Statuses</option>
            <option value="SUCCESS">SUCCESS</option>
            <option value="FAILED">FAILED</option>
          </select>

          <input
            type="date"
            value={dateFrom}
            onChange={(e) => {
              setPage(1);
              setDateFrom(e.target.value);
            }}
            className="px-3 py-2 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-xs"
            aria-label="Date from"
          />

          <input
            type="date"
            value={dateTo}
            onChange={(e) => {
              setPage(1);
              setDateTo(e.target.value);
            }}
            className="px-3 py-2 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-xs"
            aria-label="Date to"
          />
        </div>

        {/* Table */}
        <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] overflow-hidden shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 dark:bg-[#0B1120] border-b border-slate-200 dark:border-[#1E293B] text-slate-500 uppercase text-[11px] tracking-wider">
                <tr>
                  <th className="px-4 py-3">Email</th>
                  <th className="px-4 py-3">Role</th>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">IP Address</th>
                  <th className="px-4 py-3">Device / Browser</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-[#1E293B]">
                {loading && items.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                      Loading login audits...
                    </td>
                  </tr>
                ) : items.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-slate-400">
                      No login events match your filters.
                    </td>
                  </tr>
                ) : (
                  items.map((log) => (
                    <tr key={log.id}>
                      <td className="px-4 py-3 font-semibold">{log.user_email}</td>
                      <td className="px-4 py-3 font-mono">{log.role}</td>
                      <td className="px-4 py-3 font-mono text-slate-500">
                        {new Date(log.timestamp).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 font-mono">{log.ip_address}</td>
                      <td className="px-4 py-3 max-w-xs truncate text-slate-500">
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

          <div className="px-4 py-3 border-t border-slate-200 dark:border-[#1E293B] flex items-center justify-between text-xs text-slate-500">
            <span>
              Total Events: <strong>{total}</strong> • Page {page} of {totalPages}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="p-1.5 rounded-lg border border-slate-200 dark:border-[#1E293B] disabled:opacity-40"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="p-1.5 rounded-lg border border-slate-200 dark:border-[#1E293B] disabled:opacity-40"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        </div>
      </div>
    </DashboardLayout>
  );
}
