import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  FileCheck2,
  RefreshCw,
  ShieldBan,
  Users,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { DashboardLayout } from '../../components/StickySidebar';
import { ReportGenerator } from '../../components/ReportGenerator';
import { authService } from '../../services/authService';
import { reportService } from '../../services/reportService';
import { extractErrorMessage } from '../../services/api';
import { AdminStatsResponse } from '../../types';
import { useToast } from '../../context/ToastContext';

const SEVERITY_COLORS: Record<string, string> = {
  LOW: '#06B6D4',
  MEDIUM: '#F59E0B',
  HIGH: '#F97316',
  CRITICAL: '#EF4444',
};

export function AdminDashboard() {
  const { showToast } = useToast();
  const [stats, setStats] = useState<AdminStatsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadStats = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await authService.getAdminStats();
      setStats(data);
    } catch (err) {
      const msg = extractErrorMessage(err, 'Failed to load Admin analytics.');
      setError(msg);
      showToast('error', 'Analytics Error', msg);
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    void loadStats();
  }, [loadStats]);

  return (
    <DashboardLayout>
      <div className="space-y-6">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
              Administrator Command
            </p>
            <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
              Network &amp; Threat Overview
            </h1>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => void loadStats()}
              className="p-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] hover:border-cyan-500/40"
              title="Refresh analytics"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-500' : ''}`} />
            </button>
            {stats && (
              <ReportGenerator
                onExportPdf={() => reportService.exportAdminPdfReport(stats)}
                onExportCsv={() => reportService.exportAdminCsvReport(stats)}
              />
            )}
          </div>
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-500">
            {error}
          </div>
        )}

        {/* KPI Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[
            {
              label: 'Total Files Inspected',
              value: stats?.kpis.total_files_inspected ?? 0,
              icon: FileCheck2,
              accent: 'text-cyan-500 bg-cyan-500/10 border-cyan-500/20',
            },
            {
              label: 'Overall Threats Detected',
              value: stats?.kpis.total_threats_detected ?? 0,
              icon: AlertOctagon,
              accent: 'text-rose-500 bg-rose-500/10 border-rose-500/20',
            },
            {
              label: 'Blocked Source IPs',
              value: stats?.kpis.active_blocked_ips ?? 0,
              icon: ShieldBan,
              accent: 'text-amber-500 bg-amber-500/10 border-amber-500/20',
            },
            {
              label: 'Active Security Analysts',
              value: stats?.kpis.active_security_analysts ?? 0,
              icon: Users,
              accent: 'text-emerald-500 bg-emerald-500/10 border-emerald-500/20',
            },
          ].map((kpi) => {
            const Icon = kpi.icon;
            return (
              <div
                key={kpi.label}
                className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-5 flex items-center justify-between shadow-xs"
              >
                <div>
                  <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    {kpi.label}
                  </p>
                  <p className="text-3xl font-extrabold mt-1 text-slate-900 dark:text-white">
                    {loading && !stats ? '—' : kpi.value}
                  </p>
                </div>
                <div className={`p-3 rounded-xl border ${kpi.accent}`}>
                  <Icon className="w-5 h-5" />
                </div>
              </div>
            );
          })}
        </div>

        {/* Charts Row */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Area Chart */}
          <div className="lg:col-span-2 rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-5 shadow-xs">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h2 className="font-bold text-sm text-slate-900 dark:text-white">
                  Network Traffic &amp; Threats Over Time
                </h2>
                <p className="text-xs text-slate-500">
                  Hourly DB aggregation of intercepted transfers vs. detected threats
                </p>
              </div>
              <Activity className="w-4 h-4 text-cyan-500" />
            </div>
            <div className="h-64">
              {stats && stats.traffic_series.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={stats.traffic_series}>
                    <defs>
                      <linearGradient id="transfersGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#06B6D4" stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="threatsGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#EF4444" stopOpacity={0.35} />
                        <stop offset="95%" stopColor="#EF4444" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                    <XAxis dataKey="time" tick={{ fontSize: 10 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 10 }} />
                    <Tooltip />
                    <Area
                      type="monotone"
                      dataKey="transfers"
                      name="Transfers"
                      stroke="#06B6D4"
                      fill="url(#transfersGrad)"
                    />
                    <Area
                      type="monotone"
                      dataKey="threats"
                      name="Threats"
                      stroke="#EF4444"
                      fill="url(#threatsGrad)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-400">
                  No transfer activity recorded yet. Send files via the In-Line Proxy Simulator.
                </div>
              )}
            </div>
          </div>

          {/* Severity Donut */}
          <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-5 shadow-xs">
            <h2 className="font-bold text-sm text-slate-900 dark:text-white">
              Threat Severity Distribution
            </h2>
            <p className="text-xs text-slate-500 mb-3">LOW, MEDIUM, HIGH, CRITICAL</p>
            <div className="h-52">
              {stats && stats.severity_distribution.some((d) => d.value > 0) ? (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={stats.severity_distribution}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={48}
                      outerRadius={78}
                      paddingAngle={3}
                    >
                      {stats.severity_distribution.map((entry) => (
                        <Cell
                          key={entry.name}
                          fill={SEVERITY_COLORS[entry.name] || '#64748B'}
                        />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-400">
                  No threat severity records yet.
                </div>
              )}
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs mt-2">
              {(stats?.severity_distribution || []).map((s) => (
                <div key={s.name} className="flex items-center justify-between px-2">
                  <span className="flex items-center gap-1.5">
                    <span
                      className="w-2.5 h-2.5 rounded-full"
                      style={{ backgroundColor: SEVERITY_COLORS[s.name] }}
                    />
                    {s.name}
                  </span>
                  <span className="font-bold">{s.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Mitigation Decisions Bar Chart */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-5 shadow-xs">
            <h2 className="font-bold text-sm text-slate-900 dark:text-white">
              Analyst Mitigation Decisions
            </h2>
            <p className="text-xs text-slate-500 mb-4">APPROVED, REJECTED, POSTPONED</p>
            <div className="h-56">
              {stats ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={stats.mitigation_decisions}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                    <XAxis dataKey="decision" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="count" name="Cases" radius={[6, 6, 0, 0]} fill="#06B6D4" />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-400">
                  Loading...
                </div>
              )}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-5 shadow-xs space-y-3">
            <h2 className="font-bold text-sm text-slate-900 dark:text-white">
              Recent Governance &amp; Audit Events
            </h2>
            <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
              {stats?.recent_audit_events && stats.recent_audit_events.length > 0 ? (
                stats.recent_audit_events.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] p-3 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-cyan-500">{ev.event_type}</span>
                      <span className="text-[10px] text-slate-400">
                        {new Date(ev.timestamp).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-slate-700 dark:text-slate-300 mt-1">{ev.summary}</p>
                  </div>
                ))
              ) : (
                <p className="text-xs text-slate-400 py-8 text-center">
                  No governance events recorded yet.
                </p>
              )}
            </div>
          </div>
        </div>

        <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 px-4 py-3 text-xs text-amber-700 dark:text-amber-300">
          <strong>Deployment Note:</strong> Local and demonstration environments use SQLite (
          <code className="font-mono">./security_warden.db</code> locally or ephemeral{' '}
          <code className="font-mono">/tmp/security_warden.db</code> on Vercel serverless). Production
          deployments require an external persistent database such as PostgreSQL and rotated
          credentials.
        </div>
      </div>
    </DashboardLayout>
  );
}
