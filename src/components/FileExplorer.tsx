import { useCallback, useEffect, useState } from 'react';
import { Copy, Eye, RefreshCw, Search } from 'lucide-react';
import { fileService } from '../services/fileService';
import { threatService } from '../services/threatService';
import { extractErrorMessage } from '../services/api';
import { FileExplorerStats, InterceptedCase, ThreatDecisionAction } from '../types';
import { useToast } from '../context/ToastContext';
import { FileInvestigationDrawer } from './FileInvestigationDrawer';
import { PasswordVerifyModal } from './PasswordVerifyModal';

interface FileExplorerProps {
  readOnly?: boolean;
}

export function FileExplorer({ readOnly = false }: FileExplorerProps) {
  const { showToast } = useToast();
  const [filterType, setFilterType] = useState<string>('ALL');
  const [search, setSearch] = useState<string>('');
  const [stats, setStats] = useState<FileExplorerStats>({
    all: 0,
    suspicious: 0,
    safe: 0,
    blocked_quarantined: 0,
  });
  const [files, setFiles] = useState<InterceptedCase[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [selected, setSelected] = useState<InterceptedCase | null>(null);

  const [pendingDecision, setPendingDecision] = useState<{
    item: InterceptedCase;
    action: ThreatDecisionAction;
  } | null>(null);
  const [modalError, setModalError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [statsRes, filesRes] = await Promise.all([
        fileService.getFileStats(),
        fileService.listFiles({ filter_type: filterType, search }),
      ]);
      setStats(statsRes);
      setFiles(filesRes);
    } catch (err) {
      showToast('error', 'Failed to Load Files', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [filterType, search, showToast]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      void loadData();
    }, 180);
    return () => window.clearTimeout(timer);
  }, [loadData]);

  const copyHash = async (hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      showToast('success', 'SHA-256 Copied', `${hash.slice(0, 20)}...`);
    } catch {
      showToast('error', 'Clipboard Blocked', 'Unable to copy SHA-256 hash.');
    }
  };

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
        `Decision ${pendingDecision.action} Applied`,
        `Case ${updated.case_id} updated to ${updated.decision_status}.`
      );
      setPendingDecision(null);
      setSelected(updated);
      await loadData();
    } catch (err) {
      setModalError(extractErrorMessage(err, 'Password verification failed.'));
    } finally {
      setSubmitting(false);
    }
  };

  const pills = [
    { key: 'ALL', label: 'All Files', count: stats.all },
    { key: 'SUSPICIOUS', label: 'Only Suspicious Files', count: stats.suspicious },
    { key: 'SAFE', label: 'Safe / Delivered', count: stats.safe },
    { key: 'BLOCKED_QUARANTINED', label: 'Blocked / Quarantined', count: stats.blocked_quarantined },
  ];

  return (
    <div className="space-y-5">
      {/* Filter Pills + Search */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap gap-2">
          {pills.map((pill) => {
            const active = filterType === pill.key;
            return (
              <button
                key={pill.key}
                type="button"
                onClick={() => setFilterType(pill.key)}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold border transition-colors ${
                  active
                    ? 'bg-cyan-600 text-white border-cyan-500'
                    : 'bg-white dark:bg-[#111827] border-slate-200 dark:border-[#1E293B] text-slate-700 dark:text-slate-300 hover:border-cyan-500/40'
                }`}
              >
                <span>{pill.label}</span>
                <span
                  className={`px-1.5 py-0.5 rounded-full text-[10px] ${
                    active
                      ? 'bg-white/20 text-white'
                      : 'bg-slate-100 dark:bg-[#1E293B] text-slate-600 dark:text-slate-300'
                  }`}
                >
                  {pill.count}
                </span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <div className="relative flex-1 sm:w-72">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search filename, SRC/DEST IP, SHA-256..."
              className="w-full pl-9 pr-3 py-2 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] text-xs focus:outline-none focus:ring-2 focus:ring-cyan-500"
            />
          </div>
          <button
            type="button"
            onClick={() => void loadData()}
            className="p-2 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] hover:border-cyan-500/40"
            title="Refresh explorer"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin text-cyan-500' : ''}`} />
          </button>
        </div>
      </div>

      {/* Table */}
      <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-[#0B1120] border-b border-slate-200 dark:border-[#1E293B] text-slate-500 dark:text-slate-400 uppercase tracking-wider text-[11px]">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Filename</th>
                <th className="px-4 py-3">SRC IP → DEST IP</th>
                <th className="px-4 py-3">SHA-256</th>
                <th className="px-4 py-3">Detection Status</th>
                <th className="px-4 py-3">Classification / MITRE</th>
                <th className="px-4 py-3 text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-[#1E293B]">
              {loading && files.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                    Loading intercepted file telemetry...
                  </td>
                </tr>
              ) : files.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                    No intercepted files match the active filter.
                  </td>
                </tr>
              ) : (
                files.map((f) => {
                  const statusClass =
                    f.detection_status === 'MALICIOUS'
                      ? 'bg-rose-500/15 text-rose-500 border-rose-500/30'
                      : f.detection_status === 'SUSPICIOUS'
                      ? 'bg-amber-500/15 text-amber-500 border-amber-500/30'
                      : 'bg-emerald-500/15 text-emerald-500 border-emerald-500/30';

                  return (
                    <tr
                      key={f.case_id}
                      onClick={() => setSelected(f)}
                      className="hover:bg-slate-50 dark:hover:bg-[#1E293B]/40 cursor-pointer transition-colors"
                    >
                      <td className="px-4 py-3 whitespace-nowrap text-slate-500 dark:text-slate-400 font-mono text-[11px]">
                        {new Date(f.created_at).toLocaleString()}
                      </td>
                      <td className="px-4 py-3 font-semibold text-slate-900 dark:text-white">
                        <div>{f.filename}</div>
                        <div className="text-[10px] font-mono text-slate-400">{f.case_id}</div>
                      </td>
                      <td className="px-4 py-3 font-mono whitespace-nowrap">
                        {f.src_ip} → {f.dest_ip}
                      </td>
                      <td
                        className="px-4 py-3 font-mono whitespace-nowrap"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center gap-1.5">
                          <span>{f.sha256.slice(0, 14)}...</span>
                          <button
                            type="button"
                            onClick={() => void copyHash(f.sha256)}
                            className="text-cyan-500 hover:text-cyan-400 p-0.5"
                            title="Copy full SHA-256"
                          >
                            <Copy className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`inline-block px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${statusClass}`}
                        >
                          {f.detection_status} • {f.file_state}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-semibold">{f.threat_type || 'Benign'}</div>
                        <div className="text-[10px] font-mono text-cyan-600 dark:text-cyan-400">
                          {f.mitre_attack_id || 'NONE'}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelected(f);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-[#1E293B] hover:border-cyan-500/50 text-xs font-medium"
                        >
                          <Eye className="w-3.5 h-3.5 text-cyan-500" />
                          <span>Inspect</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <FileInvestigationDrawer
        item={selected}
        readOnly={readOnly}
        onClose={() => setSelected(null)}
        onAction={(item, action) => {
          setModalError(null);
          setPendingDecision({ item, action });
        }}
      />

      <PasswordVerifyModal
        open={Boolean(pendingDecision)}
        title={`Confirm ${pendingDecision?.action ?? ''} Action`}
        description={`Verify your Security Analyst password to execute ${
          pendingDecision?.action ?? ''
        } on ${pendingDecision?.item.case_id ?? ''} (${pendingDecision?.item.filename ?? ''}).`}
        confirmLabel={`Verify & ${pendingDecision?.action ?? 'Execute'}`}
        confirmVariant={
          pendingDecision?.action === 'APPROVE'
            ? 'danger'
            : pendingDecision?.action === 'REJECT'
            ? 'success'
            : 'warning'
        }
        errorMessage={modalError}
        submitting={submitting}
        onClose={() => setPendingDecision(null)}
        onConfirm={handleConfirmDecision}
      />
    </div>
  );
}
