import { X, FileDown, ShieldCheck, XCircle, Clock } from 'lucide-react';
import { InterceptedCase, ThreatDecisionAction } from '../types';
import { reportService } from '../services/reportService';

interface FileInvestigationDrawerProps {
  item: InterceptedCase | null;
  readOnly: boolean;
  onClose: () => void;
  onAction?: (item: InterceptedCase, action: ThreatDecisionAction) => void;
}

const FILE_STATE_LABELS: Record<string, string> = {
  DELIVERED: 'Delivered to DEST',
  QUARANTINED: 'Held in Quarantine',
  PURGED: 'Purged',
  BLOCKED: 'Blocked',
};

export function FileInvestigationDrawer({
  item,
  readOnly,
  onClose,
  onAction,
}: FileInvestigationDrawerProps) {
  if (!item) return null;

  const canDecide =
    !readOnly &&
    onAction &&
    (item.decision_status === 'PENDING' || item.decision_status === 'POSTPONED');

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
      <div className="w-full max-w-2xl h-full bg-white dark:bg-[#111827] border-l border-slate-200 dark:border-[#1E293B] shadow-2xl flex flex-col overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-[#1E293B] flex items-center justify-between bg-slate-50 dark:bg-[#0B1120]">
          <div>
            <p className="text-xs font-mono text-cyan-600 dark:text-cyan-400 font-bold">
              {item.case_id}
            </p>
            <h3 className="text-lg font-bold text-slate-900 dark:text-white truncate max-w-md">
              {item.filename}
            </h3>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => reportService.exportCasePdfReport(item)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-200 dark:border-[#1E293B] hover:border-cyan-500/50"
            >
              <FileDown className="w-4 h-4 text-cyan-500" />
              <span>PDF</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-2 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              aria-label="Close drawer"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-6 text-sm">
          {/* State & Metadata */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="p-3 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120]">
              <p className="text-[11px] text-slate-500">Current File State</p>
              <p className="font-bold text-xs mt-1">
                {FILE_STATE_LABELS[item.file_state] || item.file_state}
              </p>
            </div>
            <div className="p-3 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120]">
              <p className="text-[11px] text-slate-500">Detection Trigger</p>
              <p className="font-bold text-xs mt-1">{item.detection_trigger}</p>
            </div>
            <div className="p-3 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120]">
              <p className="text-[11px] text-slate-500">Shannon Entropy</p>
              <p className="font-bold text-xs mt-1">{item.shannon_entropy.toFixed(4)}</p>
            </div>
            <div className="p-3 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120]">
              <p className="text-[11px] text-slate-500">Decision Status</p>
              <p className="font-bold text-xs mt-1">{item.decision_status}</p>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-[#1E293B] p-4 space-y-2 text-xs">
            <div className="flex justify-between">
              <span className="text-slate-500">Network Path</span>
              <span className="font-mono font-semibold">
                {item.src_ip} → {item.dest_ip}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block mb-1">Full SHA-256</span>
              <code className="block font-mono text-[11px] break-all p-2 rounded bg-slate-100 dark:bg-[#0B1120]">
                {item.sha256}
              </code>
            </div>
          </div>

          {/* Classification & MITRE */}
          <div className="rounded-xl border border-slate-200 dark:border-[#1E293B] p-4 space-y-2">
            <h4 className="text-xs font-bold uppercase tracking-wider text-purple-500">
              Threat Classification & MITRE ATT&CK
            </h4>
            <p className="text-sm font-bold">
              {item.threat_type || 'Benign'} ({item.severity || 'LOW'} • {item.confidence_score}%)
            </p>
            <p className="text-xs font-mono text-cyan-600 dark:text-cyan-400">
              {item.mitre_attack_id || 'NONE'} — {item.mitre_attack_name || 'N/A'}
            </p>
            <p className="text-xs text-slate-700 dark:text-slate-300">
              {item.threat_description}
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              {item.reasoning_summary}
            </p>
          </div>

          {/* Static Heuristic Breakdown */}
          <div className="rounded-xl border border-slate-200 dark:border-[#1E293B] p-4 space-y-2 text-xs">
            <div className="flex justify-between items-center">
              <h4 className="font-bold uppercase tracking-wider text-cyan-500">
                Static Heuristic Breakdown
              </h4>
              <span className="font-bold">{item.static_score}/100</span>
            </div>
            <p>
              <strong>Detected Magic Bytes:</strong> {item.static_breakdown?.detected_magic} (Claimed:{' '}
              {item.static_breakdown?.claimed_extension})
            </p>
            <p>
              <strong>Entropy Note:</strong> {item.static_breakdown?.entropy_note}
            </p>
            <div className="flex flex-wrap gap-1.5 pt-1">
              {(item.flagged_indicators || []).map((ind, idx) => (
                <span
                  key={idx}
                  className="font-mono text-[11px] px-2 py-0.5 rounded bg-rose-500/10 text-rose-500 border border-rose-500/20"
                >
                  {ind}
                </span>
              ))}
            </div>
          </div>

          {/* Dynamic / Behavioral Heuristic Breakdown */}
          <div className="rounded-xl border border-slate-200 dark:border-[#1E293B] p-4 space-y-3 text-xs">
            <div className="flex justify-between items-center">
              <h4 className="font-bold uppercase tracking-wider text-amber-500">
                Behavioral & Network Metadata Breakdown
              </h4>
              <span className="font-bold">{item.dynamic_score}/100</span>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B] space-y-1">
              <p className="font-semibold text-slate-800 dark:text-slate-200">
                Observed Transfer Metadata (Score:{' '}
                {item.dynamic_breakdown?.observed_transfer_metadata?.score ?? 0})
              </p>
              <p className="text-slate-500">
                Transfers from {item.src_ip} in 60s window:{' '}
                {item.dynamic_breakdown?.observed_transfer_metadata?.transfers_last_60s_including_current ?? 1}{' '}
                (Burst detected:{' '}
                {item.dynamic_breakdown?.observed_transfer_metadata?.burst_detected ? 'YES' : 'NO'})
              </p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B] space-y-1">
              <p className="font-semibold text-slate-800 dark:text-slate-200">
                Inferred Static Behaviors (No Execution, Score:{' '}
                {item.dynamic_breakdown?.inferred_static_behaviors?.score ?? 0})
              </p>
              <p className="text-slate-500">
                Behaviors:{' '}
                {item.dynamic_breakdown?.inferred_static_behaviors?.behaviors?.join(', ') || 'None'}
              </p>
            </div>
          </div>

          {canDecide && (
            <div className="pt-2 border-t border-slate-200 dark:border-[#1E293B] flex flex-wrap gap-2.5">
              <button
                type="button"
                onClick={() => onAction(item, 'APPROVE')}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-bold bg-rose-600 hover:bg-rose-500 text-white"
              >
                <XCircle className="w-4 h-4" />
                Approve & Block
              </button>
              <button
                type="button"
                onClick={() => onAction(item, 'REJECT')}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-bold bg-emerald-600 hover:bg-emerald-500 text-white"
              >
                <ShieldCheck className="w-4 h-4" />
                Reject (Mark Safe)
              </button>
              <button
                type="button"
                disabled={item.decision_status === 'POSTPONED'}
                onClick={() => onAction(item, 'POSTPONE')}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl text-xs font-bold bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white"
              >
                <Clock className="w-4 h-4" />
                Postpone
              </button>
            </div>
          )}

          {readOnly && (
            <p className="text-xs text-slate-500 italic">
              Administrator view is read-only for investigation decisions.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
