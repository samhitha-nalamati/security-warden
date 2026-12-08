import { useState } from 'react';
import {
  AlertTriangle,
  Bot,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  FileDown,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { InterceptedCase, ThreatDecisionAction } from '../types';
import { reportService } from '../services/reportService';
import { useToast } from '../context/ToastContext';

interface ThreatCardProps {
  item: InterceptedCase;
  onAction: (item: InterceptedCase, action: ThreatDecisionAction) => void;
}

export function ThreatCard({ item, onAction }: ThreatCardProps) {
  const { showToast } = useToast();
  const [copied, setCopied] = useState(false);

  const canDecide =
    item.decision_status === 'PENDING' || item.decision_status === 'POSTPONED';

  const copyHash = async () => {
    try {
      await navigator.clipboard.writeText(item.sha256);
      setCopied(true);
      showToast('success', 'SHA-256 Copied', item.sha256);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      showToast('error', 'Copy Failed', 'Clipboard access is restricted.');
    }
  };

  const severityBadge =
    item.severity === 'CRITICAL'
      ? 'bg-rose-500/15 text-rose-500 border-rose-500/40'
      : item.severity === 'HIGH'
      ? 'bg-orange-500/15 text-orange-500 border-orange-500/40'
      : item.severity === 'MEDIUM'
      ? 'bg-amber-500/15 text-amber-500 border-amber-500/40'
      : 'bg-cyan-500/15 text-cyan-500 border-cyan-500/40';

  return (
    <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] shadow-sm overflow-hidden">
      {/* Card Header */}
      <div className="px-5 py-3.5 border-b border-slate-200 dark:border-[#1E293B] bg-slate-50/70 dark:bg-[#0B1120]/60 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <span className="font-mono text-xs font-bold px-2.5 py-1 rounded-lg bg-slate-200/80 dark:bg-[#1E293B] text-slate-800 dark:text-slate-200">
            {item.case_id}
          </span>
          <h3 className="text-sm font-bold text-slate-900 dark:text-white truncate">
            {item.filename}
          </h3>
          <span
            className={`text-[11px] font-bold px-2.5 py-0.5 rounded-full border ${severityBadge}`}
          >
            {item.severity || 'LOW'}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs font-semibold px-2.5 py-1 rounded-full bg-slate-100 dark:bg-[#1E293B] text-slate-600 dark:text-slate-300">
            State: {item.file_state} • {item.decision_status}
          </span>
          <button
            type="button"
            onClick={() => reportService.exportCasePdfReport(item)}
            title="Download Case PDF"
            className="p-2 rounded-lg border border-slate-200 dark:border-[#1E293B] hover:border-cyan-500/50 text-slate-600 dark:text-slate-300"
          >
            <FileDown className="w-4 h-4 text-cyan-500" />
          </button>
        </div>
      </div>

      {/* Three Clearly Separated Sections */}
      <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-[#1E293B]">
        {/* Section A: Threat Detection */}
        <div className="p-5 space-y-3">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-cyan-600 dark:text-cyan-400">
            <ShieldAlert className="w-4 h-4" />
            <span>Section A: Threat Detection</span>
          </div>

          <div className="text-xs space-y-2">
            <div className="flex justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Network Flow</span>
              <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                {item.src_ip} → {item.dest_ip}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Detection Trigger</span>
              <span className="font-semibold text-amber-600 dark:text-amber-400">
                {item.detection_trigger}
              </span>
            </div>
            <div>
              <div className="flex items-center justify-between text-slate-500 dark:text-slate-400 mb-1">
                <span>SHA-256 Digest</span>
                <button
                  type="button"
                  onClick={copyHash}
                  className="inline-flex items-center gap-1 text-[11px] text-cyan-600 dark:text-cyan-400 hover:underline"
                >
                  {copied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                  {copied ? 'Copied' : 'Copy Hash'}
                </button>
              </div>
              <p className="font-mono text-[11px] break-all bg-slate-100 dark:bg-[#0B1120] p-2 rounded-lg border border-slate-200 dark:border-[#1E293B]">
                {item.sha256}
              </p>
            </div>

            <div className="grid grid-cols-3 gap-2 pt-1">
              <div className="rounded-lg bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B] p-2 text-center">
                <p className="text-[10px] text-slate-500">Static Score</p>
                <p className="text-sm font-bold">{item.static_score}/100</p>
              </div>
              <div className="rounded-lg bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B] p-2 text-center">
                <p className="text-[10px] text-slate-500">Dynamic Score</p>
                <p className="text-sm font-bold">{item.dynamic_score}/100</p>
              </div>
              <div className="rounded-lg bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B] p-2 text-center">
                <p className="text-[10px] text-slate-500">Entropy</p>
                <p className="text-sm font-bold">{item.shannon_entropy.toFixed(2)}</p>
              </div>
            </div>

            <div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mb-1">Flagged Clues</p>
              <div className="flex flex-wrap gap-1.5">
                {item.flagged_indicators.length > 0 ? (
                  item.flagged_indicators.slice(0, 6).map((ind, idx) => (
                    <span
                      key={idx}
                      className="text-[10px] font-mono px-2 py-0.5 rounded bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/20"
                    >
                      {ind}
                    </span>
                  ))
                ) : (
                  <span className="text-[11px] text-slate-400">None</span>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Section B: Threat Classification (AI Advisory) */}
        <div className="p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-purple-600 dark:text-purple-400">
              <Bot className="w-4 h-4" />
              <span>Section B: AI Classification</span>
            </div>
            <span className="text-[10px] font-semibold px-2 py-0.5 rounded bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/20">
              {item.ai_source}
            </span>
          </div>

          <div className="text-xs space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Threat Type</span>
              <span className="font-bold text-slate-900 dark:text-white">
                {item.threat_type || 'Unclassified'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">MITRE ATT&CK</span>
              <span className="font-mono font-semibold text-cyan-600 dark:text-cyan-400 text-right">
                {item.mitre_attack_id || 'NONE'} — {item.mitre_attack_name || 'N/A'}
              </span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">Confidence</span>
              <span className="font-bold text-emerald-600 dark:text-emerald-400">
                {item.confidence_score}%
              </span>
            </div>

            <div className="rounded-xl bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B] p-3 space-y-1.5">
              <p className="font-semibold text-slate-800 dark:text-slate-200">
                {item.threat_description}
              </p>
              <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                {item.reasoning_summary}
              </p>
            </div>
          </div>
        </div>

        {/* Section C: Mitigation Measures & Human-Verified Controls */}
        <div className="p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-emerald-600 dark:text-emerald-400">
              <AlertTriangle className="w-4 h-4" />
              <span>Section C: Mitigation & Human Gate</span>
            </div>

            <div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mb-1.5">
                AI-Recommended Actions (Advisory Only)
              </p>
              <div className="flex flex-wrap gap-1.5">
                {item.mitigation_measures.map((m) => (
                  <span
                    key={m}
                    className="text-[11px] font-mono px-2.5 py-1 rounded-lg bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/30"
                  >
                    {m}
                  </span>
                ))}
              </div>
            </div>

            {item.verified_by_email && (
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs space-y-1">
                <p className="font-semibold text-emerald-600 dark:text-emerald-400">
                  Human Verification Recorded
                </p>
                <p className="text-slate-700 dark:text-slate-300">
                  Analyst: <span className="font-mono">{item.verified_by_email}</span>
                </p>
                <p className="text-slate-500 dark:text-slate-400">
                  Timestamp: {item.verified_at}
                </p>
              </div>
            )}
          </div>

          {canDecide ? (
            <div className="space-y-2 pt-2">
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Requires Analyst Password Verification:
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-1 xl:grid-cols-3 gap-2">
                <button
                  type="button"
                  onClick={() => onAction(item, 'APPROVE')}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-rose-600 hover:bg-rose-500 text-white transition-colors"
                >
                  <XCircle className="w-3.5 h-3.5" />
                  <span>Approve & Block</span>
                </button>
                <button
                  type="button"
                  onClick={() => onAction(item, 'REJECT')}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-emerald-600 hover:bg-emerald-500 text-white transition-colors"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Reject (Safe)</span>
                </button>
                <button
                  type="button"
                  onClick={() => onAction(item, 'POSTPONE')}
                  disabled={item.decision_status === 'POSTPONED'}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white transition-colors"
                >
                  <Clock className="w-3.5 h-3.5" />
                  <span>Postpone</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 pt-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-500" />
              <span>Decision finalized ({item.decision_status}).</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
