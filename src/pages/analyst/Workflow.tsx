import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  FolderLock,
  Send,
  ShieldBan,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { DashboardLayout } from '../../components/StickySidebar';
import { threatService } from '../../services/threatService';
import { extractErrorMessage } from '../../services/api';
import { InterceptedCase } from '../../types';
import { useToast } from '../../context/ToastContext';

const SWIMLANES = [
  {
    node: 'SRC',
    desc: 'Origin client or upstream transfer endpoint initiating file transmission.',
  },
  {
    node: 'In-Line Proxy',
    desc: 'Terminates transfer at /api/proxy/ingest, checks blocked IPs (403), sanitizes filename, computes SHA-256.',
  },
  {
    node: 'Monitoring Server',
    desc: 'Stores temporary payload outside web root (quarantine_store/) and logs rolling transfer rates.',
  },
  {
    node: 'Agentic AI Engine',
    desc: 'Runs hash intelligence, Shannon entropy, magic-byte check, behavioral heuristics, and Groq/fallback classification.',
  },
  {
    node: 'Analyst Password Gate',
    desc: 'Suspicious files wait in QUARANTINED state until an Analyst authenticates with bcrypt password.',
  },
  {
    node: 'Firewall API / DEST',
    desc: 'Approved threats block SRC IP & purge file; Rejected alerts whitelist SHA & move file to dest_delivery/.',
  },
];

export function Workflow() {
  const { showToast } = useToast();
  const [srcIp, setSrcIp] = useState('192.168.50.25');
  const [destIp, setDestIp] = useState('10.0.0.50');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [preset, setPreset] = useState<'CUSTOM' | 'EICAR' | 'DISGUISED_PDF' | 'SCRIPT' | 'HIGH_ENTROPY_SAFE' | 'BENIGN'>('EICAR');
  const [submitting, setSubmitting] = useState(false);
  const [lastResult, setLastResult] = useState<InterceptedCase | null>(null);

  const buildPresetFile = (): File => {
    if (preset === 'EICAR') {
      const eicar =
        'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
      return new File([eicar], 'eicar_test_payload.txt', { type: 'text/plain' });
    }
    if (preset === 'DISGUISED_PDF') {
      const fakePdf = 'MZ\x90\x00This simulated payload has an MZ executable header disguised as PDF.';
      return new File([fakePdf], 'q4_financial_statement.pdf', { type: 'application/pdf' });
    }
    if (preset === 'SCRIPT') {
      const script =
        'import os, subprocess\nos.system("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=")\n# http://198.51.100.77:8443/c2\n';
      return new File([script], 'update_runner.py', { type: 'text/x-python' });
    }
    if (preset === 'HIGH_ENTROPY_SAFE') {
      // Deterministic pseudo-random high-entropy binary without malicious indicators
      const bytes = new Uint8Array(2048);
      let seed = 1337;
      for (let i = 0; i < bytes.length; i++) {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        bytes[i] = seed % 256;
      }
      return new File([bytes], 'telemetry_blob.bin', { type: 'application/octet-stream' });
    }
    return new File(
      ['Security Warden Sample Safe Configuration v1.0\n'],
      'safe_config.txt',
      { type: 'text/plain' }
    );
  };

  const handleSimulateTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    const uploadFile = preset === 'CUSTOM' ? selectedFile : buildPresetFile();
    if (!uploadFile) {
      showToast('error', 'No File Selected', 'Choose a file or select a demonstration preset.');
      return;
    }

    setSubmitting(true);
    try {
      const fd = new FormData();
      fd.append('file', uploadFile);
      fd.append('src_ip', srcIp.trim());
      fd.append('dest_ip', destIp.trim());

      const res = await threatService.ingestFile(fd);
      setLastResult(res);
      showToast(
        res.detection_status === 'SAFE' ? 'success' : 'info',
        `Transfer Processed (${res.case_id})`,
        `Status: ${res.detection_status} | File State: ${res.file_state}`
      );
    } catch (err) {
      showToast('error', 'Transfer Rejected / Error', extractErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DashboardLayout>
      <div className="space-y-6">
        <div>
          <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
            Network Architecture &amp; Live Simulator
          </p>
          <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
            In-Line Proxy Security Workflow
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Understand how payloads move from SRC through quarantine and human verification to DEST.
          </p>
        </div>

        {/* Swimlane Flowchart */}
        <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-6 space-y-5 shadow-sm">
          <h2 className="font-bold text-sm text-slate-900 dark:text-white">
            Network Swimlane Path
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-6 gap-3">
            {SWIMLANES.map((s, idx) => (
              <div
                key={s.node}
                className="rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] p-3.5 flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-center justify-between text-[10px] font-mono text-cyan-500 mb-1.5">
                    <span>NODE 0{idx + 1}</span>
                    {idx < SWIMLANES.length - 1 && (
                      <ArrowRight className="w-3.5 h-3.5 hidden lg:block" />
                    )}
                  </div>
                  <h3 className="font-bold text-xs text-slate-900 dark:text-white">{s.node}</h3>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                    {s.desc}
                  </p>
                </div>
              </div>
            ))}
          </div>

          {/* 3 Analyst Decisions */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/5 p-4 space-y-1.5">
              <div className="flex items-center gap-2 font-bold text-xs text-rose-500">
                <ShieldBan className="w-4 h-4" />
                <span>APPROVE (Block &amp; Purge)</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300">
                Source IP is added to <code className="font-mono">blocked_ips</code>; quarantined
                file is purged from disk; future transfers from that IP receive HTTP 403.
              </p>
            </div>
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 space-y-1.5">
              <div className="flex items-center gap-2 font-bold text-xs text-emerald-500">
                <ShieldCheck className="w-4 h-4" />
                <span>REJECT (Mark Safe &amp; Deliver)</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300">
                SHA-256 hash is added to <code className="font-mono">known_good_hashes</code>;
                file is released from quarantine and delivered to <code className="font-mono">dest_delivery/</code>.
              </p>
            </div>
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 space-y-1.5">
              <div className="flex items-center gap-2 font-bold text-xs text-amber-500">
                <Clock className="w-4 h-4" />
                <span>POSTPONE (Hold in Quarantine)</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300">
                File remains isolated in <code className="font-mono">quarantine_store/</code>;
                source IP is not blocked; case remains available for later review.
              </p>
            </div>
          </div>

          {/* Quarantine Storage & Simulation Distinction */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] p-4 flex items-start gap-3">
              <FolderLock className="w-5 h-5 text-cyan-500 shrink-0 mt-0.5" />
              <div>
                <p className="font-bold text-slate-900 dark:text-white">
                  Physical Storage &amp; DEST Delivery Gate
                </p>
                <p className="text-slate-600 dark:text-slate-400 mt-1 leading-relaxed">
                  Suspicious payloads are written with randomized UUID filenames to{' '}
                  <code className="font-mono">quarantine_store/</code> (or{' '}
                  <code className="font-mono">/tmp/quarantine_store</code> on Vercel), completely
                  outside the web root. Files reach <code className="font-mono">dest_delivery/</code>{' '}
                  only after deterministic known-good/benign clearance or an authorized Analyst{' '}
                  <strong>REJECT</strong> decision.
                </p>
              </div>
            </div>

            <div className="rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
              <div>
                <p className="font-bold text-amber-700 dark:text-amber-400">
                  Simulated Proxy vs. Production Network Deployment
                </p>
                <p className="text-slate-600 dark:text-slate-300 mt-1 leading-relaxed">
                  The simulator below sends files directly through Security Warden&apos;s real{' '}
                  <code className="font-mono">POST /api/proxy/ingest</code> backend pipeline. It
                  demonstrates full inspection and firewall logic without claiming to intercept
                  arbitrary host or LAN OS-level packets. Production deployments integrate an
                  external reverse proxy / ICAP sensor forwarding streams to this endpoint.
                </p>
              </div>
            </div>
          </div>
        </div>

        {/* Working Transfer Simulator */}
        <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-6 space-y-5 shadow-sm">
          <div>
            <h2 className="font-bold text-base text-slate-900 dark:text-white">
              In-Line Proxy Transfer Simulator
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Transmit a test file or preset payload through{' '}
              <code className="font-mono">POST /api/proxy/ingest</code> to trigger autonomous
              detection automatically.
            </p>
          </div>

          <form onSubmit={handleSimulateTransfer} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-semibold mb-1.5">Source IP (SRC)</label>
                <input
                  type="text"
                  required
                  value={srcIp}
                  onChange={(e) => setSrcIp(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] font-mono text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold mb-1.5">Destination IP (DEST)</label>
                <input
                  type="text"
                  required
                  value={destIp}
                  onChange={(e) => setDestIp(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] font-mono text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold mb-1.5">Simulation Payload</label>
                <select
                  value={preset}
                  onChange={(e) => setPreset(e.target.value as typeof preset)}
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-xs"
                >
                  <option value="EICAR">EICAR Test Signature (Known-Bad)</option>
                  <option value="DISGUISED_PDF">MZ Executable Disguised as .PDF</option>
                  <option value="SCRIPT">Suspicious Encoded PowerShell / C2 Script</option>
                  <option value="HIGH_ENTROPY_SAFE">High-Entropy Binary (No Malicious Cues)</option>
                  <option value="BENIGN">Known-Good Sample Safe Config</option>
                  <option value="CUSTOM">Upload Custom File...</option>
                </select>
              </div>
            </div>

            {preset === 'CUSTOM' && (
              <div className="rounded-xl border border-dashed border-slate-300 dark:border-[#1E293B] p-4 flex items-center gap-3">
                <Upload className="w-5 h-5 text-cyan-500" />
                <input
                  type="file"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  className="text-xs"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold disabled:opacity-50"
            >
              <Send className="w-4 h-4" />
              <span>{submitting ? 'Transmitting via Proxy...' : 'Transmit File Through Gateway'}</span>
            </button>
          </form>

          {lastResult && (
            <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 p-4 text-xs space-y-1.5">
              <div className="flex items-center gap-2 font-bold text-cyan-600 dark:text-cyan-400">
                <CheckCircle2 className="w-4 h-4" />
                <span>
                  Gateway Outcome: {lastResult.case_id} — {lastResult.detection_status} (
                  {lastResult.file_state})
                </span>
              </div>
              <p className="text-slate-600 dark:text-slate-300">
                Trigger: <strong>{lastResult.detection_trigger}</strong> | Threat:{' '}
                <strong>{lastResult.threat_type}</strong> | Severity:{' '}
                <strong>{lastResult.severity}</strong> | Static: {lastResult.static_score}/100 |
                Dynamic: {lastResult.dynamic_score}/100 | Entropy: {lastResult.shannon_entropy}
              </p>
            </div>
          )}
        </div>
      </div>
    </DashboardLayout>
  );
}
