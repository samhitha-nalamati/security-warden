import {
  Bot,
  Check,
  Cpu,
  FileSearch,
  Lock,
  Network,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import { Navbar } from '../components/Navbar';

const FEATURES = [
  {
    icon: Network,
    title: '1. In-Line Proxy Interception',
    desc: 'Every file sent from SRC to DEST passes through the ingestion gateway, preventing uninspected payloads from reaching destination endpoints.',
  },
  {
    icon: FileSearch,
    title: '2. SHA-256 Threat Intelligence',
    desc: 'Computes full 64-character SHA-256 digests and performs tiered lookups against known-good allowlists and known-bad threat signatures (including EICAR).',
  },
  {
    icon: Cpu,
    title: '3. Static & Behavioral Heuristics',
    desc: 'Evaluates Shannon entropy, magic-byte spoofing, suspicious script indicators, credential path references, and rolling-window transfer bursts without executing payloads.',
  },
  {
    icon: Bot,
    title: '4. Agentic AI Threat Classification',
    desc: 'Uses Groq llama-3.3-70b-versatile (with deterministic rule-based fallback) to produce structured JSON verdicts, plain-English explanations, and confidence scores.',
  },
  {
    icon: ShieldCheck,
    title: '5. MITRE ATT&CK Mapping',
    desc: 'Maps detected threats to verified MITRE ATT&CK technique IDs (such as T1486, T1059, T1036.008, T1041) from a maintained reference catalog.',
  },
  {
    icon: Lock,
    title: '6. Human-in-the-Loop Governance',
    desc: 'AI classifications remain strictly advisory. Destructive actions require an authenticated Security Analyst to confirm via bcrypt password verification.',
  },
  {
    icon: ShieldBan,
    title: '7. Automated Firewall Blocking',
    desc: 'Approved threats atomically block the offending source IP (returning HTTP 403 on subsequent transfers) and purge the staged payload from quarantine.',
  },
];

const COMPARISON_ROWS = [
  {
    dimension: 'Detection Methodology',
    av: 'Primarily signature-based & endpoint heuristics',
    sw: 'Tiered SHA-256 intelligence + static/behavioral heuristics + Agentic AI',
  },
  {
    dimension: 'File Inspection',
    av: 'On-host file system scanning after endpoint write',
    sw: 'In-line proxy gateway inspection prior to DEST delivery',
  },
  {
    dimension: 'Behavioral Analysis',
    av: 'Runtime endpoint hooking / sandbox execution',
    sw: 'Safe non-executing static emulation + observed network transfer metadata',
  },
  {
    dimension: 'Threat Classification',
    av: 'Generic signature family labels',
    sw: 'Structured Threat Type, Severity, Confidence Score & Reasoning Summary',
  },
  {
    dimension: 'AI Investigation',
    av: 'Limited or absent in traditional AV engines',
    sw: 'Explainable Groq LLM analysis + live telemetry SOC assistant',
  },
  {
    dimension: 'MITRE ATT&CK Integration',
    av: 'Rarely surfaced per file transfer',
    sw: 'Catalog-validated MITRE ATT&CK technique IDs on every threat card',
  },
  {
    dimension: 'Human Authorization',
    av: 'Automatic silent delete or quarantine',
    sw: 'Mandatory password-verified Analyst Gate (Approve / Reject / Postpone)',
  },
  {
    dimension: 'Firewall Mitigation',
    av: 'Host-level only; disconnected from transfer proxy',
    sw: 'Atomic IP blocklist enforcement (HTTP 403) + Admin soft-unblock',
  },
  {
    dimension: 'Auditability',
    av: 'Local host logs',
    sw: 'Immutable DB audit events, login logs, and exportable PDF/CSV reports',
  },
];

export function About() {
  return (
    <div className="min-h-screen flex flex-col bg-[#F8FAFC] dark:bg-[#0B1120]">
      <Navbar />
      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12 space-y-14">
        <div className="max-w-3xl space-y-3">
          <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
            Platform Architecture
          </p>
          <h1 className="text-3xl sm:text-4xl font-extrabold text-slate-900 dark:text-white">
            Complementary Defense-in-Depth for File Transfers
          </h1>
          <p className="text-sm sm:text-base text-slate-600 dark:text-slate-300 leading-relaxed">
            Security Warden is designed to <strong>complement</strong> endpoint antivirus and EDR
            solutions—not replace all traditional antivirus capabilities. By adding an intelligent,
            human-governed inspection checkpoint at the transfer boundary, SOC teams gain
            explainable triage and verifiable network containment before suspicious files reach
            internal destinations.
          </p>
        </div>

        {/* 7 Feature Cards */}
        <section className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {FEATURES.map((f) => {
            const Icon = f.icon;
            return (
              <div
                key={f.title}
                className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-6 space-y-3 shadow-sm"
              >
                <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-500">
                  <Icon className="w-5 h-5" />
                </div>
                <h2 className="font-bold text-base text-slate-900 dark:text-white">{f.title}</h2>
                <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                  {f.desc}
                </p>
              </div>
            );
          })}
        </section>

        {/* Comparison Table */}
        <section className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] overflow-hidden shadow-sm">
          <div className="px-6 py-5 border-b border-slate-200 dark:border-[#1E293B]">
            <h2 className="text-xl font-bold text-slate-900 dark:text-white">
              Traditional Antivirus vs. Security Warden (Complementary Layers)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Endpoint AV protects local hosts at rest and runtime; Security Warden governs network
              file transfers with Agentic AI triage and human authorization.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs sm:text-sm">
              <thead className="bg-slate-50 dark:bg-[#0B1120] border-b border-slate-200 dark:border-[#1E293B] text-slate-500 dark:text-slate-400 uppercase text-[11px] tracking-wider">
                <tr>
                  <th className="px-6 py-3.5">Capability</th>
                  <th className="px-6 py-3.5">Traditional Antivirus</th>
                  <th className="px-6 py-3.5 text-cyan-600 dark:text-cyan-400">
                    Security Warden Gateway
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-[#1E293B]">
                {COMPARISON_ROWS.map((row) => (
                  <tr key={row.dimension}>
                    <td className="px-6 py-4 font-semibold text-slate-900 dark:text-white">
                      {row.dimension}
                    </td>
                    <td className="px-6 py-4 text-slate-600 dark:text-slate-400">{row.av}</td>
                    <td className="px-6 py-4 text-slate-800 dark:text-slate-200">
                      <span className="inline-flex items-start gap-2">
                        <Check className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                        <span>{row.sw}</span>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </div>
  );
}
