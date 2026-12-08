import { useState } from 'react';
import { ArrowRight, Bot, Cpu, Database, Lock, UploadCloud } from 'lucide-react';
import { DashboardLayout } from '../../components/StickySidebar';

interface StageSpec {
  id: number;
  title: string;
  phase: string;
  icon: typeof Cpu;
  description: string;
  inputData: string;
  processingLogic: string;
  outputData: string;
  nextTransition: string;
  exampleTelemetry: Record<string, unknown>;
}

const STAGES: StageSpec[] = [
  {
    id: 1,
    title: '1. Ingestion & SHA-256',
    phase: 'OBSERVE',
    icon: UploadCloud,
    description:
      'Intercepts the incoming file stream from SRC, validates size and disallowed types, sanitizes path characters, checks active firewall blocks, and computes a full 64-char SHA-256 hash.',
    inputData: 'Multipart file bytes, sanitized filename, SRC IP, DEST IP, optional Idempotency-Key.',
    processingLogic:
      'Rejects blocked SRC IPs (HTTP 403), strips directory traversal segments, computes SHA-256 via hashlib, and assigns a unique CASE ID.',
    outputData: 'Unique CASE ID, 64-character SHA-256 digest, normalized transfer metadata.',
    nextTransition: 'Advances automatically to Stage 2: Tiered Hash Lookup.',
    exampleTelemetry: {
      note: 'ILLUSTRATIVE EXAMPLE TELEMETRY (Not a live DB case)',
      case_id: 'CASE-DEMO1024',
      filename: 'quarterly_invoice.pdf',
      file_size: 48210,
      src_ip: '198.51.100.44',
      dest_ip: '10.0.0.50',
      sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    },
  },
  {
    id: 2,
    title: '2. Tiered Hash Lookup',
    phase: 'ORIENT',
    icon: Database,
    description:
      'Queries SQLite threat-intelligence tables (known_good_hashes and known_bad_hashes) before running deep heuristics.',
    inputData: 'SHA-256 digest from Stage 1.',
    processingLogic:
      'Known-good hash -> marks SAFE and delivers to DEST immediately. Known-bad hash (e.g., EICAR) -> marks MALICIOUS (100% confidence, CRITICAL), isolates in quarantine, and enriches via AI pipeline. Unknown hash -> advances to heuristics.',
    outputData: 'Tiered intelligence verdict (Known-Good, Known-Bad, or Unknown).',
    nextTransition: 'Unknown or Known-Bad hashes continue to Stage 3: Static & Dynamic Heuristics.',
    exampleTelemetry: {
      note: 'ILLUSTRATIVE EXAMPLE TELEMETRY (Not a live DB case)',
      lookup_tier: 'KNOWN_BAD_HASHES',
      matched_signature: 'EICAR-Standard-Antivirus-Test-File',
      detection_trigger: 'Known-Bad SHA',
      verdict: 'MALICIOUS',
      quarantined: true,
    },
  },
  {
    id: 3,
    title: '3. Static & Dynamic Heuristics',
    phase: 'ORIENT',
    icon: Cpu,
    description:
      'Executes non-executing static inspection (Shannon entropy, magic-byte validation, suspicious code/macro strings) plus safe behavioral emulation and observed transfer burst/off-hours metadata.',
    inputData: 'Raw file bytes (read-only) + rolling 60-second transfer history for SRC IP.',
    processingLogic:
      'Computes static_score (0-100) and dynamic_score (0-100). High entropy (>7.2) alone does NOT establish maliciousness. Distinguishes observed transfer metadata from inferred static behavior.',
    outputData: 'Static score, dynamic score, entropy, magic-byte comparison, and indicator list.',
    nextTransition: 'Scores & indicators feed Stage 4: Groq LLM Classification.',
    exampleTelemetry: {
      note: 'ILLUSTRATIVE EXAMPLE TELEMETRY (Not a live DB case)',
      static_score: 65,
      dynamic_score: 38,
      shannon_entropy: 7.42,
      detected_magic: 'PE_EXECUTABLE_MZ',
      claimed_extension: '.pdf',
      magic_mismatch: true,
      observed_transfer_metadata: { transfers_last_60s: 2, burst_detected: false },
    },
  },
  {
    id: 4,
    title: '4. Groq LLM Classification',
    phase: 'DECIDE (ADVISORY)',
    icon: Bot,
    description:
      'Submits structured telemetry to Groq llama-3.3-70b-versatile (or deterministic rule-based fallback if GROQ_API_KEY is absent) and validates the JSON response against a strict Pydantic schema and MITRE ATT&CK catalog.',
    inputData: 'Scores, entropy, magic mismatch, inferred behaviors, observed metadata.',
    processingLogic:
      'Generates threat_type, severity, confidence_score, catalog-verified MITRE ATT&CK ID, plain-English reasoning_summary, and structured mitigation_measures (advisory only).',
    outputData: 'Validated AIClassificationResult JSON stored in intercepted_files.',
    nextTransition: 'Suspicious/Malicious cases enter Quarantine -> Stage 5 Human Gate.',
    exampleTelemetry: {
      note: 'ILLUSTRATIVE EXAMPLE TELEMETRY (Not a live DB case)',
      ai_source: 'GROQ_LLAMA_3_3_70B',
      threat_type: 'Disguised Executable',
      severity: 'HIGH',
      confidence_score: 89,
      mitre_attack_id: 'T1036.008',
      mitre_attack_name: 'Masquerading: Masquerade File Type',
      mitigation_measures: ['BLOCK_SRC_IP', 'PURGE_STAGED_FILE'],
    },
  },
  {
    id: 5,
    title: '5. Human-in-the-Loop Password Gate',
    phase: 'ACT (AUTHORIZED)',
    icon: Lock,
    description:
      'Preserves human authority. No firewall block or quarantined file purge occurs until an authenticated Security Analyst enters their password via POST /api/threats/{case_id}/decide.',
    inputData: 'Analyst JWT + bcrypt-verified password + decision (APPROVE, REJECT, POSTPONE).',
    processingLogic:
      'Atomic SQLite transaction verifies role and password, checks valid state transition, and executes APPROVE (block IP + purge), REJECT (whitelist SHA + deliver), or POSTPONE (hold in quarantine).',
    outputData: 'Immutable audit event, updated case state, and enforced firewall policy.',
    nextTransition: 'Pipeline complete. Case archived for SOC reporting and compliance audits.',
    exampleTelemetry: {
      note: 'ILLUSTRATIVE EXAMPLE TELEMETRY (Not a live DB case)',
      decision: 'APPROVE',
      verified_by: 'analyst@securitywarden.io',
      firewall_action: 'SRC IP added to blocked_ips (HTTP 403)',
      quarantine_action: 'PURGED',
    },
  },
];

export function AIProcess() {
  const [selectedId, setSelectedId] = useState<number>(1);
  const current = STAGES.find((s) => s.id === selectedId) || STAGES[0];

  return (
    <DashboardLayout>
      <div className="space-y-6">
        <div>
          <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
            Explainable OODA Pipeline
          </p>
          <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
            Agentic AI Process Explainer
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Click any stage below to inspect inputs, non-executing heuristic logic, and example
            telemetry schemas.
          </p>
        </div>

        {/* Clickable Connected Pipeline */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {STAGES.map((stage, idx) => {
            const Icon = stage.icon;
            const active = stage.id === selectedId;
            return (
              <button
                key={stage.id}
                type="button"
                onClick={() => setSelectedId(stage.id)}
                className={`text-left rounded-2xl border p-4 transition-all relative ${
                  active
                    ? 'border-cyan-500 bg-cyan-500/10 shadow-md shadow-cyan-900/10'
                    : 'border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] hover:border-cyan-500/40'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono font-bold text-cyan-500">
                    {stage.phase}
                  </span>
                  {idx < STAGES.length - 1 && (
                    <ArrowRight className="w-3.5 h-3.5 text-slate-400 hidden lg:block" />
                  )}
                </div>
                <div className="mt-3 flex items-center gap-2.5">
                  <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-500">
                    <Icon className="w-4 h-4" />
                  </div>
                  <span className="font-bold text-xs text-slate-900 dark:text-white">
                    {stage.title}
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Selected Stage Inspector */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-6 space-y-4 shadow-sm">
            <div>
              <span className="text-[11px] font-mono font-bold px-2.5 py-0.5 rounded-full bg-cyan-500/10 text-cyan-500">
                {current.phase}
              </span>
              <h2 className="text-xl font-bold mt-2 text-slate-900 dark:text-white">
                {current.title}
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-300 mt-2 leading-relaxed">
                {current.description}
              </p>
            </div>

            <div className="space-y-3 text-xs">
              <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B]">
                <p className="font-bold text-slate-800 dark:text-slate-200 mb-1">Input Data</p>
                <p className="text-slate-600 dark:text-slate-400">{current.inputData}</p>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B]">
                <p className="font-bold text-slate-800 dark:text-slate-200 mb-1">
                  Processing Logic
                </p>
                <p className="text-slate-600 dark:text-slate-400">{current.processingLogic}</p>
              </div>
              <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B]">
                <p className="font-bold text-slate-800 dark:text-slate-200 mb-1">Output</p>
                <p className="text-slate-600 dark:text-slate-400">{current.outputData}</p>
              </div>
              <div className="p-3.5 rounded-xl bg-emerald-500/5 border border-emerald-500/20">
                <p className="font-bold text-emerald-600 dark:text-emerald-400 mb-1">
                  Next-Stage Transition
                </p>
                <p className="text-slate-700 dark:text-slate-300">{current.nextTransition}</p>
              </div>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-6 flex flex-col justify-between shadow-sm">
            <div>
              <div className="flex items-center justify-between mb-3">
                <h3 className="font-bold text-sm text-slate-900 dark:text-white">
                  Example Telemetry JSON
                </h3>
                <span className="text-[10px] font-semibold px-2.5 py-0.5 rounded-full bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30">
                  Illustrative Sample (Not Live DB Data)
                </span>
              </div>
              <pre className="rounded-xl bg-[#0B1120] text-cyan-300 p-4 text-xs font-mono overflow-x-auto border border-[#1E293B] leading-relaxed">
                {JSON.stringify(current.exampleTelemetry, null, 2)}
              </pre>
            </div>

            <p className="text-xs text-slate-500 dark:text-slate-400 mt-4">
              For live operational records from real ingested files, inspect cases in the{' '}
              <strong>Threat Command Center</strong> or <strong>All Files &amp; Suspicious Explorer</strong>.
            </p>
          </div>
        </div>
      </div>
    </DashboardLayout>
  );
}
