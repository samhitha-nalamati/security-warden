import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Bot,
  CheckCircle2,
  Cpu,
  FileSearch,
  Lock,
  Radar,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Navbar } from '../components/Navbar';

export function Home() {
  return (
    <div className="min-h-screen flex flex-col bg-[#F8FAFC] dark:bg-[#0B1120]">
      <Navbar />

      <main className="flex-1">
        {/* Hero Section */}
        <section className="relative overflow-hidden border-b border-slate-200 dark:border-[#1E293B]">
          <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top_right,_rgba(6,182,212,0.12),_transparent_55%),radial-gradient(ellipse_at_bottom_left,_rgba(16,185,129,0.08),_transparent_50%)] pointer-events-none" />
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16 lg:py-24 relative">
            <div className="max-w-3xl space-y-6">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/30 text-cyan-600 dark:text-cyan-400 text-xs font-semibold">
                <Radar className="w-3.5 h-3.5 animate-pulse" />
                <span>Autonomous Human-in-the-Loop Security Gateway</span>
              </div>

              <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight text-slate-900 dark:text-white leading-tight">
                Inspect Every Transfer.{' '}
                <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 to-emerald-400">
                  Preserve Human Authority.
                </span>
              </h1>

              <p className="text-base sm:text-lg text-slate-600 dark:text-slate-300 leading-relaxed">
                <strong>Security Warden</strong> operates as an in-line security gateway between{' '}
                <code className="text-cyan-500 font-mono">SRC</code> and{' '}
                <code className="text-emerald-500 font-mono">DEST</code>. It intercepts file
                transfers, computes SHA-256 digests, cross-checks threat intelligence, performs
                non-executing static and behavioral heuristic scans, classifies threats with Groq
                Agentic AI mapped to MITRE ATT&amp;CK, quarantines suspicious payloads, and enforces
                mandatory analyst password verification before any firewall block or file release.
              </p>

              <div className="flex flex-wrap items-center gap-4 pt-2">
                <Link
                  to="/register"
                  className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-sm shadow-lg shadow-cyan-900/20 transition-all"
                >
                  <span>Get Started</span>
                  <ArrowRight className="w-4 h-4" />
                </Link>
                <Link
                  to="/about"
                  className="inline-flex items-center gap-2 px-6 py-3 rounded-xl border border-slate-300 dark:border-[#1E293B] bg-white dark:bg-[#111827] hover:border-cyan-500/50 text-slate-800 dark:text-slate-200 font-semibold text-sm transition-colors"
                >
                  <span>Explore Architecture</span>
                </Link>
              </div>
            </div>

            {/* Capabilities Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mt-14">
              {[
                {
                  icon: FileSearch,
                  title: 'SHA-256 & Heuristics',
                  desc: 'Computes SHA-256 hashes, Shannon entropy, magic-byte validation, and static/behavioral cues without executing payloads.',
                },
                {
                  icon: Bot,
                  title: 'Groq Agentic AI',
                  desc: 'Explains threat classifications, MITRE ATT&CK techniques, and structured mitigation advice with deterministic fallback.',
                },
                {
                  icon: ShieldAlert,
                  title: 'Automatic Quarantine',
                  desc: 'Suspicious files are isolated immediately outside the web root while verified safe transfers reach DEST.',
                },
                {
                  icon: Lock,
                  title: 'Password-Gated Control',
                  desc: 'AI never executes blocks alone. Analysts verify decisions via bcrypt password gates with full audit trails.',
                },
              ].map((card) => {
                const Icon = card.icon;
                return (
                  <div
                    key={card.title}
                    className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white/90 dark:bg-[#111827]/90 p-5 space-y-2.5"
                  >
                    <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-500">
                      <Icon className="w-4 h-4" />
                    </div>
                    <h3 className="font-bold text-sm text-slate-900 dark:text-white">
                      {card.title}
                    </h3>
                    <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                      {card.desc}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Animated Architecture Flow Banner */}
        <section className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-16">
          <div className="rounded-3xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] p-6 sm:p-10 shadow-sm space-y-8">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
                  In-Line Security Pipeline
                </p>
                <h2 className="text-2xl font-bold text-slate-900 dark:text-white mt-1">
                  End-to-End Autonomous Inspection &amp; Human Governance
                </h2>
              </div>
              <span className="inline-flex items-center gap-2 text-xs font-semibold px-3 py-1.5 rounded-full bg-emerald-500/10 text-emerald-500 border border-emerald-500/30">
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-ping" />
                Event-Driven Proxy Active
              </span>
            </div>

            {/* Flow Nodes */}
            <div className="grid grid-cols-1 md:grid-cols-5 gap-3 items-stretch">
              {[
                {
                  step: '01',
                  title: 'SRC',
                  subtitle: 'Origin Endpoint',
                  color: 'border-slate-300 dark:border-slate-700',
                  badge: 'Transfer Initiated',
                },
                {
                  step: '02',
                  title: 'In-Line Proxy',
                  subtitle: 'SHA-256 & Intel',
                  color: 'border-cyan-500/50',
                  badge: 'Staged Inspection',
                },
                {
                  step: '03',
                  title: 'Continuous Agentic AI',
                  subtitle: 'Heuristics + Groq LLM',
                  color: 'border-purple-500/50',
                  badge: 'MITRE Mapping',
                },
                {
                  step: '04',
                  title: 'Analyst Password Gate',
                  subtitle: 'Human Verification',
                  color: 'border-amber-500/50',
                  badge: 'Advisory -> Verified',
                },
                {
                  step: '05',
                  title: 'Firewall Block / DEST',
                  subtitle: 'Enforced Outcome',
                  color: 'border-emerald-500/50',
                  badge: '403 Block or Safe Release',
                },
              ].map((node, idx) => (
                <div
                  key={node.step}
                  className={`relative rounded-2xl border-2 ${node.color} bg-slate-50 dark:bg-[#0B1120] p-4 flex flex-col justify-between`}
                >
                  <div>
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                      <span>STAGE {node.step}</span>
                      {idx < 4 && (
                        <ArrowRight className="w-3.5 h-3.5 text-cyan-500 hidden md:block animate-pulse" />
                      )}
                    </div>
                    <h3 className="font-bold text-sm text-slate-900 dark:text-white mt-2">
                      {node.title}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      {node.subtitle}
                    </p>
                  </div>
                  <span className="mt-3 inline-block text-[10px] font-semibold px-2 py-0.5 rounded bg-slate-200/70 dark:bg-[#1E293B] text-slate-700 dark:text-slate-300 w-fit">
                    {node.badge}
                  </span>
                </div>
              ))}
            </div>

            {/* Dual Branch Comparison: Safe Delivery vs Quarantine */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
              <div className="rounded-2xl border border-emerald-500/30 bg-emerald-500/5 p-5 flex items-start gap-3.5">
                <CheckCircle2 className="w-6 h-6 text-emerald-500 shrink-0 mt-0.5" />
                <div>
                  <h4 className="font-bold text-sm text-emerald-700 dark:text-emerald-400">
                    Safe Delivery Path → DEST
                  </h4>
                  <p className="text-xs text-slate-600 dark:text-slate-300 mt-1 leading-relaxed">
                    Files matching <code className="font-mono">known_good_hashes</code> or passing
                    static and behavioral thresholds without suspicious indicators are marked{' '}
                    <strong>SAFE</strong> and delivered cleanly to <code className="font-mono">DEST</code>.
                  </p>
                </div>
              </div>

              <div className="rounded-2xl border border-rose-500/30 bg-rose-500/5 p-5 flex items-start gap-3.5">
                <Shield className="w-6 h-6 text-rose-500 shrink-0 mt-0.5" />
                <div>
                  <h4 className="font-bold text-sm text-rose-700 dark:text-rose-400">
                    Suspicious File Quarantine → Analyst Password Gate
                  </h4>
                  <p className="text-xs text-slate-600 dark:text-slate-300 mt-1 leading-relaxed">
                    Known-bad hashes or heuristic anomalies are isolated in{' '}
                    <strong>Quarantine</strong> with AI reasoning and MITRE context. Only an
                    authenticated Security Analyst can Approve &amp; Block (HTTP 403), Reject (mark
                    safe), or Postpone.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-200 dark:border-[#1E293B] py-6 text-center text-xs text-slate-500 dark:text-slate-400">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-500" />
            <span>Security Warden — Human-in-the-Loop Agentic AI Gateway</span>
          </div>
          <div className="flex items-center gap-4">
            <span className="inline-flex items-center gap-1">
              <Cpu className="w-3.5 h-3.5 text-emerald-500" />
              SQLite Demonstration Mode (Use Postgres for Production)
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
