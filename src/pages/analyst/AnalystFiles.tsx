import { DashboardLayout } from '../../components/StickySidebar';
import { FileExplorer } from '../../components/FileExplorer';

export function AnalystFiles() {
  return (
    <DashboardLayout>
      <div className="space-y-6">
        <div>
          <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
            Quarantine &amp; Delivery Inspection
          </p>
          <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
            All Files &amp; Suspicious Explorer
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Inspect any intercepted transfer, review heuristic breakdowns, and execute password-gated
            decisions on pending or postponed files.
          </p>
        </div>

        <FileExplorer readOnly={false} />
      </div>
    </DashboardLayout>
  );
}
