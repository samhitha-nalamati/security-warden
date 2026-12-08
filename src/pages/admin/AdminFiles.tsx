import { DashboardLayout } from '../../components/StickySidebar';
import { FileExplorer } from '../../components/FileExplorer';

export function AdminFiles() {
  return (
    <DashboardLayout>
      <div className="space-y-6">
        <div>
          <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
            Global Telemetry (Read-Only)
          </p>
          <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
            All Files Explorer
          </h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Inspect all intercepted transfers across analysts. Decision enforcement remains
            restricted to verified Security Analysts.
          </p>
        </div>

        <FileExplorer readOnly={true} />
      </div>
    </DashboardLayout>
  );
}
