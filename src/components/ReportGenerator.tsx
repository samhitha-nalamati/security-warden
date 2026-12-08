import { useState } from 'react';
import { ChevronDown, Download, FileSpreadsheet, FileText } from 'lucide-react';

interface ReportGeneratorProps {
  onExportPdf: () => void;
  onExportCsv: () => void;
  label?: string;
}

export function ReportGenerator({
  onExportPdf,
  onExportCsv,
  label = 'Generate Report',
}: ReportGeneratorProps) {
  const [open, setOpen] = useState(false);

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-semibold border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] hover:border-cyan-500/50 transition-colors shadow-xs"
      >
        <Download className="w-4 h-4 text-cyan-500" />
        <span>{label}</span>
        <ChevronDown className="w-4 h-4 text-slate-400" />
      </button>

      {open && (
        <>
          <div className="fixed inset-0 z-20" onClick={() => setOpen(false)} />
          <div className="absolute right-0 mt-2 w-56 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] shadow-xl z-30 py-1.5">
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onExportPdf();
              }}
              className="w-full px-4 py-2.5 text-left text-sm flex items-center gap-2.5 hover:bg-slate-100 dark:hover:bg-[#1E293B]/60"
            >
              <FileText className="w-4 h-4 text-rose-500" />
              <span>Export PDF Report</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setOpen(false);
                onExportCsv();
              }}
              className="w-full px-4 py-2.5 text-left text-sm flex items-center gap-2.5 hover:bg-slate-100 dark:hover:bg-[#1E293B]/60"
            >
              <FileSpreadsheet className="w-4 h-4 text-emerald-500" />
              <span>Export CSV Data</span>
            </button>
          </div>
        </>
      )}
    </div>
  );
}
