import React, { useState } from 'react';
import { Eye, EyeOff, Lock, ShieldAlert, X } from 'lucide-react';

interface PasswordVerifyModalProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  confirmVariant?: 'danger' | 'success' | 'warning' | 'primary';
  passwordLabel?: string;
  errorMessage?: string | null;
  submitting?: boolean;
  onClose: () => void;
  onConfirm: (password: string) => Promise<void> | void;
}

export function PasswordVerifyModal({
  open,
  title,
  description,
  confirmLabel = 'Verify & Execute',
  confirmVariant = 'primary',
  passwordLabel = 'Enter Your Current Password',
  errorMessage,
  submitting = false,
  onClose,
  onConfirm,
}: PasswordVerifyModalProps) {
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  if (!open) return null;

  const btnClasses =
    confirmVariant === 'danger'
      ? 'bg-rose-600 hover:bg-rose-500 text-white'
      : confirmVariant === 'success'
      ? 'bg-emerald-600 hover:bg-emerald-500 text-white'
      : confirmVariant === 'warning'
      ? 'bg-amber-600 hover:bg-amber-500 text-white'
      : 'bg-cyan-600 hover:bg-cyan-500 text-white';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) return;
    await onConfirm(password);
    setPassword('');
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/65 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] shadow-2xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-[#1E293B] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-amber-500/10 text-amber-500">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">{title}</h3>
          </div>
          <button
            type="button"
            onClick={() => {
              setPassword('');
              onClose();
            }}
            className="p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
            {description}
          </p>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">
              {passwordLabel}
            </label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type={showPassword ? 'text' : 'password'}
                required
                autoFocus
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full pl-9 pr-10 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-sm focus:outline-none focus:ring-2 focus:ring-cyan-500"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                aria-label="Toggle password visibility"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {errorMessage && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {errorMessage}
            </div>
          )}

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={() => {
                setPassword('');
                onClose();
              }}
              className="px-4 py-2 rounded-xl text-sm font-medium border border-slate-200 dark:border-[#1E293B] hover:bg-slate-100 dark:hover:bg-[#1E293B]/60"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || !password}
              className={`px-4 py-2 rounded-xl text-sm font-semibold disabled:opacity-50 transition-colors ${btnClasses}`}
            >
              {submitting ? 'Verifying...' : confirmLabel}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
