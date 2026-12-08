import React, { useCallback, useEffect, useState } from 'react';
import { Lock, Plus, Trash2, UserCheck, X } from 'lucide-react';
import { DashboardLayout } from '../../components/StickySidebar';
import { PasswordVerifyModal } from '../../components/PasswordVerifyModal';
import { authService } from '../../services/authService';
import { extractErrorMessage } from '../../services/api';
import { User } from '../../types';
import { useToast } from '../../context/ToastContext';

export function UserManagement() {
  const { showToast } = useToast();
  const [analysts, setAnalysts] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);

  const [addOpen, setAddOpen] = useState(false);
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');

  const [verifyAction, setVerifyAction] = useState<
    | { type: 'CREATE'; email: string; password: string }
    | { type: 'DELETE'; user: User }
    | null
  >(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      const list = await authService.listAnalysts();
      setAnalysts(list);
    } catch (err) {
      showToast('error', 'Load Failed', extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [showToast]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  const handleAddFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setVerifyError(null);
    setAddOpen(false);
    setVerifyAction({ type: 'CREATE', email: newEmail.trim(), password: newPassword });
  };

  const handleConfirmAdminPassword = async (adminPassword: string) => {
    if (!verifyAction) return;
    setSubmitting(true);
    setVerifyError(null);

    try {
      if (verifyAction.type === 'CREATE') {
        await authService.createAnalyst({
          email: verifyAction.email,
          password: verifyAction.password,
          admin_password: adminPassword,
        });
        showToast('success', 'Analyst Created', `${verifyAction.email} added as SECURITY_ANALYST.`);
        setNewEmail('');
        setNewPassword('');
      } else {
        await authService.deleteAnalyst(verifyAction.user.id, adminPassword);
        showToast('success', 'Analyst Removed', `${verifyAction.user.email} has been deleted.`);
      }
      setVerifyAction(null);
      await loadUsers();
    } catch (err) {
      setVerifyError(extractErrorMessage(err, 'Admin password verification failed.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <DashboardLayout>
      <div className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <p className="text-xs font-bold uppercase tracking-wider text-cyan-500">
              Identity &amp; RBAC Governance
            </p>
            <h1 className="text-2xl font-extrabold text-slate-900 dark:text-white">
              Security Analyst Management
            </h1>
          </div>
          <button
            type="button"
            onClick={() => setAddOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-sm font-semibold shadow-sm"
          >
            <Plus className="w-4 h-4" />
            <span>+ Add Security Analyst</span>
          </button>
        </div>

        <div className="rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] overflow-hidden shadow-sm">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs sm:text-sm">
              <thead className="bg-slate-50 dark:bg-[#0B1120] border-b border-slate-200 dark:border-[#1E293B] text-slate-500 dark:text-slate-400 uppercase text-[11px] tracking-wider">
                <tr>
                  <th className="px-5 py-3.5">ID</th>
                  <th className="px-5 py-3.5">Email</th>
                  <th className="px-5 py-3.5">Role</th>
                  <th className="px-5 py-3.5">Created At</th>
                  <th className="px-5 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-[#1E293B]">
                {loading ? (
                  <tr>
                    <td colSpan={5} className="px-5 py-10 text-center text-slate-400">
                      Loading Security Analysts...
                    </td>
                  </tr>
                ) : analysts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-5 py-10 text-center text-slate-400">
                      No Security Analysts registered yet.
                    </td>
                  </tr>
                ) : (
                  analysts.map((u) => (
                    <tr key={u.id}>
                      <td className="px-5 py-4 font-mono text-xs">#{u.id}</td>
                      <td className="px-5 py-4 font-semibold text-slate-900 dark:text-white">
                        {u.email}
                      </td>
                      <td className="px-5 py-4">
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-bold bg-cyan-500/15 text-cyan-600 dark:text-cyan-400 border border-cyan-500/30">
                          <Lock className="w-3 h-3" />
                          SECURITY_ANALYST
                        </span>
                      </td>
                      <td className="px-5 py-4 text-xs font-mono text-slate-500">
                        {new Date(u.created_at).toLocaleString()}
                      </td>
                      <td className="px-5 py-4 text-right">
                        <button
                          type="button"
                          onClick={() => {
                            setVerifyError(null);
                            setVerifyAction({ type: 'DELETE', user: u });
                          }}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold text-rose-600 dark:text-rose-400 border border-rose-500/30 hover:bg-rose-500/10"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Delete</span>
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Add Analyst Modal (Email + Password only) */}
      {addOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/65 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] shadow-2xl overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-[#1E293B] flex items-center justify-between">
              <div className="flex items-center gap-2">
                <UserCheck className="w-5 h-5 text-cyan-500" />
                <h3 className="font-bold text-base">Add Security Analyst</h3>
              </div>
              <button
                type="button"
                onClick={() => setAddOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-600"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleAddFormSubmit} className="p-5 space-y-4">
              <p className="text-xs text-slate-500">
                Role is locked to <code className="font-mono text-cyan-500">SECURITY_ANALYST</code>.
                You will be prompted to verify your Admin password next.
              </p>
              <div>
                <label className="block text-xs font-semibold mb-1.5">Analyst Email</label>
                <input
                  type="email"
                  required
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="analyst@securitywarden.io"
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold mb-1.5">Initial Password</label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Min 8 chars, upper, lower, digit, symbol"
                  className="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-sm"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setAddOpen(false)}
                  className="px-4 py-2 rounded-xl text-sm border border-slate-200 dark:border-[#1E293B]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl text-sm font-semibold bg-cyan-600 hover:bg-cyan-500 text-white"
                >
                  Continue to Admin Gate
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <PasswordVerifyModal
        open={Boolean(verifyAction)}
        title="Admin Password Verification"
        description={
          verifyAction?.type === 'CREATE'
            ? `Confirm your current Admin password to create Security Analyst account '${verifyAction.email}'.`
            : `Confirm your current Admin password to delete Security Analyst '${verifyAction?.user.email ?? ''}'. Existing investigation records will be preserved.`
        }
        confirmLabel={verifyAction?.type === 'CREATE' ? 'Create Analyst' : 'Delete Analyst'}
        confirmVariant={verifyAction?.type === 'CREATE' ? 'primary' : 'danger'}
        passwordLabel="Current Admin Password"
        errorMessage={verifyError}
        submitting={submitting}
        onClose={() => setVerifyAction(null)}
        onConfirm={handleConfirmAdminPassword}
      />
    </DashboardLayout>
  );
}
