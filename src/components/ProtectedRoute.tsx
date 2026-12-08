import React, { useEffect, useRef } from 'react';
import { Navigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { UserRole } from '../types';

interface ProtectedRouteProps {
  allowedRole: UserRole;
  children: React.ReactNode;
}

export function ProtectedRoute({ allowedRole, children }: ProtectedRouteProps) {
  const { user, loading } = useAuth();
  const { showToast } = useToast();
  const notifiedRef = useRef(false);

  const isRoleMismatch = Boolean(!loading && user && user.role !== allowedRole);

  useEffect(() => {
    if (isRoleMismatch && user?.role === 'SECURITY_ANALYST' && allowedRole === 'ADMIN' && !notifiedRef.current) {
      notifiedRef.current = true;
      showToast(
        'denied',
        'Access Denied',
        'Administrator privileges are required to view /admin routes.'
      );
    }
  }, [isRoleMismatch, user, allowedRole, showToast]);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F8FAFC] dark:bg-[#0B1120]">
        <div className="flex items-center gap-3 text-sm text-slate-600 dark:text-slate-400">
          <span className="h-4 w-4 rounded-full border-2 border-cyan-500 border-t-transparent animate-spin" />
          Verifying SOC session...
        </div>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  if (user.role !== allowedRole) {
    const redirectTarget =
      user.role === 'ADMIN' ? '/admin/dashboard' : '/analyst/dashboard';
    return <Navigate to={redirectTarget} replace />;
  }

  return <>{children}</>;
}
