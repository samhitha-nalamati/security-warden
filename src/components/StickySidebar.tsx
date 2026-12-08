import React, { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileSearch,
  FolderKanban,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Radar,
  Shield,
  ShieldBan,
  Sun,
  Users,
  Workflow,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { ChatbotWidget } from './ChatbotWidget';

interface NavItem {
  label: string;
  to: string;
  icon: React.ComponentType<{ className?: string }>;
}

const ADMIN_NAV: NavItem[] = [
  { label: 'Network & Threat Overview', to: '/admin/dashboard', icon: LayoutDashboard },
  { label: 'User Management', to: '/admin/users', icon: Users },
  { label: 'All Files Explorer', to: '/admin/files', icon: FolderKanban },
  { label: 'Blocked Firewall IPs', to: '/admin/firewall', icon: ShieldBan },
  { label: 'Global Login Audits', to: '/admin/logins', icon: History },
];

const ANALYST_NAV: NavItem[] = [
  { label: 'Threat Command Center', to: '/analyst/dashboard', icon: Activity },
  { label: 'All Files & Suspicious', to: '/analyst/files', icon: FileSearch },
  { label: 'Agentic AI Process', to: '/analyst/ai-process', icon: Cpu },
  { label: 'In-Line Proxy Workflow', to: '/analyst/workflow', icon: Workflow },
  { label: 'My Login History', to: '/analyst/my-logins', icon: History },
];

export function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { showToast } = useToast();
  const location = useLocation();
  const navigate = useNavigate();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const navItems = user?.role === 'ADMIN' ? ADMIN_NAV : ANALYST_NAV;

  const handleLogout = async () => {
    await logout();
    showToast('info', 'Signed Out', 'Your SOC session has been terminated.');
    navigate('/login');
  };

  const sidebarContent = (isMobile = false) => (
    <div className="flex flex-col justify-between h-full">
      <div>
        {/* Brand Header */}
        <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200 dark:border-[#1E293B]">
          <Link to="/" className="flex items-center gap-2.5 min-w-0">
            <div className="relative flex items-center justify-center w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-500 shrink-0">
              <Shield className="w-5 h-5" />
              <Radar className="w-3 h-3 absolute -bottom-0.5 -right-0.5 text-emerald-400" />
            </div>
            {(!collapsed || isMobile) && (
              <div className="truncate">
                <p className="font-bold text-sm text-slate-900 dark:text-white truncate">
                  Security Warden
                </p>
                <p className="text-[10px] uppercase tracking-wider text-cyan-600 dark:text-cyan-400 font-semibold">
                  {user?.role === 'ADMIN' ? 'Admin Console' : 'Analyst SOC'}
                </p>
              </div>
            )}
          </Link>
          {!isMobile && (
            <button
              type="button"
              onClick={() => setCollapsed((v) => !v)}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#1E293B]/60"
            >
              {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
            </button>
          )}
          {isMobile && (
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="p-1.5 rounded-lg text-slate-500"
              aria-label="Close menu"
            >
              <X className="w-5 h-5" />
            </button>
          )}
        </div>

        {/* Navigation Links */}
        <nav className="p-3 space-y-1.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = location.pathname === item.to;
            return (
              <Link
                key={item.to}
                to={item.to}
                onClick={() => isMobile && setMobileOpen(false)}
                title={collapsed && !isMobile ? item.label : undefined}
                className={`flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm font-medium transition-colors ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-600 dark:text-cyan-400 border border-cyan-500/30'
                    : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#1E293B]/60 border border-transparent'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {(!collapsed || isMobile) && <span className="truncate">{item.label}</span>}
              </Link>
            );
          })}
        </nav>
      </div>

      {/* Bottom Profile + Theme + Logout */}
      <div className="p-3 border-t border-slate-200 dark:border-[#1E293B] space-y-2.5">
        <button
          type="button"
          onClick={toggleTheme}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl border border-slate-200 dark:border-[#1E293B] text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-cyan-500/40 transition-colors"
        >
          {theme === 'dark' ? (
            <>
              <Sun className="w-4 h-4 text-amber-400 shrink-0" />
              {(!collapsed || isMobile) && <span>Light Mode</span>}
            </>
          ) : (
            <>
              <Moon className="w-4 h-4 shrink-0" />
              {(!collapsed || isMobile) && <span>Dark Mode</span>}
            </>
          )}
        </button>

        <div className="rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] p-2.5">
          {(!collapsed || isMobile) && user && (
            <div className="mb-2 min-w-0">
              <p className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                {user.name}
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                {user.email}
              </p>
              <span
                className={`inline-block mt-1 text-[10px] font-bold px-2 py-0.5 rounded-full ${
                  user.role === 'ADMIN'
                    ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30'
                    : 'bg-cyan-500/15 text-cyan-600 dark:text-cyan-400 border border-cyan-500/30'
                }`}
              >
                {user.role}
              </span>
            </div>
          )}
          <button
            type="button"
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 transition-colors"
            title="Logout"
          >
            <LogOut className="w-4 h-4 shrink-0" />
            {(!collapsed || isMobile) && <span>Logout</span>}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      {/* Desktop Sticky Sidebar */}
      <aside
        className={`hidden lg:flex sticky top-0 h-screen flex-col justify-between shrink-0 overflow-y-auto border-r border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] transition-all duration-200 ${
          collapsed ? 'w-20' : 'w-64'
        }`}
      >
        {sidebarContent(false)}
      </aside>

      {/* Mobile Overlay Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-xs"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative w-64 max-w-[80vw] h-full bg-white dark:bg-[#111827] border-r border-slate-200 dark:border-[#1E293B] z-10 overflow-y-auto">
            {sidebarContent(true)}
          </aside>
        </div>
      )}

      {/* Independently Scrollable Main Content */}
      <div className="flex-1 min-w-0 flex flex-col">
        <div className="lg:hidden sticky top-0 z-30 h-14 px-4 flex items-center justify-between border-b border-slate-200 dark:border-[#1E293B] bg-white/90 dark:bg-[#111827]/90 backdrop-blur-md">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="p-2 rounded-lg border border-slate-200 dark:border-[#1E293B]"
            aria-label="Open navigation menu"
          >
            <Menu className="w-5 h-5" />
          </button>
          <span className="font-bold text-sm">Security Warden SOC</span>
          <span className="text-[11px] font-semibold text-cyan-500">{user?.role}</span>
        </div>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1600px] w-full mx-auto">
          {children}
        </main>
      </div>

      {/* Floating SOC AI Assistant on every authenticated page */}
      <ChatbotWidget />
    </div>
  );
}
