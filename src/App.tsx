import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';
import { AuthProvider } from './context/AuthContext';
import { ProtectedRoute } from './components/ProtectedRoute';

import { Home } from './pages/Home';
import { About } from './pages/About';
import { Contact } from './pages/Contact';
import { Register } from './pages/Register';
import { Login } from './pages/Login';

import { AdminDashboard } from './pages/admin/AdminDashboard';
import { UserManagement } from './pages/admin/UserManagement';
import { AdminFiles } from './pages/admin/AdminFiles';
import { Firewall } from './pages/admin/Firewall';
import { LoginAudits } from './pages/admin/LoginAudits';

import { AnalystDashboard } from './pages/analyst/AnalystDashboard';
import { AnalystFiles } from './pages/analyst/AnalystFiles';
import { AIProcess } from './pages/analyst/AIProcess';
import { Workflow } from './pages/analyst/Workflow';
import { MyLogins } from './pages/analyst/MyLogins';

export function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <Routes>
              {/* Public Routes */}
              <Route path="/" element={<Home />} />
              <Route path="/about" element={<About />} />
              <Route path="/contact" element={<Contact />} />
              <Route path="/register" element={<Register />} />
              <Route path="/login" element={<Login />} />

              {/* Strict Admin Routes */}
              <Route
                path="/admin/dashboard"
                element={
                  <ProtectedRoute allowedRole="ADMIN">
                    <AdminDashboard />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/users"
                element={
                  <ProtectedRoute allowedRole="ADMIN">
                    <UserManagement />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/files"
                element={
                  <ProtectedRoute allowedRole="ADMIN">
                    <AdminFiles />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/firewall"
                element={
                  <ProtectedRoute allowedRole="ADMIN">
                    <Firewall />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/admin/logins"
                element={
                  <ProtectedRoute allowedRole="ADMIN">
                    <LoginAudits />
                  </ProtectedRoute>
                }
              />

              {/* Strict Security Analyst Routes */}
              <Route
                path="/analyst/dashboard"
                element={
                  <ProtectedRoute allowedRole="SECURITY_ANALYST">
                    <AnalystDashboard />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/analyst/files"
                element={
                  <ProtectedRoute allowedRole="SECURITY_ANALYST">
                    <AnalystFiles />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/analyst/ai-process"
                element={
                  <ProtectedRoute allowedRole="SECURITY_ANALYST">
                    <AIProcess />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/analyst/workflow"
                element={
                  <ProtectedRoute allowedRole="SECURITY_ANALYST">
                    <Workflow />
                  </ProtectedRoute>
                }
              />
              <Route
                path="/analyst/my-logins"
                element={
                  <ProtectedRoute allowedRole="SECURITY_ANALYST">
                    <MyLogins />
                  </ProtectedRoute>
                }
              />

              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;
