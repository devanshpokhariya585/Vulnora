import { useEffect } from 'react';
import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import MainLayout from './layouts/MainLayout';
import Landing from './pages/Landing';
import AboutDeveloper from './pages/AboutDeveloper';
import Login from './pages/Login';
import Register from './pages/Register';
import Dashboard from './pages/Dashboard';
import UploadScan from './pages/UploadScan';
import ScanDetail from './pages/ScanDetail';
import VersionCompare from './pages/VersionCompare';
import History from './pages/History';
import AutoFixWorkspace from './pages/AutoFixWorkspace';
import ThreatModelWorkspace from './pages/ThreatModelWorkspace';

function ProtectedRoute({ children }) {
  const { user } = useAuth();
  if (!user) return <Navigate to="/login" replace />;
  return <MainLayout>{children}</MainLayout>;
}

function PublicAuthRoute({ children }) {
  const { user } = useAuth();
  if (user) return <Navigate to="/dashboard" replace />;
  return children;
}

function ScrollToTop() {
  const { pathname, hash } = useLocation();
  useEffect(() => {
    if (!hash) {
      window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
    }
  }, [pathname, hash]);
  return null;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <ScrollToTop />
        <Routes>
          <Route path="/" element={<Landing />} />
          <Route path="/about" element={<AboutDeveloper />} />
          <Route path="/developer" element={<Navigate to="/about" replace />} />
          <Route path="/login" element={<PublicAuthRoute><Login /></PublicAuthRoute>} />
          <Route path="/register" element={<PublicAuthRoute><Register /></PublicAuthRoute>} />
          <Route path="/signin" element={<Navigate to="/login" replace />} />
          <Route path="/signup" element={<Navigate to="/register" replace />} />
          <Route path="/dashboard" element={<ProtectedRoute><Dashboard /></ProtectedRoute>} />
          <Route path="/upload" element={<ProtectedRoute><UploadScan /></ProtectedRoute>} />
          <Route path="/autofix" element={<ProtectedRoute><AutoFixWorkspace /></ProtectedRoute>} />
          <Route path="/autofix/:scanId" element={<ProtectedRoute><AutoFixWorkspace /></ProtectedRoute>} />
          <Route path="/threat-model" element={<ProtectedRoute><ThreatModelWorkspace /></ProtectedRoute>} />
          <Route path="/threat-model/:scanId" element={<ProtectedRoute><ThreatModelWorkspace /></ProtectedRoute>} />
          <Route path="/compare" element={<ProtectedRoute><VersionCompare /></ProtectedRoute>} />
          <Route path="/scans/:id" element={<ProtectedRoute><ScanDetail /></ProtectedRoute>} />
          <Route path="/history" element={<ProtectedRoute><History /></ProtectedRoute>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
