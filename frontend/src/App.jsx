import React, { useState, useEffect, Suspense, lazy } from 'react';
import Navbar from './components/Navbar';
import Sidebar from './components/Sidebar';
import Login from './components/Login';
import { AuthProvider, useAuth } from './context/AuthContext';

const Dashboard = lazy(() => import('./pages/Dashboard'));
const IOCInvestigation = lazy(() => import('./pages/IOCInvestigation'));
const CorrelationMatrix = lazy(() => import('./pages/CorrelationMatrix'));
const RiskScoring = lazy(() => import('./pages/RiskScoring'));
const MitreCoverage = lazy(() => import('./pages/MitreCoverage'));
const TelemetryLogs = lazy(() => import('./pages/TelemetryLogs'));
const EvaluationBenchmark = lazy(() => import('./pages/EvaluationBenchmark'));
const SettingsPage = lazy(() => import('./pages/Settings'));
const UserManagement = lazy(() => import('./pages/UserManagement'));

function MainLayout() {
  const { user, isAuthenticated, loading } = useAuth();
  const [activeTab, setActiveTab] = useState('dashboard');
  const [sidebarOpen, setSidebarOpen] = useState(false);

  useEffect(() => {
    setActiveTab('dashboard');
    setSidebarOpen(false);
  }, [isAuthenticated, user?.username]);

  if (loading) {
    return (
      <div className="min-h-screen bg-[#080c14] flex items-center justify-center text-cyan-400 font-mono text-sm">
        Initializing ThreatLens Secure Session...
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Login />;
  }

  const renderActivePage = () => {
    switch (activeTab) {
      case 'dashboard':
        return <Dashboard setActiveTab={setActiveTab} />;
      case 'iocs':
        return <IOCInvestigation />;
      case 'correlation':
        return <CorrelationMatrix />;
      case 'scoring':
        return <RiskScoring />;
      case 'mitre':
        return <MitreCoverage />;
      case 'telemetry':
        return <TelemetryLogs setActiveTab={setActiveTab} />;
      case 'evaluation':
        return <EvaluationBenchmark />;
      case 'settings':
        return <SettingsPage />;
      case 'users':
        return user?.role === 'admin' ? <UserManagement /> : <Dashboard setActiveTab={setActiveTab} />;
      default:
        return <Dashboard setActiveTab={setActiveTab} />;
    }
  };

  return (
    <div className="min-h-screen bg-[#080c14] text-slate-100 flex flex-col font-sans selection:bg-cyan-500/20">
      <Navbar onToggleSidebar={() => setSidebarOpen((prev) => !prev)} sidebarOpen={sidebarOpen} />
      <div className="flex-1 flex overflow-hidden">
        <Sidebar
          activeTab={activeTab}
          setActiveTab={setActiveTab}
          isOpen={sidebarOpen}
          onClose={() => setSidebarOpen(false)}
        />
        <main className="flex-1 min-w-0 overflow-y-auto p-4 sm:p-6 md:p-8">
          <div className="max-w-7xl mx-auto min-w-0">
            <Suspense
              fallback={
                <div className="py-16 text-center text-cyan-400 font-mono text-xs">
                  Loading SOC Module...
                </div>
              }
            >
              {renderActivePage()}
            </Suspense>
          </div>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <MainLayout />
    </AuthProvider>
  );
}
