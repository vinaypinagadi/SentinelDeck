import { useCallback, useEffect, useState } from 'react';
import { CommandPalette } from './components/CommandPalette';
import { Preloader } from './components/Preloader';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { AgentProvider } from './context/AgentContext';
import { ThemeProvider } from './context/ThemeContext';
import { MODULE_MAP } from './data/modules';
import { ensureDatabaseReady } from './db/database';

// Pillar 1: Core Basics
import { ExifInspector } from './modules/core/ExifInspector';
import { FailedLoginDetector } from './modules/core/FailedLoginDetector';
import { FileIntegrityMonitor } from './modules/core/FileIntegrityMonitor';
import { FileMetadataViewer } from './modules/core/FileMetadataViewer';
import { LogAnalyzer } from './modules/core/LogAnalyzer';
import { PasswordStrengthChecker } from './modules/core/PasswordStrengthChecker';

// Pillar 2: File Protection
import { DuplicateFileFinder } from './modules/files/DuplicateFileFinder';
import { EncryptedBackupTool } from './modules/files/EncryptedBackupTool';
import { ExifCleaner } from './modules/files/ExifCleaner';
import { FolderPermissionAuditor } from './modules/files/FolderPermissionAuditor';
import { LocalFileEncryptor } from './modules/files/LocalFileEncryptor';
import { SecurePasswordGenerator } from './modules/files/SecurePasswordGenerator';

// Pillar 3: Web & Network Inspection
import { DnsRecordViewer } from './modules/network/DnsRecordViewer';
import { DomainExpiryReminder } from './modules/network/DomainExpiryReminder';
import { HttpHeaderAuditor } from './modules/network/HttpHeaderAuditor';
import { LocalPortInventory } from './modules/network/LocalPortInventory';
import { TlsCertificateChecker } from './modules/network/TlsCertificateChecker';
import { UrlParserDefanger } from './modules/network/UrlParserDefanger';

// Pillar 4: System & Code Auditing
import { ConfigurationLinter } from './modules/audit/ConfigurationLinter';
import { DependencyAuditReporter } from './modules/audit/DependencyAuditReporter';
import { FirewallLogDashboard } from './modules/audit/FirewallLogDashboard';
import { HomeNetworkInventory } from './modules/audit/HomeNetworkInventory';
import { PacketCaptureSummary } from './modules/audit/PacketCaptureSummary';
import { SecretScanner } from './modules/audit/SecretScanner';

// Pillar 5: Security Workflow & Command
import { EmailHeaderAnalyzer } from './modules/workflow/EmailHeaderAnalyzer';
import { IncidentTimelineBuilder } from './modules/workflow/IncidentTimelineBuilder';
import { IocMatcher } from './modules/workflow/IocMatcher';
import { LabAlertDashboard } from './modules/workflow/LabAlertDashboard';
import { PhishingTriage } from './modules/workflow/PhishingTriage';
import { SecurityReportGenerator } from './modules/workflow/SecurityReportGenerator';

function getInitialModuleId(): string {
  const hash = window.location.hash.replace(/^#/, '');
  if (hash && MODULE_MAP[hash]) return hash;
  return '30';
}

function SentinelDeckShell() {
  const [booting, setBooting] = useState(true);
  const [activeModuleId, setActiveModuleId] = useState<string>(getInitialModuleId);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [toast, setToast] = useState<{ message: string; tone: 'info' | 'error' } | null>(null);

  useEffect(() => {
    void ensureDatabaseReady();
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleSelectModule = useCallback((id: string) => {
    if (!MODULE_MAP[id]) return;
    setActiveModuleId(id);
    window.history.replaceState(null, '', `#${id}`);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const showToast = useCallback((message: string, tone: 'info' | 'error' = 'info') => {
    setToast({ message, tone });
    window.setTimeout(() => {
      setToast((cur) => (cur?.message === message ? null : cur));
    }, 3200);
  }, []);

  const handlePreloaderComplete = useCallback(() => {
    setBooting(false);
  }, []);

  const renderActiveModule = () => {
    switch (activeModuleId) {
      case '01':
        return <FileIntegrityMonitor />;
      case '02':
        return <PasswordStrengthChecker />;
      case '03':
        return <LogAnalyzer />;
      case '04':
        return <FailedLoginDetector />;
      case '05':
        return <FileMetadataViewer />;
      case '06':
        return <ExifInspector />;
      case '07':
        return <ExifCleaner />;
      case '08':
        return <SecurePasswordGenerator />;
      case '09':
        return <LocalFileEncryptor />;
      case '10':
        return <EncryptedBackupTool />;
      case '11':
        return <DuplicateFileFinder />;
      case '12':
        return <FolderPermissionAuditor />;
      case '13':
        return <TlsCertificateChecker />;
      case '14':
        return <HttpHeaderAuditor />;
      case '15':
        return <UrlParserDefanger />;
      case '16':
        return <DomainExpiryReminder />;
      case '17':
        return <DnsRecordViewer />;
      case '18':
        return <LocalPortInventory />;
      case '19':
        return <HomeNetworkInventory />;
      case '20':
        return <PacketCaptureSummary />;
      case '21':
        return <FirewallLogDashboard />;
      case '22':
        return <DependencyAuditReporter />;
      case '23':
        return <SecretScanner />;
      case '24':
        return <ConfigurationLinter />;
      case '25':
        return <PhishingTriage />;
      case '26':
        return <EmailHeaderAnalyzer />;
      case '27':
        return <IocMatcher />;
      case '28':
        return <SecurityReportGenerator />;
      case '29':
        return <IncidentTimelineBuilder />;
      case '30':
      default:
        return <LabAlertDashboard onSelectModule={handleSelectModule} />;
    }
  };

  return (
    <>
      {booting && <Preloader onComplete={handlePreloaderComplete} />}

      <div className="min-h-screen flex bg-canvas text-txtprimary">
        <Sidebar
          activeModuleId={activeModuleId}
          onSelectModule={handleSelectModule}
          collapsed={sidebarCollapsed}
          onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
          mobileOpen={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
        />

        <div className="flex-1 flex flex-col min-w-0">
          <TopBar
            onOpenCommandPalette={() => setPaletteOpen(true)}
            onOpenMobileMenu={() => setMobileMenuOpen(true)}
            onToast={showToast}
          />

          <main className="flex-1 p-4 lg:p-6 max-w-[1480px] w-full mx-auto">
            {renderActiveModule()}
          </main>
        </div>
      </div>

      {paletteOpen && (
        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          onSelectModule={handleSelectModule}
        />
      )}

      {toast && (
        <div
          role="status"
          className={`fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl text-xs font-medium shadow-lg border ${
            toast.tone === 'error'
              ? 'bg-red-600 text-white border-red-500'
              : 'bg-surface text-txtprimary border-sky-500/40'
          }`}
        >
          {toast.message}
        </div>
      )}
    </>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <AgentProvider>
        <SentinelDeckShell />
      </AgentProvider>
    </ThemeProvider>
  );
}
