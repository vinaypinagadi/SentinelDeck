import { useLiveQuery } from 'dexie-react-hooks';
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Cpu,
  FileLock2,
  Globe,
  LayoutDashboard,
  PanelLeftClose,
  PanelLeftOpen,
  Shield,
  TerminalSquare,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { MODULES, PILLARS } from '../data/modules';
import { db } from '../db/database';
import type { PillarId } from '../db/types';

interface SidebarProps {
  activeModuleId: string;
  onSelectModule: (moduleId: string) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const PILLAR_ICONS: Record<PillarId, typeof Shield> = {
  core: Activity,
  files: FileLock2,
  network: Globe,
  audit: TerminalSquare,
  workflow: Shield,
};

export function Sidebar({
  activeModuleId,
  onSelectModule,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const [openGroups, setOpenGroups] = useState<Record<PillarId, boolean>>({
    core: true,
    files: true,
    network: true,
    audit: true,
    workflow: true,
  });

  const openAlertList = useLiveQuery(
    () => db.alerts.where('status').equals('open').toArray(),
    []
  );

  const totalOpenAlerts = openAlertList?.length ?? 0;

  const toggleGroup = (id: PillarId) => {
    setOpenGroups((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleSelect = (id: string) => {
    onSelectModule(id);
    onCloseMobile();
  };

  const navContent = (
    <div className="flex flex-col h-full bg-surface border-r border-borderc select-none">
      {/* Brand Header */}
      <div className="h-14 px-3.5 flex items-center justify-between border-b border-borderc shrink-0">
        {!collapsed ? (
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-sky-500/12 border border-sky-500/25 flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4 text-sky-600 dark:text-sky-400" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold tracking-tight text-txtprimary truncate">
                SentinelDeck
              </div>
              <div className="text-[10px] font-mono text-txtsecondary uppercase tracking-wider">
                30-in-1 SOC Suite
              </div>
            </div>
          </div>
        ) : (
          <div className="w-full flex justify-center">
            <div className="w-8 h-8 rounded-lg bg-sky-500/12 border border-sky-500/25 flex items-center justify-center">
              <Shield className="w-4 h-4 text-sky-600 dark:text-sky-400" />
            </div>
          </div>
        )}

        <button
          type="button"
          onClick={onToggleCollapse}
          className="hidden lg:inline-flex p-1.5 rounded-lg text-txtsecondary hover:text-txtprimary hover:bg-elevated cursor-pointer"
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? (
            <PanelLeftOpen className="w-4 h-4" />
          ) : (
            <PanelLeftClose className="w-4 h-4" />
          )}
        </button>

        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 rounded-lg text-txtsecondary hover:text-txtprimary hover:bg-elevated cursor-pointer"
          aria-label="Close navigation menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Top Item: Command Center Overview */}
      <div className="p-2.5 border-b border-borderc shrink-0">
        <button
          type="button"
          onClick={() => handleSelect('30')}
          title="Command Center Overview"
          className={`w-full flex items-center ${
            collapsed ? 'justify-center px-2' : 'justify-between px-3'
          } py-2.5 rounded-xl text-xs font-medium transition-colors cursor-pointer ${
            activeModuleId === '30'
              ? 'bg-sky-600 text-white dark:bg-sky-500 shadow-sm'
              : 'bg-elevated/60 hover:bg-elevated text-txtprimary'
          }`}
        >
          <span className="flex items-center gap-2.5 min-w-0">
            <LayoutDashboard className="w-4 h-4 shrink-0" />
            {!collapsed && <span className="truncate">Command Center Overview</span>}
          </span>
          {!collapsed && totalOpenAlerts > 0 && (
            <span
              className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono font-semibold ${
                activeModuleId === '30'
                  ? 'bg-white/20 text-white'
                  : 'bg-red-500/15 text-red-600 dark:text-red-300 border border-red-500/30'
              }`}
            >
              {totalOpenAlerts}
            </span>
          )}
        </button>
      </div>

      {/* 5 Collapsible Category Groups */}
      <nav className="flex-1 overflow-y-auto p-2.5 space-y-2" aria-label="Security Modules">
        {PILLARS.map((pillar) => {
          const PillarIcon = PILLAR_ICONS[pillar.id];
          const groupModules = MODULES.filter((m) => m.pillar === pillar.id);
          const groupAlertCount =
            openAlertList?.filter((a) => groupModules.some((m) => m.id === a.toolId)).length ?? 0;
          const isOpen = openGroups[pillar.id];

          if (collapsed) {
            return (
              <div key={pillar.id} className="space-y-1 pt-1 border-t border-borderc first:border-t-0">
                {groupModules.map((mod) => {
                  const active = activeModuleId === mod.id;
                  return (
                    <button
                      key={mod.id}
                      type="button"
                      onClick={() => handleSelect(mod.id)}
                      title={`${mod.number} ${mod.title}`}
                      className={`w-full py-2 rounded-lg font-mono text-[11px] font-semibold flex items-center justify-center transition-colors cursor-pointer ${
                        active
                          ? 'bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30'
                          : 'text-txtsecondary hover:text-txtprimary hover:bg-elevated'
                      }`}
                    >
                      {mod.id}
                    </button>
                  );
                })}
              </div>
            );
          }

          return (
            <div key={pillar.id} className="space-y-1">
              <button
                type="button"
                onClick={() => toggleGroup(pillar.id)}
                className="w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg text-[11px] font-semibold uppercase tracking-wider text-txtsecondary hover:text-txtprimary hover:bg-elevated/70 transition-colors cursor-pointer"
              >
                <span className="flex items-center gap-2 min-w-0">
                  <PillarIcon className="w-3.5 h-3.5 shrink-0 text-sky-600 dark:text-sky-400" />
                  <span className="truncate">{pillar.label}</span>
                </span>
                <span className="flex items-center gap-1.5 shrink-0">
                  {groupAlertCount > 0 && (
                    <span className="px-1.5 py-0.2 rounded-full text-[10px] font-mono bg-red-500/15 text-red-600 dark:text-red-300">
                      {groupAlertCount}
                    </span>
                  )}
                  {isOpen ? (
                    <ChevronDown className="w-3.5 h-3.5" />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5" />
                  )}
                </span>
              </button>

              {isOpen && (
                <div className="space-y-0.5 pl-1">
                  {groupModules.map((mod) => {
                    const active = activeModuleId === mod.id;
                    return (
                      <button
                        key={mod.id}
                        type="button"
                        onClick={() => handleSelect(mod.id)}
                        className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-xs transition-colors cursor-pointer ${
                          active
                            ? 'bg-sky-500/12 text-sky-700 dark:text-sky-300 font-medium border border-sky-500/25'
                            : 'text-txtsecondary hover:text-txtprimary hover:bg-elevated/70 border border-transparent'
                        }`}
                      >
                        <span className="flex items-center gap-2 min-w-0">
                          <span className="font-mono text-[10px] opacity-80 shrink-0">
                            {mod.id}
                          </span>
                          <span className="truncate">{mod.title}</span>
                        </span>
                        {mod.mode === 'agent' && (
                          <Cpu
                            className="w-3 h-3 shrink-0 opacity-60"
                            aria-label="Supports Python Agent"
                          />
                        )}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </nav>
    </div>
  );

  return (
    <>
      {/* Desktop Sidebar */}
      <aside
        className={`hidden lg:block shrink-0 transition-all duration-200 ${
          collapsed ? 'w-[68px]' : 'w-72'
        }`}
      >
        <div className="sticky top-0 h-screen">{navContent}</div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-sm"
            onClick={onCloseMobile}
          />
          <aside className="relative z-50 w-72 max-w-[85vw] h-full">{navContent}</aside>
        </div>
      )}
    </>
  );
}
