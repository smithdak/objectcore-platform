import {
  Activity,
  Command,
  Layers,
  Plug,
  ShieldCheck,
  Terminal,
  type LucideIcon,
} from 'lucide-react';
import type { SubsystemNodeSummary, WorkbenchViewId } from '../api/types.js';

export interface NavItemSpec {
  id: WorkbenchViewId;
  path: '/' | '/runs' | '/providers' | '/approvals' | '/legacy';
  label: string;
  shortcut: string;
  subtitle: string;
  icon: LucideIcon;
}

export const WORKBENCH_NAV_ITEMS: readonly NavItemSpec[] = [
  {
    id: 'harnesses',
    path: '/',
    label: 'Harnesses',
    shortcut: '1',
    subtitle: 'Meta-harness factory & runner',
    icon: Terminal,
  },
  {
    id: 'runs',
    path: '/runs',
    label: 'Runs & Evals',
    shortcut: '2',
    subtitle: 'Logs, scorecards & comparisons',
    icon: Activity,
  },
  {
    id: 'providers',
    path: '/providers',
    label: 'Providers & Plugins',
    shortcut: '3',
    subtitle: 'Subscriptions, MCP & Vercel',
    icon: Plug,
  },
  {
    id: 'approvals',
    path: '/approvals',
    label: 'Approvals & Safety',
    shortcut: '4',
    subtitle: 'Quorum, limits & kill switch',
    icon: ShieldCheck,
  },
  {
    id: 'legacy',
    path: '/legacy',
    label: 'Modules & Legacy',
    shortcut: '5',
    subtitle: 'Topology, Web+AI & Migrations',
    icon: Layers,
  },
] as const;

export interface SidebarRailProps {
  activePath: string;
  onSelectPath: (path: NavItemSpec['path']) => void;
  onOpenCommandPalette: () => void;
  subsystems?: SubsystemNodeSummary[];
  activeRuns?: number;
}

export function SidebarRail({
  activePath,
  onSelectPath,
  onOpenCommandPalette,
  subsystems = [],
  activeRuns = 0,
}: SidebarRailProps) {
  const totalSubsystems = subsystems.length > 0 ? subsystems.length : 26;
  const frozenCount = subsystems.filter((s) => s.status === 'FROZEN').length;
  const onlineCount = Math.max(0, totalSubsystems - frozenCount);

  return (
    <aside className="oc-sidebar" aria-label="Mission Control Navigation">
      <div>
        <nav className="oc-nav-list">
          {WORKBENCH_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive =
              item.path === '/' ? activePath === '/' : activePath.startsWith(item.path);
            return (
              <button
                key={item.id}
                type="button"
                className={`oc-nav-item ${isActive ? 'is-active' : ''}`}
                onClick={() => onSelectPath(item.path)}
                aria-current={isActive ? 'page' : undefined}
                title={item.subtitle}
              >
                <span className="oc-nav-item-main">
                  <Icon
                    size={15}
                    strokeWidth={isActive ? 2.1 : 1.7}
                    style={{
                      color: isActive ? 'var(--status-info)' : 'var(--text-muted)',
                      flexShrink: 0,
                    }}
                  />
                  <span className="oc-nav-item-label">{item.label}</span>
                </span>
                <kbd className="oc-kbd">{item.shortcut}</kbd>
              </button>
            );
          })}
        </nav>

        <button
          type="button"
          className="oc-cmd-trigger"
          onClick={onOpenCommandPalette}
          aria-label="Open Command Palette"
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
            <Command size={13} strokeWidth={1.8} style={{ color: 'var(--text-muted)' }} />
            <span>Commands</span>
          </span>
          <kbd className="oc-kbd">Ctrl+K</kbd>
        </button>
      </div>

      <footer className="oc-sidebar-footer">
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 6,
            fontFamily: 'var(--font-mono)',
            fontSize: 11,
            color: 'var(--text-secondary)',
          }}
        >
          <span
            className={`oc-live-dot ${frozenCount > 0 ? 'oc-live-dot--critical' : ''}`}
            aria-hidden="true"
          />
          <span>
            {frozenCount > 0 ? `${frozenCount} Frozen` : `${onlineCount}/${totalSubsystems} Online`}
          </span>
        </div>

        <div
          className="oc-mono"
          style={{ fontSize: 10, color: 'var(--text-muted)', paddingLeft: 13 }}
        >
          {activeRuns > 0 ? `${activeRuns} Active Run(s)` : 'Core Security Locked'}
        </div>
      </footer>
    </aside>
  );
}
