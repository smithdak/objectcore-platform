import {
  ArrowLeftRight,
  Bot,
  Command,
  Layers,
  LayoutGrid,
  Puzzle,
  ShieldCheck,
  type LucideIcon,
} from 'lucide-react';
import type { SubsystemNodeSummary, WorkbenchViewId } from '../api/types.js';

export interface NavItemSpec {
  id: WorkbenchViewId;
  label: string;
  shortcut: string;
  subtitle: string;
  icon: LucideIcon;
}

export const WORKBENCH_NAV_ITEMS: readonly NavItemSpec[] = [
  {
    id: 'overview',
    label: 'Start & Platform Map',
    shortcut: '1',
    subtitle: 'Overview & 26 modules',
    icon: LayoutGrid,
  },
  {
    id: 'mission-control',
    label: 'Approvals & Kill Switch',
    shortcut: '2',
    subtitle: 'Review changes & AI limits',
    icon: ShieldCheck,
  },
  {
    id: 'dual-surface',
    label: 'Human & Agent Preview',
    shortcut: '3',
    subtitle: 'One source → Web + AI',
    icon: Layers,
  },
  {
    id: 'migration',
    label: 'Legacy Site Migration',
    shortcut: '4',
    subtitle: 'Import CMS & shift traffic',
    icon: ArrowLeftRight,
  },
  {
    id: 'company',
    label: 'AI Company Divisions',
    shortcut: '5',
    subtitle: '4 autonomous teams',
    icon: Bot,
  },
  {
    id: 'extensions',
    label: 'Live Plugin Upgrades',
    shortcut: '6',
    subtitle: 'Zero-downtime swaps',
    icon: Puzzle,
  },
] as const;

export interface SidebarRailProps {
  activeView: WorkbenchViewId;
  onSelectView: (view: WorkbenchViewId) => void;
  onOpenCommandPalette: () => void;
  subsystems?: SubsystemNodeSummary[];
  contractCount?: number;
  frontierEpoch?: number;
}

export function SidebarRail({
  activeView,
  onSelectView,
  onOpenCommandPalette,
  subsystems = [],
  contractCount = 46,
  frontierEpoch,
}: SidebarRailProps) {
  const totalSubsystems = subsystems.length > 0 ? subsystems.length : 26;
  const frozenCount = subsystems.filter((s) => s.status === 'FROZEN').length;
  const onlineCount = Math.max(0, totalSubsystems - frozenCount);

  return (
    <aside className="oc-sidebar" aria-label="Mission Control Navigation">
      <div>
        <div className="oc-sidebar-section-label">MISSION SURFACES</div>
        <nav className="oc-nav-list">
          {WORKBENCH_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`oc-nav-item ${isActive ? 'is-active' : ''}`}
                onClick={() => onSelectView(item.id)}
                aria-current={isActive ? 'page' : undefined}
                title={`${item.label} (${item.subtitle})`}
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
                  <span className="oc-nav-item-text">
                    <span className="oc-nav-item-label">{item.label}</span>
                    <span className="oc-nav-item-sub">{item.subtitle}</span>
                  </span>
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
            <span>Command Palette</span>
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
            fontSize: 10.5,
            color: 'var(--text-secondary)',
          }}
        >
          <span
            className={`oc-live-dot ${frozenCount > 0 ? 'oc-live-dot--critical' : ''}`}
            aria-hidden="true"
          />
          <span>
            {onlineCount} of {totalSubsystems} Modules Online
          </span>
        </div>

        <div className="oc-sidebar-stat">
          <span>FROZEN / HALTED</span>
          <strong
            style={{
              color: frozenCount > 0 ? 'var(--status-critical)' : 'var(--status-nominal)',
            }}
          >
            {frozenCount}
          </strong>
        </div>

        <div className="oc-sidebar-stat">
          <span>CORE SECURITY</span>
          <strong style={{ color: 'var(--status-nominal)' }}>LOCKED</strong>
        </div>

        {typeof frontierEpoch === 'number' ? (
          <div className="oc-sidebar-stat">
            <span>CONTRACTS ACTIVE</span>
            <strong>{contractCount}</strong>
          </div>
        ) : null}
      </footer>
    </aside>
  );
}
