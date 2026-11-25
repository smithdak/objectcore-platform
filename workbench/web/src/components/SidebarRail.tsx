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
    label: 'Command Overview',
    shortcut: '1',
    subtitle: 'Architecture & boot',
    icon: LayoutGrid,
  },
  {
    id: 'mission-control',
    label: 'Mission Control',
    shortcut: '2',
    subtitle: 'Approvals & safety',
    icon: ShieldCheck,
  },
  {
    id: 'dual-surface',
    label: 'Dual-Surface Studio',
    shortcut: '3',
    subtitle: 'Human ↔ Agent compiler',
    icon: Layers,
  },
  {
    id: 'migration',
    label: 'DXP Migration',
    shortcut: '4',
    subtitle: 'Legacy CMS migration',
    icon: ArrowLeftRight,
  },
  {
    id: 'company',
    label: 'Autonomous Company',
    shortcut: '5',
    subtitle: '4 autonomous divisions',
    icon: Bot,
  },
  {
    id: 'extensions',
    label: 'Extensions & Hot-Swap',
    shortcut: '6',
    subtitle: 'Live extension swaps',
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
            {totalSubsystems} Subsystems · {contractCount} Contracts
          </span>
        </div>

        <div className="oc-sidebar-stat">
          <span>KERNEL TOPOLOGY</span>
          <strong>L0 → L4</strong>
        </div>

        {subsystems.length > 0 ? (
          <div className="oc-sidebar-stat">
            <span>ONLINE / FROZEN</span>
            <strong>
              <span style={{ color: 'var(--status-nominal)' }}>{onlineCount}</span>
              {' / '}
              <span
                style={{
                  color: frozenCount > 0 ? 'var(--status-critical)' : 'var(--text-muted)',
                }}
              >
                {frozenCount}
              </span>
            </strong>
          </div>
        ) : null}

        {typeof frontierEpoch === 'number' ? (
          <div className="oc-sidebar-stat">
            <span>FRONTIER EPOCH</span>
            <strong>#{frontierEpoch}</strong>
          </div>
        ) : null}
      </footer>
    </aside>
  );
}
