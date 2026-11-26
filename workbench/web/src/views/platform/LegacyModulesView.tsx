import { useState } from 'react';
import type { WorkbenchSnapshot } from '../../api/types.js';
import { ViewHeader } from '../../components/Primitives.js';
import { CommandOverviewView } from '../command/CommandOverviewView.js';
import { CompanyTeamsView } from '../company/CompanyTeamsView.js';
import { DualSurfaceView } from '../dual-surface/DualSurfaceView.js';
import { ExtensionHotSwapView } from '../extensions/ExtensionHotSwapView.js';
import { MigrationWorkbenchView } from '../migration/MigrationWorkbenchView.js';

export interface LegacyModulesViewProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
  busy?: boolean;
}

type LegacyTab = 'overview' | 'web-ai' | 'migrations' | 'teams' | 'plugins';

export function LegacyModulesView({
  snapshot,
  onSnapshotUpdate,
  busy = false,
}: LegacyModulesViewProps) {
  const [tab, setTab] = useState<LegacyTab>('overview');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ViewHeader
        title="ObjectCore Modules & Domain Plugins"
        description="Inspect the 26-subsystem kernel topology and the built-in Web + AI, CMS Migration, AI Company Divisions, and Hot-Swap domain plugins."
        right={
          <div className="oc-segmented" role="tablist" aria-label="ObjectCore Domain Modules">
            {(
              [
                { id: 'overview', label: 'Platform Map' },
                { id: 'web-ai', label: 'Web + AI' },
                { id: 'migrations', label: 'Migrations' },
                { id: 'teams', label: 'AI Teams' },
                { id: 'plugins', label: 'Hot-Swap' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={tab === item.id}
                className={`oc-segmented-btn ${tab === item.id ? 'is-active' : ''}`}
                onClick={() => setTab(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
        }
      />

      {tab === 'overview' ? (
        <CommandOverviewView snapshot={snapshot} onSnapshotUpdate={onSnapshotUpdate} />
      ) : null}
      {tab === 'web-ai' ? (
        <DualSurfaceView snapshot={snapshot} onSnapshotUpdate={onSnapshotUpdate} busy={busy} />
      ) : null}
      {tab === 'migrations' ? (
        <MigrationWorkbenchView snapshot={snapshot} onSnapshotUpdate={onSnapshotUpdate} />
      ) : null}
      {tab === 'teams' ? (
        <CompanyTeamsView snapshot={snapshot} onSnapshotUpdate={onSnapshotUpdate} busy={busy} />
      ) : null}
      {tab === 'plugins' ? (
        <ExtensionHotSwapView snapshot={snapshot} onSnapshotUpdate={onSnapshotUpdate} />
      ) : null}
    </div>
  );
}

export default LegacyModulesView;
