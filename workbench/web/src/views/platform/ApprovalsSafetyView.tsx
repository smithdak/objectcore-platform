import { useRunsQuery } from '../../api/queries.js';
import type { WorkbenchSnapshot } from '../../api/types.js';
import { StatusPill } from '../../components/Primitives.js';
import { MissionControlView } from '../mission-control/MissionControlView.js';

export interface ApprovalsSafetyViewProps {
  snapshot: WorkbenchSnapshot;
  onSnapshotUpdate?: (snapshot: WorkbenchSnapshot) => void;
}

export function ApprovalsSafetyView({
  snapshot,
  onSnapshotUpdate,
}: ApprovalsSafetyViewProps) {
  const runsQuery = useRunsQuery();
  const activeSubprocesses = runsQuery.data?.active_runs ?? 0;

  const sandboxMode =
    snapshot.autonomy_tier === 'A0'
      ? 'Blocked (No AI Runs)'
      : snapshot.autonomy_tier === 'A1' || snapshot.autonomy_tier === 'A2'
        ? 'Read-Only / Plan Mode'
        : 'Workspace Write Enabled';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div className="oc-stat-strip">
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>
            Live CLI Enforcement:
          </span>
          <StatusPill
            status={sandboxMode}
            tone={
              snapshot.autonomy_tier === 'A0'
                ? 'critical'
                : snapshot.autonomy_tier === 'A3' || snapshot.autonomy_tier === 'A4'
                  ? 'nominal'
                  : 'info'
            }
            dot
          />
          <span style={{ color: 'var(--border-strong)' }}>·</span>
          <span>
            Active Harness Subprocesses:{' '}
            <strong style={{ color: 'var(--text-primary)' }}>{activeSubprocesses}</strong>
          </span>
        </div>
        <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
          Kill Switch immediately terminates running CLIs
        </span>
      </div>

      <MissionControlView snapshot={snapshot} onSnapshotUpdate={onSnapshotUpdate} />
    </div>
  );
}

export default ApprovalsSafetyView;
