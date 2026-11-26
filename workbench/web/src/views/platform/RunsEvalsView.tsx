import { useEffect, useMemo, useRef, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { useSelector } from '@tanstack/react-store';
import {
  legacyCreateColumnHelper,
  getCoreRowModel,
  getSortedRowModel,
  useLegacyTable,
  type LegacyColumnDef,
} from '@tanstack/react-table/legacy';
import { flexRender } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Ban, CheckCircle2, RefreshCw, ShieldAlert } from 'lucide-react';
import { abortHarnessRun, reevaluateHarnessRun } from '../../api/platformClient.js';
import type { RunRecord } from '../../api/platformTypes.js';
import { queryClient, useRunDetailQuery, useRunsQuery } from '../../api/queries.js';
import { DigestBadge, Disclosure, PanelCard, StatusPill, ViewHeader } from '../../components/Primitives.js';
import {
  pushStudioAlert,
  selectRunId,
  setRunLogsSnapshot,
  studioStore,
  toggleCompareRunId,
} from '../../store/studioStore.js';

const columnHelper = legacyCreateColumnHelper<RunRecord>();
const renderCell = flexRender;

function formatDuration(ms: number | null): string {
  if (ms === null) return '—';
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function RunsEvalsView() {
  const runsQuery = useRunsQuery();
  const runs = runsQuery.data?.runs ?? [];

  const selectedRunId = useSelector(studioStore, (s) => s.selectedRunId);
  const compareRunIds = useSelector(studioStore, (s) => s.compareRunIds);
  const logsByRunId = useSelector(studioStore, (s) => s.logsByRunId);

  const [expandedEvalId, setExpandedEvalId] = useState<string | null>(null);
  const logParentRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!selectedRunId && runs.length > 0) {
      selectRunId(runs[0]!.id);
    }
  }, [runs, selectedRunId]);

  const detailQuery = useRunDetailQuery(selectedRunId);
  const activeRun =
    detailQuery.data?.run ?? runs.find((r) => r.id === selectedRunId) ?? null;

  useEffect(() => {
    if (selectedRunId && detailQuery.data?.logs) {
      setRunLogsSnapshot(selectedRunId, detailQuery.data.logs);
    }
  }, [detailQuery.data?.logs, selectedRunId]);

  const abortMutation = useMutation({
    mutationFn: abortHarnessRun,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['platform'] });
      pushStudioAlert('info', 'Abort signal delivered to run');
    },
  });

  const reevalMutation = useMutation({
    mutationFn: reevaluateHarnessRun,
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['platform'] });
      setRunLogsSnapshot(res.run.id, res.logs);
      pushStudioAlert('info', `Re-evaluated run (${res.run.overall_score ?? 0}/100)`);
    },
    onError: (err) => {
      pushStudioAlert('error', err instanceof Error ? err.message : 'Re-evaluation failed');
    },
  });

  const streamLogs = activeRun ? logsByRunId[activeRun.id] ?? [] : [];
  const logLines = useMemo(() => {
    if (streamLogs.length > 0) {
      return streamLogs.map((l) => `[${l.stream.toUpperCase()}] ${l.chunk}`);
    }
    if (activeRun?.output_text) {
      return activeRun.output_text.split(/\r?\n/);
    }
    return ['Waiting for execution output…'];
  }, [activeRun?.output_text, streamLogs]);

  const virtualizer = useVirtualizer({
    count: logLines.length,
    getScrollElement: () => logParentRef.current,
    estimateSize: () => 20,
    overscan: 8,
  });

  const compareRuns = useMemo(
    () =>
      compareRunIds
        .map((id) => runs.find((r) => r.id === id))
        .filter((x): x is RunRecord => Boolean(x)),
    [compareRunIds, runs],
  );

  const columns = useMemo<LegacyColumnDef<RunRecord, any>[]>(
    () => [
      columnHelper.display({
        id: 'compare',
        header: 'Diff',
        cell: (info) => {
          const id = info.row.original.id;
          const checked = compareRunIds.includes(id);
          return (
            <input
              type="checkbox"
              checked={checked}
              onClick={(e) => e.stopPropagation()}
              onChange={() => toggleCompareRunId(id)}
              aria-label={`Select run ${id} for comparison`}
              style={{ accentColor: 'var(--status-info)' }}
            />
          );
        },
      }),
      columnHelper.accessor('harness_name', {
        header: 'Harness',
        cell: (info) => (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{info.getValue()}</span>
            <span className="oc-mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
              {info.row.original.id}
            </span>
          </div>
        ),
      }),
      columnHelper.accessor('provider_id', {
        header: 'Provider',
        cell: (info) => (
          <span className="oc-mono" style={{ fontSize: 11, color: '#93c5fd' }}>
            {info.getValue()}
          </span>
        ),
      }),
      columnHelper.accessor('status', {
        header: 'Status',
        cell: (info) => (
          <StatusPill
            status={info.getValue()}
            tone={
              info.getValue() === 'COMPLETED'
                ? 'nominal'
                : info.getValue() === 'FAILED' || info.getValue() === 'KILLED'
                  ? 'critical'
                  : 'caution'
            }
            dot
          />
        ),
      }),
      columnHelper.accessor('overall_score', {
        header: 'Score',
        cell: (info) => {
          const score = info.getValue();
          return score === null ? (
            <span style={{ color: 'var(--text-muted)' }}>—</span>
          ) : (
            <StatusPill
              status={`${score}/100`}
              tone={info.row.original.overall_passed ? 'nominal' : 'critical'}
            />
          );
        },
      }),
      columnHelper.accessor('duration_ms', {
        header: 'Time',
        cell: (info) => <span className="oc-mono">{formatDuration(info.getValue())}</span>,
      }),
    ],
    [compareRunIds],
  );

  const table = useLegacyTable({
    data: runs,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ViewHeader
        title="Runs & Evaluators"
        description="Inspect streaming subprocess traces, deterministic and LLM-judge scorecards, cryptographic proof receipts, and side-by-side comparisons."
        right={
          <StatusPill
            status={`${runs.length} Persisted Runs`}
            tone="info"
            dot
          />
        }
      />

      {/* Side-by-Side Comparison Panel when 2 runs are checked */}
      {compareRuns.length === 2 ? (
        <PanelCard
          title="Side-by-Side Run Comparison"
          subtitle={`${compareRuns[0]!.provider_id} vs ${compareRuns[1]!.provider_id}`}
        >
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12 }}>
            {compareRuns.map((run) => (
              <div
                key={run.id}
                style={{
                  padding: '10px 12px',
                  backgroundColor: 'var(--bg-inset)',
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-xs)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="oc-mono" style={{ fontWeight: 700, color: '#93c5fd' }}>
                    {run.provider_id}
                  </span>
                  <StatusPill
                    status={`${run.overall_score ?? 0}/100 · ${formatDuration(run.duration_ms)}`}
                    tone={run.overall_passed ? 'nominal' : 'critical'}
                  />
                </div>
                <div style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                  {run.eval_results.map((ev) => `${ev.passed ? '✓' : '✗'} ${ev.name}`).join(' · ')}
                </div>
              </div>
            ))}
          </div>
        </PanelCard>
      ) : null}

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(0, 0.95fr) minmax(0, 1.05fr)',
          gap: 16,
          alignItems: 'start',
        }}
      >
        {/* Left: Runs Table */}
        <PanelCard
          title="Execution History"
          subtitle="Click a row to inspect logs; check 2 boxes to compare"
          noPadding
        >
          <div className="oc-table-wrap" style={{ border: 'none', borderRadius: 0 }}>
            <table className="oc-table">
              <thead>
                {table.getHeaderGroups().map((hg) => (
                  <tr key={hg.id}>
                    {hg.headers.map((header) => (
                      <th key={header.id}>
                        {header.isPlaceholder
                          ? null
                          : renderCell(header.column.columnDef.header, header.getContext())}
                      </th>
                    ))}
                  </tr>
                ))}
              </thead>
              <tbody>
                {table.getRowModel().rows.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}>
                      No harness runs recorded yet. Go to Harnesses and click Run.
                    </td>
                  </tr>
                ) : (
                  table.getRowModel().rows.map((row) => {
                    const isSelected = activeRun?.id === row.original.id;
                    return (
                      <tr
                        key={row.id}
                        onClick={() => selectRunId(row.original.id)}
                        style={{
                          cursor: 'pointer',
                          backgroundColor: isSelected ? 'rgba(59, 130, 246, 0.08)' : undefined,
                        }}
                      >
                        {row.getVisibleCells().map((cell) => (
                          <td key={cell.id}>
                            {renderCell(cell.column.columnDef.cell, cell.getContext())}
                          </td>
                        ))}
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </PanelCard>

        {/* Right: Active Run Inspector */}
        <PanelCard
          title={activeRun ? activeRun.harness_name : 'Run Inspector'}
          subtitle={activeRun ? `${activeRun.provider_id} · Autonomy ${activeRun.autonomy_at_run}` : 'Select a run on the left'}
          actions={
            activeRun ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                {activeRun.status === 'RUNNING' || activeRun.status === 'EVALUATING' ? (
                  <button
                    type="button"
                    className="oc-btn oc-btn--xs oc-btn--danger"
                    onClick={() => abortMutation.mutate(activeRun.id)}
                  >
                    <Ban size={11} />
                    <span>Abort</span>
                  </button>
                ) : (
                  <button
                    type="button"
                    className="oc-btn oc-btn--xs"
                    disabled={reevalMutation.isPending}
                    onClick={() => reevalMutation.mutate(activeRun.id)}
                  >
                    <RefreshCw size={11} />
                    <span>Re-run Evals</span>
                  </button>
                )}
              </div>
            ) : null
          }
        >
          {activeRun ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              {/* Evaluators Scorecard */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="oc-section-label">Evaluator Scorecard</span>
                  {activeRun.overall_score !== null ? (
                    <StatusPill
                      status={`Overall ${activeRun.overall_score}/100`}
                      tone={activeRun.overall_passed ? 'nominal' : 'critical'}
                      dot
                    />
                  ) : null}
                </div>

                {activeRun.eval_results.map((ev) => {
                  const isOpen = expandedEvalId === ev.evaluator_id;
                  return (
                    <div
                      key={ev.evaluator_id}
                      style={{
                        padding: '8px 10px',
                        backgroundColor: 'var(--bg-inset)',
                        border: `1px solid ${
                          ev.passed ? 'var(--border-hairline)' : 'var(--status-critical-border)'
                        }`,
                        borderRadius: 'var(--radius-xs)',
                      }}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedEvalId((prev) =>
                            prev === ev.evaluator_id ? null : ev.evaluator_id,
                          )
                        }
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          width: '100%',
                          background: 'transparent',
                          border: 'none',
                          padding: 0,
                          textAlign: 'left',
                          gap: 8,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0 }}>
                          {ev.passed ? (
                            <CheckCircle2 size={13} style={{ color: 'var(--status-nominal)', flexShrink: 0 }} />
                          ) : (
                            <ShieldAlert size={13} style={{ color: 'var(--status-critical)', flexShrink: 0 }} />
                          )}
                          <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-primary)' }}>
                            {ev.name}
                          </span>
                        </div>
                        <StatusPill
                          status={`${ev.score}/100`}
                          tone={ev.passed ? 'nominal' : 'critical'}
                        />
                      </button>
                      <div style={{ fontSize: 11.5, color: 'var(--text-secondary)', marginTop: 4 }}>
                        {ev.summary}
                      </div>
                      {isOpen && ev.details ? (
                        <pre className="oc-code-block" style={{ marginTop: 6, maxHeight: 140, fontSize: 10 }}>
                          {ev.details}
                        </pre>
                      ) : null}
                    </div>
                  );
                })}
              </div>

              {/* Virtualized Streaming Log Viewer */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <span className="oc-section-label">
                  Execution Trace ({logLines.length} lines · Virtualized)
                </span>
                <div
                  ref={logParentRef}
                  className="oc-code-block"
                  style={{ height: 210, overflow: 'auto', position: 'relative', fontSize: 10.5 }}
                >
                  <div style={{ height: virtualizer.getTotalSize(), position: 'relative' }}>
                    {virtualizer.getVirtualItems().map((vRow) => (
                      <div
                        key={vRow.key}
                        style={{
                          position: 'absolute',
                          top: 0,
                          left: 0,
                          width: '100%',
                          transform: `translateY(${vRow.start}px)`,
                          whiteSpace: 'pre-wrap',
                          wordBreak: 'break-word',
                        }}
                      >
                        {logLines[vRow.index]}
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Signed Proof Receipt Disclosure */}
              {activeRun.proof_receipt ? (
                <Disclosure
                  label="Signed Proof Receipt (S01 / S04)"
                  summary={activeRun.proof_receipt.receipt_id}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: 11 }} className="oc-mono">
                    <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6 }}>
                      <span style={{ color: 'var(--text-muted)' }}>Run Digest</span>
                      <DigestBadge digest={activeRun.proof_receipt.run_digest_hex} head={8} tail={8} />
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6 }}>
                      <span style={{ color: 'var(--text-muted)' }}>Eval Bundle Digest</span>
                      <DigestBadge digest={activeRun.proof_receipt.eval_digest_hex} head={8} tail={8} />
                    </div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6 }}>
                      <span style={{ color: 'var(--text-muted)' }}>Ed25519 Signature</span>
                      <DigestBadge digest={activeRun.proof_receipt.signature_hex} head={8} tail={8} />
                    </div>
                  </div>
                </Disclosure>
              ) : null}
            </div>
          ) : (
            <div style={{ fontSize: 12, color: 'var(--text-muted)', padding: 12 }}>
              Select a run from the history table to view logs, evaluator results, and proof receipts.
            </div>
          )}
        </PanelCard>
      </div>
    </div>
  );
}

export default RunsEvalsView;
