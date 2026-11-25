import { Fragment, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, ChevronUp, Terminal } from 'lucide-react';
import type { AuditEventRecord } from '../api/types.js';
import { DigestBadge, StatusPill } from './Primitives.js';

export interface AuditLedgerDrawerProps {
  events: AuditEventRecord[];
  defaultExpanded?: boolean;
}

function formatTimestamp(ms: number): string {
  const date = new Date(ms);
  if (Number.isNaN(date.getTime())) return '00:00:00.000';
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mm = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  const milli = String(date.getUTCMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${milli}`;
}

export function AuditLedgerDrawer({
  events,
  defaultExpanded = false,
}: AuditLedgerDrawerProps) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [guaranteeFilter, setGuaranteeFilter] = useState<
    'ALL' | 'exactly-once-ledger' | 'best-effort-telemetry'
  >('ALL');
  const [query, setQuery] = useState('');

  const orderedEvents = useMemo(() => {
    const sorted = [...events].sort((a, b) => {
      if (b.tx !== a.tx) return b.tx - a.tx;
      return b.timestamp_ms - a.timestamp_ms;
    });
    return sorted.filter((evt) => {
      if (guaranteeFilter !== 'ALL' && evt.guarantee !== guaranteeFilter) {
        return false;
      }
      if (query.trim().length > 0) {
        const needle = query.trim().toLowerCase();
        return (
          evt.event_id.toLowerCase().includes(needle) ||
          evt.subsystem.toLowerCase().includes(needle) ||
          evt.summary.toLowerCase().includes(needle) ||
          evt.digest_hex.toLowerCase().includes(needle)
        );
      }
      return true;
    });
  }, [events, guaranteeFilter, query]);

  const latestEvent = orderedEvents[0] ?? events[0] ?? null;

  return (
    <section
      className={`oc-ledger-drawer ${expanded ? 'is-expanded' : ''}`}
      aria-label="Audit Event Ledger Drawer"
    >
      <div className="oc-ledger-bar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
          <button
            type="button"
            className="oc-ledger-toggle"
            onClick={() => setExpanded((prev) => !prev)}
            aria-expanded={expanded}
          >
            {expanded ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
            <span className="oc-live-dot" aria-hidden="true" />
            <Terminal size={12} style={{ color: 'var(--text-muted)' }} />
            <span>Activity &amp; Proof Log</span>
          </button>

          <span className="oc-pill oc-pill--neutral">{events.length} EVENTS</span>

          {latestEvent ? (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                minWidth: 0,
                overflow: 'hidden',
              }}
            >
              <StatusPill
                status={latestEvent.event_id}
                tone={
                  latestEvent.event_id.includes('TRIPPED') ||
                  latestEvent.event_id.includes('VETO') ||
                  latestEvent.event_id.includes('REJECTED')
                    ? 'critical'
                    : latestEvent.guarantee === 'exactly-once-ledger'
                      ? 'nominal'
                      : 'info'
                }
              />
              <span
                style={{
                  fontSize: 11.5,
                  color: 'var(--text-secondary)',
                  whiteSpace: 'nowrap',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                }}
              >
                {latestEvent.summary}
              </span>
            </div>
          ) : null}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
          {expanded ? (
            <>
              <input
                type="search"
                className="oc-input"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter OC-EVT / S09 / digest..."
                style={{ height: 24, width: 190, fontSize: 11 }}
                aria-label="Filter audit events"
              />
              {(['ALL', 'exactly-once-ledger', 'best-effort-telemetry'] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  className={`oc-btn oc-btn--xs ${guaranteeFilter === mode ? 'oc-btn--primary' : 'oc-btn--ghost'}`}
                  onClick={() => setGuaranteeFilter(mode)}
                >
                  {mode === 'ALL'
                    ? 'ALL'
                    : mode === 'exactly-once-ledger'
                      ? 'EXACTLY-ONCE'
                      : 'TELEMETRY'}
                </button>
              ))}
            </>
          ) : (
            <button
              type="button"
              className="oc-btn oc-btn--xs oc-btn--ghost"
              onClick={() => setExpanded(true)}
            >
              View Log
            </button>
          )}
        </div>
      </div>

      {expanded ? (
        <div className="oc-ledger-body">
          {orderedEvents.length === 0 ? (
            <div
              className="oc-mono"
              style={{ padding: 20, fontSize: 11.5, color: 'var(--text-muted)', textAlign: 'center' }}
            >
              No matching audit ledger frames recorded.
            </div>
          ) : (
            orderedEvents.map((evt) => {
              const isSelected = selectedId === evt.id;
              const isExactlyOnce = evt.guarantee === 'exactly-once-ledger';
              return (
                <Fragment key={evt.id}>
                  <div
                    key={evt.id}
                    className={`oc-ledger-row ${isSelected ? 'is-selected' : ''}`}
                    onClick={() => setSelectedId((prev) => (prev === evt.id ? null : evt.id))}
                  >
                    <button
                      type="button"
                      className="oc-mono"
                      aria-expanded={isSelected}
                      aria-label={`Inspect audit frame TX ${evt.tx} ${evt.event_id}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedId((prev) => (prev === evt.id ? null : evt.id));
                      }}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 5,
                        color: 'var(--text-muted)',
                        fontSize: 11,
                        background: 'transparent',
                        border: 'none',
                        padding: 0,
                        textAlign: 'left',
                      }}
                    >
                      {isSelected ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
                      {formatTimestamp(evt.timestamp_ms)}
                    </button>

                    <span className="oc-mono" style={{ color: 'var(--text-primary)', fontSize: 11 }}>
                      TX #{String(evt.tx).padStart(4, '0')}
                    </span>

                    <span
                      className="oc-mono"
                      style={{
                        color: '#93c5fd',
                        fontSize: 11,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={evt.event_id}
                    >
                      {evt.event_id}
                    </span>

                    <span className="oc-mono" style={{ color: 'var(--text-secondary)', fontSize: 11 }}>
                      {evt.subsystem}
                    </span>

                    <span>
                      <StatusPill
                        status={isExactlyOnce ? 'LEDGER' : 'TELEMETRY'}
                        tone={isExactlyOnce ? 'nominal' : 'neutral'}
                      />
                    </span>

                    <span>
                      <DigestBadge digest={evt.digest_hex} head={4} tail={4} />
                    </span>

                    <span
                      style={{
                        color: 'var(--text-secondary)',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={evt.summary}
                    >
                      {evt.summary}
                    </span>
                  </div>

                  {isSelected ? (
                    <div className="oc-ledger-payload">
                      <div
                        className="oc-mono"
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          marginBottom: 6,
                          fontSize: 10.5,
                          color: 'var(--text-muted)',
                        }}
                      >
                        <span>
                          EVENT: {evt.event_id} · GUARANTEE: {evt.guarantee}
                        </span>
                        <span>BLAKE3: {evt.digest_hex}</span>
                      </div>
                      <pre className="oc-code-block">
                        {JSON.stringify(evt.payload, null, 2)}
                      </pre>
                    </div>
                  ) : null}
                </Fragment>
              );
            })
          )}
        </div>
      ) : null}
    </section>
  );
}
