import { useEffect, useState, type ReactNode } from 'react';
import { Check, ChevronDown, ChevronUp, Copy } from 'lucide-react';

export type StatusTone = 'nominal' | 'caution' | 'critical' | 'info' | 'neutral';

const NOMINAL_STATUSES = new Set([
  'VERIFIED',
  'ARMED_NOMINAL',
  'PASS',
  'PASSED',
  'APPROVED',
  'NOMINAL',
  'ADMITTED',
  'HEALTHY',
  'ACYCLIC',
  'FRESH',
  'EXACTLY_ONCE',
  'EXACTLY-ONCE-LEDGER',
]);

const CRITICAL_STATUSES = new Set([
  'VETO',
  'REJECTED',
  'TRIPPED',
  'TRIPPED_FROZEN',
  'FROZEN',
  'CRITICAL',
  'FAIL',
  'FAILED',
  'EXPIRED',
  'DENIED',
  'QUARANTINED',
  'CIRCUIT_BROKEN',
  'CIRCUITBROKEN',
  'ABORTED',
  'ROLLED_BACK',
]);

const CAUTION_STATUSES = new Set([
  'CAUTION',
  'QUORUM',
  'PENDING',
  'UNDER_REVIEW',
  'UNDERHUMANREVIEW',
  'DRAINING',
  'SHADOW',
  'CANARY',
  'HIGH',
  'MEDIUM',
  'PREPARING',
  'REQUIRES_QUORUM',
]);

const INFO_STATUSES = new Set([
  'ACTIVE',
  'INFO',
  'RUNNING',
  'IN_FLIGHT',
  'BEST-EFFORT-TELEMETRY',
  'LIVE',
  'BOOTED',
  'LOW',
]);

export function resolveStatusTone(status: string): StatusTone {
  const normalized = status.trim().toUpperCase().replace(/\s+/g, '_');
  if (NOMINAL_STATUSES.has(normalized)) return 'nominal';
  if (CRITICAL_STATUSES.has(normalized)) return 'critical';
  if (CAUTION_STATUSES.has(normalized)) return 'caution';
  if (INFO_STATUSES.has(normalized)) return 'info';
  return 'neutral';
}

export function formatDigestShort(digest: string, head = 4, tail = 4): string {
  const clean = digest.trim();
  if (!clean) return '—';
  if (clean.length <= head + tail + 3) return clean;
  return `${clean.slice(0, head)}…${clean.slice(-tail)}`;
}

export interface DigestBadgeProps {
  digest: string;
  label?: string;
  head?: number;
  tail?: number;
  className?: string;
}

export function DigestBadge({
  digest,
  label,
  head = 4,
  tail = 4,
  className = '',
}: DigestBadgeProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(false), 1500);
    return () => window.clearTimeout(timer);
  }, [copied]);

  const handleCopy = async (event: React.MouseEvent<HTMLButtonElement>) => {
    event.stopPropagation();
    if (!digest) return;
    try {
      await navigator.clipboard.writeText(digest);
      setCopied(true);
    } catch {
      // Fallback for non-secure contexts
      const el = document.createElement('textarea');
      el.value = digest;
      el.setAttribute('readonly', '');
      el.style.position = 'absolute';
      el.style.left = '-9999px';
      document.body.appendChild(el);
      el.select();
      document.execCommand('copy');
      document.body.removeChild(el);
      setCopied(true);
    }
  };

  return (
    <button
      type="button"
      className={`oc-digest-badge ${copied ? 'is-copied' : ''} ${className}`.trim()}
      onClick={handleCopy}
      title={copied ? `Copied ${digest}` : `Copy BLAKE3 digest: ${digest}`}
      aria-label={`Copy digest ${digest}`}
    >
      {label ? <span style={{ color: 'var(--text-muted)' }}>{label}</span> : null}
      <span>{copied ? 'COPIED' : formatDigestShort(digest, head, tail)}</span>
      {copied ? <Check size={11} strokeWidth={2.2} /> : <Copy size={10.5} strokeWidth={1.75} />}
    </button>
  );
}

export interface ViewHeaderProps {
  index?: string;
  category?: string;
  title: string;
  description: string;
  right?: ReactNode;
}

export function ViewHeader({ title, description, right }: ViewHeaderProps) {
  return (
    <header className="oc-view-header">
      <div style={{ minWidth: 0, flex: '1 1 420px' }}>
        <h1 className="oc-view-title" style={{ marginTop: 0 }}>
          {title}
        </h1>
        <p className="oc-view-desc">{description}</p>
      </div>
      {right ? (
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', flexShrink: 0 }}>
          {right}
        </div>
      ) : null}
    </header>
  );
}

export interface DisclosureProps {
  label: string;
  summary?: string;
  badge?: ReactNode;
  defaultOpen?: boolean;
  open?: boolean;
  onToggle?: (open: boolean) => void;
  children: ReactNode;
}

export function Disclosure({
  label,
  summary,
  badge,
  defaultOpen = false,
  open: controlledOpen,
  onToggle,
  children,
}: DisclosureProps) {
  const [internalOpen, setInternalOpen] = useState(defaultOpen);
  const isControlled = controlledOpen !== undefined;
  const isOpen = isControlled ? controlledOpen : internalOpen;

  const handleToggle = () => {
    const next = !isOpen;
    if (!isControlled) {
      setInternalOpen(next);
    }
    onToggle?.(next);
  };

  return (
    <section className="oc-disclosure">
      <button
        type="button"
        className="oc-disclosure-trigger"
        aria-expanded={isOpen}
        onClick={handleToggle}
      >
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 10, flexWrap: 'wrap', minWidth: 0 }}>
          <span style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-primary)' }}>
            {label}
          </span>
          {summary ? (
            <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
              {summary}
            </span>
          ) : null}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
          {badge}
          {isOpen ? (
            <ChevronUp size={14} style={{ color: 'var(--text-muted)' }} />
          ) : (
            <ChevronDown size={14} style={{ color: 'var(--text-muted)' }} />
          )}
        </div>
      </button>
      {isOpen ? <div className="oc-disclosure-body">{children}</div> : null}
    </section>
  );
}

export interface GuideBannerProps {
  step?: string;
  message: string;
  action?: ReactNode;
  tone?: 'neutral' | 'nominal' | 'caution' | 'critical';
}

export function GuideBanner({
  step,
  message,
  action,
  tone = 'neutral',
}: GuideBannerProps) {
  const toneClass =
    tone === 'nominal'
      ? 'oc-guide-banner--nominal'
      : tone === 'caution'
        ? 'oc-guide-banner--caution'
        : tone === 'critical'
          ? 'oc-guide-banner--critical'
          : '';
  return (
    <div className={`oc-guide-banner ${toneClass}`.trim()} role="note">
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flex: '1 1 320px', minWidth: 0 }}>
        {step ? (
          <span
            className="oc-mono"
            style={{
              padding: '2px 7px',
              borderRadius: 'var(--radius-xs)',
              backgroundColor: 'var(--bg-inset)',
              border: '1px solid var(--border-strong)',
              fontSize: 10,
              fontWeight: 700,
              color: 'var(--text-primary)',
              flexShrink: 0,
            }}
          >
            {step}
          </span>
        ) : null}
        <span style={{ color: 'var(--text-primary)', lineHeight: 1.4 }}>{message}</span>
      </div>
      {action ? (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
          {action}
        </div>
      ) : null}
    </div>
  );
}

export interface StatusPillProps {
  status: string;
  tone?: StatusTone;
  dot?: boolean;
  pulse?: boolean;
  className?: string;
}

export function StatusPill({
  status,
  tone,
  dot = false,
  pulse = false,
  className = '',
}: StatusPillProps) {
  const resolvedTone = tone ?? resolveStatusTone(status);
  const dotColor =
    resolvedTone === 'nominal'
      ? 'var(--status-nominal)'
      : resolvedTone === 'critical'
        ? 'var(--status-critical)'
        : resolvedTone === 'caution'
          ? 'var(--status-caution)'
          : resolvedTone === 'info'
            ? 'var(--status-info)'
            : 'var(--status-neutral)';

  const pulseModifier =
    resolvedTone === 'critical'
      ? 'oc-live-dot--critical'
      : resolvedTone === 'caution'
        ? 'oc-live-dot--caution'
        : resolvedTone === 'info'
          ? 'oc-live-dot--info'
          : '';

  return (
    <span className={`oc-pill oc-pill--${resolvedTone} ${className}`.trim()}>
      {dot || pulse ? (
        <span
          className={pulse ? `oc-live-dot ${pulseModifier}`.trim() : undefined}
          style={
            pulse
              ? undefined
              : {
                  width: 6,
                  height: 6,
                  borderRadius: '50%',
                  backgroundColor: dotColor,
                  flexShrink: 0,
                }
          }
        />
      ) : null}
      <span>{status}</span>
    </span>
  );
}

export interface PanelCardProps {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  noPadding?: boolean;
}

export function PanelCard({
  title,
  subtitle,
  actions,
  children,
  className = '',
  noPadding = false,
}: PanelCardProps) {
  return (
    <section className={`oc-card ${className}`.trim()}>
      <header className="oc-card-header">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0, flex: '1 1 220px' }}>
          <h3 className="oc-card-title">{title}</h3>
          {subtitle ? <span className="oc-card-subtitle">{subtitle}</span> : null}
        </div>
        {actions ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', maxWidth: '100%' }}>
            {actions}
          </div>
        ) : null}
      </header>
      <div className={noPadding ? undefined : 'oc-card-body'}>{children}</div>
    </section>
  );
}
