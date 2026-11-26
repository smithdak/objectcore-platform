import type {
  AuditEventRecord,
  AutonomyTier,
  BrlcCoord,
  MigrationWorkbenchState,
  WorkbenchSnapshot,
} from './types.js';

export class WorkbenchApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly snapshot?: WorkbenchSnapshot;

  constructor(status: number, code: string, message: string, snapshot?: WorkbenchSnapshot) {
    super(message);
    this.name = 'WorkbenchApiError';
    this.status = status;
    this.code = code;
    this.snapshot = snapshot;
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  const text = await response.text();
  let parsed: unknown = null;
  if (text.length > 0) {
    try {
      parsed = JSON.parse(text);
    } catch {
      if (!response.ok) {
        throw new WorkbenchApiError(response.status, 'E_HTTP_RESPONSE', text);
      }
      throw new WorkbenchApiError(
        response.status,
        'E_INVALID_JSON',
        'Invalid JSON from workbench server.',
      );
    }
  }

  if (!response.ok) {
    const errObj =
      parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : undefined;
    const code =
      (typeof errObj?.code === 'string' && errObj.code) ||
      (typeof errObj?.error_code === 'string' && errObj.error_code) ||
      (typeof errObj?.error === 'string' && errObj.error) ||
      `HTTP_${response.status}`;
    const message =
      (typeof errObj?.message === 'string' && errObj.message) ||
      `Workbench request failed with HTTP ${response.status}`;
    const snapshot =
      errObj?.snapshot && typeof errObj.snapshot === 'object'
        ? (errObj.snapshot as WorkbenchSnapshot)
        : undefined;
    throw new WorkbenchApiError(response.status, code, message, snapshot);
  }

  return parsed as T;
}

function postJson<T>(url: string, body?: unknown): Promise<T> {
  return requestJson<T>(url, {
    method: 'POST',
    body: body === undefined ? '{}' : JSON.stringify(body),
  });
}

/** Fetches the complete live WorkbenchSnapshot from the backend kernel. */
export function fetchSnapshot(): Promise<WorkbenchSnapshot> {
  return requestJson<WorkbenchSnapshot>('/api/state');
}

/** Updates the active 4D BRLC lattice coordinate and re-projects the dual surface. */
export function setCoord(coord: BrlcCoord): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/surface/coord', coord);
}

/** Executes a Fail-Closed Protocol Envelope check against S07/S22. */
export function testEnvelope(
  mode: 'valid' | 'tampered-sig' | 'empty-proofs',
): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/surface/envelope-test', { mode });
}

/** Assembles a new proof-carrying ApprovalDossier & BlastRadiusGraphDiff in S09. */
export function assembleDossier(): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/control/dossier/assemble', {});
}

/** Submits a HUMAN_ROOT quorum or proposer SoD decision on the active dossier. */
export function submitDossierDecision(input: {
  role: 'custodian1' | 'custodian2' | 'proposer';
  decision: 'APPROVE' | 'REJECT';
}): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/control/dossier/decide', {
    role: input.role,
    decision: input.decision,
  });
}

/** Calibrates the S05/S09 Autonomy Dial (A0–A4) with quorum enforcement on ceiling elevations. */
export function calibrateAutonomy(input: {
  targetTier: AutonomyTier;
  quorumSigned?: boolean;
}): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/control/autonomy', {
    targetTier: input.targetTier,
    quorumSigned: Boolean(input.quorumSigned),
  });
}

/** Atomically trips the GlobalCircuitBreaker, clamping autonomy to A0. */
export function tripBreaker(reasonCode?: string): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/control/breaker/trip', {
    ...(reasonCode ? { reasonCode } : {}),
  });
}

/** Attempts to reset the GlobalCircuitBreaker (enforcing HUMAN_ROOT M-of-N quorum). */
export function resetBreaker(caller: 'human' | 'agent' = 'human'): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/control/breaker/reset', { caller });
}

/** Runs DXP migration adapter conformance & parity checks (Sitecore, Umbraco, Optimizely, Generic Web). */
export function runMigrationAdapter(
  adapter: MigrationWorkbenchState['selected_adapter'],
): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/migration/run', { adapter });
}

/** Drives the S20 Edge Strangler CutoverFSM (shadow, advance, rollback, decommission). */
export function stepCutover(
  action: 'shadow' | 'advance' | 'rollback' | 'decommission',
): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/migration/cutover', { action });
}

/** Executes an autonomous company team action across S23–S26. */
export function runCompanyAction(input: {
  team?: string;
  action:
    | 'schedule-eng-dag'
    | 'run-growth-experiment'
    | 'provision-tenant'
    | 'simulate-l0-attack'
    | 'propose-l2-improvement';
}): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/company/action', input);
}

/** Drives the S14 Extension Hot-Swap FSM (begin, drain, clear-inflight, cutover, retire, rollback, test-l0-forbidden). */
export function stepHotSwap(input: {
  action:
    | 'begin'
    | 'drain'
    | 'clear-inflight'
    | 'cutover'
    | 'retire'
    | 'rollback'
    | 'test-l0-forbidden';
  targetLayer?: number;
  extensionId?: string;
}): Promise<WorkbenchSnapshot> {
  return postJson<WorkbenchSnapshot>('/api/extensions/hotswap', input);
}

/**
 * Subscribes to real-time SSE frames over `/api/events`.
 * Receives `snapshot` on connect and `audit` (`{ event, snapshot }`) on state transitions.
 */
export function subscribeEvents(
  onAudit: (payload: { event: AuditEventRecord; snapshot: WorkbenchSnapshot }) => void,
  onSnapshot?: (snapshot: WorkbenchSnapshot) => void,
  onError?: (error: Event) => void,
  onPlatformUpdate?: (payload: Record<string, unknown>) => void,
  onRunLog?: (payload: { run_id: string; entry: unknown }) => void,
): () => void {
  const source = new EventSource('/api/events');

  const handleAudit = (msg: MessageEvent<string>) => {
    if (!msg.data) return;
    try {
      const parsed = JSON.parse(msg.data) as {
        event?: AuditEventRecord;
        snapshot?: WorkbenchSnapshot;
      };
      if (parsed?.event && parsed?.snapshot) {
        onAudit({ event: parsed.event, snapshot: parsed.snapshot });
      }
    } catch {
      // Ignore heartbeats
    }
  };

  const handleSnapshot = (msg: MessageEvent<string>) => {
    if (!msg.data || !onSnapshot) return;
    try {
      const parsed = JSON.parse(msg.data) as WorkbenchSnapshot;
      if (parsed && typeof parsed === 'object' && Array.isArray(parsed.subsystems)) {
        onSnapshot(parsed);
      }
    } catch {
      // Ignore malformed frame
    }
  };

  const handlePlatformUpdate = (msg: MessageEvent<string>) => {
    if (!msg.data || !onPlatformUpdate) return;
    try {
      const parsed = JSON.parse(msg.data) as Record<string, unknown>;
      onPlatformUpdate(parsed);
    } catch {
      // Ignore malformed frame
    }
  };

  const handleRunLog = (msg: MessageEvent<string>) => {
    if (!msg.data || !onRunLog) return;
    try {
      const parsed = JSON.parse(msg.data) as { run_id?: string; entry?: unknown };
      if (parsed?.run_id && parsed.entry) {
        onRunLog({ run_id: parsed.run_id, entry: parsed.entry });
      }
    } catch {
      // Ignore malformed frame
    }
  };

  source.addEventListener('audit', handleAudit as EventListener);
  source.addEventListener('snapshot', handleSnapshot as EventListener);
  source.addEventListener('platform_update', handlePlatformUpdate as EventListener);
  source.addEventListener('run_log', handleRunLog as EventListener);

  if (onError) {
    source.addEventListener('error', onError);
  }

  return () => {
    source.removeEventListener('audit', handleAudit as EventListener);
    source.removeEventListener('snapshot', handleSnapshot as EventListener);
    source.removeEventListener('platform_update', handlePlatformUpdate as EventListener);
    source.removeEventListener('run_log', handleRunLog as EventListener);
    if (onError) {
      source.removeEventListener('error', onError);
    }
    source.close();
  };
}
