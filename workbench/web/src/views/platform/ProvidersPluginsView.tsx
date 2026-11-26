import { useMemo, useState } from 'react';
import { useForm } from '@tanstack/react-form';
import { useMutation } from '@tanstack/react-query';
import {
  legacyCreateColumnHelper,
  getCoreRowModel,
  getFilteredRowModel,
  useLegacyTable,
  type LegacyColumnDef,
} from '@tanstack/react-table/legacy';
import { flexRender } from '@tanstack/react-table';
import { Plug, Plus, RefreshCw, Trash2, Wrench } from 'lucide-react';
import {
  probeMcpServer,
  refreshProviders,
  registerProvider,
  removeProvider,
} from '../../api/platformClient.js';
import type { McpToolSummary, ProviderRecord } from '../../api/platformTypes.js';
import { queryClient, useProvidersQuery } from '../../api/queries.js';
import { DigestBadge, PanelCard, StatusPill, ViewHeader } from '../../components/Primitives.js';
import { pushStudioAlert } from '../../store/studioStore.js';

const columnHelper = legacyCreateColumnHelper<ProviderRecord>();
const renderCell = flexRender;

export function ProvidersPluginsView() {
  const providersQuery = useProvidersQuery();
  const providers = providersQuery.data?.providers ?? [];

  const [addOpen, setAddOpen] = useState(false);
  const [kindFilter, setKindFilter] = useState<string>('ALL');
  const [probedTools, setProbedTools] = useState<McpToolSummary[] | null>(null);

  const refreshMutation = useMutation({
    mutationFn: refreshProviders,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['platform', 'providers'] });
      pushStudioAlert('info', 'Refreshed local CLI providers & plugins');
    },
  });

  const probeMutation = useMutation({
    mutationFn: probeMcpServer,
    onSuccess: (res) => {
      setProbedTools(res.tools);
      if (res.ok) {
        pushStudioAlert('info', `MCP probe succeeded (${res.tools.length} tools found)`);
      } else {
        pushStudioAlert('error', res.error ?? 'MCP server did not return tools');
      }
    },
    onError: (err) => {
      pushStudioAlert('error', err instanceof Error ? err.message : 'MCP probe failed');
    },
  });

  const registerMutation = useMutation({
    mutationFn: registerProvider,
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['platform', 'providers'] });
      setAddOpen(false);
      setProbedTools(null);
      pushStudioAlert('info', `Registered plugin "${res.provider.name}"`);
    },
    onError: (err) => {
      pushStudioAlert('error', err instanceof Error ? err.message : 'Failed to register provider');
    },
  });

  const deleteMutation = useMutation({
    mutationFn: removeProvider,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['platform', 'providers'] });
      pushStudioAlert('info', 'Removed custom plugin');
    },
  });

  const form = useForm({
    defaultValues: {
      kind: 'mcp-stdio' as 'mcp-stdio' | 'custom-cli' | 'vercel-ai-sdk',
      name: '',
      command: 'npx',
      argsText: '-y @modelcontextprotocol/server-filesystem .',
      model_id: 'anthropic/claude-sonnet-4.5',
    },
    onSubmit: async ({ value }) => {
      const args = value.argsText
        .split(/\s+/)
        .map((x) => x.trim())
        .filter(Boolean);
      await registerMutation.mutateAsync({
        name: value.name.trim() || value.model_id || value.command,
        kind: value.kind,
        command: value.kind === 'vercel-ai-sdk' ? null : value.command.trim(),
        args: value.kind === 'vercel-ai-sdk' ? [] : args,
        model_id: value.kind === 'vercel-ai-sdk' ? value.model_id.trim() : null,
        probe_mcp: value.kind === 'mcp-stdio',
      });
    },
  });

  const filtered = useMemo(() => {
    if (kindFilter === 'ALL') return providers;
    if (kindFilter === 'SUBSCRIPTIONS') return providers.filter((p) => p.kind === 'subscription-cli');
    if (kindFilter === 'VERCEL') {
      return providers.filter((p) => p.id.startsWith('vercel-') || p.kind === 'vercel-ai-sdk');
    }
    if (kindFilter === 'CUSTOM') {
      return providers.filter((p) => p.kind === 'mcp-stdio' || (p.kind === 'custom-cli' && !p.builtin));
    }
    return providers.filter((p) => p.builtin && p.id.startsWith('oc-plugin-'));
  }, [kindFilter, providers]);

  const columns = useMemo<LegacyColumnDef<ProviderRecord, any>[]>(
    () => [
      columnHelper.accessor('name', {
        header: 'Provider / Plugin',
        cell: (info) => {
          const row = info.row.original;
          return (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{row.name}</span>
              <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>{row.description}</span>
            </div>
          );
        },
      }),
      columnHelper.accessor('auth_mode', {
        header: 'Cost / Auth',
        cell: (info) => {
          const mode = info.getValue();
          return (
            <StatusPill
              status={
                mode === 'subscription'
                  ? '$0 Subscription'
                  : mode === 'local'
                    ? 'Local / Free'
                    : mode === 'byok'
                      ? 'Vercel / BYOK'
                      : 'Built-In'
              }
              tone={mode === 'subscription' || mode === 'local' ? 'nominal' : 'neutral'}
            />
          );
        },
      }),
      columnHelper.accessor('status', {
        header: 'Status',
        cell: (info) => (
          <StatusPill
            status={info.getValue()}
            tone={
              info.getValue() === 'READY'
                ? 'nominal'
                : info.getValue() === 'STANDBY'
                  ? 'info'
                  : info.getValue() === 'ERROR'
                    ? 'critical'
                    : 'neutral'
            }
            dot
          />
        ),
      }),
      columnHelper.accessor('version', {
        header: 'Version / Tools',
        cell: (info) => (
          <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
            {info.getValue() ?? '—'}
          </span>
        ),
      }),
      columnHelper.accessor('s14_digest_hex', {
        header: 'S14 Digest',
        cell: (info) => <DigestBadge digest={info.getValue()} head={5} tail={4} />,
      }),
      columnHelper.display({
        id: 'actions',
        header: '',
        cell: (info) =>
          info.row.original.builtin ? null : (
            <button
              type="button"
              className="oc-btn oc-btn--xs oc-btn--ghost"
              onClick={() => deleteMutation.mutate(info.row.original.id)}
              aria-label={`Remove ${info.row.original.name}`}
            >
              <Trash2 size={11} />
            </button>
          ),
      }),
    ],
    [deleteMutation],
  );

  const table = useLegacyTable({
    data: filtered,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
  });

  const subReady = providers.filter(
    (p) => p.kind === 'subscription-cli' && p.status === 'READY',
  ).length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ViewHeader
        title="Providers & Plugins"
        description="Connect zero-fee local subscription CLIs, external MCP servers from any provider, or Vercel Sandbox/Workflow/Gateway adapters under S14 governance."
        right={
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className="oc-btn"
              disabled={refreshMutation.isPending}
              onClick={() => refreshMutation.mutate()}
            >
              <RefreshCw size={13} />
              <span>{refreshMutation.isPending ? 'Scanning…' : 'Refresh Local CLIs'}</span>
            </button>
            <button
              type="button"
              className="oc-btn oc-btn--cta"
              onClick={() => setAddOpen((prev) => !prev)}
            >
              <Plus size={14} />
              <span>{addOpen ? 'Close' : 'Add MCP / Provider'}</span>
            </button>
          </div>
        }
      />

      <div className="oc-stat-strip">
        <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
          <span>
            <strong style={{ color: 'var(--status-nominal)' }}>{subReady}</strong> Local Subscription CLIs Detected (`claude`, `codex`)
          </span>
          <span style={{ color: 'var(--border-strong)' }}>·</span>
          <span>
            <strong style={{ color: 'var(--text-primary)' }}>{providers.length}</strong> Total Plugins Registered
          </span>
        </div>
        <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
          Core Security (L0) locked from hot-swap
        </span>
      </div>

      {addOpen ? (
        <PanelCard
          title="Register External MCP Server, Custom CLI, or Vercel Gateway Model"
          subtitle="Any provider is wrapped with an S14 canonical manifest digest and governed capability bounds"
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              e.stopPropagation();
              void form.handleSubmit();
            }}
            style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
          >
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 10 }}>
              <form.Field name="kind">
                {(field) => (
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <span className="oc-section-label">Plugin Type</span>
                    <select
                      className="oc-select"
                      value={field.state.value}
                      onChange={(e) =>
                        field.handleChange(
                          e.target.value as 'mcp-stdio' | 'custom-cli' | 'vercel-ai-sdk',
                        )
                      }
                    >
                      <option value="mcp-stdio">External MCP Server (stdio)</option>
                      <option value="custom-cli">Custom Local CLI</option>
                      <option value="vercel-ai-sdk">Vercel AI SDK Gateway Model</option>
                    </select>
                  </label>
                )}
              </form.Field>

              <form.Field name="name">
                {(field) => (
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <span className="oc-section-label">Display Name</span>
                    <input
                      type="text"
                      className="oc-input"
                      value={field.state.value}
                      onChange={(e) => field.handleChange(e.target.value)}
                      placeholder="Filesystem MCP / GitHub MCP / Sonnet"
                    />
                  </label>
                )}
              </form.Field>
            </div>

            <form.Subscribe selector={(s) => s.values.kind}>
              {(kind) =>
                kind === 'vercel-ai-sdk' ? (
                  <form.Field name="model_id">
                    {(field) => (
                      <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                        <span className="oc-section-label">Gateway Model ID (`provider/model`)</span>
                        <input
                          type="text"
                          className="oc-input oc-mono"
                          value={field.state.value}
                          onChange={(e) => field.handleChange(e.target.value)}
                          placeholder="anthropic/claude-sonnet-4.5"
                        />
                      </label>
                    )}
                  </form.Field>
                ) : (
                  <div style={{ display: 'grid', gridTemplateColumns: '180px minmax(0, 1fr)', gap: 10 }}>
                    <form.Field name="command">
                      {(field) => (
                        <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                          <span className="oc-section-label">Command</span>
                          <input
                            type="text"
                            className="oc-input oc-mono"
                            value={field.state.value}
                            onChange={(e) => field.handleChange(e.target.value)}
                          />
                        </label>
                      )}
                    </form.Field>
                    <form.Field name="argsText">
                      {(field) => (
                        <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                          <span className="oc-section-label">Arguments</span>
                          <input
                            type="text"
                            className="oc-input oc-mono"
                            value={field.state.value}
                            onChange={(e) => field.handleChange(e.target.value)}
                          />
                        </label>
                      )}
                    </form.Field>
                  </div>
                )
              }
            </form.Subscribe>

            {probedTools ? (
              <div
                style={{
                  padding: '8px 10px',
                  backgroundColor: 'var(--bg-inset)',
                  border: '1px solid var(--status-info-border)',
                  borderRadius: 'var(--radius-xs)',
                  fontSize: 11.5,
                }}
              >
                <div className="oc-mono" style={{ color: '#93c5fd', marginBottom: 4 }}>
                  <Wrench size={11} style={{ display: 'inline', marginRight: 6 }} />
                  Discovered {probedTools.length} MCP tool(s)
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {probedTools.map((t) => (
                    <StatusPill key={t.name} status={t.name} tone="info" />
                  ))}
                </div>
              </div>
            ) : null}

            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
              <form.Subscribe selector={(s) => s.values.kind}>
                {(kind) =>
                  kind === 'mcp-stdio' ? (
                    <button
                      type="button"
                      className="oc-btn oc-btn--primary"
                      disabled={probeMutation.isPending}
                      onClick={() => {
                        const cmd = form.getFieldValue('command').trim();
                        const args = form
                          .getFieldValue('argsText')
                          .split(/\s+/)
                          .filter(Boolean);
                        probeMutation.mutate({ command: cmd, args });
                      }}
                    >
                      <Plug size={13} />
                      <span>{probeMutation.isPending ? 'Probing MCP…' : 'Test & List Tools'}</span>
                    </button>
                  ) : (
                    <span />
                  )
                }
              </form.Subscribe>

              <div style={{ display: 'flex', gap: 8 }}>
                <button
                  type="button"
                  className="oc-btn oc-btn--ghost"
                  onClick={() => setAddOpen(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="oc-btn oc-btn--cta"
                  disabled={registerMutation.isPending}
                >
                  {registerMutation.isPending ? 'Saving…' : 'Register Plugin'}
                </button>
              </div>
            </div>
          </form>
        </PanelCard>
      ) : null}

      <PanelCard
        title="Provider & Plugin Registry"
        subtitle="Subscription CLIs, external MCP servers, Vercel integrations, and ObjectCore domain plugins"
        noPadding
        actions={
          <div className="oc-segmented" role="group" aria-label="Filter providers">
            {[
              { id: 'ALL', label: 'All' },
              { id: 'SUBSCRIPTIONS', label: 'Subscriptions' },
              { id: 'CUSTOM', label: 'MCP & Custom' },
              { id: 'VERCEL', label: 'Vercel' },
              { id: 'BUILTIN', label: 'ObjectCore' },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                className={`oc-segmented-btn ${kindFilter === tab.id ? 'is-active' : ''}`}
                onClick={() => setKindFilter(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </div>
        }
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
              {table.getRowModel().rows.map((row) => (
                <tr key={row.id}>
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id}>
                      {renderCell(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </PanelCard>
    </div>
  );
}

export default ProvidersPluginsView;
