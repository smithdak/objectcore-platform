import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { dirname, extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWorkbenchRuntime } from './runtime.js';
import type {
  AdapterKey,
  AutonomyTier,
  BrlcCoord,
  CutoverAction,
  DossierDecision,
  DossierVoteRole,
  EnvelopeTestMode,
  HotSwapAction,
  WorkbenchRuntime,
} from './types.js';

function findRepoRoot(startDir: string): string {
  let current = resolve(startDir);
  for (let i = 0; i < 8; i++) {
    if (existsSync(resolve(current, 'registry', 'subsystems'))) {
      return current;
    }
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  throw new Error(`Could not locate repository root containing registry/subsystems from ${startDir}`);
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

function setCorsHeaders(res: ServerResponse): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const json = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(json),
    'Cache-Control': 'no-store',
  });
  res.end(json);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > 1_048_576) {
      throw new Error('Request payload exceeds 1 MiB limit');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('JSON body must be an object');
  }
  return parsed as Record<string, unknown>;
}

function extractErrorPayload(err: unknown): { code: string; message: string } {
  if (err && typeof err === 'object') {
    const rec = err as { code?: unknown; message?: unknown };
    const message = typeof rec.message === 'string' ? rec.message : String(err);
    if (typeof rec.code === 'string' && rec.code.length > 0) {
      return { code: rec.code, message };
    }
    const match = /\[([A-Z0-9_]+)\]/.exec(message);
    if (match?.[1]) {
      return { code: match[1], message };
    }
    return { code: 'E_WORKBENCH_ERROR', message };
  }
  return { code: 'E_WORKBENCH_ERROR', message: String(err) };
}

function serveStaticAsset(distDir: string, pathname: string, res: ServerResponse): void {
  if (!existsSync(distDir)) {
    sendJson(res, 404, {
      error: 'Frontend build not found at workbench/dist/. Run `pnpm run build:web` or use Vite dev server.',
    });
    return;
  }

  const decoded = decodeURIComponent(pathname);
  const safeRel = normalize(decoded).replace(/^(\.\.[/\\])+/, '').replace(/^[/\\]+/, '');
  let targetPath = resolve(distDir, safeRel || 'index.html');

  if (!targetPath.startsWith(distDir)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  if (!existsSync(targetPath) || statSync(targetPath).isDirectory()) {
    // SPA fallback to index.html
    targetPath = join(distDir, 'index.html');
    if (!existsSync(targetPath)) {
      res.writeHead(404);
      res.end('Not Found');
      return;
    }
  }

  const ext = extname(targetPath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  const cacheControl =
    ext === '.html' ? 'no-cache, no-store, must-revalidate' : 'public, max-age=31536000, immutable';
  const buf = readFileSync(targetPath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': buf.length,
    'Cache-Control': cacheControl,
  });
  res.end(buf);
}

export function createWorkbenchHttpServer(runtime: WorkbenchRuntime, distDir: string) {
  return createServer(async (req, res) => {
    setCorsHeaders(res);

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url ?? '/', 'http://localhost');
    const pathname = parsedUrl.pathname;

    if (req.method === 'GET' && pathname === '/api/state') {
      sendJson(res, 200, runtime.getSnapshot());
      return;
    }

    if (req.method === 'GET' && pathname === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });
      res.write(`event: snapshot\ndata: ${JSON.stringify(runtime.getSnapshot())}\n\n`);

      const unsubscribe = runtime.subscribe((event, snapshot) => {
        res.write(`event: audit\ndata: ${JSON.stringify({ event, snapshot })}\n\n`);
      });

      const keepAlive = setInterval(() => {
        res.write(': keepalive\n\n');
      }, 25_000);

      req.on('close', () => {
        clearInterval(keepAlive);
        unsubscribe();
      });
      return;
    }

    if (req.method === 'POST' && pathname.startsWith('/api/')) {
      let body: Record<string, unknown>;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        const info = extractErrorPayload(err);
        sendJson(res, 400, { ok: false, code: 'E_BAD_JSON', error_code: 'E_BAD_JSON', message: info.message });
        return;
      }

      try {
        if (pathname === '/api/surface/coord') {
          const coord: BrlcCoord = {
            brand: String(body.brand ?? 'objectcore.ai'),
            region: String(body.region ?? 'US'),
            locale: String(body.locale ?? 'en-US'),
            channel: String(body.channel ?? 'human_web'),
          };
          sendJson(res, 200, runtime.setCoordinate(coord));
          return;
        }

        if (pathname === '/api/surface/envelope-test') {
          const mode = (body.mode ?? 'valid') as EnvelopeTestMode;
          sendJson(res, 200, runtime.testAgentEnvelope(mode));
          return;
        }

        if (pathname === '/api/control/dossier/assemble') {
          sendJson(res, 200, runtime.assembleNewDossier());
          return;
        }

        if (pathname === '/api/control/dossier/decide') {
          const role = (body.role ?? 'custodian1') as DossierVoteRole;
          const decision = (body.decision ?? 'APPROVE') as DossierDecision;
          sendJson(res, 200, runtime.submitDossierVote({ role, decision }));
          return;
        }

        if (pathname === '/api/control/autonomy') {
          const targetTier = (body.targetTier ?? 'A2') as AutonomyTier;
          const quorumSigned = Boolean(body.quorumSigned ?? false);
          sendJson(res, 200, runtime.calibrateAutonomy({ targetTier, quorumSigned }));
          return;
        }

        if (pathname === '/api/control/breaker/trip') {
          const reasonCode = typeof body.reasonCode === 'string' ? body.reasonCode : undefined;
          sendJson(res, 200, runtime.tripCircuitBreaker(reasonCode));
          return;
        }

        if (pathname === '/api/control/breaker/reset') {
          const caller = body.caller === 'agent' ? 'agent' : 'human';
          sendJson(res, 200, runtime.resetCircuitBreaker({ caller }));
          return;
        }

        if (pathname === '/api/migration/run') {
          const adapterKey = (body.adapter ?? body.adapterKey ?? 'sitecore') as AdapterKey;
          const snap = await runtime.runMigrationAdapter(adapterKey);
          sendJson(res, 200, snap);
          return;
        }

        if (pathname === '/api/migration/cutover') {
          const action = (body.action ?? 'advance') as CutoverAction;
          sendJson(res, 200, runtime.stepCutover(action));
          return;
        }

        if (pathname === '/api/company/action') {
          const team = typeof body.team === 'string' ? body.team : undefined;
          const action = String(body.action ?? '');
          const snap = await runtime.runCompanyAction({ team, action });
          sendJson(res, 200, snap);
          return;
        }

        if (pathname === '/api/extensions/hotswap') {
          const action = (body.action ?? 'begin') as HotSwapAction;
          const targetLayer = typeof body.targetLayer === 'number' ? body.targetLayer : undefined;
          const extensionId = typeof body.extensionId === 'string' ? body.extensionId : undefined;
          sendJson(res, 200, runtime.stepExtensionHotSwap({ action, targetLayer, extensionId }));
          return;
        }

        sendJson(res, 404, { ok: false, code: 'E_NOT_FOUND', message: `Unknown API route: ${pathname}` });
      } catch (err) {
        const info = extractErrorPayload(err);
        sendJson(res, 403, {
          ok: false,
          code: info.code,
          error_code: info.code,
          message: info.message,
          snapshot: runtime.getSnapshot(),
        });
      }
      return;
    }

    if (req.method === 'GET') {
      serveStaticAsset(distDir, pathname, res);
      return;
    }

    sendJson(res, 405, { ok: false, message: `Method ${req.method} not allowed` });
  });
}

async function main() {
  const here = dirname(fileURLToPath(import.meta.url));
  const repoRoot = findRepoRoot(here);
  const distDir = resolve(repoRoot, 'workbench', 'dist');
  const port = Number(process.env.PORT ?? 4173);

  const runtime = await createWorkbenchRuntime(repoRoot);
  const server = createWorkbenchHttpServer(runtime, distDir);

  server.listen(port, () => {
    const snap = runtime.getSnapshot();
    console.log(
      `[objectcore-workbench] listening on http://localhost:${port} | genesis=${snap.genesis_stage} | subsystems=${snap.subsystems.length} | dossier=${snap.dossier.dossier_id}`
    );
  });
}

const isEntrypoint =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isEntrypoint) {
  main().catch((err) => {
    console.error('[objectcore-workbench] fatal startup error:', err);
    process.exitCode = 1;
  });
}
