# ObjectCore Mission Control Studio (`workbench/`)

Live browser UI and local runtime for `objectcore.ai`. Every action executes against the compiled `@objectcore/*` subsystems, producing signed receipts, hash chains, and an append-only activity log.

---

## Quick Start

From the repository root (after `pnpm install` and `pnpm build`):

```bash
pnpm studio:build
pnpm studio
```

Then open **`http://localhost:4173`**.

To run on a custom port (for example if another local tool already uses port `4173`):

```bash
# macOS / Linux
PORT=4174 pnpm studio
```

```powershell
# Windows PowerShell
$env:PORT=4174; pnpm studio
```

### Local Development Mode (Hot Reload)

Run backend watch mode and Vite frontend dev server in **two separate terminals**:

```bash
# Terminal 1 — API & SSE backend (port 4173)
pnpm --dir workbench dev:server

# Terminal 2 — Vite React UI (http://localhost:5173, proxies /api to port 4173)
pnpm --dir workbench dev:web
```

Then open **`http://localhost:5173`**.

---

## 5-Minute Walkthrough (6 Views)

| View | Key | What to Try First |
|---|---|---|
| **Start** | `1` | Click any workflow card to jump straight in, or expand **Architecture Map** and **Startup Checks** below. |
| **Approvals** | `2` | Click **Approve as Reviewer 1** → **Approve as Reviewer 2**, adjust **AI Autonomy Limit** (`A0`–`A4`), and test **Freeze All AI** / **Human Quorum Reset**. |
| **Web + AI** | `3` | Switch between **US · English**, **EU · German**, and **JP · Japanese** to watch the human website and AI feeds (`Summary` or `Raw JSON`) update together. |
| **Migrations** | `4` | Pick a legacy CMS (`Sitecore`, `Umbraco`, `Optimizely`, `Generic Web`), click **Import & Verify**, then shift traffic `0%` → `100%` or test **Instant Rollback (< 1s)**. |
| **AI Teams** | `5` | Trigger Engineering plans, Growth campaigns, Client Delivery sandboxes, and click **Simulate Security Attack** to see Core Security block the mutation. |
| **Plugins** | `6` | Select a plugin row, click **Start Upgrade**, drain active requests to `0`, cut over live traffic, and clean up the old version. |

---

<details>
<summary><strong>Architecture &amp; Live HTTP/SSE API Endpoints</strong></summary>

The studio has two focused parts inside `workbench/`:
- `web/` — React 19 + Vite UI consuming typed snapshots over HTTP and Server-Sent Events (SSE).
- `server/` — Node HTTP/SSE runtime (`server/src/server.ts`) that boots all `26` subsystems in dependency order (`S01`–`S26`) on port `4173` by default.

| Method & Path | Purpose |
|---|---|
| `GET /api/state` | Returns the current `WorkbenchSnapshot` across all 6 views. |
| `GET /api/events` | Real-time SSE stream emitting `snapshot` on connect and `audit` events on every mutation. |
| `POST /api/surface/coord` | Switches the active `Brand × Region × Locale × Channel` (`BRLC`) coordinate. |
| `POST /api/surface/envelope-test` | Verifies valid, tampered, or unproven signed AI action envelopes (`S22`). |
| `POST /api/control/dossier/assemble` | Creates a fresh change proposal with blast-radius scoring (`S09`). |
| `POST /api/control/dossier/decide` | Records `APPROVE` / `REJECT` votes and enforces proposer separation of duties. |
| `POST /api/control/autonomy` | Adjusts AI autonomy tiers (`A0`–`A4`) with 2-of-3 quorum checks above ceiling. |
| `POST /api/control/breaker/trip` | Engages the Global Circuit Breaker and clamps autonomy to `A0`. |
| `POST /api/control/breaker/reset` | Tests human quorum reset vs blocked autonomous agent reset. |
| `POST /api/migration/run` | Runs a read-only legacy CMS scan and issues a parity certificate (`S10`–`S18`). |
| `POST /api/migration/cutover` | Steps canary traffic shifting (`shadow`, `advance`, `rollback`, `decommission`). |
| `POST /api/company/action` | Runs `Engineering`, `Growth`, `Delivery`, or `Self-Improvement` company actions (`S23`–`S26`). |
| `POST /api/extensions/hotswap` | Steps 4-phase epoch-draining plugin upgrades and tests blocked `L0` swaps (`S14`). |

</details>
