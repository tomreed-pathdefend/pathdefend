# Frontend

**Location:** `frontend/`
**Language:** TypeScript
**Framework:** Next.js (App Router), Tailwind CSS v4, AWS Amplify v6

---

## Running Locally

```bash
cd frontend
npm install
cp .env.local.example .env.local   # fill in Cognito + API vars
npm run dev                         # http://localhost:3000
```

---

## Key Files

| File | Purpose |
|------|---------|
| `lib/auth.ts` | AWS Amplify Cognito: login, register, logout, verifyEmail |
| `lib/api.ts` | Typed fetch wrapper — attaches Bearer token from localStorage |
| `app/layout.tsx` | Root layout (Geist font) |
| `app/globals.css` | CSS custom properties — dark theme design tokens |
| `app/(dashboard)/layout.tsx` | Auth guard + Sidebar wrapper for all protected routes |
| `components/dashboard/Sidebar.tsx` | Left nav — 5 links + sign out |
| `components/graph/AttackGraph.tsx` | Canvas force-directed graph (react-force-graph-2d) |
| `components/ui/LogoMark.tsx` | Custom SVG logo |
| `next.config.ts` | `output: "standalone"` for Docker |

---

## Environment Variables

| Variable | Where | Description |
|----------|-------|-------------|
| `NEXT_PUBLIC_COGNITO_USER_POOL_ID` | Build-time + runtime | Cognito pool ID |
| `NEXT_PUBLIC_COGNITO_CLIENT_ID` | Build-time + runtime | Cognito app client ID |
| `NEXT_PUBLIC_API_URL` | Build-time + runtime | Backend URL (default: `http://localhost:8000/api/v1`) |

> **Docker note:** `NEXT_PUBLIC_*` vars are baked in as Docker `--build-arg` at image build time. To change them you must rebuild the image — no runtime override possible.

---

## Auth Token

The frontend stores and sends the **ID token** (not the access token). This is intentional — `custom:tenant_id` is only present in the ID token payload.

```ts
// auth.ts — login()
const token = session.tokens?.idToken?.toString()
localStorage.setItem("access_token", token)

// api.ts — every request
Authorization: Bearer <id_token>
```

---

## Pages

### Public

| Route | Status | Description |
|-------|--------|-------------|
| `/` | ✓ | Landing page — hero, features, industry chips, 3-tier pricing |
| `/login` | ✓ | Email + password → Cognito → redirect to `/dashboard` |
| `/register` | ✓ | Company + work email + password (12 char min) → redirect to `/verify` |
| `/verify` | ✗ | Page does not exist yet — register redirects here |

### Protected (require `access_token` in localStorage)

| Route | Wired to API | Description |
|-------|-------------|-------------|
| `/dashboard` | ✓ | 4 stat cards + recent scans + top attack paths |
| `/scans` | ✓ | Table of all scans, "New Scan" modal (name + provider picker) |
| `/scans/[id]` | ✓ | Risk score, vuln breakdown, asset breakdown, attack paths list |
| `/attack-paths` | ✓ | Scan selector, severity filter, list/graph toggle, path detail |
| `/templates` | ✗ | Hardcoded static data — not using `/api/v1/templates/` yet |
| `/settings` | ✗ | UI scaffolding only — profile/integrations/notifications not wired |

Auth guard lives in `app/(dashboard)/layout.tsx` — checks localStorage for `access_token`, redirects to `/login` if missing.

---

## Design System

```css
--background:      #0a0f1e   /* page background — near black */
--surface:         #111827   /* card / panel background */
--surface-2:       #1f2937   /* elevated surface */
--border:          #374151
--accent:          #3b82f6   /* blue — primary actions */
--danger:          #ef4444   /* red */
--warning:         #f59e0b   /* amber */
--success:         #10b981   /* green */
--text-primary:    #f9fafb
--text-secondary:  #9ca3af
```

Severity color conventions used across all pages:

| Severity | Text | Background |
|----------|------|-----------|
| Critical | `text-red-400` | `bg-red-600/20` |
| High | `text-orange-400` | `bg-orange-600/20` |
| Medium | `text-yellow-400` | `bg-yellow-600/20` |
| Low | `text-green-400` | `bg-green-600/20` |

---

## AttackGraph Component (`components/graph/AttackGraph.tsx`)

Uses `react-force-graph-2d` (Canvas, client-side only — imported with `dynamic(..., { ssr: false })`).

### Node Colors by Type

| Type | Color |
|------|-------|
| EC2, VM, ComputeInstance | Blue `#3b82f6` |
| RDS, SQLDatabase, CloudSQL | Red `#ef4444` |
| S3, BlobStorage, GCSBucket | Amber `#f59e0b` |
| Lambda, FunctionApp, CloudFunction, CloudRun | Purple `#8b5cf6` |
| IAMRole, ManagedIdentity, ServiceAccount | Green `#10b981` |
| LoadBalancer | Orange `#f97316` |
| SecurityGroup | Gray `#6b7280` |
| KeyVault | Pink `#ec4899` |

### Visual Encoding

| Property | Visual |
|----------|--------|
| Severity | Colored ring around node (critical=red, high=orange, etc.) |
| Internet-facing | White dot in top-right of node |
| Critical asset | Larger node (`val: 12`) |
| Highlighted path | Bright ring + bright white label |
| Non-highlighted | Dimmed ring (`color + "44"`) |
| `HAS_ROLE` edges | Dashed line |
| All edges | Directional arrow at target |

### Props

```ts
interface Props {
  nodes: GraphNode[]
  edges: GraphEdge[]
  highlightNodeIds?: string[]   // node IDs on the selected path
  onNodeClick?: (node: GraphNode) => void
}
```

---

## `lib/api.ts` — API Client

Simple `fetch` wrapper. All methods auto-attach the Bearer token.

```ts
api.getTemplates()                          // GET /templates/
api.getTemplate(id)                         // GET /templates/:id
api.loadTemplate(id)                        // POST /templates/:id/load
api.getScans()                              // GET /scans/
api.createScan({ name, provider, config? }) // POST /scans/
api.getScan(id)                             // GET /scans/:id
api.getAttackPaths(scanId)                  // GET /attack-paths/:scanId
api.getBlastRadius(nodeId)                  // GET /attack-paths/blast-radius/:nodeId
```

---

## Adding a New Page

1. Create `app/(dashboard)/<route>/page.tsx` — mark `"use client"` at top
2. Add link in `components/dashboard/Sidebar.tsx` `nav` array
3. Add API methods to `lib/api.ts` if needed
