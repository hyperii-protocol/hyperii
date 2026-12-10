# StandardDispatch Blog

Full-stack TypeScript blog application built with **PostgreSQL 18**, **Node.js + Express**, **WebSockets (`ws`)**, **React 19**, **Vite**, and **Tailwind CSS v4**, organized into the standard dual-stack layout ready for `hyperii migrate`.

## Project Structure

```text
StandardDispatch/
├── docker-compose.yml              # postgres + netdata + legacy-api + hyperii-api (1.0 CPU / 512 MB RAM limits)
├── certs/                          # Local self-signed TLS certs for Legacy HTTPS + WSS
├── db/
│   └── init.sql                    # Schema + seeded admin & blog posts
├── frontend/                       # React 19 + Vite + Tailwind v4
│   └── src/
│       ├── transport/
│       │   ├── interface.ts        # Strict ApiTransport / BlogTransport interface
│       │   ├── legacyDriver.ts     # fetch() REST + WebSocket client
│       │   └── hyperiiDriver.ts    # Stub target for `hyperii migrate` + HyperII WASM core
│       ├── components/
│       │   ├── TopNavBar.tsx       # Header, DB/WS status, Admin controls
│       │   ├── BlogHero.tsx        # Hero, category filters, search, drafts toggle
│       │   ├── PostCard.tsx        # Feed card item
│       │   ├── PostReader.tsx      # Full article view + Admin edit/delete
│       │   ├── AuthModal.tsx       # Sign in / register modal
│       │   └── PostEditorModal.tsx # Admin post composer & editor
│       └── App.tsx
├── legacy-backend/                 # Node.js + Express + ws
│   ├── Dockerfile                  # Capped at 1.0 CPU / 512 MB RAM in Compose
│   └── src/
│       ├── routeManifest.ts        # Declarative routes scanned by `hyperii migrate`
│       ├── restServer.ts           # HTTP/HTTPS REST API (:3001)
│       ├── wsServer.ts             # WS/WSS Live broadcast server (:3002/ws)
│       ├── middleware/
│       │   └── auth.ts             # JWT sign/verify, requireAuth, requireAdmin
│       └── routes/
│           ├── authRoutes.ts       # /api/auth/*
│           ├── healthRoutes.ts     # /api/health
│           └── postRoutes.ts       # /api/posts CRUD
├── hyperii-backend/                # Stub container for HyperII runtime
│   ├── Dockerfile                  # Capped at 1.0 CPU / 512 MB RAM in Compose
│   └── generated/                  # Output target for `hyperii migrate` (app.hcs + route_map.json)
└── load-tests/
    └── k6-viva-burst.js            # 15-second standardized burst for Netdata comparison
```

## Quick Start

1. Start PostgreSQL 18 (or full Compose stack):
   ```bash
   docker compose up -d postgres
   ```
2. Install dependencies and run both `legacy-backend` and `frontend`:
   ```bash
   npm install
   npm run dev
   ```
3. Open [http://localhost:5175](http://localhost:5175). Click **Admin Sign In** and use the demo admin account:
   - **Email:** `demo@standarddispatch.local`
   - **Password:** `DemoPass123!`
