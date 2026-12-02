# **HyperII Viva Master Engineering & Security Testing Specification (January 6 Demo)**

**Project:** HyperII (HyperII-API / HyperII-Core-Private)  
**Lead Engineer:** K. G. L. Sandanimne (Nima)  
**Target Milestone:** Live Viva Defense & Lecturer Mutation Test (January 6, 2026\)  
**Document Purpose:** Complete, lossless technical handoff and execution blueprint for AI coding/architecture agents (AGY) and engineering collaborators to audit `FinalTestSite.zip`, build `hyperii-server` and `hyperii migrate`, orchestrate Docker/Netdata/k6 benchmarking, and execute the live Kali Linux \+ Burp Suite Professional security defense.

# **1\. Executive Summary & Viva Defense Objectives**

The goal of the January 6 live demonstration is to prove the architectural, cryptographic, and resource-efficiency superiority of the HyperII unified communication protocol over a traditional REST/JSON \+ plaintext WebSocket web architecture.

The defense is structured around four live, verifiable pillars executed side-by-side on a single Windows 11 laptop hosting Dockerized services and a VMware Workstation Kali Linux attacker node:

1. **Security & Cryptographic Integrity (Kali Linux \+ Burp Suite Professional):** Demonstrate live Man-in-the-Middle (MITM) JSON payload tampering, duplicate replay storms, and plaintext WebSocket manipulation against the **Legacy Backend**, then switch the exact same frontend to **HyperII** and prove that flipping a single byte in Burp's Hex tab triggers immediate cryptographic rejection (`AEAD_TAG_FAIL`) and replaying a valid encrypted frame triggers anti-replay rejection (`REPLAY_DROPPED`).  
2. **Protocol Resilience & Priority Control (`FLIP` & `CPCP`):** Demonstrate idempotency under a "5x Flaky Wi-Fi Retry Storm" (`FLIP`) and zero head-of-line blocking under a "50 MB Bulk Export \+ Urgent Stop" workload with a live millisecond latency badge (`CPCP`).  
3. **Automated Migration & Scam-Proof "Lecturer Mutation Test" (`hyperii migrate`):** Run `hyperii migrate` to scan the Legacy app's `routeManifest.ts` and synthesize the HyperII schema (`app.hcs`), routing map (`route_map.json`), and frontend WASM transport driver (`hyperiiDriver.ts`) in under 3 seconds. Prove authenticity live by accepting a spontaneous new field name from an examiner, adding it to the manifest/UI, re-running `hyperii migrate`, and demonstrating live persistence via PostgreSQL `JSONB` with zero SQL schema migrations.  
4. **Fair Resource Benchmarking (Docker Caps \+ Netdata \+ k6):** Run identical 15-second `k6` load bursts against both `legacy-backend` and `hyperii-backend` under identical container resource caps (`1.0 vCPU`, `512 MB RAM`) while displaying 1-second real-time cgroup CPU, RAM, Network KB/s, and socket graphs on Netdata (`http://localhost:19999`).

# **2\. Hardened HyperII Rust Core Engine (Current Locked State)**

The core Rust protocol workspace has been audited, pruned, hardened, and locked so all remaining work builds cleanly on top of a verified cryptographic foundation.

* **Workspace Version / State:** `v3.0.0-core-locked` (commit reference `df397bf1`), past Stage 33 of the implementation roadmap.  
* **Repository Hygiene:** Pruned \~600 unnecessary files and modularized cleanly into **10 Rust crates** (Core, CLI, WASM, HES, HNX, and supporting protocol crates).  
* **Cryptographic & Protocol Stack:**  
  * **Hybrid Post-Quantum Key Exchange:** `x-wing` (ML-KEM-768 \+ X25519 hybrid KEM).  
  * **Authenticated Encryption:** `chacha20poly1305` (AEAD) with verified bidirectional nonce safety.  
  * **Hashing:** `blake3`.  
  * **Binary Serialization:** HES-Aligned v3 binary serialization.  
  * **Transport Substrate:** HNX native transport running over Binary WebSockets (with `permessage-deflate` disabled so raw AEAD ciphertext frames are directly inspectable in Burp Suite's Hex tab).  
  * **Identity & Authorization:** HGEI self-certifying identities, real authenticated invocation for `HCapTokens`, and compiler-level taint tracking for autonomous AI agents.  
* **Security Hardening Already Completed:**  
  * Fixed bidirectional nonce reuse vulnerability.  
  * Implemented real authenticated invocation for `HCapTokens`.  
  * Audited and verified all post-quantum cryptography crate dependencies.

# **3\. Infrastructure, VMware Lab & Offline-Proof Network Topology**

The entire lab is engineered to operate **100% offline** with sub-millisecond latency so university Wi-Fi instability cannot disrupt the viva.

## **3.1 Machine & Role Matrix**

| Component | Machine / OS | IP Address | Role in Demo |
| :---- | :---- | :---- | :---- |
| **Host Machine** | Lenovo LOQ ARP15, Windows 11 (NVIDIA GPU, 90% battery cap) | `192.168.19.1` (`VMnet1`) / `localhost` | Runs Docker Compose (`postgres`, `legacy-backend`, `hyperii-backend`, `frontend`, `netdata`), `k6` load tests, and victim/observer browser (Chrome/Edge). |
| **Attacker VM** | Kali Linux (`kali-linux-2026.3-vmware-amd64`) on VMware Workstation Pro `26H1u1` | `192.168.19.128` (`eth1` / `VMnet1`) and `192.168.72.128` (`eth0` / NAT `VMnet8`) | Runs Burp Suite Professional `v2026.11.3` (`127.0.0.1:8080`), Burp Built-in Chromium, and Firefox \+ FoxyProxy to attack `192.168.19.1`. |

## **3.2 Verified Dual-NIC Networking & Latency**

* **`eth0` (VMware NAT / `VMnet8`):** `192.168.72.128/24` — Internet access for installing tooling (`burpsuite`, `websocat`, `jq`, `curl`).  
* **`eth1` (VMware Host-Only / `VMnet1`):** `192.168.19.128/24` — Direct offline attack link to Windows 11 host (`192.168.19.1`).  
* **Verified Ping Benchmark (Kali to Host):**  
  * Command: `ping -c 3 192.168.19.1`  
  * Result: `3 packets transmitted, 3 received, 0% packet loss`, `ttl=64`, RTT `min 0.499 ms / avg 0.642 ms / max 0.787 ms`.

## **3.3 Kali VM Lockdown & VMware Troubleshooting Applied**

* **Invisible Mouse Cursor Bug (Resolved):** Pre-built Kali VMware image defaulted to legacy Workstation 8.x virtual hardware compatibility, causing a `vmwgfx` cursor overlay mismatch. Fixed by upgrading VM Hardware Compatibility to the latest VMware Workstation Pro profile (and disabling 3D graphics acceleration if needed).  
* **Guest Integration:** Installed and verified `open-vm-tools-desktop` and `fuse` for seamless host-guest clipboard sharing and projector auto-resizing.  
* **Stability Safeguards:** Changed default `kali` password, disabled Xfce Power Manager display blanking and Light Locker screen locking, and intentionally avoided running `apt full-upgrade` so kernel updates do not re-trigger display/cursor regressions.  
* **VMware Snapshots:**  
  * **Snapshot \#1 (`01-Kali-Lab-Ready`):** LOCKED and verified. Restores clean Kali VM with verified dual-NIC networking, Burp Suite Pro, Chromium, and Firefox CA trust in \~5 seconds.  
  * **Snapshot \#2 (`02-Jan6-Viva-Ready`):** PENDING. Will be locked once `FinalTestSite` \+ `hyperii-server` \+ Netdata \+ k6 are integrated and Burp Repeater tabs are pre-staged against `192.168.19.1`.

# **4\. Burp Suite Professional & Browser Attack Pipeline**

## **4.1 Burp Suite Professional Configuration (Verified)**

* **Version:** Burp Suite Professional `v2026.11.3` (clean reinstall after purging old APT files and wiping `~/.BurpSuite`, `~/.java/.userPrefs/burp`, and `~/.cache/BurpSuite`).  
* **Saved Disk Project:** `HyperII-Viva` (`hyperii-viva.burp`) configured with Dark Theme for high-contrast projector legibility.  
* **Proxy Listener:** `127.0.0.1:8080` running.  
* **Critical Proxy Settings Confirmed:**  
  * Startup interception: **Disable interception** (**Intercept off** by default so live demo navigation never freezes accidentally).  
  * **Strip `Sec-WebSocket-Extensions` headers in incoming requests: ENABLED.** This automatically strips `permessage-deflate` compression so Burp's WebSocket Hex tab intercepts raw HyperII AEAD ciphertext bytes directly without zlib interference.  
  * Proxy history logging active for both **HTTP history** and **WebSockets history**; automatic update popups disabled.

## **4.2 Browser Split-Role Architecture**

Burp Suite does NOT hook into Windows 11 Chrome/Edge. Instead, both browsers connect to the exact same backend servers and database hosted on Windows 11 (192.168.19.1):

| Browser & Host | Target URL | Proxy Routing | Demo Purpose |
| :---- | :---- | :---- | :---- |
| **Windows 11 Edge / Chrome** | `http://localhost:<frontend_port>` and `http://localhost:19999` (Netdata) | Direct (No Proxy) | Live Victim / Observer dashboard, database state verification, `FLIP`/`CPCP` UI demos, and 1-second Netdata telemetry graphs at native speed. |
| **Kali Burp Built-In Chromium** | `http://192.168.19.1:<frontend_port>` (or `https://...`) | Auto-proxied via `127.0.0.1:8080` | **Primary Attack Browser.** Auto-trusts Burp's TLS CA, requires zero extension toggles, runs React \+ `hyperii-wasm` \+ WebSockets cleanly. (Supports `--no-sandbox` via Burp's browser settings if needed inside VMware.) |
| **Kali Firefox \+ FoxyProxy** | `http://192.168.19.1:<frontend_port>` | Manual / FoxyProxy `127.0.0.1:8080` (`No proxy for` left completely empty) | **Backup Attack Browser.** Old PortSwigger CA purged; fresh `cacert.der` imported and trusted under Authorities (`Software Security Device`). Verified live HTTPS/HTTP capture. |

## **4.3 Mandatory Host-to-Kali Networking Rules**

1. **Bind Every Service to `0.0.0.0`:** Frontend dev/preview server, Legacy REST/WS backend, and Rust HyperII WS server (`:4433`) must all bind to `0.0.0.0`, never `127.0.0.1` only.  
2. **Dynamic Frontend Host Resolution:** Never hardcode `localhost` in frontend API or WebSocket URLs. Always resolve dynamically via `window.location.hostname` (e.g., `ws://${window.location.hostname}:4433`). Hardcoding `localhost:8080` causes Kali's browser to send API calls into Burp's own local `127.0.0.1:8080` proxy listener\!  
3. **Scoped Windows Defender Firewall Rules:** Open inbound TCP ports strictly for Kali's Host-Only IP (`-RemoteAddress 192.168.19.128`) while keeping database ports (`3306`, `5432`) closed externally.

# **5\. Completed End-to-End Trial Run: CropAssist Microservices Pentest**

Before integrating the collaborator's `FinalTestSite`, the full Windows 11 \-\> `VMnet1` \-\> Kali Burp Suite Pro attack loop was verified live against Nima's existing **CropAssist** microservices application (`C:\Users\SANDANIMNE\Desktop\MyCodes\JvEnp02\cropassist_FNL\cropAssist`).

## **5.1 Trial Stack Topology**

* `3000` — Next.js Frontend (`0.0.0.0`)  
* `8080` — Spring API Gateway (`0.0.0.0`)  
* `8081` — User Service (internal, via Gateway)  
* `8082` — Crop Service (internal, via Gateway)  
* `8083` — Comms Service (internal, via Gateway)  
* `8084` — Mail Service (internal, via Gateway)  
* `3306` — Local MySQL (closed to Kali)  
* `587` — Outbound Gmail SMTP

## **5.2 Firewall Rule & Verification Executed**

l  
New-NetFirewallRule \-DisplayName "Allow Kali CropMgr Trial" \-Direction Inbound \-Action Allow \-Protocol TCP \-LocalPort 3000,8080 \-RemoteAddress 192.168.19.128 \-Profile Any

```

* Kali `curl -I http://192.168.19.1:3000` returned `HTTP/1.1 200 OK` (`X-Powered-By: Next.js`).
* Kali `curl -I http://192.168.19.1:8080` returned `HTTP/1.1 404 Not Found` (`Vary: Origin`, `Content-Type: application/json`), proving Gateway reachability and active CORS handling.

### 5.3 Key Troubleshooting Discovery (Dev Server Origin Blocking)

* **Symptom:** Kali's browser rendered a completely black screen on `http://192.168.19.1:3000` even though `GET /` returned `200 OK` (87,444 bytes), while Burp logged repeated status `1337` (connection dropped) on `/_next/webpack-hmr`.
* **Root Cause:** Modern dev servers block cross-origin dev asset/HMR requests when accessed via LAN/VM IP (`192.168.19.1`) instead of `localhost`.
* **Resolution:** Added `allowedDevOrigins: ["192.168.19.1"]` (bare IP only, no protocol or port) in Next.js config and restarted. The page immediately hydrated cleanly. *(AGY Note: Ensure Vite in `FinalTestSite` also permits `192.168.19.1` via `server.host: '0.0.0.0'` and appropriate CORS/HMR settings.)*

### 5.4 Live Vulnerabilities Captured & Drills Validated

Captured directly in Burp Suite Pro **Proxy -> HTTP history** against `http://192.168.19.1:8080`:

* **Plaintext Credential Transmission:** Login `POST` sent username and password in cleartext HTTP JSON.
* **Sensitive Data Exposure in Login Response:** API returned raw bcrypt `passwordHash`, `nic`, `phone`, `email`, `address`, and `role` in the JSON response body.
* **High-Frequency Unauthenticated Polling & IDOR Surface:** Frontend polled `GET /cropmgr_app/api/comms/14` every 1-2 seconds and `GET /cropmgr_app/api/crops` every 5 seconds with an empty Cookies column (already exceeding 2,079 requests), exposing direct object ID enumeration (`/comms/14` -> `/comms/1`).
* **Drills Mastered:** Target Scope locking (`Add to scope` + `Show only in-scope items`), filtering out noisy `GET` polling rows, live MITM JSON tampering via `Proxy -> Intercept` (forwarding `OPTIONS` CORS preflights to catch `POST`/`PUT` payloads), 3x duplicate replay storms in `Repeater`, and IDOR/Auth token stripping.

## 6. Deep Structural Analysis of the Sample Webapp (`FinalTestSite.zip`)

A collaborator built the baseline demo application packaged as **`FinalTestSite.zip`**. Instead of a dispatch/wallet UI, the collaborator built a modular **Blog / Publishing Platform** cleanly separated into `frontend/`, `legacy-backend/`, `hyperii-backend/`, `db/`, `certs/`, and `load-tests/`.

* **Archive Metrics:** 61 entries, 262,127 bytes compressed, 254,517 bytes uncompressed (~85 KB of pure source code excluding `package-lock.json`).

### 6.1 Complete File Manifest (All Entries & Exact Sizes)

| Directory / Area | File Path | Size (Bytes) | Architectural Role & Notes |
| :--- | :--- | :---: | :--- |
| **Root** | `.gitignore` | 73 | Needs review; `certs/server.key` and `.git/` were bundled in zip. |
| **Root** | `docker-compose.yml` | 2,338 | Multi-container orchestration (verify CPU/RAM caps and Netdata). |
| **Root** | `package.json` | 585 | Root workspace scripts. |
| **Root** | `package-lock.json` | 153,988 | Lockfile. |
| **Root** | `README.md` | 3,205 | Collaborator setup notes. |
| **Scripts** | `scripts/dev.mjs` | 1,959 | Local development launcher script. |
| **Load Tests** | `load-tests/k6-viva-burst.js` | 755 | Starter k6 script (small; likely needs expansion for fair side-by-side 15s burst). |
| **Database** | `db/init.sql` | 3,496 | Shared PostgreSQL schema & seed data. |
| **Certificates** | `certs/README.md` | 575 | TLS instructions. |
| **Certificates** | `certs/server.crt` | 1,060 | Local TLS cert (must verify SAN includes `IP:192.168.19.1`). |
| **Certificates** | `certs/server.key` | 1,736 | Local TLS private key (do not commit to public repos). |
| **Legacy Backend** | `legacy-backend/Dockerfile` | 381 | Node container image definition. |
| **Legacy Backend** | `legacy-backend/package.json` | 735 | Express/WS/PG dependencies. |
| **Legacy Backend** | `legacy-backend/tsconfig.json` | 349 | TypeScript compiler config. |
| **Legacy Backend** | `legacy-backend/src/config.ts` | 1,077 | Ports, CORS, TLS, DB config. |
| **Legacy Backend** | `legacy-backend/src/db.ts` | 5,016 | PostgreSQL pool and query helpers. |
| **Legacy Backend** | `legacy-backend/src/index.ts` | 1,225 | Server bootstrap entrypoint. |
| **Legacy Backend** | `legacy-backend/src/restServer.ts` | 1,788 | Express HTTPS/HTTP REST server. |
| **Legacy Backend** | `legacy-backend/src/wsServer.ts` | 1,173 | Legacy plaintext WebSocket server. |
| **Legacy Backend** | `legacy-backend/src/routeManifest.ts` | 2,440 | Structured route/channel manifest for `hyperii migrate` CLI scanning. |
| **Legacy Backend** | `legacy-backend/src/middleware/auth.ts` | 1,601 | Authentication middleware. |
| **Legacy Backend** | `legacy-backend/src/routes/authRoutes.ts` | 4,011 | Registration/login routes. |
| **Legacy Backend** | `legacy-backend/src/routes/healthRoutes.ts` | 607 | Health check route. |
| **Legacy Backend** | `legacy-backend/src/routes/postRoutes.ts` | 9,282 | Primary blog CRUD & demo attack surface. |
| **HyperII Stub** | `hyperii-backend/Dockerfile` | 468 | Placeholder Dockerfile for Rust `hyperii-server`. |
| **HyperII Stub** | `hyperii-backend/generated/app.hcs` | 282 | Sample HyperII contract file (to be auto-generated by `hyperii migrate`). |
| **HyperII Stub** | `hyperii-backend/generated/route_map.json` | 1,242 | Sample route mapping file (to be auto-generated by `hyperii migrate`). |
| **Frontend** | `frontend/index.html` | 986 | SPA HTML shell. |
| **Frontend** | `frontend/package.json` | 665 | React + Vite dependencies. |
| **Frontend** | `frontend/vite.config.ts` | 256 | Vite config (must verify `host: '0.0.0.0'`). |
| **Frontend** | `frontend/tsconfig.app.json` / `tsconfig.node.json` | 572 / 497 | Frontend TS configs. |
| **Frontend** | `frontend/src/App.tsx` | 13,107 | Main app shell and state logic. |
| **Frontend** | `frontend/src/main.tsx` / `index.css` / `types.ts` / `vite-env.d.ts` | 245 / 356 / 1,342 / 39 | Bootstrap, styles, shared TS types. |
| **Frontend Transport** | `frontend/src/transport/interface.ts` | 921 | Shared `ApiTransport` driver interface for 1-line backend swap. |
| **Frontend Transport** | `frontend/src/transport/legacyDriver.ts` | 3,742 | Legacy `fetch()` + `WebSocket` implementation. |
| **Frontend Transport** | `frontend/src/transport/hyperiiDriver.ts` | 932 | Placeholder stub waiting for `hyperii-wasm` binary WS driver. |
| **Frontend UI** | `frontend/src/components/AuthModal.tsx` | 6,856 | Login/signup modal. |
| **Frontend UI** | `frontend/src/components/BlogHero.tsx` | 4,056 | Hero banner component. |
| **Frontend UI** | `frontend/src/components/PostCard.tsx` | 3,269 | Post list card component. |
| **Frontend UI** | `frontend/src/components/PostEditorModal.tsx` | 7,161 | Create/edit post modal (primary live tamper & Lecturer Mutation Test UI). |
| **Frontend UI** | `frontend/src/components/PostReader.tsx` | 3,544 | Post detail reader view. |
| **Frontend UI** | `frontend/src/components/TopNavBar.tsx` | 4,524 | Navigation bar (good place for transport toggle / status indicator). |

### 6.2 Mandatory 6-Point Deep Code Audit Checklist (First Task for AGY)

Because only the zip manifest was inspected prior to extraction, AGY MUST immediately read the extracted source code of `FinalTestSite` and verify/patch these 6 critical areas:

1. **VMnet1 & TLS Reachability Audit:**
   * Inspect `frontend/vite.config.ts`: Confirm `server: { host: '0.0.0.0', port: 5173 }`.
   * Inspect `frontend/src/transport/legacyDriver.ts`: Ensure API and WS URLs dynamically use `window.location.hostname` rather than hardcoded `localhost`.
   * Inspect `legacy-backend/src/config.ts` and `restServer.ts`: Ensure `0.0.0.0` binding and CORS allow both `http://localhost:5173` and `http://192.168.19.1:5173` (plus `https://` equivalents if TLS is enabled).
   * Inspect `certs/server.crt`: Verify via `openssl x509 -in certs/server.crt -text -noout` whether Subject Alternative Names (SANs) include `IP:192.168.19.1` and `DNS:localhost`. Regenerate cert with SANs if missing.
2. **PostgreSQL Schema & Lecturer Mutation Test Audit (`db/init.sql`):**
   * Confirm all tables (`users`, `posts`, etc.) can be shared cleanly by both `legacy-backend` (Node/PG) and `hyperii-server` (Rust/`sqlx`).
   * Verify `posts` includes an **`extra_fields JSONB DEFAULT '{}'::jsonb`** column (add it if missing) so adding any examiner-requested field during the Lecturer Mutation Test requires zero SQL schema migrations.
   * Check row count in seed data: Ensure enough seeded rows (e.g., 2,000+ posts or a deterministic bulk export endpoint generating 50 MB) exist for the `CPCP` bulk export and `k6` stress tests.
3. **Viva Demo Triggers & Telemetry Strip Audit (`frontend/src/App.tsx` & Components):**
   * Check whether the UI already contains the four required viva demo controls; if any are missing, add a sleek, unobtrusive **Viva Control & Telemetry Bar** (dark-mode matte aesthetic):
     * **Transport Switcher:** Live toggle between `Legacy (REST + Plain WS)` and `HyperII (X-Wing + HES Binary WS)` via `ApiTransport`.
     * **FLIP Trigger ("5x Flaky Wi-Fi Retry Storm"):** Fires 5 rapid duplicate write requests with the same idempotency/operation key to show Legacy creating duplicates vs. HyperII cleanly deduplicating.
     * **CPCP Trigger ("50 MB Bulk Export + Urgent Action"):** Starts a heavy 50 MB download/stream while firing an urgent control message, displaying a live millisecond latency badge proving zero head-of-line blocking under HyperII.
     * **Security Drop Counter Footer Strip:** Polls `hyperii-server` telemetry every 1s to display live `AEAD_TAG_FAIL` and `REPLAY_DROPPED` counters on Windows Edge while Kali attacks.
4. **Controlled Attack Surface Audit (`authRoutes.ts`, `postRoutes.ts`, `middleware/auth.ts`, `wsServer.ts`):**
   * Verify the Legacy backend cleanly exposes realistic, repeatable attack demonstrations for Kali Burp Pro:
     * Tamperable plaintext JSON fields on post creation/editing (e.g., `title`, `author_id`, `is_featured`, `extra_fields`, or `role`) via `Proxy -> Intercept`.
     * Missing idempotency/replay protection on `POST` endpoints via `Repeater`.
     * Plaintext readable/modifiable WebSocket frames in `wsServer.ts`.
   * Ensure no accidental crashes or unhandled promise rejections break the demo when malformed or replayed payloads arrive.
5. **Docker Resource Parity & Netdata Audit (`docker-compose.yml` & `load-tests/k6-viva-burst.js`):**
   * Enforce identical resource caps on both backends in `docker-compose.yml`: `cpus: "1.0"` and `memory: "512M"` (using `deploy.resources.limits` or standard Compose limits compatible with Docker Desktop on Windows 11).
   * Confirm `netdata/netdata:stable` is included on port `19999` with read-only cgroup/Docker socket mounts for 1-second container CPU, RAM, Network KB/s, and socket telemetry.
   * Upgrade `load-tests/k6-viva-burst.js` into a symmetric 15-second load benchmark capable of targeting either Legacy (`:3001`/`:3002`) or HyperII (`:4433`) with identical virtual users and request/frame volume.
6. **Migration Contract Alignment (`routeManifest.ts`, `app.hcs`, `route_map.json`, `hyperiiDriver.ts`):**
   * Verify `legacy-backend/src/routeManifest.ts` cleanly declares every REST route, HTTP method, request/response fields (including `extra_fields`), and WebSocket channel so `hyperii migrate` can parse it deterministically.
   * Verify `frontend/src/transport/interface.ts` covers every operation needed by `App.tsx`, and map out the exact WASM bindings needed to replace the 932-byte `hyperiiDriver.ts` stub.

## 7. Complete Remaining Engineering Roadmap (4 Workstreams)

### Workstream 1: Audit & Harden `FinalTestSite` Baseline
* Run the 6-point code audit above on the extracted `FinalTestSite` workspace.
* Remove bundled `.git/` inside `FinalTestSite` if integrating into the main viva workspace, and add `certs/server.key` to `.gitignore`.
* Patch `vite.config.ts`, `legacyDriver.ts`, `db/init.sql`, `docker-compose.yml`, TLS SAN certs (`192.168.19.1`), and add the missing Viva Demo Controls (`FLIP`, `CPCP`, Security Counters, Transport Toggle) cleanly into the React UI.
* Verify `docker compose up` boots Postgres, Legacy Backend, Frontend, and Netdata cleanly and is reachable from both Windows 11 Edge (`localhost`) and Kali (`192.168.19.1`).

### Workstream 2: Build `hyperii-server` (Rust Binary WebSocket Engine) & `hyperii-wasm`
* Create `hyperii-server` using **Axum + Tokio-Tungstenite + SQLx (PostgreSQL)** wired directly to the locked `HyperII` core crates (`v3.0.0-core-locked`).
* Bind to `0.0.0.0:4433` (TLS/WSS or configurable WS for lab debugging) with **`permessage-deflate` explicitly disabled**.
* Implement the full protocol lifecycle:
  * Real browser-to-Rust **X-Wing** (ML-KEM-768 + X25519) handshake and session key derivation.
  * **HES-Aligned v3** binary framing wrapped in `chacha20poly1305` AEAD with strict monotonic nonce/anti-replay window (`FLIP`).
  * Priority multiplexing (`CPCP`) so urgent frames preempt 50 MB bulk streams with sub-10ms latency.
  * Live PostgreSQL read/write handlers matching `db/init.sql` (including `extra_fields JSONB` passthrough) and dynamically mapped via `generated/route_map.json` + `generated/app.hcs`.
  * Lightweight telemetry HTTP endpoint (e.g., `GET /metrics/security`) returning atomic counters `{ aead_tag_fail, replay_dropped, active_sessions }` for the frontend footer strip.
* Compile `hyperii-wasm` via `wasm-pack build --target web`, import it into `frontend/src/transport/hyperiiDriver.ts`, and verify full feature parity with `legacyDriver.ts`.
* Wire `hyperii-backend/Dockerfile` to build/run `hyperii-server` inside `docker-compose.yml` under the exact same `1.0 vCPU / 512 MB RAM` cap as `legacy-backend`.

### Workstream 3: Implement `hyperii migrate` CLI (`crates/hyperii-cli/src/commands/migrate.rs`)
* Implement `hyperii migrate --source <path-to-routeManifest.ts> --out <target-dir>`.
* Parse `legacy-backend/src/routeManifest.ts` (and/or JSON export) deterministically.
* Auto-generate and validate in **under 3 seconds**:
  1. `hyperii-backend/generated/app.hcs` (HyperII Contract Schema)
  2. `hyperii-backend/generated/route_map.json` (Opcode-to-handler and `JSONB` field mapping)
  3. `frontend/src/transport/hyperiiDriver.ts` (Typed WASM transport adapter matching `interface.ts`)
* **Test the Lecturer Mutation Test End-to-End:**
  1. Examiner picks an arbitrary new field (e.g., `viva_audit_stamp: string`).
  2. Add the field to `routeManifest.ts` and `PostEditorModal.tsx`.
  3. Run `hyperii migrate` (`< 3 seconds`), hot-reload `hyperii-server` / frontend.
  4. Submit a post with the new field from the UI, verify it encrypts inside an HES binary frame in Burp Suite, and verify it saves and renders straight out of PostgreSQL `extra_fields JSONB`.

### Workstream 4: Integration Testing, k6/Netdata Tuning & Kali Viva Rehearsals
* Run `load-tests/k6-viva-burst.js` against Legacy (`:3001`/`:3002`) vs. HyperII (`:4433`) and verify clear, reproducible Netdata graph differences (lower CPU %, lower RAM MB, lower network bandwidth via binary HES vs. JSON, fewer open sockets via single multiplexed stream).
* Execute the full **Dual Attack Playbook** from Kali (`192.168.19.128`) against Windows 11 (`192.168.19.1`):
  * **Attack A (Legacy Mode — Vulnerable):** Intercept `POST /posts` in Burp -> modify JSON content/author/status -> Forward -> Refresh Windows Edge (tampered data accepted). Send `POST` to Repeater -> click Send 3x -> 3 duplicate posts appear in Windows Edge.
  * **Attack B (HyperII Mode — Defended):** Open `Proxy -> WebSockets history` -> show encrypted binary HES frames (zero plaintext JSON) -> `Send to Repeater` -> switch to **Hex** tab -> flip 1 byte -> click **Send** -> Server drops packet and **`AEAD_TAG_FAIL` increments live on Windows Edge**. Click **Send** on an unmodified captured frame -> Server drops packet and **`REPLAY_DROPPED` increments live on Windows Edge**.
* Pre-stage Repeater tabs in `HyperII-Viva` project on Kali and capture **VMware Snapshot #2 (`02-Jan6-Viva-Ready`)**.
* Prepare 3 concise intro slides and execute 3 timed 20-minute full rehearsals for the 30-minute viva slot.

## 8. Immediate Execution Directive for AGY (Start Here)

When resuming work with this document and the extracted `FinalTestSite` + `HyperII-Core-Private` directories, execute strictly in this order:

1. **Step 1 — Read & Audit `FinalTestSite`:** Inspect `docker-compose.yml`, `db/init.sql`, `legacy-backend/src/routeManifest.ts`, `legacy-backend/src/routes/postRoutes.ts`, `legacy-backend/src/wsServer.ts`, `frontend/vite.config.ts`, `frontend/src/transport/*`, and `frontend/src/App.tsx` against the 6-point checklist in Section 6.2.
2. **Step 2 — Produce Concrete Gap Report & Patch `FinalTestSite`:** List exact file diffs required for `0.0.0.0` binding, `window.location.hostname` resolution, `192.168.19.1` TLS SANs, `extra_fields JSONB`, Netdata + resource caps, and the `FLIP`/`CPCP`/Security Counter UI controls, then apply them cleanly.
3. **Step 3 — Build `hyperii-server` + `hyperii-wasm`:** Wire the locked Rust core (`v3.0.0-core-locked`) into Axum Binary WebSockets + SQLx PostgreSQL and compile the WASM package into `frontend/src/transport/hyperiiDriver.ts`.
4. **Step 4 — Implement `hyperii migrate` CLI:** Build and test the `< 3 second` manifest-to-HCS/driver generator and run a dry-run of the Lecturer Mutation Test.
5. **Step 5 — Verify Live Kali Burp Pro Attacks & k6/Netdata Benchmarks:** Confirm all 4 viva pillars pass end-to-end across `192.168.19.1` <-> `192.168.19.128` before locking Snapshot #2.
```

