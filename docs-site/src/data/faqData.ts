export interface FaqItem {
  question: string;
  answer: string;
  relatedHref?: string;
  relatedLabel?: string;
}

export const HYPERII_FAQ_ITEMS: FaqItem[] = [
  {
    question: 'What is HyperII v3.0 and how is it different from REST, GraphQL, and gRPC?',
    answer:
      'HyperII v3.0 is an identity-first, post-quantum, capability-secured binary communication architecture written in memory-safe Rust and compiled to WebAssembly for browsers. Unlike REST/JSON, GraphQL, or gRPC—which leave replay protection, idempotency, token revocation, and AI input safety to application boilerplate—HyperII enforces all five layers directly at the wire protocol boundary with 32 bytes of total frame overhead.',
    relatedHref: '/01-overview/comparison-rest-graphql-grpc/',
    relatedLabel: 'Compare REST, GraphQL, gRPC & HyperII',
  },
  {
    question: 'Does HyperII replace TLS/HTTPS or work alongside Nginx and standard web infrastructure?',
    answer:
      'HyperII works cleanly alongside standard HTTPS, Nginx, and cloud load balancers. You can terminate TLS 1.3 at Nginx or Cloudflare while tunneling HyperII binary frames end-to-end inside WebSockets or HTTP binary streams, giving you post-quantum application-layer secrecy (X-Wing + ChaCha20-Poly1305) even if an edge proxy or TLS terminator is inspected.',
    relatedHref: '/03-guides/nginx-tls-hardening/',
    relatedLabel: 'Nginx & TLS Hardening Guide',
  },
  {
    question: 'How does HyperII protect API traffic against future quantum computers?',
    answer:
      'Layer 1 uses the hybrid X-Wing Key Encapsulation Mechanism combining NIST ML-KEM-768 (post-quantum lattice KEM) with X25519 (classical elliptic-curve Diffie-Hellman) alongside RFC 8439 ChaCha20-Poly1305 AEAD. This defends against harvest-now, decrypt-later interception while remaining as strong as X25519 against classical adversaries.',
    relatedHref: '/04-specification/xwing-aead-handshake/',
    relatedLabel: 'X-Wing & AEAD Handshake Specification',
  },
  {
    question: 'How does HyperII stop duplicate transactions and retry storms?',
    answer:
      'Layer 2 implements the Fenced Lease-Idempotency Protocol (FLIP). Every mutating frame binds a monotonic fencing token and BLAKE3 content hash to an idempotency lease, coalescing concurrent retries (returning FLIP_DEDUPLICATED) and rejecting stale or zombie writes automatically without custom Redis locking logic.',
    relatedHref: '/03-guides/flip-idempotency/',
    relatedLabel: 'FLIP Fenced Idempotency Guide',
  },
  {
    question: 'How does HyperII defeat stolen JWT bearer tokens and replay attacks?',
    answer:
      'Unlike bearer JWTs that work from any machine once stolen, HyperII HCapTokenV3 capability tokens are cryptographically bound to the holder’s self-certifying 256-bit HgeiV3 identity. Presenting a stolen token from a different session fails immediately with HCAP_HOLDER_MISMATCH, and replayed frames are dropped by the Layer 2 64-packet sliding anti-replay window (REPLAY_DROPPED).',
    relatedHref: '/03-guides/hcap-offline-delegation/',
    relatedLabel: 'HCapTokenV3 & Offline Delegation Guide',
  },
  {
    question: 'How fast can HyperII revoke a compromised user session or agent token?',
    answer:
      'Layer 4 broadcasts a fixed 512-byte Cascading Bloom Filter (CCBF) over the highest-priority P0 control lane. Every server node updates its revocation state in constant time with zero database lookups per request, blocking revoked tokens in sub-millisecond time with HCAP_REVOKED_CCBF.',
    relatedHref: '/03-guides/ccbf-instant-revocation/',
    relatedLabel: 'CCBF Instant Revocation Guide',
  },
  {
    question: 'How does HyperII protect AI agents from prompt injection and unauthorized destructive actions?',
    answer:
      'Layer 5 enforces two protocol-level guardrails. First, untrusted external text is wrapped in a wire-level Tainted<T> provenance type that cannot reach privileged sinks without explicit sanitization—violations fail deterministically with error 0x05. Second, destructive or high-privilege operations require a parameter-committed Ed25519 Human Enclave signature committing to the exact operation, target resource ID, and nonce—tampered or missing approvals fail with error 0x04.',
    relatedHref: '/03-guides/ai-taint-and-human-enclave/',
    relatedLabel: 'AI Taint (0x05) & Human Enclave (0x04) Guide',
  },
  {
    question: 'Can I adopt HyperII gradually inside an existing React, Express, or Spring Boot application?',
    answer:
      'Yes. HyperII supports incremental single-boundary adapter migration. You can keep your existing React/Vue/Next.js UI components and PostgreSQL or SQL database schemas completely untouched while swapping only the transport adapter layer endpoint-by-endpoint.',
    relatedHref: '/03-guides/adapter-migration/',
    relatedLabel: 'Incremental Adapter Migration Guide',
  },
  {
    question: 'Do I need Rust installed on my machine to use @hyperii/client in a web app?',
    answer:
      'No. The @hyperii/client npm package ships the pre-compiled Rust WebAssembly cryptographic driver (hyperii_wasm_bg.wasm) inside the package tarball. It works directly in Vite, Next.js, Webpack, and Node.js 20+ ESM with only Node.js installed and zero custom bundler WASM plugins.',
    relatedHref: '/02-quickstarts/browser-wasm-client/',
    relatedLabel: 'Browser WASM & TypeScript Quickstart',
  },
  {
    question: 'How do I scaffold a new HyperII project without lock-in?',
    answer:
      'Run npx @hyperii/client init my-app or hyperii init my-app with one of four opt-in presets: web-app, api-service, tool-cli, or ai-agent. Preview files safely with --dry-run; the scaffolder never runs silent postinstall mutations and never overwrites existing files unless you pass --force.',
    relatedHref: '/02-quickstarts/starter-template/',
    relatedLabel: 'Universal Starter Template & Scaffolder',
  },
  {
    question: 'What is the Minimum Supported Rust Version (MSRV) and memory safety guarantee?',
    answer:
      'HyperII v3.0.0 targets Rust 1.93 or newer (MSRV 1.93). All core protocol crates enforce #![forbid(unsafe_code)] at compile time, strictly confining unsafe code to the C-ABI FFI boundary (hyperii-ffi).',
    relatedHref: '/02-quickstarts/environment-setup/',
    relatedLabel: 'Complete Environment Setup & Installation',
  },
  {
    question: 'Is HyperII free, open source, and supply-chain verified?',
    answer:
      'Yes. HyperII is dual-licensed under Apache-2.0 OR MIT with zero proprietary runtime fees. Official releases are published exclusively via keyless GitHub Actions OIDC Trusted Publishing to crates.io and npmjs.com with cryptographic SLSA Build Level 3 provenance verifiable locally via npm audit signatures.',
    relatedHref: '/06-operations/security-policy/',
    relatedLabel: 'Security Policy & SLSA Provenance',
  },
  {
    question: 'What are the verified performance and memory characteristics of HyperII v3.0?',
    answer:
      'In symmetric 40-VU benchmarks capped at 1.0 vCPU and 512 MiB RAM, the HyperII Rust+WASM stack sustained 2,875.90 req/s at 15.79 ms p95 latency and 2.254 MiB steady-state memory after a 50 MiB P3 streaming export, with zero-copy HES-Aligned v3 framing overhead of 32 bytes per frame.',
    relatedHref: '/01-overview/comparison-rest-graphql-grpc/',
    relatedLabel: 'Benchmarks & Protocol Comparison',
  },
  {
    question: 'How can AI coding assistants (Cursor, Copilot, Claude, Antigravity) work accurately with HyperII?',
    answer:
      'HyperII publishes machine-readable documentation entry points at /llms.txt (concise Diataxis map), /llms-full.txt (complete consolidated reference corpus), and /AGENTS.md (engineering invariants and verification commands), plus tailored AGENTS.md files inside every scaffolded project.',
    relatedHref: '/07-agents/using-ai-agents/',
    relatedLabel: 'Using AI Coding Agents with HyperII',
  },
];
