import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://hyperii.pages.dev',
  prefetch: {
    prefetchAll: true,
    defaultStrategy: 'hover',
  },
  integrations: [
    starlight({
      title: 'HyperII',
      description:
        'Unified Identity-First, Post-Quantum, Capability-Secured Binary Application Communication Architecture.',
      defaultLocale: 'root',
      favicon: '/favicon.svg',
      logo: {
        dark: './src/assets/hyperii-logo-dark.svg',
        light: './src/assets/hyperii-logo-light.svg',
        alt: 'HyperII Protocol Logo',
        replacesTitle: false,
      },
      head: [
        {
          tag: 'link',
          attrs: { rel: 'preconnect', href: 'https://fonts.googleapis.com' },
        },
        {
          tag: 'link',
          attrs: { rel: 'preconnect', href: 'https://fonts.gstatic.com', crossorigin: '' },
        },
        {
          tag: 'link',
          attrs: {
            rel: 'stylesheet',
            href: 'https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap',
          },
        },
        {
          tag: 'meta',
          attrs: { name: 'viewport', content: 'width=device-width, initial-scale=1.0, viewport-fit=cover' },
        },
        {
          tag: 'link',
          attrs: { rel: 'sitemap', href: '/sitemap-index.xml' },
        },
        {
          tag: 'meta',
          attrs: { property: 'og:site_name', content: 'HyperII Documentation' },
        },
        {
          tag: 'meta',
          attrs: { property: 'og:type', content: 'website' },
        },
        {
          tag: 'meta',
          attrs: { name: 'twitter:card', content: 'summary_large_image' },
        },
        {
          tag: 'meta',
          attrs: { name: 'theme-color', content: '#040407', media: '(prefers-color-scheme: dark)' },
        },
        {
          tag: 'meta',
          attrs: { name: 'theme-color', content: '#ffffff', media: '(prefers-color-scheme: light)' },
        },
        {
          tag: 'script',
          content:
            "try{if(localStorage.getItem('h2-sidebar-collapsed')==='1'){document.documentElement.dataset.h2Sidebar='collapsed';}if(localStorage.getItem('h2-toc-collapsed')==='1'){document.documentElement.dataset.h2Toc='collapsed';}}catch{}",
        },
      ],
      expressiveCode: {
        themes: ['github-dark-default', 'github-light-default'],
        useStarlightDarkModeSwitch: true,
        styleOverrides: {
          borderRadius: '4px',
          borderWidth: '1px',
          codeFontFamily: "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          codeFontSize: '0.855rem',
        },
      },
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/hyperii-protocol/hyperii',
        },
      ],
      editLink: {
        baseUrl: 'https://github.com/hyperii-protocol/hyperii/edit/main/docs-site/',
      },
      customCss: ['./src/styles/custom.css'],
      components: {
        Head: './src/components/overrides/Head.astro',
        Header: './src/components/overrides/Header.astro',
        Search: './src/components/overrides/Search.astro',
        PageTitle: './src/components/overrides/PageTitle.astro',
        Hero: './src/components/overrides/Hero.astro',
        Footer: './src/components/overrides/Footer.astro',
      },
      sidebar: [
        {
          label: 'Overview',
          badge: { text: 'CORE', variant: 'note' },
          items: [
            { label: 'Introduction to HyperII', slug: '01-overview' },
            { label: 'Five-Layer Defense Model', slug: '01-overview/five-layer-defense' },
            { label: 'Comparison: REST, GraphQL & gRPC', slug: '01-overview/comparison-rest-graphql-grpc' },
            { label: 'Frequently Asked Questions', slug: '01-overview/faq' },
            { label: 'Protocol & Security Glossary', slug: '01-overview/glossary' },
          ],
        },
        {
          label: 'Quickstarts',
          badge: { text: 'START', variant: 'tip' },
          items: [
            { label: 'Installation Guide (Windows .exe & CLI)', slug: '02-quickstarts/installation' },
            { label: 'Environment Setup (From Scratch)', slug: '02-quickstarts/environment-setup' },
            { label: 'Universal Starter Template', slug: '02-quickstarts/starter-template' },
            { label: 'Rust Server Quickstart', slug: '02-quickstarts/rust-server' },
            { label: 'Browser WASM & TypeScript', slug: '02-quickstarts/browser-wasm-client' },
            { label: 'Docker & GHCR Deployment', slug: '02-quickstarts/docker-deployment' },
          ],
        },
        {
          label: 'Engineering Guides',
          collapsed: true,
          items: [
            { label: 'HCS v3 Contracts', slug: '03-guides/hcs-contracts' },
            { label: 'FLIP Fenced Idempotency', slug: '03-guides/flip-idempotency' },
            { label: 'HCapTokenV3 Offline Delegation', slug: '03-guides/hcap-offline-delegation' },
            { label: 'CCBF Instant Revocation', slug: '03-guides/ccbf-instant-revocation' },
            { label: 'AI Taint & Human Enclave (HITL)', slug: '03-guides/ai-taint-and-human-enclave' },
            { label: 'Incremental Adapter Migration', slug: '03-guides/adapter-migration' },
            { label: 'Nginx & TLS Hardening', slug: '03-guides/nginx-tls-hardening' },
          ],
        },
        {
          label: 'Protocol Specification',
          badge: { text: 'SPEC', variant: 'note' },
          collapsed: true,
          items: [
            { label: 'HES-Aligned v3 Wire Format', slug: '04-specification/wire-format' },
            { label: 'X-Wing & AEAD Handshake', slug: '04-specification/xwing-aead-handshake' },
            { label: 'Golden Conformance Vectors', slug: '04-specification/conformance-vectors' },
            { label: 'Versioning & Stability Contract', slug: '04-specification/versioning-stability-contract' },
          ],
        },
        {
          label: 'Error Catalog',
          badge: { text: 'CODES', variant: 'danger' },
          collapsed: true,
          items: [
            { label: 'Error Reference Explorer', slug: '05-errors' },
            { label: 'AEAD_TAG_FAIL', slug: '05-errors/aead-tag-fail' },
            { label: 'REPLAY_DROPPED', slug: '05-errors/replay-dropped' },
            { label: 'FLIP_DEDUPLICATED', slug: '05-errors/flip-deduplicated' },
            { label: 'HCAP_HOLDER_MISMATCH', slug: '05-errors/hcap-holder-mismatch' },
            { label: 'HCAP_REVOKED_CCBF', slug: '05-errors/hcap-revoked-ccbf' },
            { label: '0x04 — Human Enclave Gate', slug: '05-errors/0x04-human-enclave' },
            { label: '0x05 — AI Taint Violation', slug: '05-errors/0x05-ai-taint' },
          ],
        },
        {
          label: 'Operations & Governance',
          collapsed: true,
          items: [
            { label: 'Observability & Logging', slug: '06-operations/observability-logging' },
            { label: 'Production Runbook', slug: '06-operations/production-runbook' },
            { label: 'Security Policy & Disclosure', slug: '06-operations/security-policy' },
            { label: 'Licensing & Governance', slug: '06-operations/licensing-governance' },
          ],
        },
        {
          label: 'AI Agent Recipes',
          badge: { text: 'AI', variant: 'tip' },
          collapsed: true,
          items: [
            { label: 'Using AI Coding Agents', slug: '07-agents/using-ai-agents' },
            { label: 'Recipe: Add Protocol Operation', slug: '07-agents/recipe-add-operation' },
            { label: 'Recipe: Wire Human Enclave Gate', slug: '07-agents/recipe-wire-human-enclave' },
            { label: 'Recipe: Migrate REST Endpoint', slug: '07-agents/recipe-migrate-rest' },
          ],
        },
      ],
    }),
  ],
});
