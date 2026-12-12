using System.Text.Json;
using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

/// <summary>
/// Replaces the default framework landing page with the signature HyperII v3.0.0
/// Obsidian + Angled Blue x Evil Purple Dynamic Dashboard (zero external icon libraries).
/// </summary>
public sealed class DashboardInjector
{
    public const string BannerComment = "// [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD]";

    public sealed record InjectionResult(
        string PrimaryComponentPath,
        string StylesheetPath,
        string BridgeModulePath);

    public async Task<InjectionResult> InjectAsync(
        string frontendDir,
        InstallPlan plan,
        IProgress<InstallLogEntry>? log = null,
        CancellationToken ct = default)
    {
        var installedAt = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd HH:mm 'UTC'");
        var meta = new DashboardMetadata(
            ProjectName: plan.ProjectName.Trim(),
            StackName: plan.FrontendStackDisplayName,
            StylingName: plan.StylingDisplayName,
            LanguageName: plan.EffectiveLanguage.ToString(),
            PresetName: plan.PresetSlug,
            HyperIIVersion: InstallPlan.HyperIIVersion,
            InstalledAt: installedAt,
            UseTailwind: plan.Styling == StylingOption.TailwindCss);

        var isTs = plan.EffectiveLanguage == ScriptLanguage.TypeScript;
        var ext = isTs ? "ts" : "js";
        var jsxExt = isTs ? "tsx" : "jsx";

        // Determine bridge path (Angular/Nuxt/Vite/Next all support src/ or lib/)
        var bridgeDir = plan.FrontendFramework == FrontendFramework.Nuxt3
            ? (Directory.Exists(Path.Combine(frontendDir, "app")) ? Path.Combine(frontendDir, "app", "lib") : Path.Combine(frontendDir, "lib"))
            : Path.Combine(frontendDir, "src", "lib");
        Directory.CreateDirectory(bridgeDir);

        var bridgePath = Path.Combine(bridgeDir, $"hyperiiBridge.{ext}");
        await File.WriteAllTextAsync(bridgePath, BuildBridgeModule(meta, isTs), ct);

        InjectionResult result = plan.FrontendFramework switch
        {
            FrontendFramework.ReactVite => await InjectReactViteAsync(frontendDir, meta, jsxExt, bridgePath, ct),
            FrontendFramework.NextJs => await InjectNextJsAsync(frontendDir, meta, jsxExt, bridgePath, ct),
            FrontendFramework.VueVite => await InjectVueViteAsync(frontendDir, meta, isTs, bridgePath, ct),
            FrontendFramework.Nuxt3 => await InjectNuxtAsync(frontendDir, meta, bridgePath, ct),
            FrontendFramework.Angular => await InjectAngularAsync(frontendDir, meta, bridgePath, ct),
            FrontendFramework.SvelteVite => await InjectSvelteViteAsync(frontendDir, meta, isTs, bridgePath, ct),
            _ => throw new NotSupportedException($"Unsupported frontend framework: {plan.FrontendFramework}")
        };

        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "OK",
            $"Injected HyperII v{InstallPlan.HyperIIVersion} Dynamic Dashboard ({plan.FrontendStackDisplayName}) -> {result.PrimaryComponentPath}"));

        return result;
    }

    private sealed record DashboardMetadata(
        string ProjectName,
        string StackName,
        string StylingName,
        string LanguageName,
        string PresetName,
        string HyperIIVersion,
        string InstalledAt,
        bool UseTailwind);

    private async Task<InjectionResult> InjectReactViteAsync(
        string frontendDir, DashboardMetadata meta, string jsxExt, string bridgePath, CancellationToken ct)
    {
        var srcDir = Path.Combine(frontendDir, "src");
        Directory.CreateDirectory(srcDir);

        var cssPath = Path.Combine(srcDir, "index.css");
        var appCssPath = Path.Combine(srcDir, "App.css");
        var cssContent = BuildGlobalDashboardCss(meta.UseTailwind);
        await File.WriteAllTextAsync(cssPath, cssContent, ct);
        if (File.Exists(appCssPath))
        {
            await File.WriteAllTextAsync(appCssPath, "/* Managed by HyperII Dynamic Dashboard in index.css */\n", ct);
        }

        var appPath = Path.Combine(srcDir, $"App.{jsxExt}");
        // Remove opposite extension if present
        var altApp = Path.Combine(srcDir, jsxExt == "tsx" ? "App.jsx" : "App.tsx");
        if (File.Exists(altApp)) File.Delete(altApp);

        await File.WriteAllTextAsync(appPath, BuildReactComponent(meta, isNextJs: false, isTs: jsxExt == "tsx"), ct);
        await UpdateIndexHtmlTitleAsync(Path.Combine(frontendDir, "index.html"), meta, ct);

        return new InjectionResult(appPath, cssPath, bridgePath);
    }

    private async Task<InjectionResult> InjectNextJsAsync(
        string frontendDir, DashboardMetadata meta, string jsxExt, string bridgePath, CancellationToken ct)
    {
        var appDir = Directory.Exists(Path.Combine(frontendDir, "src", "app"))
            ? Path.Combine(frontendDir, "src", "app")
            : Path.Combine(frontendDir, "app");
        Directory.CreateDirectory(appDir);

        var cssPath = Path.Combine(appDir, "globals.css");
        await File.WriteAllTextAsync(cssPath, BuildGlobalDashboardCss(meta.UseTailwind), ct);

        var pagePath = Path.Combine(appDir, $"page.{jsxExt}");
        await File.WriteAllTextAsync(pagePath, BuildReactComponent(meta, isNextJs: true, isTs: jsxExt == "tsx"), ct);

        return new InjectionResult(pagePath, cssPath, bridgePath);
    }

    private async Task<InjectionResult> InjectVueViteAsync(
        string frontendDir, DashboardMetadata meta, bool isTs, string bridgePath, CancellationToken ct)
    {
        var srcDir = Path.Combine(frontendDir, "src");
        Directory.CreateDirectory(srcDir);

        var cssPath = Path.Combine(srcDir, "style.css");
        await File.WriteAllTextAsync(cssPath, BuildGlobalDashboardCss(meta.UseTailwind), ct);

        var appPath = Path.Combine(srcDir, "App.vue");
        await File.WriteAllTextAsync(appPath, BuildVueComponent(meta, isTs, bridgeImport: "./lib/hyperiiBridge"), ct);
        await UpdateIndexHtmlTitleAsync(Path.Combine(frontendDir, "index.html"), meta, ct);

        return new InjectionResult(appPath, cssPath, bridgePath);
    }

    private async Task<InjectionResult> InjectNuxtAsync(
        string frontendDir, DashboardMetadata meta, string bridgePath, CancellationToken ct)
    {
        var usesAppDir = Directory.Exists(Path.Combine(frontendDir, "app"));
        var rootDir = usesAppDir ? Path.Combine(frontendDir, "app") : frontendDir;
        var assetsDir = Path.Combine(rootDir, "assets", "css");
        Directory.CreateDirectory(assetsDir);

        var cssPath = Path.Combine(assetsDir, "hyperii-dashboard.css");
        await File.WriteAllTextAsync(cssPath, BuildGlobalDashboardCss(meta.UseTailwind), ct);

        var appPath = Path.Combine(rootDir, "app.vue");
        var vueSource = BuildVueComponent(meta, isTs: true, bridgeImport: "./lib/hyperiiBridge", inlineCssImport: "./assets/css/hyperii-dashboard.css");
        await File.WriteAllTextAsync(appPath, vueSource, ct);

        return new InjectionResult(appPath, cssPath, bridgePath);
    }

    private async Task<InjectionResult> InjectAngularAsync(
        string frontendDir, DashboardMetadata meta, string bridgePath, CancellationToken ct)
    {
        var appDir = Path.Combine(frontendDir, "src", "app");
        Directory.CreateDirectory(appDir);

        var globalCss = Path.Combine(frontendDir, "src", "styles.css");
        await File.WriteAllTextAsync(globalCss, BuildGlobalDashboardCss(meta.UseTailwind), ct);

        // Angular 20+ uses app.ts / app.html / app.css; Angular 17-19 uses app.component.ts / .html / .css.
        var isModernAngular20 = File.Exists(Path.Combine(appDir, "app.ts")) && !File.Exists(Path.Combine(appDir, "app.component.ts"));
        var tsName = isModernAngular20 ? "app.ts" : "app.component.ts";
        var htmlName = isModernAngular20 ? "app.html" : "app.component.html";
        var cssName = isModernAngular20 ? "app.css" : "app.component.css";
        var className = isModernAngular20 ? "App" : "AppComponent";

        var tsPath = Path.Combine(appDir, tsName);
        var htmlPath = Path.Combine(appDir, htmlName);
        var compCssPath = Path.Combine(appDir, cssName);

        await File.WriteAllTextAsync(compCssPath, "/* Global styles provided by src/styles.css */\n", ct);
        await File.WriteAllTextAsync(htmlPath, BuildAngularTemplate(), ct);
        await File.WriteAllTextAsync(tsPath, BuildAngularComponentTs(className, htmlName, cssName), ct);

        return new InjectionResult(tsPath, globalCss, bridgePath);
    }

    private async Task<InjectionResult> InjectSvelteViteAsync(
        string frontendDir, DashboardMetadata meta, bool isTs, string bridgePath, CancellationToken ct)
    {
        var srcDir = Path.Combine(frontendDir, "src");
        Directory.CreateDirectory(srcDir);

        var cssPath = Path.Combine(srcDir, "app.css");
        await File.WriteAllTextAsync(cssPath, BuildGlobalDashboardCss(meta.UseTailwind), ct);

        var appPath = Path.Combine(srcDir, "App.svelte");
        await File.WriteAllTextAsync(appPath, BuildSvelteComponent(isTs), ct);
        await UpdateIndexHtmlTitleAsync(Path.Combine(frontendDir, "index.html"), meta, ct);

        return new InjectionResult(appPath, cssPath, bridgePath);
    }

    private static async Task UpdateIndexHtmlTitleAsync(string htmlPath, DashboardMetadata meta, CancellationToken ct)
    {
        if (!File.Exists(htmlPath)) return;
        var html = await File.ReadAllTextAsync(htmlPath, ct);
        var titleStart = html.IndexOf("<title>", StringComparison.OrdinalIgnoreCase);
        var titleEnd = html.IndexOf("</title>", StringComparison.OrdinalIgnoreCase);
        if (titleStart >= 0 && titleEnd > titleStart)
        {
            var updated = html[..(titleStart + 7)] + $"{meta.ProjectName} — HyperII v{meta.HyperIIVersion} Engine" + html[titleEnd..];
            await File.WriteAllTextAsync(htmlPath, updated, ct);
        }
    }

    private static string BuildBridgeModule(DashboardMetadata meta, bool isTs)
    {
        var jsonProject = JsonSerializer.Serialize(meta.ProjectName);
        var jsonStack = JsonSerializer.Serialize(meta.StackName);
        var jsonStyling = JsonSerializer.Serialize(meta.StylingName);
        var jsonLang = JsonSerializer.Serialize(meta.LanguageName);
        var jsonPreset = JsonSerializer.Serialize(meta.PresetName);
        var jsonVersion = JsonSerializer.Serialize(meta.HyperIIVersion);
        var jsonTime = JsonSerializer.Serialize(meta.InstalledAt);

        var typeDefs = isTs
            ? """
              export interface HyperIIDefenseLayer {
                id: string;
                code: string;
                title: string;
                subtitle: string;
                primitives: string;
                errorCode: string;
                latencyHint: string;
                summary: string;
              }

              export interface HyperIIInstallMeta {
                projectName: string;
                stackName: string;
                stylingName: string;
                languageName: string;
                presetName: string;
                hyperiiVersion: string;
                installedAt: string;
                sdkPackage: string;
              }

              export interface VerificationStepResult {
                layerId: string;
                label: string;
                status: string;
                elapsedUs: number;
              }
              """
            : string.Empty;

        var metaType = isTs ? ": HyperIIInstallMeta" : string.Empty;
        var layersType = isTs ? ": HyperIIDefenseLayer[]" : string.Empty;
        var stepsType = isTs ? ": VerificationStepResult[]" : string.Empty;

        return $$"""
            {{BannerComment}}
            // Auto-wired by HyperII v{{meta.HyperIIVersion}} Smart Windows Installer.
            // Official browser WASM & TypeScript SDK (@hyperii/client@{{meta.HyperIIVersion}}) is installed in package.json.

            {{typeDefs}}

            export const HYPERII_INSTALL_META{{metaType}} = {
              projectName: {{jsonProject}},
              stackName: {{jsonStack}},
              stylingName: {{jsonStyling}},
              languageName: {{jsonLang}},
              presetName: {{jsonPreset}},
              hyperiiVersion: {{jsonVersion}},
              installedAt: {{jsonTime}},
              sdkPackage: "@hyperii/client@{{meta.HyperIIVersion}}"
            };

            export const HYPERII_DEFENSE_LAYERS{{layersType}} = [
              {
                id: "L1",
                code: "AEAD_TAG_FAIL",
                title: "Post-Quantum Wire Security",
                subtitle: "X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305",
                primitives: "32 B total overhead (16 B header + 16 B Poly1305 tag)",
                errorCode: "AEAD_TAG_FAIL",
                latencyHint: "18 us",
                summary: "Hybrid post-quantum key encapsulation paired with constant-time authenticated encryption seals every wire frame end-to-end."
              },
              {
                id: "L2",
                code: "REPLAY_DROPPED",
                title: "Anti-Replay & FLIP Idempotency",
                subtitle: "64-Packet Sliding Window + BLAKE3 Fenced Lease",
                primitives: "Zero duplicate side-effects under retry storms",
                errorCode: "REPLAY_DROPPED / FLIP_DEDUPLICATED",
                latencyHint: "6 us",
                summary: "Rejects stale replayed packets in O(1) bitmask time and coalesces concurrent mutation retries via BLAKE3 fenced leases."
              },
              {
                id: "L3",
                code: "CPCP_P0_P3",
                title: "Zero-Copy Binary Framing & CPCP",
                subtitle: "HES-Aligned v3 Wire Layout + 4-Tier Priority Scheduler",
                primitives: "P0 Control · P1 Realtime RPC · P2 Interactive · P3 Bulk",
                errorCode: "HES_ALIGN_ERR",
                latencyHint: "9 us",
                summary: "Eliminates JSON parse churn with 8-byte aligned zero-copy binary frames while protecting critical control lanes from bulk streams."
              },
              {
                id: "L4",
                code: "HCAP_REVOKED_CCBF",
                title: "Holder-of-Key Capabilities & CCBF",
                subtitle: "HgeiV3 Self-Certifying Identity + HCapTokenV3",
                primitives: "Offline WASM Attenuation + 512 B Cascading Bloom Filter",
                errorCode: "HCAP_HOLDER_MISMATCH / HCAP_REVOKED_CCBF",
                latencyHint: "24 us",
                summary: "Binds tokens cryptographically to caller keys, enables offline least-privilege delegation, and enforces instant 512-byte revocation."
              },
              {
                id: "L5",
                code: "0x04 / 0x05",
                title: "AI Taint Barrier & Human Enclave",
                subtitle: "Wire Tainted<T> Quarantine + Ed25519 Approval Gate",
                primitives: "Untrusted input barrier (0x05) · Parameter-committed HITL (0x04)",
                errorCode: "TAINT_VIOLATION (0x05) / HITL_REQUIRED (0x04)",
                latencyHint: "31 us",
                summary: "Prevents prompt-injected untrusted payloads from reaching privileged sinks and mandates cryptographic human approval on sensitive ops."
              }
            ];

            export const WIRE_VERIFICATION_SEQUENCE{{stepsType}} = [
              { layerId: "L1", label: "X-Wing KEM handshake + ChaCha20-Poly1305 tag check", status: "SEALED (32 B overhead)", elapsedUs: 18 },
              { layerId: "L2", label: "64-packet anti-replay window + BLAKE3 FLIP lease", status: "MONOTONIC OK", elapsedUs: 6 },
              { layerId: "L3", label: "HES-Aligned v3 zero-copy frame + CPCP P1 lane", status: "ZERO-COPY ALIGNED", elapsedUs: 9 },
              { layerId: "L4", label: "HgeiV3 holder-of-key HCapTokenV3 + 512 B CCBF", status: "CAPABILITY VERIFIED", elapsedUs: 24 },
              { layerId: "L5", label: "Tainted<T> provenance (0x05) + Human Enclave (0x04)", status: "PROVENANCE CLEAN", elapsedUs: 31 }
            ];
            """;
    }

    private static string BuildGlobalDashboardCss(bool includeTailwindImport)
    {
        var twHeader = includeTailwindImport ? "@import \"tailwindcss\";\n\n" : string.Empty;
        return twHeader + """
            /* [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD STYLES] */
            :root {
              --hii-bg: #040407;
              --hii-surface: rgba(11, 15, 26, 0.82);
              --hii-surface-strong: rgba(15, 20, 35, 0.94);
              --hii-border: rgba(148, 163, 184, 0.16);
              --hii-border-active: rgba(56, 189, 248, 0.65);
              --hii-blue: #1d6bff;
              --hii-cyan: #38bdf8;
              --hii-purple: #7c3aed;
              --hii-violet: #a855f7;
              --hii-text: #f1f5f9;
              --hii-muted: #94a3b8;
              --hii-ok: #22c55e;
            }

            *, *::before, *::after { box-sizing: border-box; }

            html, body {
              margin: 0;
              padding: 0;
              min-height: 100%;
              background: var(--hii-bg);
              color: var(--hii-text);
              font-family: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
              -webkit-font-smoothing: antialiased;
            }

            .hii-shell {
              position: relative;
              min-height: 100vh;
              overflow-x: hidden;
              padding: 28px 20px 56px;
              background:
                radial-gradient(900px 480px at 14% -8%, rgba(29, 107, 255, 0.24), transparent 62%),
                radial-gradient(860px 460px at 88% 4%, rgba(124, 58, 237, 0.24), transparent 64%),
                linear-gradient(180deg, #040407 0%, #070a14 100%);
            }

            .hii-grid-bg {
              position: fixed;
              inset: 0;
              pointer-events: none;
              background-image:
                linear-gradient(rgba(148, 163, 184, 0.045) 1px, transparent 1px),
                linear-gradient(90deg, rgba(148, 163, 184, 0.045) 1px, transparent 1px);
              background-size: 44px 44px;
              mask-image: radial-gradient(circle at 50% 24%, black 28%, transparent 82%);
            }

            .hii-container {
              position: relative;
              z-index: 1;
              max-width: 1120px;
              margin: 0 auto;
              display: flex;
              flex-direction: column;
              gap: 20px;
            }

            .hii-topbar {
              display: flex;
              flex-wrap: wrap;
              align-items: center;
              justify-content: space-between;
              gap: 12px;
              padding: 12px 16px;
              background: var(--hii-surface);
              border: 1px solid var(--hii-border);
              backdrop-filter: blur(14px);
            }

            .hii-pill {
              display: inline-flex;
              align-items: center;
              gap: 10px;
              font-size: 12px;
              font-weight: 700;
              letter-spacing: 0.08em;
              text-transform: uppercase;
              color: #e2e8f0;
            }

            .hii-dot {
              width: 9px;
              height: 9px;
              border-radius: 999px;
              background: var(--hii-ok);
              box-shadow: 0 0 12px rgba(34, 197, 94, 0.85);
              animation: hii-pulse 2s infinite ease-in-out;
            }

            @keyframes hii-pulse {
              0%, 100% { transform: scale(1); opacity: 1; }
              50% { transform: scale(1.22); opacity: 0.7; }
            }

            .hii-version-tag {
              font-family: "Cascadia Code", "Consolas", monospace;
              font-size: 12px;
              padding: 4px 10px;
              border: 1px solid rgba(56, 189, 248, 0.45);
              background: linear-gradient(135deg, rgba(29, 107, 255, 0.2), rgba(124, 58, 237, 0.22));
              color: #bae6fd;
            }

            .hii-hero {
              position: relative;
              padding: 28px 28px 26px;
              background: var(--hii-surface);
              border: 1px solid var(--hii-border);
              border-top: 2px solid transparent;
              border-image: linear-gradient(135deg, var(--hii-blue), var(--hii-cyan), var(--hii-purple)) 1;
              border-image-slice: 1 0 0 0;
              backdrop-filter: blur(14px);
            }

            .hii-hero-head {
              display: flex;
              flex-wrap: wrap;
              align-items: flex-start;
              justify-content: space-between;
              gap: 18px;
            }

            .hii-brand-row {
              display: flex;
              align-items: center;
              gap: 14px;
              margin-bottom: 10px;
            }

            .hii-title {
              margin: 0;
              font-size: clamp(24px, 3.2vw, 34px);
              font-weight: 800;
              letter-spacing: -0.02em;
              background: linear-gradient(135deg, #ffffff 0%, #bae6fd 52%, #d8b4fe 100%);
              -webkit-background-clip: text;
              background-clip: text;
              color: transparent;
            }

            .hii-subtitle {
              margin: 8px 0 0;
              max-width: 720px;
              color: var(--hii-muted);
              font-size: 14.5px;
              line-height: 1.6;
            }

            .hii-meta-strip {
              display: grid;
              grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
              gap: 10px;
              margin-top: 22px;
            }

            .hii-meta-card {
              padding: 11px 13px;
              background: rgba(6, 9, 18, 0.85);
              border: 1px solid var(--hii-border);
            }

            .hii-meta-label {
              font-size: 11px;
              text-transform: uppercase;
              letter-spacing: 0.08em;
              color: #64748b;
              margin-bottom: 4px;
            }

            .hii-meta-value {
              font-family: "Cascadia Code", "Consolas", monospace;
              font-size: 13px;
              font-weight: 600;
              color: #f8fafc;
              word-break: break-word;
            }

            .hii-grid-2 {
              display: grid;
              grid-template-columns: 1.35fr 1fr;
              gap: 20px;
            }

            @media (max-width: 880px) {
              .hii-grid-2 { grid-template-columns: 1fr; }
            }

            .hii-panel {
              padding: 22px;
              background: var(--hii-surface);
              border: 1px solid var(--hii-border);
              backdrop-filter: blur(12px);
            }

            .hii-panel-title {
              margin: 0 0 6px;
              font-size: 16px;
              font-weight: 700;
              color: #f8fafc;
            }

            .hii-panel-desc {
              margin: 0 0 16px;
              font-size: 13px;
              color: var(--hii-muted);
            }

            .hii-layer-tabs {
              display: grid;
              grid-template-columns: repeat(5, 1fr);
              gap: 8px;
              margin-bottom: 14px;
            }

            .hii-layer-btn {
              cursor: pointer;
              padding: 10px 8px;
              background: rgba(8, 12, 24, 0.9);
              border: 1px solid var(--hii-border);
              color: #cbd5e1;
              font-family: "Cascadia Code", "Consolas", monospace;
              font-size: 12.5px;
              font-weight: 700;
              transition: border-color 0.2s ease, transform 0.2s ease, background 0.2s ease;
            }

            .hii-layer-btn:hover {
              border-color: rgba(56, 189, 248, 0.55);
              transform: translateY(-1px);
            }

            .hii-layer-btn.active {
              border-color: var(--hii-cyan);
              background: linear-gradient(135deg, rgba(29, 107, 255, 0.34), rgba(124, 58, 237, 0.34));
              color: #ffffff;
              box-shadow: 0 0 18px rgba(29, 107, 255, 0.22);
            }

            .hii-layer-detail {
              padding: 16px;
              background: rgba(6, 9, 18, 0.9);
              border: 1px solid rgba(56, 189, 248, 0.28);
            }

            .hii-layer-head {
              display: flex;
              flex-wrap: wrap;
              align-items: center;
              justify-content: space-between;
              gap: 8px;
              margin-bottom: 8px;
            }

            .hii-badge-code {
              font-family: "Cascadia Code", "Consolas", monospace;
              font-size: 11.5px;
              padding: 3px 8px;
              border: 1px solid rgba(168, 85, 247, 0.5);
              background: rgba(124, 58, 237, 0.16);
              color: #e9d5ff;
            }

            .hii-btn-primary {
              cursor: pointer;
              display: inline-flex;
              align-items: center;
              gap: 8px;
              padding: 10px 18px;
              border: 1px solid rgba(56, 189, 248, 0.6);
              background: linear-gradient(135deg, var(--hii-blue) 0%, var(--hii-purple) 100%);
              color: #ffffff;
              font-size: 13.5px;
              font-weight: 700;
              letter-spacing: 0.02em;
              transition: filter 0.2s ease, transform 0.2s ease;
            }

            .hii-btn-primary:hover:not(:disabled) {
              filter: brightness(1.12);
              transform: translateY(-1px);
            }

            .hii-btn-primary:disabled {
              opacity: 0.65;
              cursor: wait;
            }

            .hii-progress-track {
              height: 6px;
              width: 100%;
              background: rgba(148, 163, 184, 0.14);
              margin: 14px 0;
              overflow: hidden;
            }

            .hii-progress-fill {
              height: 100%;
              background: linear-gradient(90deg, var(--hii-blue), var(--hii-cyan), var(--hii-purple));
              transition: width 0.28s ease;
            }

            .hii-step-list {
              list-style: none;
              margin: 0;
              padding: 0;
              display: flex;
              flex-direction: column;
              gap: 8px;
            }

            .hii-step-row {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 10px;
              padding: 9px 11px;
              background: rgba(6, 9, 18, 0.85);
              border: 1px solid var(--hii-border);
              font-size: 12.5px;
            }

            .hii-step-row.done {
              border-color: rgba(34, 197, 94, 0.45);
            }

            .hii-step-status {
              font-family: "Cascadia Code", "Consolas", monospace;
              font-size: 11px;
              color: #86efac;
              white-space: nowrap;
            }

            .hii-cmd-grid {
              display: grid;
              grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
              gap: 12px;
            }

            .hii-cmd-box {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: 10px;
              padding: 11px 13px;
              background: rgba(6, 9, 18, 0.92);
              border: 1px solid var(--hii-border);
            }

            .hii-cmd-code {
              font-family: "Cascadia Code", "Consolas", monospace;
              font-size: 12.5px;
              color: #bae6fd;
              overflow-x: auto;
            }

            .hii-copy-btn {
              cursor: pointer;
              padding: 5px 10px;
              background: rgba(29, 107, 255, 0.16);
              border: 1px solid rgba(56, 189, 248, 0.45);
              color: #e0f2fe;
              font-size: 11.5px;
              font-weight: 600;
            }

            .hii-copy-btn:hover {
              background: rgba(124, 58, 237, 0.3);
            }

            .hii-footer {
              display: flex;
              flex-wrap: wrap;
              justify-content: space-between;
              gap: 10px;
              padding-top: 8px;
              border-top: 1px solid var(--hii-border);
              font-size: 12px;
              color: #64748b;
            }

            @media (prefers-reduced-motion: reduce) {
              .hii-dot { animation: none; }
              .hii-progress-fill, .hii-layer-btn, .hii-btn-primary { transition: none; }
            }
            """;
    }

    private static string BuildReactComponent(DashboardMetadata meta, bool isNextJs, bool isTs)
    {
        var directive = isNextJs ? "\"use client\";\n\n" : string.Empty;
        var bridgeImport = isNextJs ? "../lib/hyperiiBridge" : "./lib/hyperiiBridge";
        var stateString = isTs ? "<string>" : string.Empty;
        var stateNum = isTs ? "<number>" : string.Empty;
        var stateBool = isTs ? "<boolean>" : string.Empty;
        var copyParam = isTs ? "(cmd: string)" : "(cmd)";

        return $$$"""
            {{{directive}}}{{{BannerComment}}}
            // Edit or replace this component freely to start building {{{meta.ProjectName}}}.

            import { useState } from "react";
            import {
              HYPERII_DEFENSE_LAYERS,
              HYPERII_INSTALL_META,
              WIRE_VERIFICATION_SEQUENCE
            } from "{{{bridgeImport}}}";

            const QUICK_COMMANDS = [
              { label: "Start Rust HyperII Backend", cmd: "cargo run --manifest-path ../Cargo.toml" },
              { label: "Run Frontend Dev Server", cmd: "npm run dev" },
              { label: "Verify 5-Layer Conformance", cmd: "hyperii certify" }
            ];

            export default function App() {
              const [activeLayerId, setActiveLayerId] = useState{{{stateString}}}("L1");
              const [simStep, setSimStep] = useState{{{stateNum}}}(0);
              const [isSimulating, setIsSimulating] = useState{{{stateBool}}}(false);
              const [copiedCmd, setCopiedCmd] = useState{{{stateString}}}("");

              const activeLayer =
                HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId) ?? HYPERII_DEFENSE_LAYERS[0];

              const runWireSimulation = async () => {
                if (isSimulating) return;
                setIsSimulating(true);
                setSimStep(0);
                for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {
                  await new Promise((r) => setTimeout(r, 240));
                  setSimStep(i);
                  setActiveLayerId(WIRE_VERIFICATION_SEQUENCE[i - 1].layerId);
                }
                setIsSimulating(false);
              };

              const copyCommand = async {{{copyParam}}} => {
                try {
                  await navigator.clipboard.writeText(cmd);
                  setCopiedCmd(cmd);
                  setTimeout(() => setCopiedCmd(""), 1800);
                } catch {
                  setCopiedCmd(cmd);
                }
              };

              const progressPct = Math.round((simStep / WIRE_VERIFICATION_SEQUENCE.length) * 100);

              return (
                <div className="hii-shell">
                  <div className="hii-grid-bg" aria-hidden="true" />
                  <main className="hii-container">
                    <header className="hii-topbar">
                      <div className="hii-pill">
                        <span className="hii-dot" />
                        <span>HYPERII v{HYPERII_INSTALL_META.hyperiiVersion} ENGINE READY • BUILT BY HYPERII SMART INSTALLER</span>
                      </div>
                      <span className="hii-version-tag">
                        {HYPERII_INSTALL_META.sdkPackage} · {HYPERII_INSTALL_META.presetName}
                      </span>
                    </header>

                    <section className="hii-hero">
                      <div className="hii-hero-head">
                        <div>
                          <div className="hii-brand-row">
                            <svg width="38" height="38" viewBox="0 0 40 40" fill="none" aria-hidden="true">
                              <rect x="1.5" y="1.5" width="37" height="37" stroke="url(#hiiGrad)" strokeWidth="2.5" fill="#06070d" />
                              <path d="M11 11V29M29 11V29M11 20H29" stroke="#f8fafc" strokeWidth="2.6" strokeLinecap="square" />
                              <circle cx="20" cy="20" r="3.5" fill="#38bdf8" />
                              <defs>
                                <linearGradient id="hiiGrad" x1="0" y1="0" x2="40" y2="40">
                                  <stop offset="0%" stopColor="#1d6bff" />
                                  <stop offset="50%" stopColor="#38bdf8" />
                                  <stop offset="100%" stopColor="#7c3aed" />
                                </linearGradient>
                              </defs>
                            </svg>
                            <div>
                              <h1 className="hii-title">{HYPERII_INSTALL_META.projectName}</h1>
                            </div>
                          </div>
                          <p className="hii-subtitle">
                            Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace —
                            automatically provisioned and wired to <strong>@hyperii/client</strong>.
                          </p>
                        </div>

                        <button
                          type="button"
                          className="hii-btn-primary"
                          onClick={runWireSimulation}
                          disabled={isSimulating}
                        >
                          <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                            <path d="M4 2.5L13 8L4 13.5V2.5Z" fill="currentColor" />
                          </svg>
                          {isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification"}
                        </button>
                      </div>

                      <div className="hii-meta-strip">
                        <div className="hii-meta-card">
                          <div className="hii-meta-label">Frontend Stack</div>
                          <div className="hii-meta-value">{HYPERII_INSTALL_META.stackName}</div>
                        </div>
                        <div className="hii-meta-card">
                          <div className="hii-meta-label">Styling &amp; Language</div>
                          <div className="hii-meta-value">
                            {HYPERII_INSTALL_META.stylingName} ({HYPERII_INSTALL_META.languageName})
                          </div>
                        </div>
                        <div className="hii-meta-card">
                          <div className="hii-meta-label">Protocol Baseline</div>
                          <div className="hii-meta-value">HyperII v{HYPERII_INSTALL_META.hyperiiVersion} GA</div>
                        </div>
                        <div className="hii-meta-card">
                          <div className="hii-meta-label">Provisioned At</div>
                          <div className="hii-meta-value">{HYPERII_INSTALL_META.installedAt}</div>
                        </div>
                      </div>
                    </section>

                    <section className="hii-grid-2">
                      <article className="hii-panel">
                        <h2 className="hii-panel-title">Five-Layer Defense Explorer</h2>
                        <p className="hii-panel-desc">
                          Inspect every cryptographic and provenance boundary active across your HyperII v3.0.0 workspace.
                        </p>

                        <div className="hii-layer-tabs" role="tablist">
                          {HYPERII_DEFENSE_LAYERS.map((layer) => (
                            <button
                              key={layer.id}
                              type="button"
                              role="tab"
                              aria-selected={layer.id === activeLayer.id}
                              className={`hii-layer-btn ${layer.id === activeLayer.id ? "active" : ""}`}
                              onClick={() => setActiveLayerId(layer.id)}
                            >
                              {layer.id}
                            </button>
                          ))}
                        </div>

                        <div className="hii-layer-detail">
                          <div className="hii-layer-head">
                            <strong>{activeLayer.id} · {activeLayer.title}</strong>
                            <span className="hii-badge-code">{activeLayer.errorCode}</span>
                          </div>
                          <div style={{ fontSize: "13px", color: "#38bdf8", marginBottom: "8px", fontWeight: 600 }}>
                            {activeLayer.subtitle}
                          </div>
                          <p style={{ margin: "0 0 10px", fontSize: "13.5px", color: "#cbd5e1", lineHeight: 1.55 }}>
                            {activeLayer.summary}
                          </p>
                          <div style={{ fontSize: "12px", color: "#94a3b8", fontFamily: "Consolas, monospace" }}>
                            Primitives: {activeLayer.primitives} · Target Budget: ~{activeLayer.latencyHint}
                          </div>
                        </div>
                      </article>

                      <article className="hii-panel">
                        <h2 className="hii-panel-title">Live Wire Diagnostics</h2>
                        <p className="hii-panel-desc">
                          Step-by-step verification pipeline across X-Wing AEAD, FLIP, HES-Aligned v3, HCapTokenV3, and Human Enclave.
                        </p>

                        <div className="hii-progress-track">
                          <div className="hii-progress-fill" style={{ width: `${progressPct}%` }} />
                        </div>

                        <ul className="hii-step-list">
                          {WIRE_VERIFICATION_SEQUENCE.map((step, idx) => {
                            const done = idx < simStep;
                            return (
                              <li key={step.layerId} className={`hii-step-row ${done ? "done" : ""}`}>
                                <span>
                                  <strong style={{ color: "#38bdf8", marginRight: "6px" }}>{step.layerId}</strong>
                                  {step.label}
                                </span>
                                <span className="hii-step-status">
                                  {done ? `${step.status} · ${step.elapsedUs}us` : "STANDBY"}
                                </span>
                              </li>
                            );
                          })}
                        </ul>
                      </article>
                    </section>

                    <section className="hii-panel">
                      <h2 className="hii-panel-title">Quick Developer Next Steps</h2>
                      <p className="hii-panel-desc">
                        Your Rust workspace, .hcs contract, and frontend SDK are ready. Run these commands from your project root:
                      </p>
                      <div className="hii-cmd-grid">
                        {QUICK_COMMANDS.map((item) => (
                          <div key={item.cmd} className="hii-cmd-box">
                            <div>
                              <div style={{ fontSize: "11.5px", color: "#94a3b8", marginBottom: "4px" }}>{item.label}</div>
                              <code className="hii-cmd-code">{item.cmd}</code>
                            </div>
                            <button type="button" className="hii-copy-btn" onClick={() => copyCommand(item.cmd)}>
                              {copiedCmd === item.cmd ? "Copied" : "Copy"}
                            </button>
                          </div>
                        ))}
                      </div>
                    </section>

                    <footer className="hii-footer">
                      <span>Generated by HyperII v{HYPERII_INSTALL_META.hyperiiVersion} Smart Windows Installer</span>
                      <span>Docs: https://hyperii.pages.dev/ · Replace this page freely to build your app</span>
                    </footer>
                  </main>
                </div>
              );
            }
            """;
    }

    private static string BuildVueComponent(DashboardMetadata meta, bool isTs, string bridgeImport, string? inlineCssImport = null)
    {
        var langAttr = isTs ? " lang=\"ts\"" : string.Empty;
        var cssImportLine = inlineCssImport is not null ? $"import \"{inlineCssImport}\";\n" : string.Empty;
        var copyParam = isTs ? "(cmd: string)" : "(cmd)";

        return $$$"""
            <!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
            <script setup{{{langAttr}}}>
            import { computed, ref } from "vue";
            {{{cssImportLine}}}import {
              HYPERII_DEFENSE_LAYERS,
              HYPERII_INSTALL_META,
              WIRE_VERIFICATION_SEQUENCE
            } from "{{{bridgeImport}}}";

            const quickCommands = [
              { label: "Start Rust HyperII Backend", cmd: "cargo run --manifest-path ../Cargo.toml" },
              { label: "Run Frontend Dev Server", cmd: "npm run dev" },
              { label: "Verify 5-Layer Conformance", cmd: "hyperii certify" }
            ];

            const activeLayerId = ref("L1");
            const simStep = ref(0);
            const isSimulating = ref(false);
            const copiedCmd = ref("");

            const activeLayer = computed(
              () => HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId.value) ?? HYPERII_DEFENSE_LAYERS[0]
            );

            const progressPct = computed(() =>
              Math.round((simStep.value / WIRE_VERIFICATION_SEQUENCE.length) * 100)
            );

            async function runWireSimulation() {
              if (isSimulating.value) return;
              isSimulating.value = true;
              simStep.value = 0;
              for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {
                await new Promise((r) => setTimeout(r, 240));
                simStep.value = i;
                activeLayerId.value = WIRE_VERIFICATION_SEQUENCE[i - 1].layerId;
              }
              isSimulating.value = false;
            }

            async function copyCommand{{{copyParam}}} {
              try {
                await navigator.clipboard.writeText(cmd);
              } catch {
                // fallback
              }
              copiedCmd.value = cmd;
              setTimeout(() => (copiedCmd.value = ""), 1800);
            }
            </script>

            <template>
              <div class="hii-shell">
                <div class="hii-grid-bg" aria-hidden="true"></div>
                <main class="hii-container">
                  <header class="hii-topbar">
                    <div class="hii-pill">
                      <span class="hii-dot"></span>
                      <span>HYPERII v{{ HYPERII_INSTALL_META.hyperiiVersion }} ENGINE READY • BUILT BY HYPERII SMART INSTALLER</span>
                    </div>
                    <span class="hii-version-tag">
                      {{ HYPERII_INSTALL_META.sdkPackage }} · {{ HYPERII_INSTALL_META.presetName }}
                    </span>
                  </header>

                  <section class="hii-hero">
                    <div class="hii-hero-head">
                      <div>
                        <div class="hii-brand-row">
                          <svg width="38" height="38" viewBox="0 0 40 40" fill="none" aria-hidden="true">
                            <rect x="1.5" y="1.5" width="37" height="37" stroke="#38bdf8" stroke-width="2.5" fill="#06070d" />
                            <path d="M11 11V29M29 11V29M11 20H29" stroke="#f8fafc" stroke-width="2.6" stroke-linecap="square" />
                            <circle cx="20" cy="20" r="3.5" fill="#7c3aed" />
                          </svg>
                          <h1 class="hii-title">{{ HYPERII_INSTALL_META.projectName }}</h1>
                        </div>
                        <p class="hii-subtitle">
                          Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace —
                          automatically provisioned and wired to <strong>@hyperii/client</strong>.
                        </p>
                      </div>

                      <button type="button" class="hii-btn-primary" :disabled="isSimulating" @click="runWireSimulation">
                        {{ isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification" }}
                      </button>
                    </div>

                    <div class="hii-meta-strip">
                      <div class="hii-meta-card">
                        <div class="hii-meta-label">Frontend Stack</div>
                        <div class="hii-meta-value">{{ HYPERII_INSTALL_META.stackName }}</div>
                      </div>
                      <div class="hii-meta-card">
                        <div class="hii-meta-label">Styling &amp; Language</div>
                        <div class="hii-meta-value">{{ HYPERII_INSTALL_META.stylingName }} ({{ HYPERII_INSTALL_META.languageName }})</div>
                      </div>
                      <div class="hii-meta-card">
                        <div class="hii-meta-label">Protocol Baseline</div>
                        <div class="hii-meta-value">HyperII v{{ HYPERII_INSTALL_META.hyperiiVersion }} GA</div>
                      </div>
                      <div class="hii-meta-card">
                        <div class="hii-meta-label">Provisioned At</div>
                        <div class="hii-meta-value">{{ HYPERII_INSTALL_META.installedAt }}</div>
                      </div>
                    </div>
                  </section>

                  <section class="hii-grid-2">
                    <article class="hii-panel">
                      <h2 class="hii-panel-title">Five-Layer Defense Explorer</h2>
                      <p class="hii-panel-desc">Inspect every cryptographic and provenance boundary active across your workspace.</p>
                      <div class="hii-layer-tabs" role="tablist">
                        <button
                          v-for="layer in HYPERII_DEFENSE_LAYERS"
                          :key="layer.id"
                          type="button"
                          class="hii-layer-btn"
                          :class="{ active: layer.id === activeLayer.id }"
                          @click="activeLayerId = layer.id"
                        >
                          {{ layer.id }}
                        </button>
                      </div>

                      <div class="hii-layer-detail">
                        <div class="hii-layer-head">
                          <strong>{{ activeLayer.id }} · {{ activeLayer.title }}</strong>
                          <span class="hii-badge-code">{{ activeLayer.errorCode }}</span>
                        </div>
                        <div style="font-size: 13px; color: #38bdf8; margin-bottom: 8px; font-weight: 600;">
                          {{ activeLayer.subtitle }}
                        </div>
                        <p style="margin: 0 0 10px; font-size: 13.5px; color: #cbd5e1; line-height: 1.55;">
                          {{ activeLayer.summary }}
                        </p>
                        <div style="font-size: 12px; color: #94a3b8; font-family: Consolas, monospace;">
                          Primitives: {{ activeLayer.primitives }} · Target Budget: ~{{ activeLayer.latencyHint }}
                        </div>
                      </div>
                    </article>

                    <article class="hii-panel">
                      <h2 class="hii-panel-title">Live Wire Diagnostics</h2>
                      <p class="hii-panel-desc">Step-by-step verification pipeline across X-Wing AEAD, FLIP, HES-Aligned v3, HCapTokenV3, and Human Enclave.</p>
                      <div class="hii-progress-track">
                        <div class="hii-progress-fill" :style="{ width: progressPct + '%' }"></div>
                      </div>
                      <ul class="hii-step-list">
                        <li
                          v-for="(step, idx) in WIRE_VERIFICATION_SEQUENCE"
                          :key="step.layerId"
                          class="hii-step-row"
                          :class="{ done: idx < simStep }"
                        >
                          <span><strong style="color: #38bdf8; margin-right: 6px;">{{ step.layerId }}</strong>{{ step.label }}</span>
                          <span class="hii-step-status">
                            {{ idx < simStep ? `${step.status} · ${step.elapsedUs}us` : "STANDBY" }}
                          </span>
                        </li>
                      </ul>
                    </article>
                  </section>

                  <section class="hii-panel">
                    <h2 class="hii-panel-title">Quick Developer Next Steps</h2>
                    <div class="hii-cmd-grid">
                      <div v-for="item in quickCommands" :key="item.cmd" class="hii-cmd-box">
                        <div>
                          <div style="font-size: 11.5px; color: #94a3b8; margin-bottom: 4px;">{{ item.label }}</div>
                          <code class="hii-cmd-code">{{ item.cmd }}</code>
                        </div>
                        <button type="button" class="hii-copy-btn" @click="copyCommand(item.cmd)">
                          {{ copiedCmd === item.cmd ? "Copied" : "Copy" }}
                        </button>
                      </div>
                    </div>
                  </section>

                  <footer class="hii-footer">
                    <span>Generated by HyperII v{{ HYPERII_INSTALL_META.hyperiiVersion }} Smart Windows Installer</span>
                    <span>Docs: https://hyperii.pages.dev/ · Replace this page freely to build {{{meta.ProjectName}}}</span>
                  </footer>
                </main>
              </div>
            </template>
            """;
    }

    private static string BuildAngularComponentTs(string className, string htmlName, string cssName) => $$"""
        {{BannerComment}}
        import { Component } from "@angular/core";
        import { CommonModule } from "@angular/common";
        import {
          HYPERII_DEFENSE_LAYERS,
          HYPERII_INSTALL_META,
          WIRE_VERIFICATION_SEQUENCE,
          HyperIIDefenseLayer
        } from "../lib/hyperiiBridge";

        @Component({
          selector: "app-root",
          standalone: true,
          imports: [CommonModule],
          templateUrl: "./{{htmlName}}",
          styleUrl: "./{{cssName}}"
        })
        export class {{className}} {
          readonly meta = HYPERII_INSTALL_META;
          readonly layers = HYPERII_DEFENSE_LAYERS;
          readonly sequence = WIRE_VERIFICATION_SEQUENCE;
          readonly quickCommands = [
            { label: "Start Rust HyperII Backend", cmd: "cargo run --manifest-path ../Cargo.toml" },
            { label: "Run Frontend Dev Server", cmd: "npm run dev" },
            { label: "Verify 5-Layer Conformance", cmd: "hyperii certify" }
          ];

          activeLayerId = "L1";
          simStep = 0;
          isSimulating = false;
          copiedCmd = "";

          get activeLayer(): HyperIIDefenseLayer {
            return this.layers.find((l) => l.id === this.activeLayerId) ?? this.layers[0];
          }

          get progressPct(): number {
            return Math.round((this.simStep / this.sequence.length) * 100);
          }

          selectLayer(id: string): void {
            this.activeLayerId = id;
          }

          async runWireSimulation(): Promise<void> {
            if (this.isSimulating) return;
            this.isSimulating = true;
            this.simStep = 0;
            for (let i = 1; i <= this.sequence.length; i++) {
              await new Promise((r) => setTimeout(r, 240));
              this.simStep = i;
              this.activeLayerId = this.sequence[i - 1].layerId;
            }
            this.isSimulating = false;
          }

          async copyCommand(cmd: string): Promise<void> {
            try {
              await navigator.clipboard.writeText(cmd);
            } catch {
              // ignore clipboard restriction
            }
            this.copiedCmd = cmd;
            setTimeout(() => (this.copiedCmd = ""), 1800);
          }
        }
        """;

    private static string BuildAngularTemplate() => """
        <!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
        <div class="hii-shell">
          <div class="hii-grid-bg" aria-hidden="true"></div>
          <main class="hii-container">
            <header class="hii-topbar">
              <div class="hii-pill">
                <span class="hii-dot"></span>
                <span>HYPERII v{{ meta.hyperiiVersion }} ENGINE READY • BUILT BY HYPERII SMART INSTALLER</span>
              </div>
              <span class="hii-version-tag">{{ meta.sdkPackage }} · {{ meta.presetName }}</span>
            </header>

            <section class="hii-hero">
              <div class="hii-hero-head">
                <div>
                  <h1 class="hii-title">{{ meta.projectName }}</h1>
                  <p class="hii-subtitle">
                    Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace —
                    automatically provisioned and wired to <strong>@hyperii/client</strong>.
                  </p>
                </div>
                <button type="button" class="hii-btn-primary" [disabled]="isSimulating" (click)="runWireSimulation()">
                  {{ isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification" }}
                </button>
              </div>

              <div class="hii-meta-strip">
                <div class="hii-meta-card"><div class="hii-meta-label">Frontend Stack</div><div class="hii-meta-value">{{ meta.stackName }}</div></div>
                <div class="hii-meta-card"><div class="hii-meta-label">Styling</div><div class="hii-meta-value">{{ meta.stylingName }}</div></div>
                <div class="hii-meta-card"><div class="hii-meta-label">Protocol Baseline</div><div class="hii-meta-value">HyperII v{{ meta.hyperiiVersion }} GA</div></div>
                <div class="hii-meta-card"><div class="hii-meta-label">Provisioned At</div><div class="hii-meta-value">{{ meta.installedAt }}</div></div>
              </div>
            </section>

            <section class="hii-grid-2">
              <article class="hii-panel">
                <h2 class="hii-panel-title">Five-Layer Defense Explorer</h2>
                <div class="hii-layer-tabs">
                  <button
                    *ngFor="let layer of layers"
                    type="button"
                    class="hii-layer-btn"
                    [class.active]="layer.id === activeLayer.id"
                    (click)="selectLayer(layer.id)"
                  >{{ layer.id }}</button>
                </div>
                <div class="hii-layer-detail">
                  <div class="hii-layer-head">
                    <strong>{{ activeLayer.id }} · {{ activeLayer.title }}</strong>
                    <span class="hii-badge-code">{{ activeLayer.errorCode }}</span>
                  </div>
                  <p style="margin: 6px 0; font-size: 13.5px; color: #cbd5e1;">{{ activeLayer.summary }}</p>
                  <div style="font-size: 12px; color: #94a3b8; font-family: Consolas, monospace;">{{ activeLayer.primitives }}</div>
                </div>
              </article>

              <article class="hii-panel">
                <h2 class="hii-panel-title">Live Wire Diagnostics</h2>
                <div class="hii-progress-track">
                  <div class="hii-progress-fill" [style.width.%]="progressPct"></div>
                </div>
                <ul class="hii-step-list">
                  <li *ngFor="let step of sequence; let i = index" class="hii-step-row" [class.done]="i < simStep">
                    <span><strong style="color:#38bdf8;margin-right:6px;">{{ step.layerId }}</strong>{{ step.label }}</span>
                    <span class="hii-step-status">{{ i < simStep ? (step.status + " · " + step.elapsedUs + "us") : "STANDBY" }}</span>
                  </li>
                </ul>
              </article>
            </section>

            <section class="hii-panel">
              <h2 class="hii-panel-title">Quick Developer Next Steps</h2>
              <div class="hii-cmd-grid">
                <div *ngFor="let item of quickCommands" class="hii-cmd-box">
                  <div>
                    <div style="font-size:11.5px;color:#94a3b8;margin-bottom:4px;">{{ item.label }}</div>
                    <code class="hii-cmd-code">{{ item.cmd }}</code>
                  </div>
                  <button type="button" class="hii-copy-btn" (click)="copyCommand(item.cmd)">
                    {{ copiedCmd === item.cmd ? "Copied" : "Copy" }}
                  </button>
                </div>
              </div>
            </section>
          </main>
        </div>
        """;

    private static string BuildSvelteComponent(bool isTs)
    {
        var langAttr = isTs ? " lang=\"ts\"" : string.Empty;
        var copyParam = isTs ? "(cmd: string)" : "(cmd)";

        return $$"""
            <!-- [REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD] -->
            <script{{langAttr}}>
              import {
                HYPERII_DEFENSE_LAYERS,
                HYPERII_INSTALL_META,
                WIRE_VERIFICATION_SEQUENCE
              } from "./lib/hyperiiBridge";

              const quickCommands = [
                { label: "Start Rust HyperII Backend", cmd: "cargo run --manifest-path ../Cargo.toml" },
                { label: "Run Frontend Dev Server", cmd: "npm run dev" },
                { label: "Verify 5-Layer Conformance", cmd: "hyperii certify" }
              ];

              let activeLayerId = "L1";
              let simStep = 0;
              let isSimulating = false;
              let copiedCmd = "";

              $: activeLayer =
                HYPERII_DEFENSE_LAYERS.find((l) => l.id === activeLayerId) ?? HYPERII_DEFENSE_LAYERS[0];
              $: progressPct = Math.round((simStep / WIRE_VERIFICATION_SEQUENCE.length) * 100);

              async function runWireSimulation() {
                if (isSimulating) return;
                isSimulating = true;
                simStep = 0;
                for (let i = 1; i <= WIRE_VERIFICATION_SEQUENCE.length; i++) {
                  await new Promise((r) => setTimeout(r, 240));
                  simStep = i;
                  activeLayerId = WIRE_VERIFICATION_SEQUENCE[i - 1].layerId;
                }
                isSimulating = false;
              }

              async function copyCommand{{copyParam}} {
                try {
                  await navigator.clipboard.writeText(cmd);
                } catch {
                  // ignore
                }
                copiedCmd = cmd;
                setTimeout(() => (copiedCmd = ""), 1800);
              }
            </script>

            <div class="hii-shell">
              <div class="hii-grid-bg" aria-hidden="true"></div>
              <main class="hii-container">
                <header class="hii-topbar">
                  <div class="hii-pill">
                    <span class="hii-dot"></span>
                    <span>HYPERII v{HYPERII_INSTALL_META.hyperiiVersion} ENGINE READY • BUILT BY HYPERII SMART INSTALLER</span>
                  </div>
                  <span class="hii-version-tag">
                    {HYPERII_INSTALL_META.sdkPackage} · {HYPERII_INSTALL_META.presetName}
                  </span>
                </header>

                <section class="hii-hero">
                  <div class="hii-hero-head">
                    <div>
                      <h1 class="hii-title">{HYPERII_INSTALL_META.projectName}</h1>
                      <p class="hii-subtitle">
                        Unified Identity-First, Post-Quantum, Capability-Secured Binary Communication workspace —
                        automatically provisioned and wired to <strong>@hyperii/client</strong>.
                      </p>
                    </div>
                    <button type="button" class="hii-btn-primary" disabled={isSimulating} on:click={runWireSimulation}>
                      {isSimulating ? "Verifying 5-Layer Wire..." : "Simulate Wire Verification"}
                    </button>
                  </div>

                  <div class="hii-meta-strip">
                    <div class="hii-meta-card"><div class="hii-meta-label">Frontend Stack</div><div class="hii-meta-value">{HYPERII_INSTALL_META.stackName}</div></div>
                    <div class="hii-meta-card"><div class="hii-meta-label">Styling &amp; Language</div><div class="hii-meta-value">{HYPERII_INSTALL_META.stylingName} ({HYPERII_INSTALL_META.languageName})</div></div>
                    <div class="hii-meta-card"><div class="hii-meta-label">Protocol Baseline</div><div class="hii-meta-value">HyperII v{HYPERII_INSTALL_META.hyperiiVersion} GA</div></div>
                    <div class="hii-meta-card"><div class="hii-meta-label">Provisioned At</div><div class="hii-meta-value">{HYPERII_INSTALL_META.installedAt}</div></div>
                  </div>
                </section>

                <section class="hii-grid-2">
                  <article class="hii-panel">
                    <h2 class="hii-panel-title">Five-Layer Defense Explorer</h2>
                    <div class="hii-layer-tabs">
                      {#each HYPERII_DEFENSE_LAYERS as layer}
                        <button
                          type="button"
                          class="hii-layer-btn"
                          class:active={layer.id === activeLayer.id}
                          on:click={() => (activeLayerId = layer.id)}
                        >
                          {layer.id}
                        </button>
                      {/each}
                    </div>
                    <div class="hii-layer-detail">
                      <div class="hii-layer-head">
                        <strong>{activeLayer.id} · {activeLayer.title}</strong>
                        <span class="hii-badge-code">{activeLayer.errorCode}</span>
                      </div>
                      <p style="margin: 6px 0; font-size: 13.5px; color: #cbd5e1;">{activeLayer.summary}</p>
                      <div style="font-size: 12px; color: #94a3b8; font-family: Consolas, monospace;">{activeLayer.primitives}</div>
                    </div>
                  </article>

                  <article class="hii-panel">
                    <h2 class="hii-panel-title">Live Wire Diagnostics</h2>
                    <div class="hii-progress-track">
                      <div class="hii-progress-fill" style="width: {progressPct}%"></div>
                    </div>
                    <ul class="hii-step-list">
                      {#each WIRE_VERIFICATION_SEQUENCE as step, i}
                        <li class="hii-step-row" class:done={i < simStep}>
                          <span><strong style="color: #38bdf8; margin-right: 6px;">{step.layerId}</strong>{step.label}</span>
                          <span class="hii-step-status">{i < simStep ? `${step.status} · ${step.elapsedUs}us` : "STANDBY"}</span>
                        </li>
                      {/each}
                    </ul>
                  </article>
                </section>

                <section class="hii-panel">
                  <h2 class="hii-panel-title">Quick Developer Next Steps</h2>
                  <div class="hii-cmd-grid">
                    {#each quickCommands as item}
                      <div class="hii-cmd-box">
                        <div>
                          <div style="font-size: 11.5px; color: #94a3b8; margin-bottom: 4px;">{item.label}</div>
                          <code class="hii-cmd-code">{item.cmd}</code>
                        </div>
                        <button type="button" class="hii-copy-btn" on:click={() => copyCommand(item.cmd)}>
                          {copiedCmd === item.cmd ? "Copied" : "Copy"}
                        </button>
                      </div>
                    {/each}
                  </div>
                </section>
              </main>
            </div>
            """;
    }
}
