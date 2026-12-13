using System.Text.Json;
using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

/// <summary>
/// Algorithmic constraint solver, dependency resolver & blueprint serializer for Custom Manual mode.
/// Guarantees every valid permutation of HyperII crates, 5-layer wire parameters, 8 databases,
/// cache/message brokers, observability stacks, K8s/Docker/DevContainer configs, and polyglot clients
/// produces a conflict-free, deterministic workspace blueprint.
/// </summary>
public static class CustomArchitectureEngine
{
    private static readonly JsonSerializerOptions ProfileJsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static string ExportProfileJson(CustomArchitectureConfig config) =>
        JsonSerializer.Serialize(config, ProfileJsonOpts);

    public static CustomArchitectureConfig ImportProfileJson(string json)
    {
        var loaded = JsonSerializer.Deserialize<CustomArchitectureConfig>(json, ProfileJsonOpts);
        return loaded ?? throw new InvalidOperationException("Profile JSON was empty or malformed.");
    }

    public static ArchitectureResolutionReport ResolveAndValidate(InstallPlan plan)
    {
        var cfg = plan.CustomConfig;
        var errors = new List<string>();
        var autoNotes = new List<string>();
        var warnings = new List<string>();
        var files = new List<string>();

        // 1. Validate wire, transport & resource limits
        if (cfg.ServerPort < 1024 || cfg.ServerPort > 65535)
        {
            errors.Add($"Server bind port must be between 1024 and 65535 (got {cfg.ServerPort}).");
        }

        if (cfg.FlipLeaseTtlSeconds < 5 || cfg.FlipLeaseTtlSeconds > 86400)
        {
            errors.Add($"FLIP lease TTL must be between 5 and 86400 seconds (got {cfg.FlipLeaseTtlSeconds}).");
        }

        if (cfg.CcbfSyncIntervalMs < 50 || cfg.CcbfSyncIntervalMs > 60000)
        {
            errors.Add($"CCBF sync interval must be between 50 and 60000 ms (got {cfg.CcbfSyncIntervalMs}).");
        }

        if (cfg.RateLimitPerIdentityRps < 10 || cfg.RateLimitPerIdentityRps > 1_000_000)
        {
            errors.Add($"Per-identity rate limit must be between 10 and 1,000,000 req/s (got {cfg.RateLimitPerIdentityRps}).");
        }

        if (cfg.MaxConcurrentConnections < 16 || cfg.MaxConcurrentConnections > 1_000_000)
        {
            errors.Add($"Max concurrent connections must be between 16 and 1,000,000 (got {cfg.MaxConcurrentConnections}).");
        }

        if (cfg.MaxFrameSizeKb < 16 || cfg.MaxFrameSizeKb > 65536)
        {
            errors.Add($"Max frame size must be between 16 KiB and 65536 KiB (got {cfg.MaxFrameSizeKb}).");
        }

        // 2. Validate custom .hcs operation identifiers
        var ops = cfg.ParseOperations();
        if (ops.Count == 0)
        {
            errors.Add("Specify at least one custom .hcs contract operation (e.g. create_record, query_records).");
        }
        else
        {
            foreach (var op in ops)
            {
                if (!CustomArchitectureConfig.IsValidOperationIdentifier(op))
                {
                    errors.Add($"Invalid .hcs operation identifier '{op}'. Use lowercase snake_case starting with a letter.");
                }
            }
        }

        // 3. Constraint & Dependency Auto-Resolution
        var features = new HashSet<string>(StringComparer.Ordinal);
        if (cfg.FeatureClient) features.Add("client");
        if (cfg.FeatureServer) features.Add("server");
        if (cfg.FeatureAiSafety) features.Add("ai-safety");
        if (cfg.FeatureRouting) features.Add("routing");
        if (cfg.FeatureXdp) features.Add("xdp");
        if (cfg.FeatureSim) features.Add("sim");

        if (cfg.EnableHumanEnclaveGate && !features.Contains("ai-safety"))
        {
            features.Add("ai-safety");
            autoNotes.Add("Auto-enabled Rust feature 'ai-safety' (required by Layer 5 Human Enclave 0x04).");
        }

        if (cfg.TaintPolicy == TaintPolicyMode.SanitizerPipelineHook && !features.Contains("ai-safety"))
        {
            features.Add("ai-safety");
            autoNotes.Add("Auto-enabled Rust feature 'ai-safety' (required by Layer 5 Tainted<T> sanitizer pipeline).");
        }

        var effectiveFfi = cfg.IncludeFfiCrate;
        if ((cfg.IncludePythonFfiClient || cfg.IncludeC99FfiClient) && !effectiveFfi)
        {
            effectiveFfi = true;
            autoNotes.Add("Auto-enabled 'hyperii-ffi' C-ABI crate dependency (required by Python/C99 native FFI clients).");
        }

        var effectiveNginx = cfg.GenerateNginxConfig;
        if (cfg.TlsMode == TlsEdgeMode.NginxTls13Tunnel && !effectiveNginx)
        {
            effectiveNginx = true;
            autoNotes.Add("Auto-enabled deploy/nginx.conf (required by Nginx TLS 1.3 Tunnel edge mode).");
        }

        if (cfg.Database == DatabaseBackend.PostgreSql18PlusRedis && cfg.CacheBroker == CacheBrokerAddOn.Redis7)
        {
            autoNotes.Add("Deduplicated Redis 7 service between PostgreSQL+Redis preset and Cache Broker add-on.");
        }

        if (cfg.Database == DatabaseBackend.OracleDb23ai)
        {
            warnings.Add("Oracle Database 23ai Free container requires ~2 GB RAM in Docker Desktop on first boot.");
        }

        if (cfg.FeatureXdp)
        {
            warnings.Add("hyperii-xdp hardware offload targets Linux eBPF/XDP kernels in production; local Windows uses safe fallback.");
        }

        if (plan.IncludeFrontend && plan.FrontendFramework == FrontendFramework.Angular && plan.Language == ScriptLanguage.JavaScript)
        {
            autoNotes.Add("Locked Angular frontend language to TypeScript automatically.");
        }

        if (features.Count == 0 && plan.InstallRustBackend)
        {
            features.Add("server");
            autoNotes.Add("Auto-enabled default 'server' feature because Rust backend workspace is selected.");
        }

        // 4. Compute exact planned artifact topology
        files.Add("contracts/app.hcs");
        files.Add("hyperii.config.toml");
        files.Add("hyperii.install.manifest.json");
        files.Add("README.md");
        files.Add("AGENTS.md");

        if (plan.InstallSecurityMetadata)
        {
            files.Add("hyperii.defense.profile.json");
        }

        if (plan.InstallRustBackend)
        {
            files.Add("backend/Cargo.toml");
            files.Add("backend/src/main.rs");
            files.Add("backend/src/handlers.rs");
        }

        var containerizedDb = cfg.Database is not (DatabaseBackend.NoneStateless or DatabaseBackend.SqliteEmbedded);
        var requiresCompose =
            containerizedDb
            || cfg.CacheBroker != CacheBrokerAddOn.None
            || cfg.Observability == ObservabilityStack.FullOtelGrafanaLgtm
            || effectiveNginx;

        if (cfg.GenerateDockerfile) files.Add("deploy/Dockerfile");
        if (effectiveNginx) files.Add("deploy/nginx.conf");
        if (cfg.GenerateKubernetesManifests) files.Add("deploy/k8s.yaml");
        if (requiresCompose)
        {
            files.Add("deploy/docker-compose.yml");
            files.Add(".env.example");
        }

        if (cfg.Observability == ObservabilityStack.FullOtelGrafanaLgtm)
        {
            files.Add("monitoring/otel-collector.yaml");
        }

        if (cfg.GenerateDevContainer)
        {
            files.Add(".devcontainer/devcontainer.json");
        }

        if (cfg.GenerateGitHubActionsCi)
        {
            files.Add(".github/workflows/ci.yml");
        }

        if (cfg.IncludeNodeHeadlessClient)
        {
            files.Add("client-node/package.json");
            files.Add("client-node/src/index.ts");
        }

        if (cfg.IncludePythonFfiClient)
        {
            files.Add("client-python/hyperii_ffi_client.py");
        }

        if (cfg.IncludeC99FfiClient)
        {
            files.Add("client-c/main.c");
        }

        if (plan.IncludeFrontend)
        {
            files.Add($"frontend/ ({plan.FrontendStackDisplayName}, {plan.StylingDisplayName}, {plan.EffectiveLanguage})");
        }

        // 5. Compute deterministic disk estimate across all selected modules
        var diskMb = 18;
        if (plan.InstallRustBackend) diskMb += 45 + (features.Count * 6);
        if (cfg.IncludeBridgeCrate) diskMb += 16;
        if (effectiveFfi) diskMb += 12;
        if (cfg.IncludeNodeHeadlessClient) diskMb += 28;
        if (cfg.IncludePythonFfiClient) diskMb += 4;
        if (cfg.IncludeC99FfiClient) diskMb += 4;
        if (plan.InstallGlobalCliAndPath) diskMb += 36;
        if (plan.IncludeFrontend)
        {
            diskMb += plan.FrontendFramework switch
            {
                FrontendFramework.NextJs => 340,
                FrontendFramework.Angular => 320,
                FrontendFramework.Nuxt3 => 290,
                _ => 175
            };
            if (plan.Styling == StylingOption.TailwindCss) diskMb += 35;
        }

        var sortedFeatures = features.OrderBy(f => f, StringComparer.Ordinal).ToList();
        return new ArchitectureResolutionReport(
            IsValid: errors.Count == 0,
            Errors: errors,
            AutoResolutions: autoNotes,
            Warnings: warnings,
            ActiveCargoFeatures: sortedFeatures,
            PlannedFiles: files,
            EstimatedDiskMb: diskMb,
            RequiresDockerCompose: requiresCompose);
    }
}
