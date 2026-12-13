using System.Text.RegularExpressions;

namespace HyperII.Installer.Core.Models;

public enum TlsEdgeMode
{
    NativeEndToEndXWing,
    NginxTls13Tunnel
}

public enum CpcpPriorityProfile
{
    BalancedP0ToP3,
    LowLatencyInteractiveP1,
    HighThroughputBulkP3
}

public enum TaintPolicyMode
{
    StrictBlock0x05,
    SanitizerPipelineHook
}

public enum DatabaseBackend
{
    NoneStateless,
    PostgreSql18Jsonb,
    PostgreSql18PlusRedis,
    MySql84,
    MariaDb11,
    MongoDb7,
    OracleDb23ai,
    SqliteEmbedded
}

public enum CacheBrokerAddOn
{
    None,
    Redis7,
    NatsJetStream,
    KafkaKraft
}

public enum ObservabilityStack
{
    None,
    StructuredTracingJson,
    FullOtelGrafanaLgtm
}

public enum NodePackageManager
{
    Npm,
    Pnpm,
    Yarn
}

/// <summary>
/// Deep principal-engineer manual architecture configuration unlocked when SetupMode.Custom is selected on Step 3.
/// Every option is validated, auto-healed, and serialized cleanly by CustomArchitectureEngine.
/// </summary>
public sealed class CustomArchitectureConfig
{
    // Rust crate & feature matrix
    public bool FeatureClient { get; set; } = true;
    public bool FeatureServer { get; set; } = true;
    public bool FeatureAiSafety { get; set; } = true;
    public bool FeatureRouting { get; set; }
    public bool FeatureXdp { get; set; }
    public bool FeatureSim { get; set; }
    public bool IncludeBridgeCrate { get; set; }
    public bool IncludeFfiCrate { get; set; }

    // 5-Layer Wire, Transport & Runtime Engineering Parameters
    public TlsEdgeMode TlsMode { get; set; } = TlsEdgeMode.NativeEndToEndXWing;
    public string BindHost { get; set; } = "127.0.0.1";
    public int ServerPort { get; set; } = 4000;
    public int FlipLeaseTtlSeconds { get; set; } = 60;
    public CpcpPriorityProfile CpcpProfile { get; set; } = CpcpPriorityProfile.BalancedP0ToP3;
    public int CcbfSyncIntervalMs { get; set; } = 1000;
    public int MaxFrameSizeKb { get; set; } = 256;
    public int RateLimitPerIdentityRps { get; set; } = 1000;
    public int MaxConcurrentConnections { get; set; } = 4096;
    public int WorkerThreads { get; set; } // 0 = auto (logical cores)
    public bool EnableOfflineWasmAttenuation { get; set; } = true;
    public TaintPolicyMode TaintPolicy { get; set; } = TaintPolicyMode.StrictBlock0x05;
    public bool EnableHumanEnclaveGate { get; set; } = true;

    // Persistence, Cache/Broker, Observability & DevOps
    public DatabaseBackend Database { get; set; } = DatabaseBackend.PostgreSql18Jsonb;
    public CacheBrokerAddOn CacheBroker { get; set; } = CacheBrokerAddOn.None;
    public ObservabilityStack Observability { get; set; } = ObservabilityStack.StructuredTracingJson;
    public bool GenerateDockerfile { get; set; } = true;
    public bool GenerateNginxConfig { get; set; }
    public bool GenerateKubernetesManifests { get; set; }
    public bool GenerateDevContainer { get; set; }
    public bool GenerateGitHubActionsCi { get; set; } = true;

    // Polyglot Clients & Custom .hcs Contract Operations
    public NodePackageManager PackageManager { get; set; } = NodePackageManager.Npm;
    public bool IncludeNodeHeadlessClient { get; set; }
    public bool IncludePythonFfiClient { get; set; }
    public bool IncludeC99FfiClient { get; set; }
    public string CustomOperationsCsv { get; set; } = "create_record, query_records, delete_record";

    public IReadOnlyList<string> ParseOperations()
    {
        if (string.IsNullOrWhiteSpace(CustomOperationsCsv))
        {
            return [];
        }

        return CustomOperationsCsv
            .Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim().ToLowerInvariant())
            .Where(s => s.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToList();
    }

    public static bool IsValidOperationIdentifier(string op) =>
        !string.IsNullOrWhiteSpace(op) && Regex.IsMatch(op, "^[a-z][a-z0-9_]{1,47}$");

    public static string GetDatabaseDisplayName(DatabaseBackend db) => db switch
    {
        DatabaseBackend.NoneStateless => "None (Stateless / In-Memory)",
        DatabaseBackend.PostgreSql18Jsonb => "PostgreSQL 18 (JSONB + sqlx)",
        DatabaseBackend.PostgreSql18PlusRedis => "PostgreSQL 18 + Redis 7 Cache",
        DatabaseBackend.MySql84 => "MySQL 8.4 LTS (sqlx)",
        DatabaseBackend.MariaDb11 => "MariaDB 11.4 LTS (sqlx)",
        DatabaseBackend.MongoDb7 => "MongoDB 7 Document DB",
        DatabaseBackend.OracleDb23ai => "Oracle Database 23ai Free",
        DatabaseBackend.SqliteEmbedded => "SQLite Embedded (Zero-Ops)",
        _ => db.ToString()
    };
}

public sealed record ArchitectureResolutionReport(
    bool IsValid,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> AutoResolutions,
    IReadOnlyList<string> Warnings,
    IReadOnlyList<string> ActiveCargoFeatures,
    IReadOnlyList<string> PlannedFiles,
    int EstimatedDiskMb,
    bool RequiresDockerCompose);
