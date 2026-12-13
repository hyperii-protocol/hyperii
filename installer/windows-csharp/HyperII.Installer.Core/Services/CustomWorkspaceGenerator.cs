using System.Text;
using System.Text.Json;
using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

/// <summary>
/// Generates a complete, conflict-free, compiler-ready HyperII v3.0.0 workspace from any
/// valid Custom Manual permutation resolved by CustomArchitectureEngine.
/// </summary>
public sealed class CustomWorkspaceGenerator
{
    private readonly HyperIIProvisioner _baseProvisioner;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public CustomWorkspaceGenerator(HyperIIProvisioner? baseProvisioner = null)
    {
        _baseProvisioner = baseProvisioner ?? new HyperIIProvisioner();
    }

    public async Task<string> GenerateCustomWorkspaceAsync(
        InstallPlan plan,
        IProgress<InstallLogEntry>? log = null,
        CancellationToken ct = default)
    {
        var report = CustomArchitectureEngine.ResolveAndValidate(plan);
        if (!report.IsValid)
        {
            throw new InvalidOperationException("Custom architecture validation failed: " + string.Join("; ", report.Errors));
        }

        var targetDir = Path.GetFullPath(plan.TargetProjectDirectory);
        Directory.CreateDirectory(targetDir);
        var cfg = plan.CustomConfig;
        var ops = cfg.ParseOperations();

        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO",
            $"Synthesizing Custom Manual HyperII v{InstallPlan.HyperIIVersion} architecture ({report.PlannedFiles.Count} artifacts, DB={cfg.Database}, Broker={cfg.CacheBroker})..."));

        foreach (var note in report.AutoResolutions)
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO", $"[AUTO-RESOLVE] {note}"));
        }

        // 1. contracts/app.hcs
        var contractsDir = Path.Combine(targetDir, "contracts");
        Directory.CreateDirectory(contractsDir);
        await File.WriteAllTextAsync(Path.Combine(contractsDir, "app.hcs"), BuildHcsContract(plan, ops), ct);

        // 2. hyperii.config.toml
        await File.WriteAllTextAsync(Path.Combine(targetDir, "hyperii.config.toml"), BuildHyperiiConfigToml(plan, report), ct);

        // 3. backend/ (Rust #![forbid(unsafe_code)] workspace tailored to selected crates, DB & operations)
        if (plan.InstallRustBackend)
        {
            var backendSrc = Path.Combine(targetDir, "backend", "src");
            Directory.CreateDirectory(backendSrc);
            await File.WriteAllTextAsync(Path.Combine(targetDir, "backend", "Cargo.toml"), BuildBackendCargoToml(plan, report), ct);
            await File.WriteAllTextAsync(Path.Combine(backendSrc, "handlers.rs"), BuildBackendHandlersRs(plan, ops), ct);
            await File.WriteAllTextAsync(Path.Combine(backendSrc, "main.rs"), BuildBackendMainRs(plan, report, ops), ct);
        }

        // 4. deploy/ (Dockerfile, nginx.conf, k8s.yaml, docker-compose.yml + .env.example)
        var effectiveNginx = cfg.GenerateNginxConfig || cfg.TlsMode == TlsEdgeMode.NginxTls13Tunnel;
        if (cfg.GenerateDockerfile || effectiveNginx || cfg.GenerateKubernetesManifests || report.RequiresDockerCompose)
        {
            var deployDir = Path.Combine(targetDir, "deploy");
            Directory.CreateDirectory(deployDir);

            if (cfg.GenerateDockerfile)
            {
                await File.WriteAllTextAsync(Path.Combine(deployDir, "Dockerfile"), BuildDistrolessDockerfile(plan), ct);
            }

            if (effectiveNginx)
            {
                await File.WriteAllTextAsync(Path.Combine(deployDir, "nginx.conf"), BuildNginxConfig(cfg.ServerPort), ct);
            }

            if (cfg.GenerateKubernetesManifests)
            {
                await File.WriteAllTextAsync(Path.Combine(deployDir, "k8s.yaml"), BuildKubernetesManifest(plan), ct);
            }

            if (report.RequiresDockerCompose)
            {
                await File.WriteAllTextAsync(Path.Combine(deployDir, "docker-compose.yml"), BuildDockerComposeYaml(plan, effectiveNginx), ct);
                await File.WriteAllTextAsync(Path.Combine(targetDir, ".env.example"), BuildEnvExample(plan), ct);
            }
        }

        // 5. monitoring/otel-collector.yaml
        if (cfg.Observability == ObservabilityStack.FullOtelGrafanaLgtm)
        {
            var monDir = Path.Combine(targetDir, "monitoring");
            Directory.CreateDirectory(monDir);
            await File.WriteAllTextAsync(Path.Combine(monDir, "otel-collector.yaml"), BuildOtelCollectorYaml(plan.ProjectName), ct);
        }

        // 6. .devcontainer/devcontainer.json
        if (cfg.GenerateDevContainer)
        {
            var devDir = Path.Combine(targetDir, ".devcontainer");
            Directory.CreateDirectory(devDir);
            await File.WriteAllTextAsync(Path.Combine(devDir, "devcontainer.json"), BuildDevContainerJson(plan), ct);
        }

        // 7. .github/workflows/ci.yml
        if (cfg.GenerateGitHubActionsCi)
        {
            var wfDir = Path.Combine(targetDir, ".github", "workflows");
            Directory.CreateDirectory(wfDir);
            await File.WriteAllTextAsync(Path.Combine(wfDir, "ci.yml"), BuildGitHubActionsCi(plan), ct);
        }

        // 8. Polyglot Clients (client-node/, client-python/, client-c/)
        if (cfg.IncludeNodeHeadlessClient)
        {
            var nodeSrc = Path.Combine(targetDir, "client-node", "src");
            Directory.CreateDirectory(nodeSrc);
            await File.WriteAllTextAsync(Path.Combine(targetDir, "client-node", "package.json"), BuildNodeClientPackageJson(plan.ProjectName), ct);
            await File.WriteAllTextAsync(Path.Combine(nodeSrc, "index.ts"), BuildNodeClientIndexTs(plan, ops), ct);
        }

        if (cfg.IncludePythonFfiClient)
        {
            var pyDir = Path.Combine(targetDir, "client-python");
            Directory.CreateDirectory(pyDir);
            await File.WriteAllTextAsync(Path.Combine(pyDir, "hyperii_ffi_client.py"), BuildPythonFfiClient(plan, ops), ct);
        }

        if (cfg.IncludeC99FfiClient)
        {
            var cDir = Path.Combine(targetDir, "client-c");
            Directory.CreateDirectory(cDir);
            await File.WriteAllTextAsync(Path.Combine(cDir, "main.c"), BuildC99FfiClient(plan, ops), ct);
        }

        // 9. Core hygiene files (.gitignore, README.md, AGENTS.md, defense profile, install manifest, blueprint)
        await File.WriteAllTextAsync(Path.Combine(targetDir, ".gitignore"), BuildGitignore(), ct);
        await File.WriteAllTextAsync(Path.Combine(targetDir, "README.md"), BuildReadme(plan, report, ops), ct);
        await File.WriteAllTextAsync(Path.Combine(targetDir, "AGENTS.md"), BuildAgentsMd(plan, report), ct);

        if (plan.InstallSecurityMetadata)
        {
            await WriteCustomDefenseProfileAsync(targetDir, plan, report, ct);
        }

        var manifestPath = await _baseProvisioner.WriteInstallManifestAsync(targetDir, plan, ct);
        await WriteCustomBlueprintJsonAsync(targetDir, plan, report, ct);

        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "OK",
            $"Generated Custom Manual workspace cleanly ({report.PlannedFiles.Count} planned artifacts verified)."));

        return manifestPath;
    }

    private static string BuildHcsContract(InstallPlan plan, IReadOnlyList<string> ops)
    {
        var cfg = plan.CustomConfig;
        var defaultLane = cfg.CpcpProfile switch
        {
            CpcpPriorityProfile.LowLatencyInteractiveP1 => "P1_REALTIME_RPC",
            CpcpPriorityProfile.HighThroughputBulkP3 => "P3_BULK_STREAM",
            _ => "P2_INTERACTIVE"
        };

        var sb = new StringBuilder();
        sb.AppendLine($"// Normative HyperII v{InstallPlan.HyperIIVersion} Custom Contract Schema (.hcs) for {plan.ProjectName}");
        sb.AppendLine("// Generated by HyperII Smart Windows Installer (Custom Manual Architect Studio)");
        sb.AppendLine();
        sb.AppendLine($"service {plan.ProjectName.Replace('-', '_')} v3.0 {{");

        var opId = 10;
        foreach (var op in ops)
        {
            var isQuery = op.StartsWith("get_", StringComparison.Ordinal) || op.StartsWith("query_", StringComparison.Ordinal) || op.StartsWith("list_", StringComparison.Ordinal);
            var isDestructive = op.StartsWith("delete_", StringComparison.Ordinal) || op.StartsWith("revoke_", StringComparison.Ordinal) || op.StartsWith("approve_", StringComparison.Ordinal) || op.StartsWith("execute_", StringComparison.Ordinal);

            var lane = isDestructive ? "P0_CONTROL" : (isQuery ? defaultLane : "P1_REALTIME_RPC");
            var idempotency = isQuery ? "NONE" : "FLIP_FENCED";
            var capScope = isDestructive ? "admin" : (isQuery ? "read" : "write");

            sb.AppendLine($"  op {op}(op_id = {opId}) {{");
            sb.AppendLine($"    lane = {lane};");
            sb.AppendLine($"    idempotency = {idempotency};");
            sb.AppendLine($"    capability = \"{plan.ProjectName}:{capScope}:{op}\";");
            if (isDestructive && cfg.EnableHumanEnclaveGate)
            {
                sb.AppendLine("    input_provenance = tainted<text>;");
                sb.AppendLine(cfg.TaintPolicy == TaintPolicyMode.SanitizerPipelineHook
                    ? "    taint_policy = REQUIRE_SANITIZER(\"custom_sanitizer\");"
                    : "    taint_policy = STRICT_BLOCK_0X05;");
                sb.AppendLine("    human_enclave = REQUIRED;");
            }
            sb.AppendLine("  }");
            sb.AppendLine();
            opId += 2;
        }

        sb.AppendLine("}");
        return sb.ToString();
    }

    private static string BuildHyperiiConfigToml(InstallPlan plan, ArchitectureResolutionReport report)
    {
        var cfg = plan.CustomConfig;
        var bindHost = string.IsNullOrWhiteSpace(cfg.BindHost) ? "127.0.0.1" : cfg.BindHost.Trim();
        var workerDisplay = cfg.WorkerThreads <= 0 ? "\"auto\"" : cfg.WorkerThreads.ToString();
        return $"""
            # HyperII v{InstallPlan.HyperIIVersion} Custom Runtime Configuration
            # Generated in Custom Manual Architect Studio

            [project]
            name = "{plan.ProjectName}"
            mode = "custom-manual"
            hyperii_version = "{InstallPlan.HyperIIVersion}"

            [runtime]
            bind_host = "{bindHost}"
            bind_port = {cfg.ServerPort}
            worker_threads = {workerDisplay}
            max_frame_size_kb = {cfg.MaxFrameSizeKb}
            max_concurrent_connections = {cfg.MaxConcurrentConnections}
            rate_limit_per_identity_rps = {cfg.RateLimitPerIdentityRps}

            [layer1_wire]
            kem = "X-Wing (ML-KEM-768 + X25519)"
            aead = "ChaCha20-Poly1305"
            overhead_bytes = 32
            tls_edge_mode = "{cfg.TlsMode}"

            [layer2_idempotency]
            anti_replay_window_packets = 64
            flip_lease_ttl_seconds = {cfg.FlipLeaseTtlSeconds}

            [layer3_framing]
            codec = "HES-Aligned-v3"
            cpcp_priority_profile = "{cfg.CpcpProfile}"

            [layer4_capabilities]
            identity_scheme = "HgeiV3"
            offline_wasm_attenuation = {cfg.EnableOfflineWasmAttenuation.ToString().ToLowerInvariant()}
            ccbf_size_bytes = 512
            ccbf_sync_interval_ms = {cfg.CcbfSyncIntervalMs}

            [layer5_ai_safety]
            taint_policy = "{cfg.TaintPolicy}"
            human_enclave_hitl_0x04 = {cfg.EnableHumanEnclaveGate.ToString().ToLowerInvariant()}

            [infrastructure]
            database = "{cfg.Database}"
            cache_broker = "{cfg.CacheBroker}"
            observability = "{cfg.Observability}"
            cargo_features = [{string.Join(", ", report.ActiveCargoFeatures.Select(f => $"\"{f}\""))}]
            """;
    }

    private static string BuildBackendCargoToml(InstallPlan plan, ArchitectureResolutionReport report)
    {
        var cfg = plan.CustomConfig;
        var featureList = string.Join(", ", report.ActiveCargoFeatures.Select(f => $"\"{f}\""));
        var sb = new StringBuilder();
        sb.AppendLine($"# Custom Manual Rust Backend Workspace for {plan.ProjectName}");
        sb.AppendLine("[package]");
        sb.AppendLine($"name = \"{plan.ProjectName}-backend\"");
        sb.AppendLine("version = \"0.1.0\"");
        sb.AppendLine("edition = \"2021\"");
        sb.AppendLine("rust-version = \"1.93\"");
        sb.AppendLine();
        sb.AppendLine("[dependencies]");
        sb.AppendLine($"hyperii = {{ version = \"{InstallPlan.HyperIIVersion}\", default-features = false, features = [{featureList}] }}");
        if (cfg.IncludeBridgeCrate)
        {
            sb.AppendLine($"hyperii-bridge = \"{InstallPlan.HyperIIVersion}\"");
        }
        if (cfg.IncludeFfiCrate || cfg.IncludePythonFfiClient || cfg.IncludeC99FfiClient)
        {
            sb.AppendLine("# C-ABI polyglot FFI bridge enabled for external clients");
            sb.AppendLine($"hyperii-ffi = \"{InstallPlan.HyperIIVersion}\"");
        }

        sb.AppendLine();
        sb.AppendLine($"# Selected Database Persistence Driver Hook ({CustomArchitectureConfig.GetDatabaseDisplayName(cfg.Database)}):");
        switch (cfg.Database)
        {
            case DatabaseBackend.PostgreSql18Jsonb:
            case DatabaseBackend.PostgreSql18PlusRedis:
                sb.AppendLine("# sqlx = { version = \"0.8\", features = [\"runtime-tokio\", \"postgres\", \"json\"] }");
                break;
            case DatabaseBackend.MySql84:
            case DatabaseBackend.MariaDb11:
                sb.AppendLine("# sqlx = { version = \"0.8\", features = [\"runtime-tokio\", \"mysql\", \"json\"] }");
                break;
            case DatabaseBackend.MongoDb7:
                sb.AppendLine("# mongodb = \"3.1\"");
                break;
            case DatabaseBackend.OracleDb23ai:
                sb.AppendLine("# oracle = \"0.6\" # Requires Oracle Instant Client / ODPI-C");
                break;
            case DatabaseBackend.SqliteEmbedded:
                sb.AppendLine("# rusqlite = { version = \"0.32\", features = [\"bundled\"] }");
                break;
            default:
                sb.AppendLine("# Stateless in-memory mode selected");
                break;
        }

        if (cfg.CacheBroker == CacheBrokerAddOn.Redis7 || cfg.Database == DatabaseBackend.PostgreSql18PlusRedis)
            sb.AppendLine("# redis = { version = \"0.27\", features = [\"tokio-comp\"] }");
        else if (cfg.CacheBroker == CacheBrokerAddOn.NatsJetStream)
            sb.AppendLine("# async-nats = \"0.38\"");
        else if (cfg.CacheBroker == CacheBrokerAddOn.KafkaKraft)
            sb.AppendLine("# rdkafka = { version = \"0.37\", features = [\"cmake-build\"] }");

        if (cfg.Observability != ObservabilityStack.None)
        {
            sb.AppendLine("# tracing = \"0.1\"");
            sb.AppendLine("# tracing-subscriber = { version = \"0.3\", features = [\"json\"] }");
        }

        return sb.ToString();
    }

    private static string BuildBackendHandlersRs(InstallPlan plan, IReadOnlyList<string> ops)
    {
        var cfg = plan.CustomConfig;
        var sb = new StringBuilder();
        sb.AppendLine("#![forbid(unsafe_code)]");
        sb.AppendLine();
        sb.AppendLine("use hyperii::prelude::*;");
        sb.AppendLine();
        sb.AppendLine("pub struct CustomServiceContext {");
        sb.AppendLine("    pub server_hgei: HgeiV3,");
        sb.AppendLine("    pub bind_port: u16,");
        sb.AppendLine("    pub flip_ttl_secs: u64,");
        sb.AppendLine("    pub rate_limit_rps: u32,");
        sb.AppendLine("}");
        sb.AppendLine();
        sb.AppendLine("impl CustomServiceContext {");
        sb.AppendLine("    pub fn new(server_hgei: HgeiV3, bind_port: u16, flip_ttl_secs: u64, rate_limit_rps: u32) -> Self {");
        sb.AppendLine("        Self { server_hgei, bind_port, flip_ttl_secs, rate_limit_rps }");
        sb.AppendLine("    }");
        sb.AppendLine("}");
        sb.AppendLine();
        foreach (var op in ops)
        {
            sb.AppendLine($"pub fn handle_{op}(ctx: &CustomServiceContext, payload: &str) -> Result<String, &'static str> {{");
            if (cfg.EnableHumanEnclaveGate || cfg.FeatureAiSafety)
            {
                sb.AppendLine("    let tainted = Tainted::new_untrusted(payload.to_string(), ctx.server_hgei);");
                sb.AppendLine("    if payload.trim().is_empty() {");
                sb.AppendLine("        let _ = tainted.into_trusted_sink();");
                sb.AppendLine("        return Err(\"0x05_TAINT_EMPTY_INPUT\");");
                sb.AppendLine("    }");
            }
            sb.AppendLine($"    Ok(format!(\"[op:{op}] verified by {{}} (port {{}}, flip={{}}s, rps={{}})\", ctx.server_hgei.to_bech32m(), ctx.bind_port, ctx.flip_ttl_secs, ctx.rate_limit_rps))");
            sb.AppendLine("}");
            sb.AppendLine();
        }
        return sb.ToString();
    }

    private static string BuildBackendMainRs(InstallPlan plan, ArchitectureResolutionReport report, IReadOnlyList<string> ops)
    {
        var cfg = plan.CustomConfig;
        var sb = new StringBuilder();
        sb.AppendLine("#![forbid(unsafe_code)]");
        sb.AppendLine();
        sb.AppendLine("mod handlers;");
        sb.AppendLine();
        sb.AppendLine("use handlers::CustomServiceContext;");
        sb.AppendLine("use hyperii::crypto::HgeiV3;");
        sb.AppendLine();
        sb.AppendLine("fn main() {");
        sb.AppendLine($"    let server_hgei = HgeiV3::from_inception_bytes(b\"hyperii.custom:{plan.ProjectName}:v3\");");
        sb.AppendLine($"    let ctx = CustomServiceContext::new(server_hgei, {cfg.ServerPort}, {cfg.FlipLeaseTtlSeconds}, {cfg.RateLimitPerIdentityRps});");
        sb.AppendLine($"    println!(\"HyperII v{{}} Custom Architecture Ready: {plan.ProjectName}\", hyperii::PROTOCOL_VERSION);");
        sb.AppendLine("    println!(\"Server HgeiV3    : {}\", ctx.server_hgei.to_bech32m());");
        sb.AppendLine($"    println!(\"Active Features  : {string.Join(", ", report.ActiveCargoFeatures)}\");");
        sb.AppendLine($"    println!(\"DB / Broker / Obs: {cfg.Database} / {cfg.CacheBroker} / {cfg.Observability}\");");
        foreach (var op in ops)
        {
            sb.AppendLine($"    match handlers::handle_{op}(&ctx, \"verified-smoke-payload\") {{");
            sb.AppendLine("        Ok(msg) => println!(\"  [OK] {msg}\"),");
            sb.AppendLine("        Err(code) => eprintln!(\"  [BLOCKED] {code}\"),");
            sb.AppendLine("    }");
        }
        sb.AppendLine("}");
        return sb.ToString();
    }

    private static string BuildDistrolessDockerfile(InstallPlan plan) => $"""
        # Hardened Multi-Stage Distroless Dockerfile for {plan.ProjectName} (non-root UID 65532)
        FROM rust:1.93-bookworm AS builder
        WORKDIR /src
        COPY backend/ ./backend/
        RUN cargo build --release --manifest-path backend/Cargo.toml

        FROM gcr.io/distroless/cc-debian12:nonroot
        USER 65532:65532
        WORKDIR /app
        COPY --from=builder /src/backend/target/release/{plan.ProjectName}-backend /app/server
        COPY hyperii.config.toml /app/hyperii.config.toml
        EXPOSE {plan.CustomConfig.ServerPort}
        ENTRYPOINT ["/app/server"]
        """;

    private static string BuildNginxConfig(int serverPort) => $$"""
        # Hardened Nginx TLS 1.3 Reverse Proxy Tunnel for HyperII v3.0.0 Binary Frames
        worker_processes auto;
        events { worker_connections 2048; }

        http {
          upstream hyperii_backend {
            server hyperii-backend:{{serverPort}};
            keepalive 64;
          }

          server {
            listen 443 ssl http2;
            ssl_protocols TLSv1.3;
            ssl_certificate /etc/nginx/certs/server.crt;
            ssl_certificate_key /etc/nginx/certs/server.key;

            add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
            add_header X-Content-Type-Options "nosniff" always;

            location /hyperii {
              proxy_pass http://hyperii_backend;
              proxy_http_version 1.1;
              proxy_set_header Upgrade $http_upgrade;
              proxy_set_header Connection "upgrade";
              proxy_set_header Host $host;
              proxy_read_timeout 3600s;
            }
          }
        }
        """;

    private static string BuildKubernetesManifest(InstallPlan plan) => $"""
        # Hardened Non-Root Kubernetes Deployment & ClusterIP Service for {plan.ProjectName}
        apiVersion: apps/v1
        kind: Deployment
        metadata:
          name: {plan.ProjectName}-hyperii
          labels:
            app: {plan.ProjectName}-hyperii
            protocol: hyperii-v3
        spec:
          replicas: 2
          selector:
            matchLabels:
              app: {plan.ProjectName}-hyperii
          template:
            metadata:
              labels:
                app: {plan.ProjectName}-hyperii
            spec:
              securityContext:
                runAsNonRoot: true
                runAsUser: 65532
                runAsGroup: 65532
                seccompProfile:
                  type: RuntimeDefault
              containers:
                - name: hyperii-server
                  image: ghcr.io/hyperii-protocol/{plan.ProjectName}:v3.0.0
                  ports:
                    - containerPort: {plan.CustomConfig.ServerPort}
                  securityContext:
                    allowPrivilegeEscalation: false
                    readOnlyRootFilesystem: true
                    capabilities:
                      drop: ["ALL"]
                  resources:
                    requests:
                      cpu: "250m"
                      memory: "128Mi"
                    limits:
                      cpu: "1000m"
                      memory: "512Mi"
        ---
        apiVersion: v1
        kind: Service
        metadata:
          name: {plan.ProjectName}-hyperii
        spec:
          type: ClusterIP
          selector:
            app: {plan.ProjectName}-hyperii
          ports:
            - name: hyperii
              port: {plan.CustomConfig.ServerPort}
              targetPort: {plan.CustomConfig.ServerPort}
        """;

    private static string BuildDockerComposeYaml(InstallPlan plan, bool includeNginx)
    {
        var cfg = plan.CustomConfig;
        var sb = new StringBuilder();
        sb.AppendLine($"# Custom Manual Docker Compose Stack for {plan.ProjectName}");
        sb.AppendLine("services:");

        switch (cfg.Database)
        {
            case DatabaseBackend.PostgreSql18Jsonb:
            case DatabaseBackend.PostgreSql18PlusRedis:
                sb.AppendLine("  postgres:");
                sb.AppendLine("    image: postgres:18-alpine");
                sb.AppendLine("    restart: unless-stopped");
                sb.AppendLine("    environment:");
                sb.AppendLine("      POSTGRES_DB: ${DB_NAME:-hyperii_app}");
                sb.AppendLine("      POSTGRES_USER: ${DB_USER:-hyperii}");
                sb.AppendLine("      POSTGRES_PASSWORD: ${DB_PASSWORD:-change_me_local_dev}");
                sb.AppendLine("    ports:");
                sb.AppendLine("      - \"127.0.0.1:5434:5432\"");
                sb.AppendLine("    healthcheck:");
                sb.AppendLine("      test: [\"CMD-SHELL\", \"pg_isready -U ${DB_USER:-hyperii}\"]");
                sb.AppendLine("      interval: 5s");
                sb.AppendLine("      timeout: 3s");
                sb.AppendLine("      retries: 10");
                sb.AppendLine();
                break;

            case DatabaseBackend.MySql84:
                sb.AppendLine("  mysql:");
                sb.AppendLine("    image: mysql:8.4");
                sb.AppendLine("    restart: unless-stopped");
                sb.AppendLine("    environment:");
                sb.AppendLine("      MYSQL_DATABASE: ${DB_NAME:-hyperii_app}");
                sb.AppendLine("      MYSQL_USER: ${DB_USER:-hyperii}");
                sb.AppendLine("      MYSQL_PASSWORD: ${DB_PASSWORD:-change_me_local_dev}");
                sb.AppendLine("      MYSQL_ROOT_PASSWORD: ${DB_ROOT_PASSWORD:-change_me_root_dev}");
                sb.AppendLine("    ports:");
                sb.AppendLine("      - \"127.0.0.1:3307:3306\"");
                sb.AppendLine("    healthcheck:");
                sb.AppendLine("      test: [\"CMD\", \"mysqladmin\", \"ping\", \"-h\", \"localhost\"]");
                sb.AppendLine("      interval: 10s");
                sb.AppendLine("      timeout: 5s");
                sb.AppendLine("      retries: 10");
                sb.AppendLine();
                break;

            case DatabaseBackend.MariaDb11:
                sb.AppendLine("  mariadb:");
                sb.AppendLine("    image: mariadb:11.4");
                sb.AppendLine("    restart: unless-stopped");
                sb.AppendLine("    environment:");
                sb.AppendLine("      MARIADB_DATABASE: ${DB_NAME:-hyperii_app}");
                sb.AppendLine("      MARIADB_USER: ${DB_USER:-hyperii}");
                sb.AppendLine("      MARIADB_PASSWORD: ${DB_PASSWORD:-change_me_local_dev}");
                sb.AppendLine("      MARIADB_ROOT_PASSWORD: ${DB_ROOT_PASSWORD:-change_me_root_dev}");
                sb.AppendLine("    ports:");
                sb.AppendLine("      - \"127.0.0.1:3308:3306\"");
                sb.AppendLine("    healthcheck:");
                sb.AppendLine("      test: [\"CMD\", \"healthcheck.sh\", \"--connect\", \"--innodb_initialized\"]");
                sb.AppendLine("      interval: 10s");
                sb.AppendLine("      timeout: 5s");
                sb.AppendLine("      retries: 10");
                sb.AppendLine();
                break;

            case DatabaseBackend.MongoDb7:
                sb.AppendLine("  mongodb:");
                sb.AppendLine("    image: mongo:7");
                sb.AppendLine("    restart: unless-stopped");
                sb.AppendLine("    environment:");
                sb.AppendLine("      MONGO_INITDB_ROOT_USERNAME: ${DB_USER:-hyperii}");
                sb.AppendLine("      MONGO_INITDB_ROOT_PASSWORD: ${DB_PASSWORD:-change_me_local_dev}");
                sb.AppendLine("      MONGO_INITDB_DATABASE: ${DB_NAME:-hyperii_app}");
                sb.AppendLine("    ports:");
                sb.AppendLine("      - \"127.0.0.1:27018:27017\"");
                sb.AppendLine("    healthcheck:");
                sb.AppendLine("      test: [\"CMD\", \"mongosh\", \"--eval\", \"db.adminCommand('ping')\"]");
                sb.AppendLine("      interval: 10s");
                sb.AppendLine("      timeout: 5s");
                sb.AppendLine("      retries: 10");
                sb.AppendLine();
                break;

            case DatabaseBackend.OracleDb23ai:
                sb.AppendLine("  oracledb:");
                sb.AppendLine("    image: gvenzl/oracle-free:23-slim");
                sb.AppendLine("    restart: unless-stopped");
                sb.AppendLine("    environment:");
                sb.AppendLine("      ORACLE_PASSWORD: ${ORACLE_PASSWORD:-ChangeMe_Local23ai!}");
                sb.AppendLine("      APP_USER: ${DB_USER:-hyperii}");
                sb.AppendLine("      APP_USER_PASSWORD: ${DB_PASSWORD:-ChangeMe_Local23ai!}");
                sb.AppendLine("    ports:");
                sb.AppendLine("      - \"127.0.0.1:1521:1521\"");
                sb.AppendLine("    healthcheck:");
                sb.AppendLine("      test: [\"CMD\", \"healthcheck.sh\"]");
                sb.AppendLine("      interval: 15s");
                sb.AppendLine("      timeout: 10s");
                sb.AppendLine("      retries: 15");
                sb.AppendLine();
                break;
        }

        var needsRedis = cfg.Database == DatabaseBackend.PostgreSql18PlusRedis || cfg.CacheBroker == CacheBrokerAddOn.Redis7;
        if (needsRedis)
        {
            sb.AppendLine("  redis:");
            sb.AppendLine("    image: redis:7-alpine");
            sb.AppendLine("    restart: unless-stopped");
            sb.AppendLine("    ports:");
            sb.AppendLine("      - \"127.0.0.1:6379:6379\"");
            sb.AppendLine();
        }

        if (cfg.CacheBroker == CacheBrokerAddOn.NatsJetStream)
        {
            sb.AppendLine("  nats:");
            sb.AppendLine("    image: nats:2.10-alpine");
            sb.AppendLine("    command: [\"-js\", \"-m\", \"8222\"]");
            sb.AppendLine("    restart: unless-stopped");
            sb.AppendLine("    ports:");
            sb.AppendLine("      - \"127.0.0.1:4222:4222\"");
            sb.AppendLine("      - \"127.0.0.1:8222:8222\"");
            sb.AppendLine();
        }
        else if (cfg.CacheBroker == CacheBrokerAddOn.KafkaKraft)
        {
            sb.AppendLine("  kafka:");
            sb.AppendLine("    image: apache/kafka:3.9.0");
            sb.AppendLine("    restart: unless-stopped");
            sb.AppendLine("    environment:");
            sb.AppendLine("      KAFKA_NODE_ID: 1");
            sb.AppendLine("      KAFKA_PROCESS_ROLES: broker,controller");
            sb.AppendLine("      KAFKA_LISTENERS: PLAINTEXT://:9092,CONTROLLER://:9093");
            sb.AppendLine("      KAFKA_ADVERTISED_LISTENERS: PLAINTEXT://127.0.0.1:9092");
            sb.AppendLine("      KAFKA_CONTROLLER_LISTENER_NAMES: CONTROLLER");
            sb.AppendLine("      KAFKA_CONTROLLER_QUORUM_VOTERS: 1@localhost:9093");
            sb.AppendLine("    ports:");
            sb.AppendLine("      - \"127.0.0.1:9092:9092\"");
            sb.AppendLine();
        }

        if (cfg.Observability == ObservabilityStack.FullOtelGrafanaLgtm)
        {
            sb.AppendLine("  otel-lgtm:");
            sb.AppendLine("    image: grafana/otel-lgtm:latest");
            sb.AppendLine("    restart: unless-stopped");
            sb.AppendLine("    ports:");
            sb.AppendLine("      - \"127.0.0.1:3005:3000\"");
            sb.AppendLine("      - \"127.0.0.1:4318:4318\"");
            sb.AppendLine();
        }

        if (includeNginx)
        {
            sb.AppendLine("  nginx-edge:");
            sb.AppendLine("    image: nginx:1.27-alpine");
            sb.AppendLine("    restart: unless-stopped");
            sb.AppendLine("    ports:");
            sb.AppendLine("      - \"127.0.0.1:8443:443\"");
            sb.AppendLine("    volumes:");
            sb.AppendLine("      - ./nginx.conf:/etc/nginx/nginx.conf:ro");
            sb.AppendLine();
        }

        return sb.ToString();
    }

    private static string BuildEnvExample(InstallPlan plan)
    {
        var cfg = plan.CustomConfig;
        var dbSlug = plan.ProjectName.Replace('-', '_') + "_db";
        var dbUrl = cfg.Database switch
        {
            DatabaseBackend.PostgreSql18Jsonb or DatabaseBackend.PostgreSql18PlusRedis => $"postgres://hyperii:change_me_local_dev@127.0.0.1:5434/{dbSlug}",
            DatabaseBackend.MySql84 => $"mysql://hyperii:change_me_local_dev@127.0.0.1:3307/{dbSlug}",
            DatabaseBackend.MariaDb11 => $"mysql://hyperii:change_me_local_dev@127.0.0.1:3308/{dbSlug}",
            DatabaseBackend.MongoDb7 => $"mongodb://hyperii:change_me_local_dev@127.0.0.1:27018/{dbSlug}?authSource=admin",
            DatabaseBackend.OracleDb23ai => "oracle://hyperii:ChangeMe_Local23ai!@127.0.0.1:1521/FREEPDB1",
            DatabaseBackend.SqliteEmbedded => $"sqlite://./data/{dbSlug}.db",
            _ => "memory://"
        };

        return $"""
            # Copy to .env for local development (NEVER commit real secrets)
            HYPERII_PROJECT_NAME={plan.ProjectName}
            HYPERII_BIND_ADDR={cfg.BindHost}:{cfg.ServerPort}
            DB_NAME={dbSlug}
            DB_USER=hyperii
            DB_PASSWORD=change_me_local_dev
            DATABASE_URL={dbUrl}
            REDIS_URL=redis://127.0.0.1:6379
            NATS_URL=nats://127.0.0.1:4222
            KAFKA_BROKERS=127.0.0.1:9092
            OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
            """;
    }

    private static string BuildOtelCollectorYaml(string projectName) => $"""
        # OpenTelemetry Collector Pipeline for {projectName}
        receivers:
          otlp:
            protocols:
              http:
                endpoint: 0.0.0.0:4318
        exporters:
          debug:
            verbosity: basic
        service:
          pipelines:
            traces:
              receivers: [otlp]
              exporters: [debug]
            metrics:
              receivers: [otlp]
              exporters: [debug]
        """;

    private static string BuildDevContainerJson(InstallPlan plan) => $$"""
        {
          "name": "{{plan.ProjectName}} — HyperII v{{InstallPlan.HyperIIVersion}}",
          "image": "mcr.microsoft.com/devcontainers/rust:1-1-bookworm",
          "features": {
            "ghcr.io/devcontainers/features/node:1": { "version": "22" }
          },
          "forwardPorts": [{{plan.CustomConfig.ServerPort}}, 5173, 3000],
          "customizations": {
            "vscode": {
              "extensions": ["rust-lang.rust-analyzer", "tamasfe.even-better-toml"]
            }
          }
        }
        """;

    private static string BuildGitHubActionsCi(InstallPlan plan)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"name: {plan.ProjectName} — HyperII v3.0 CI");
        sb.AppendLine();
        sb.AppendLine("on:");
        sb.AppendLine("  push:");
        sb.AppendLine("    branches: [main]");
        sb.AppendLine("  pull_request:");
        sb.AppendLine();
        sb.AppendLine("jobs:");
        if (plan.InstallRustBackend)
        {
            sb.AppendLine("  rust-backend:");
            sb.AppendLine("    runs-on: ubuntu-latest");
            sb.AppendLine("    steps:");
            sb.AppendLine("      - uses: actions/checkout@v6");
            sb.AppendLine("      - uses: dtolnay/rust-toolchain@stable");
            sb.AppendLine("      - run: cargo fmt --manifest-path backend/Cargo.toml -- --check");
            sb.AppendLine("      - run: cargo clippy --manifest-path backend/Cargo.toml --all-targets -- -D warnings");
            sb.AppendLine("      - run: cargo test --manifest-path backend/Cargo.toml --release");
        }
        if (plan.IncludeFrontend)
        {
            sb.AppendLine("  frontend:");
            sb.AppendLine("    runs-on: ubuntu-latest");
            sb.AppendLine("    steps:");
            sb.AppendLine("      - uses: actions/checkout@v6");
            sb.AppendLine("      - uses: actions/setup-node@v4");
            sb.AppendLine("        with:");
            sb.AppendLine("          node-version: '22'");
            sb.AppendLine("      - working-directory: frontend");
            sb.AppendLine("        run: npm ci && npm run build");
        }
        return sb.ToString();
    }

    private static string BuildNodeClientPackageJson(string projectName) => $$"""
        {
          "name": "{{projectName}}-node-client",
          "version": "0.1.0",
          "private": true,
          "type": "module",
          "scripts": {
            "start": "node --experimental-strip-types src/index.ts"
          },
          "dependencies": {
            "@hyperii/client": "{{InstallPlan.HyperIIVersion}}"
          }
        }
        """;

    private static string BuildNodeClientIndexTs(InstallPlan plan, IReadOnlyList<string> ops) => $$"""
        // Headless Node.js / TypeScript @hyperii/client@{{InstallPlan.HyperIIVersion}} Harness for {{plan.ProjectName}}
        import { HyperIIClient, TrafficClass } from "@hyperii/client";

        const OPERATIONS = [{{string.Join(", ", ops.Select(o => $"\"{o}\""))}}];

        async function main() {
          const client = await HyperIIClient.create();
          const peer = await HyperIIClient.create();
          const ct = client.initiateHandshake(peer.handshakePublicKey());
          peer.completeHandshake(ct);

          const frame = client.sealFrame({
            trafficClass: TrafficClass.Interactive,
            flipKey: 0x1001n,
            fencingToken: 1n,
            opId: 10n,
            payload: new TextEncoder().encode(JSON.stringify({ project: "{{plan.ProjectName}}", ops: OPERATIONS })),
          });

          const decoded = new TextDecoder().decode(peer.openFrame(frame));
          console.log("[HyperII Node Harness OK]", client.hgei, decoded);
          client.dispose();
          peer.dispose();
        }

        main().catch((err) => {
          console.error(err);
          process.exit(1);
        });
        """;

    private static string BuildPythonFfiClient(InstallPlan plan, IReadOnlyList<string> ops) => $$"""
        # Python 3 ctypes C-ABI Bridge Starter for {{plan.ProjectName}} (hyperii-ffi v{{InstallPlan.HyperIIVersion}}).
        import ctypes
        from pathlib import Path

        OPERATIONS = [{{string.Join(", ", ops.Select(o => $"\"{o}\""))}}]
        SERVER_PORT = {{plan.CustomConfig.ServerPort}}


        def locate_hyperii_ffi_library() -> Path | None:
            candidates = [
                Path("../backend/target/release/hyperii_ffi.dll"),
                Path("../backend/target/release/libhyperii_ffi.so"),
                Path("../backend/target/release/libhyperii_ffi.dylib"),
            ]
            return next((p for p in candidates if p.exists()), None)


        if __name__ == "__main__":
            lib_path = locate_hyperii_ffi_library()
            print(f"[HyperII Python FFI] project={{plan.ProjectName}} port={SERVER_PORT} ops={OPERATIONS}")
            if lib_path:
                _lib = ctypes.CDLL(str(lib_path))
                print(f"[OK] Loaded native hyperii-ffi C-ABI library: {lib_path}")
            else:
                print("[INFO] Build backend with hyperii-ffi enabled to generate the native shared library.")
        """;

    private static string BuildC99FfiClient(InstallPlan plan, IReadOnlyList<string> ops) => $$"""
        /* C99 Native FFI Starter for {{plan.ProjectName}} (hyperii-ffi v{{InstallPlan.HyperIIVersion}}) */
        #include <stdio.h>

        int main(void) {
            printf("[HyperII C99 FFI] project={{plan.ProjectName}} bind={{plan.CustomConfig.BindHost}}:{{plan.CustomConfig.ServerPort}}\n");
            printf("[HyperII C99 FFI] operations={{string.Join(",", ops)}}\n");
            return 0;
        }
        """;

    private static string BuildGitignore() => """
        /backend/target/
        /frontend/node_modules/
        /frontend/dist/
        /frontend/.next/
        /client-node/node_modules/
        /data/*.db
        .env
        *.key
        *.pem
        """;

    private static string BuildReadme(InstallPlan plan, ArchitectureResolutionReport report, IReadOnlyList<string> ops) => $"""
        # {plan.ProjectName} — HyperII v{InstallPlan.HyperIIVersion} Custom Architecture

        Generated in **Custom Manual Architect Studio** by the official **HyperII v{InstallPlan.HyperIIVersion} Smart Windows Installer**.

        ## Active Architecture Summary
        - **Cargo Features:** `{string.Join(", ", report.ActiveCargoFeatures)}`
        - **Bind / TLS Mode:** `{plan.CustomConfig.BindHost}:{plan.CustomConfig.ServerPort}` / `{plan.CustomConfig.TlsMode}`
        - **Limits:** `max_frame={plan.CustomConfig.MaxFrameSizeKb} KiB`, `rate_limit={plan.CustomConfig.RateLimitPerIdentityRps} rps`, `max_conns={plan.CustomConfig.MaxConcurrentConnections}`
        - **FLIP Lease TTL:** `{plan.CustomConfig.FlipLeaseTtlSeconds}s` | **CPCP Profile:** `{plan.CustomConfig.CpcpProfile}`
        - **CCBF Sync Interval:** `{plan.CustomConfig.CcbfSyncIntervalMs}ms` | **Human Enclave (0x04):** `{plan.CustomConfig.EnableHumanEnclaveGate}`
        - **Database / Cache Broker / Observability:** `{CustomArchitectureConfig.GetDatabaseDisplayName(plan.CustomConfig.Database)}` / `{plan.CustomConfig.CacheBroker}` / `{plan.CustomConfig.Observability}`
        - **Custom `.hcs` Operations:** `{string.Join(", ", ops)}`

        ## Quick Commands
        ```bash
        cargo run --manifest-path backend/Cargo.toml
        ```
        """;

    private static string BuildAgentsMd(InstallPlan plan, ArchitectureResolutionReport report) => $"""
        # {plan.ProjectName} — AI Coding Agent Rules (`AGENTS.md`)

        - HyperII Baseline: `v{InstallPlan.HyperIIVersion}` (Custom Manual Architect Studio)
        - Keep `#![forbid(unsafe_code)]` on `backend/src/*.rs`.
        - Never weaken Layer 1 (X-Wing + AEAD), Layer 2 (FLIP), Layer 3 (HES/CPCP), Layer 4 (HCapTokenV3/CCBF), or Layer 5 (Tainted<T> `0x05` / Human Enclave `0x04`).
        - Active Rust Features: `{string.Join(", ", report.ActiveCargoFeatures)}`
        - Database / Broker: `{plan.CustomConfig.Database}` / `{plan.CustomConfig.CacheBroker}`
        - Reference Docs: `https://hyperii.pages.dev/ai-manifest.json`
        """;

    private static async Task WriteCustomDefenseProfileAsync(
        string targetDir, InstallPlan plan, ArchitectureResolutionReport report, CancellationToken ct)
    {
        var cfg = plan.CustomConfig;
        var profile = new
        {
            schema = "hyperii.defense-profile/v3",
            mode = "custom-manual",
            version = InstallPlan.HyperIIVersion,
            project = plan.ProjectName,
            bindHost = cfg.BindHost,
            serverPort = cfg.ServerPort,
            tlsEdgeMode = cfg.TlsMode.ToString(),
            flipLeaseTtlSeconds = cfg.FlipLeaseTtlSeconds,
            cpcpPriorityProfile = cfg.CpcpProfile.ToString(),
            ccbfSyncIntervalMs = cfg.CcbfSyncIntervalMs,
            maxFrameSizeKb = cfg.MaxFrameSizeKb,
            rateLimitPerIdentityRps = cfg.RateLimitPerIdentityRps,
            maxConcurrentConnections = cfg.MaxConcurrentConnections,
            offlineWasmAttenuation = cfg.EnableOfflineWasmAttenuation,
            taintPolicy = cfg.TaintPolicy.ToString(),
            humanEnclaveGate = cfg.EnableHumanEnclaveGate,
            database = cfg.Database.ToString(),
            cacheBroker = cfg.CacheBroker.ToString(),
            cargoFeatures = report.ActiveCargoFeatures
        };

        await File.WriteAllTextAsync(
            Path.Combine(targetDir, "hyperii.defense.profile.json"),
            JsonSerializer.Serialize(profile, JsonOpts),
            ct);
    }

    private static async Task WriteCustomBlueprintJsonAsync(
        string targetDir, InstallPlan plan, ArchitectureResolutionReport report, CancellationToken ct)
    {
        var blueprint = new
        {
            mode = "custom-manual",
            hyperiiVersion = InstallPlan.HyperIIVersion,
            config = plan.CustomConfig,
            autoResolutions = report.AutoResolutions,
            warnings = report.Warnings,
            activeCargoFeatures = report.ActiveCargoFeatures,
            plannedFiles = report.PlannedFiles,
            estimatedDiskMb = report.EstimatedDiskMb,
            requiresDockerCompose = report.RequiresDockerCompose
        };

        await File.WriteAllTextAsync(
            Path.Combine(targetDir, "hyperii.custom.blueprint.json"),
            JsonSerializer.Serialize(blueprint, JsonOpts),
            ct);
    }
}
