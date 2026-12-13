using System.Text.Json;
using System.Windows;
using HyperII.Installer.App;
using HyperII.Installer.Core.Models;
using HyperII.Installer.Core.Services;
using Xunit;

namespace HyperII.Installer.Tests;

[CollectionDefinition("WpfUi", DisableParallelization = true)]
public sealed class WpfUiTestCollection;

[Collection("WpfUi")]
public sealed class CustomArchitectureAndUiTests
{
    [Fact]
    public void CustomArchitectureEngine_ResolvesAll96DatabaseBrokerObservabilityPermutationsCleanly()
    {
        var dbValues = Enum.GetValues<DatabaseBackend>();
        var brokerValues = Enum.GetValues<CacheBrokerAddOn>();
        var obsValues = Enum.GetValues<ObservabilityStack>();

        var tested = 0;
        foreach (var db in dbValues)
        foreach (var broker in brokerValues)
        foreach (var obs in obsValues)
        {
            var plan = new InstallPlan
            {
                Mode = SetupMode.Custom,
                ProjectName = $"perm-test-{tested}",
                InstallRustBackend = true,
                IncludeFrontend = tested % 2 == 0,
                FrontendFramework = (FrontendFramework)(tested % 6),
                Styling = (StylingOption)(tested % 3),
                Language = tested % 4 == 0 ? ScriptLanguage.JavaScript : ScriptLanguage.TypeScript
            };

            plan.CustomConfig.Database = db;
            plan.CustomConfig.CacheBroker = broker;
            plan.CustomConfig.Observability = obs;
            plan.CustomConfig.TlsMode = (TlsEdgeMode)(tested % 2);
            plan.CustomConfig.CpcpProfile = (CpcpPriorityProfile)(tested % 3);
            plan.CustomConfig.FeatureRouting = tested % 3 == 0;
            plan.CustomConfig.FeatureXdp = tested % 5 == 0;
            plan.CustomConfig.FeatureSim = tested % 7 == 0;
            plan.CustomConfig.IncludeBridgeCrate = tested % 4 == 0;
            plan.CustomConfig.GenerateKubernetesManifests = tested % 2 == 1;
            plan.CustomConfig.GenerateDevContainer = tested % 3 == 0;
            plan.CustomConfig.IncludeNodeHeadlessClient = tested % 3 == 1;
            plan.CustomConfig.IncludePythonFfiClient = tested % 5 == 1;
            plan.CustomConfig.IncludeC99FfiClient = tested % 6 == 1;
            plan.CustomConfig.EnableHumanEnclaveGate = tested % 2 == 0;
            plan.CustomConfig.FeatureAiSafety = false; // Force auto-resolution check when HITL enabled
            plan.CustomConfig.CustomOperationsCsv = "create_order, query_ledger, delete_order";

            var rep = CustomArchitectureEngine.ResolveAndValidate(plan);
            Assert.True(rep.IsValid, $"Permutation #{tested} ({db}/{broker}/{obs}) failed: {string.Join("; ", rep.Errors)}");
            Assert.True(rep.EstimatedDiskMb >= 18);
            Assert.Contains("contracts/app.hcs", rep.PlannedFiles);
            Assert.Contains("hyperii.config.toml", rep.PlannedFiles);

            if (plan.CustomConfig.TlsMode == TlsEdgeMode.NginxTls13Tunnel)
            {
                Assert.Contains("deploy/nginx.conf", rep.PlannedFiles);
                Assert.True(rep.RequiresDockerCompose);
            }

            if (plan.CustomConfig.GenerateKubernetesManifests)
                Assert.Contains("deploy/k8s.yaml", rep.PlannedFiles);

            if (plan.CustomConfig.GenerateDevContainer)
                Assert.Contains(".devcontainer/devcontainer.json", rep.PlannedFiles);

            if (plan.CustomConfig.IncludeC99FfiClient)
            {
                Assert.Contains("client-c/main.c", rep.PlannedFiles);
                Assert.Contains(rep.AutoResolutions, n => n.Contains("hyperii-ffi", StringComparison.OrdinalIgnoreCase));
            }

            if (plan.CustomConfig.EnableHumanEnclaveGate)
                Assert.Contains("ai-safety", rep.ActiveCargoFeatures);

            tested++;
        }

        Assert.Equal(96, tested);
    }

    [Theory]
    [InlineData(DatabaseBackend.MySql84, "mysql:8.4", "3307:3306")]
    [InlineData(DatabaseBackend.MariaDb11, "mariadb:11.4", "3308:3306")]
    [InlineData(DatabaseBackend.MongoDb7, "mongo:7", "27018:27017")]
    [InlineData(DatabaseBackend.OracleDb23ai, "gvenzl/oracle-free:23-slim", "1521:1521")]
    public async Task CustomWorkspaceGenerator_EmitsEnterpriseDatabaseComposeServices(
        DatabaseBackend db, string expectedImage, string expectedPort)
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"hii_db_{db}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var plan = new InstallPlan
            {
                Mode = SetupMode.Custom,
                BaseDirectory = tempRoot,
                ProjectName = "enterprise-db-check",
                InstallRustBackend = true,
                IncludeFrontend = false
            };
            plan.CustomConfig.Database = db;
            plan.CustomConfig.CacheBroker = CacheBrokerAddOn.NatsJetStream;
            plan.CustomConfig.GenerateKubernetesManifests = true;
            plan.CustomConfig.GenerateDevContainer = true;
            plan.CustomConfig.IncludeC99FfiClient = true;

            await new CustomWorkspaceGenerator().GenerateCustomWorkspaceAsync(plan);
            var dir = plan.TargetProjectDirectory;

            var compose = await File.ReadAllTextAsync(Path.Combine(dir, "deploy", "docker-compose.yml"));
            var k8s = await File.ReadAllTextAsync(Path.Combine(dir, "deploy", "k8s.yaml"));
            var devc = await File.ReadAllTextAsync(Path.Combine(dir, ".devcontainer", "devcontainer.json"));
            var c99 = await File.ReadAllTextAsync(Path.Combine(dir, "client-c", "main.c"));

            Assert.Contains(expectedImage, compose);
            Assert.Contains(expectedPort, compose);
            Assert.Contains("nats:2.10-alpine", compose);
            Assert.Contains("runAsUser: 65532", k8s);
            Assert.Contains("mcr.microsoft.com/devcontainers/rust", devc);
            Assert.Contains("[HyperII C99 FFI]", c99);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
        }
    }

    [Fact]
    public void CustomArchitectureEngine_ExportImportProfileJsonRoundtripPreservesAllSettings()
    {
        var original = new CustomArchitectureConfig
        {
            Database = DatabaseBackend.OracleDb23ai,
            CacheBroker = CacheBrokerAddOn.KafkaKraft,
            Observability = ObservabilityStack.FullOtelGrafanaLgtm,
            BindHost = "0.0.0.0",
            ServerPort = 4848,
            MaxFrameSizeKb = 1024,
            RateLimitPerIdentityRps = 2500,
            MaxConcurrentConnections = 8192,
            WorkerThreads = 8,
            GenerateKubernetesManifests = true,
            GenerateDevContainer = true,
            IncludeC99FfiClient = true,
            CustomOperationsCsv = "post_tx, settle_batch"
        };

        var json = CustomArchitectureEngine.ExportProfileJson(original);
        var restored = CustomArchitectureEngine.ImportProfileJson(json);

        Assert.Equal(DatabaseBackend.OracleDb23ai, restored.Database);
        Assert.Equal(CacheBrokerAddOn.KafkaKraft, restored.CacheBroker);
        Assert.Equal("0.0.0.0", restored.BindHost);
        Assert.Equal(4848, restored.ServerPort);
        Assert.Equal(1024, restored.MaxFrameSizeKb);
        Assert.Equal(2500, restored.RateLimitPerIdentityRps);
        Assert.Equal(8192, restored.MaxConcurrentConnections);
        Assert.Equal(8, restored.WorkerThreads);
        Assert.True(restored.GenerateKubernetesManifests);
        Assert.True(restored.GenerateDevContainer);
        Assert.True(restored.IncludeC99FfiClient);
        Assert.Equal("post_tx, settle_batch", restored.CustomOperationsCsv);
    }

    [Theory]
    [InlineData(80, 60, 1000, "create_order", "port")]
    [InlineData(70000, 60, 1000, "create_order", "port")]
    [InlineData(4000, 2, 1000, "create_order", "FLIP")]
    [InlineData(4000, 60, 10, "create_order", "CCBF")]
    [InlineData(4000, 60, 1000, "", ".hcs")]
    [InlineData(4000, 60, 1000, "Bad-Op, 123op", ".hcs")]
    public void CustomArchitectureEngine_RejectsInvalidParametersDeterministically(
        int port, int flipTtl, int ccbfMs, string opsCsv, string expectedErrorFragment)
    {
        var plan = new InstallPlan { Mode = SetupMode.Custom, ProjectName = "conflict-check" };
        plan.CustomConfig.ServerPort = port;
        plan.CustomConfig.FlipLeaseTtlSeconds = flipTtl;
        plan.CustomConfig.CcbfSyncIntervalMs = ccbfMs;
        plan.CustomConfig.CustomOperationsCsv = opsCsv;

        var rep = CustomArchitectureEngine.ResolveAndValidate(plan);
        Assert.False(rep.IsValid);
        Assert.Contains(rep.Errors, e => e.Contains(expectedErrorFragment, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task CustomWorkspaceGenerator_EmitsCompleteMultiModuleCustomWorkspaceOnDisk()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"hii_custom_gen_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var plan = new InstallPlan
            {
                Mode = SetupMode.Custom,
                BaseDirectory = tempRoot,
                ProjectName = "hyperii-custom-arch",
                InstallRustBackend = true,
                IncludeFrontend = false,
                InstallSecurityMetadata = true
            };
            plan.CustomConfig.Database = DatabaseBackend.PostgreSql18PlusRedis;
            plan.CustomConfig.Observability = ObservabilityStack.FullOtelGrafanaLgtm;
            plan.CustomConfig.TlsMode = TlsEdgeMode.NginxTls13Tunnel;
            plan.CustomConfig.ServerPort = 4141;
            plan.CustomConfig.FlipLeaseTtlSeconds = 120;
            plan.CustomConfig.CcbfSyncIntervalMs = 500;
            plan.CustomConfig.IncludeBridgeCrate = true;
            plan.CustomConfig.IncludeNodeHeadlessClient = true;
            plan.CustomConfig.IncludePythonFfiClient = true;
            plan.CustomConfig.GenerateDockerfile = true;
            plan.CustomConfig.GenerateGitHubActionsCi = true;
            plan.CustomConfig.CustomOperationsCsv = "create_invoice, query_ledger, approve_payout";

            var gen = new CustomWorkspaceGenerator();
            var manifestPath = await gen.GenerateCustomWorkspaceAsync(plan);
            var projectDir = plan.TargetProjectDirectory;

            Assert.True(File.Exists(manifestPath));
            Assert.True(File.Exists(Path.Combine(projectDir, "contracts", "app.hcs")));
            Assert.True(File.Exists(Path.Combine(projectDir, "hyperii.config.toml")));
            Assert.True(File.Exists(Path.Combine(projectDir, "hyperii.custom.blueprint.json")));
            Assert.True(File.Exists(Path.Combine(projectDir, "hyperii.defense.profile.json")));
            Assert.True(File.Exists(Path.Combine(projectDir, "backend", "Cargo.toml")));
            Assert.True(File.Exists(Path.Combine(projectDir, "backend", "src", "main.rs")));
            Assert.True(File.Exists(Path.Combine(projectDir, "backend", "src", "handlers.rs")));
            Assert.True(File.Exists(Path.Combine(projectDir, "deploy", "Dockerfile")));
            Assert.True(File.Exists(Path.Combine(projectDir, "deploy", "nginx.conf")));
            Assert.True(File.Exists(Path.Combine(projectDir, "deploy", "docker-compose.yml")));
            Assert.True(File.Exists(Path.Combine(projectDir, "monitoring", "otel-collector.yaml")));
            Assert.True(File.Exists(Path.Combine(projectDir, ".github", "workflows", "ci.yml")));
            Assert.True(File.Exists(Path.Combine(projectDir, "client-node", "package.json")));
            Assert.True(File.Exists(Path.Combine(projectDir, "client-node", "src", "index.ts")));
            Assert.True(File.Exists(Path.Combine(projectDir, "client-python", "hyperii_ffi_client.py")));

            // Verify generated Rust code enforces #![forbid(unsafe_code)] and exact custom operations
            var mainRs = await File.ReadAllTextAsync(Path.Combine(projectDir, "backend", "src", "main.rs"));
            var handlersRs = await File.ReadAllTextAsync(Path.Combine(projectDir, "backend", "src", "handlers.rs"));
            var cargoToml = await File.ReadAllTextAsync(Path.Combine(projectDir, "backend", "Cargo.toml"));
            var hcs = await File.ReadAllTextAsync(Path.Combine(projectDir, "contracts", "app.hcs"));
            var compose = await File.ReadAllTextAsync(Path.Combine(projectDir, "deploy", "docker-compose.yml"));

            Assert.StartsWith("#![forbid(unsafe_code)]", mainRs.TrimStart());
            Assert.StartsWith("#![forbid(unsafe_code)]", handlersRs.TrimStart());
            Assert.Contains("handle_create_invoice", handlersRs);
            Assert.Contains("handle_query_ledger", handlersRs);
            Assert.Contains("handle_approve_payout", handlersRs);
            Assert.Contains("hyperii-bridge = \"3.0.0\"", cargoToml);
            Assert.Contains("hyperii-ffi = \"3.0.0\"", cargoToml);
            Assert.Contains("op approve_payout", hcs);
            Assert.Contains("human_enclave = REQUIRED;", hcs);
            Assert.Contains("postgres:18-alpine", compose);
            Assert.Contains("redis:7-alpine", compose);
            Assert.Contains("grafana/otel-lgtm", compose);
            Assert.Contains("nginx:1.27-alpine", compose);

            using var bp = JsonDocument.Parse(await File.ReadAllTextAsync(Path.Combine(projectDir, "hyperii.custom.blueprint.json")));
            Assert.Equal("custom-manual", bp.RootElement.GetProperty("mode").GetString());
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
        }
    }

    [Fact]
    public void WpfMainWindow_LocksPresetCardsInCustomManualMode_AndTransitionsThroughCustomArchitectSteps()
    {
        Exception? staException = null;
        var thread = new Thread(() =>
        {
            try
            {
                if (Application.Current is null)
                {
                    var app = new HyperII.Installer.App.App();
                    app.InitializeComponent();
                    app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                }

                var win = new MainWindow();

                // 1. Verify initial Recommended state: upper 4 workload cards are UNLOCKED
                Assert.True(win.UseCaseCardsPanel.IsEnabled);
                Assert.Equal(Visibility.Collapsed, win.UseCaseLockedBadge.Visibility);
                Assert.Equal(SetupMode.Recommended, win.CurrentPlan.Mode);

                // 2. Select Custom Manual on Step 3 -> upper 4 workload cards MUST LOCK immediately
                win.ModeCustomRadio.IsChecked = true;
                Assert.Equal(SetupMode.Custom, win.CurrentPlan.Mode);
                Assert.False(win.UseCaseCardsPanel.IsEnabled);
                Assert.True(win.UseCaseCardsPanel.Opacity < 0.5);
                Assert.Equal(Visibility.Visible, win.UseCaseLockedBadge.Visibility);

                // 3. Accept license & verify Step 4 switches to Custom Architect Studio (NOT Recommended list)
                win.AcceptLicenseCheck.IsChecked = true;
                win.NextBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); // -> Step 2
                win.NextBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); // -> Step 3
                win.NextBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); // -> Step 4
                Assert.Equal(4, win.CurrentStepNumber);
                Assert.Equal(Visibility.Visible, win.Step4CustomArchitectView.Visibility);
                Assert.Equal(Visibility.Collapsed, win.Step4RecommendedView.Visibility);

                // 4. Invalid port disables Next button; valid port re-enables it
                win.CustomPortBox.Text = "80";
                Assert.False(win.NextBtn.IsEnabled);
                win.CustomPortBox.Text = "4040";
                Assert.True(win.NextBtn.IsEnabled);

                // 5. Advance to Step 5 (verify all 8 databases & brokers selectable) & Step 6 (Polyglot & .hcs studio)
                win.NextBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); // -> Step 5
                Assert.Equal(5, win.CurrentStepNumber);
                Assert.Equal(Visibility.Visible, win.Step5CustomInfraPanel.Visibility);
                Assert.Equal(8, win.CustomDbCombo.Items.Count);
                win.CustomDbCombo.SelectedIndex = (int)DatabaseBackend.MongoDb7;
                win.CustomBrokerCombo.SelectedIndex = (int)CacheBrokerAddOn.NatsJetStream;
                Assert.Equal(DatabaseBackend.MongoDb7, win.CurrentPlan.CustomConfig.Database);
                Assert.Equal(CacheBrokerAddOn.NatsJetStream, win.CurrentPlan.CustomConfig.CacheBroker);

                win.NextBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); // -> Step 6
                Assert.Equal(6, win.CurrentStepNumber);
                Assert.Equal(Visibility.Visible, win.Step6CustomPolyglotPanel.Visibility);
                win.CustomC99FfiCheck.IsChecked = true;
                Assert.True(win.CurrentPlan.CustomConfig.IncludeC99FfiClient);

                // 6. Switch back to Step 3 and select Recommended Defaults -> upper 4 workload cards UNLOCK
                win.BackBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); // -> 5
                win.BackBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); // -> 4
                win.BackBtn.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent)); // -> 3
                win.ModeRecommendedRadio.IsChecked = true;
                Assert.Equal(SetupMode.Recommended, win.CurrentPlan.Mode);
                Assert.True(win.UseCaseCardsPanel.IsEnabled);
                Assert.Equal(Visibility.Collapsed, win.UseCaseLockedBadge.Visibility);

                win.Close();
            }
            catch (Exception ex)
            {
                staException = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        Assert.Null(staException);
    }
}
