using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls.Primitives;
using System.Xml.Linq;
using HyperII.Installer.App;
using HyperII.Installer.Core.Models;
using HyperII.Installer.Core.Services;
using Xunit;
using Xunit.Abstractions;

namespace HyperII.Installer.Tests;

/// <summary>
/// Exhaustive EXE Stability, PE/Manifest Health, Full WPF Control Coverage, Cancellation Safety,
/// and Multi-Scenario Live E2E Provisioning Audit for HyperII-Setup-v3.0.0-win-x64.exe.
/// </summary>
[Collection("WpfUi")]
public sealed class ExhaustiveExeHealthAuditTests
{
    private readonly ITestOutputHelper _output;

    public ExhaustiveExeHealthAuditTests(ITestOutputHelper output) => _output = output;

    private static string ResolveDistExePath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "dist", "HyperII-Setup-v3.0.0-win-x64.exe");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }

        throw new FileNotFoundException("Could not locate dist/HyperII-Setup-v3.0.0-win-x64.exe from test base directory.");
    }

    [Fact]
    [Trait("Category", "PostPublish")]
    public void ExeBinaryHealth_PeHeader_FileVersionInfo_ManifestXml_Sha256_And_DistHygiene()
    {
        var exePath = ResolveDistExePath();
        var distDir = Path.GetDirectoryName(exePath)!;
        var shaPath = exePath + ".sha256";

        var fi = new FileInfo(exePath);
        Assert.True(fi.Length > 50 * 1024 * 1024, $"Expected standalone single-file .exe > 50 MB, got {fi.Length:N0} bytes.");

        // 1. Validate PE DOS header (MZ) & PE signature offset
        var bytes = File.ReadAllBytes(exePath);
        Assert.Equal((byte)'M', bytes[0]);
        Assert.Equal((byte)'Z', bytes[1]);
        var peOffset = BitConverter.ToInt32(bytes, 0x3C);
        Assert.True(peOffset > 0 && peOffset + 4 < bytes.Length);
        Assert.Equal((byte)'P', bytes[peOffset]);
        Assert.Equal((byte)'E', bytes[peOffset + 1]);
        Assert.Equal(0, bytes[peOffset + 2]);
        Assert.Equal(0, bytes[peOffset + 3]);

        // 2. Validate PE FileVersionInfo publisher/product/version metadata (SignPath readiness)
        var vi = FileVersionInfo.GetVersionInfo(exePath);
        Assert.Equal("hyperii-protocol", vi.CompanyName);
        Assert.Equal("HyperII", vi.ProductName);
        Assert.Equal("3.0.0", vi.ProductVersion);
        Assert.Equal("HyperII v3.0.0 Smart Windows Installer", vi.FileDescription);
        Assert.Equal("3.0.0.0", vi.FileVersion);
        Assert.Contains("hyperii-protocol", vi.LegalCopyright ?? string.Empty);
        Assert.Contains("hyperii-team", vi.LegalCopyright ?? string.Empty);

        // 3. Extract and XML-parse embedded Windows least-privilege (asInvoker) & Win10/11 manifest directly from PE binary
        var ascii = Encoding.UTF8.GetString(bytes);
        var startIdx = ascii.LastIndexOf("<assembly manifestVersion=\"1.0\" xmlns=\"urn:schemas-microsoft-com:asm.v1\"", StringComparison.Ordinal);
        Assert.True(startIdx >= 0, "Embedded Windows application manifest not found inside .exe.");
        var endIdx = ascii.IndexOf("</assembly>", startIdx, StringComparison.Ordinal);
        Assert.True(endIdx > startIdx, "Embedded manifest closing </assembly> tag not found.");

        var manifestXml = ascii.Substring(startIdx, (endIdx - startIdx) + "</assembly>".Length);
        var xdoc = XDocument.Parse(manifestXml);
        Assert.NotNull(xdoc.Root);
        Assert.Contains("asInvoker", manifestXml);
        Assert.DoesNotContain("requireAdministrator", manifestXml);
        Assert.Contains("longPathAware", manifestXml);
        Assert.Contains("SegmentHeap", manifestXml);
        Assert.Contains("PerMonitorV2", manifestXml);
        Assert.Contains("{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}", manifestXml); // Windows 10/11 supportedOS GUID

        // 4. Verify SHA-256 file matches actual computed hash of the .exe
        Assert.True(File.Exists(shaPath), "Missing .sha256 checksum file alongside .exe.");
        var expectedLine = File.ReadAllText(shaPath).Trim();
        var actualHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        Assert.StartsWith(actualHash, expectedLine, StringComparison.OrdinalIgnoreCase);

        // 5. Verify zero leftover debug symbols (.pdb) in dist/
        Assert.Empty(Directory.GetFiles(distDir, "*.pdb"));

        _output.WriteLine($"[PASS] PE/Manifest/SHA256 verified: {fi.Length / 1024.0 / 1024.0:F2} MB | SHA-256={actualHash}");
    }

    [Fact]
    public async Task InstallOrchestrator_PreCancelledToken_ReturnsCleanCancelledOutcomeWithoutSideEffects()
    {
        var tempBase = Path.Combine(Path.GetTempPath(), $"hyperii_cancel_audit_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempBase);

        try
        {
            var plan = new InstallPlan
            {
                BaseDirectory = tempBase,
                ProjectName = "cancel-check-app",
                Mode = SetupMode.Custom,
                InstallRustBackend = true,
                IncludeFrontend = false
            };

            using var cts = new CancellationTokenSource();
            cts.Cancel();

            var outcome = await new InstallOrchestrator().ExecuteAsync(plan, null, null, cts.Token);
            Assert.False(outcome.Succeeded);
            Assert.Equal("Cancelled by user.", outcome.ErrorDetails);
            Assert.False(Directory.Exists(plan.TargetProjectDirectory), "Pre-cancelled install should not create workspace directory.");
        }
        finally
        {
            if (Directory.Exists(tempBase)) Directory.Delete(tempBase, recursive: true);
        }
    }

    [Fact]
    public async Task InstallOrchestrator_InvalidDestinationAndNonEmptyGuard_FailsDeterministically()
    {
        var tempBase = Path.Combine(Path.GetTempPath(), $"hyperii_dest_guard_{Guid.NewGuid():N}");
        var occupied = Path.Combine(tempBase, "occupied-app");
        Directory.CreateDirectory(occupied);
        await File.WriteAllTextAsync(Path.Combine(occupied, "existing.txt"), "keep-me");

        try
        {
            var plan = new InstallPlan
            {
                BaseDirectory = tempBase,
                ProjectName = "occupied-app",
                AllowOverwriteExisting = false,
                IncludeFrontend = false
            };

            var outcome = await new InstallOrchestrator().ExecuteAsync(plan, null, null);
            Assert.False(outcome.Succeeded);
            Assert.Contains("not empty", outcome.SummaryMessage, StringComparison.OrdinalIgnoreCase);
            Assert.True(File.Exists(Path.Combine(occupied, "existing.txt")));
        }
        finally
        {
            if (Directory.Exists(tempBase)) Directory.Delete(tempBase, recursive: true);
        }
    }

    [Fact]
    public void WpfMainWindow_ExhaustiveEveryStepEveryControlAndBoundaryAudit()
    {
        Exception? staException = null;
        var tempBase = Path.Combine(Path.GetTempPath(), $"hyperii_ui_audit_{Guid.NewGuid():N}");
        var occupiedDir = Path.Combine(tempBase, "non-empty-proj");
        Directory.CreateDirectory(occupiedDir);
        File.WriteAllText(Path.Combine(occupiedDir, "marker.txt"), "occupied");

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

                // === Shell, Window Chrome & Resources ===
                Assert.Equal(1040, win.Width);
                Assert.Equal(700, win.Height);
                Assert.Equal(ResizeMode.CanResize, win.ResizeMode);
                Assert.NotNull(win.Icon);
                Assert.Equal(1, win.CurrentStepNumber);
                Assert.Contains("Least-Privilege User Mode", win.RailAdminText.Text);
                Assert.Contains("zero telemetry", win.PrivacyNoticeText.Text, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("cargo uninstall hyperii-cli", win.CleanUninstallText.Text, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("User PATH", win.CleanUninstallText.Text, StringComparison.OrdinalIgnoreCase);
                Assert.False(win.BackBtn.IsEnabled);
                Assert.True(win.NextBtn.IsEnabled);

                // Test Maximize / Restore chrome toggle
                win.MaxRestoreBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal(WindowState.Maximized, win.WindowState);
                win.MaxRestoreBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal(WindowState.Normal, win.WindowState);

                // === Step 2: License & Pre-Flight ===
                win.NextBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); // -> Step 2
                Assert.Equal(2, win.CurrentStepNumber);
                Assert.Contains("APACHE-2.0 OR MIT", win.LicenseTextBox.Text);
                Assert.Contains("hyperii-protocol", win.LicenseTextBox.Text);
                Assert.False(win.NextBtn.IsEnabled);
                win.AcceptLicenseCheck.IsChecked = true;
                Assert.True(win.NextBtn.IsEnabled);

                // === Step 3: Survey, All 4 Recommended Workloads & Custom Manual Lock ===
                win.NextBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); // -> Step 3
                Assert.Equal(3, win.CurrentStepNumber);

                // Cycle all 4 workload cards + both security profiles in Recommended mode
                win.SurveyApiRadio.IsChecked = true;
                Assert.Equal(ProjectUseCase.HeadlessApiService, win.CurrentPlan.UseCase);
                Assert.False(win.CurrentPlan.IncludeFrontend);

                win.SurveyAiRadio.IsChecked = true;
                Assert.Equal(ProjectUseCase.AiAgentEnclave, win.CurrentPlan.UseCase);
                Assert.True(win.CurrentPlan.IncludeFrontend);

                win.SurveyCliRadio.IsChecked = true;
                Assert.Equal(ProjectUseCase.CliAutomationTool, win.CurrentPlan.UseCase);
                Assert.False(win.CurrentPlan.IncludeFrontend);

                win.SurveyWebAppRadio.IsChecked = true;
                Assert.Equal(ProjectUseCase.FullStackWebApp, win.CurrentPlan.UseCase);
                Assert.True(win.CurrentPlan.IncludeFrontend);

                win.ProfileStandardRadio.IsChecked = true;
                Assert.Equal(SecurityDemoProfile.StandardStarter, win.CurrentPlan.DemoProfile);
                win.ProfileFullDemoRadio.IsChecked = true;
                Assert.Equal(SecurityDemoProfile.FullDemoPack, win.CurrentPlan.DemoProfile);

                // Exercise Recommended Step 4 toggles before switching to Custom Manual
                win.NextBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); // -> Step 4 (Recommended)
                Assert.Equal(4, win.CurrentStepNumber);
                Assert.Equal(Visibility.Visible, win.Step4RecommendedView.Visibility);
                Assert.Equal(Visibility.Collapsed, win.Step4CustomArchitectView.Visibility);

                win.CompRustBackendCheck.IsChecked = false;
                Assert.False(win.CurrentPlan.InstallRustBackend);
                win.CompRustBackendCheck.IsChecked = true;
                win.CompClientSdkCheck.IsChecked = false;
                Assert.False(win.CurrentPlan.InstallClientSdk);
                win.CompClientSdkCheck.IsChecked = true;
                win.CompSecurityMetaCheck.IsChecked = false;
                Assert.False(win.CurrentPlan.InstallSecurityMetadata);
                win.CompSecurityMetaCheck.IsChecked = true;
                win.CompGitInitCheck.IsChecked = false;
                Assert.False(win.CurrentPlan.InitializeGitRepository);
                win.CompGitInitCheck.IsChecked = true;
                win.CompGlobalCliCheck.IsChecked = true;
                Assert.True(win.CurrentPlan.InstallGlobalCliAndPath);
                win.CompGlobalCliCheck.IsChecked = false;
                win.CompDesktopShortcutCheck.IsChecked = true;
                Assert.True(win.CurrentPlan.CreateDesktopShortcut);
                win.CompDesktopShortcutCheck.IsChecked = false;

                // Return to Step 3 and engage Custom Manual -> verify preset lock + refreshed copy
                win.BackBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); // -> Step 3
                win.ModeCustomRadio.IsChecked = true;
                Assert.Equal(SetupMode.Custom, win.CurrentPlan.Mode);
                Assert.False(win.UseCaseCardsPanel.IsEnabled);
                Assert.False(win.SurveyProfileGroup.IsEnabled);
                Assert.True(win.UseCaseCardsPanel.Opacity < 0.5);
                Assert.Equal(Visibility.Visible, win.UseCaseLockedBadge.Visibility);

                // === Step 4 (Custom Architect — Crates, Wire & Boundary Matrix) ===
                win.NextBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); // -> Step 4 (Custom)
                Assert.Equal(4, win.CurrentStepNumber);
                Assert.Equal(Visibility.Visible, win.Step4CustomArchitectView.Visibility);
                Assert.Equal(Visibility.Collapsed, win.Step4RecommendedView.Visibility);

                // Toggle every crate & feature checkbox
                win.FeatClientCheck.IsChecked = true;
                win.FeatServerCheck.IsChecked = true;
                win.FeatAiSafetyCheck.IsChecked = true;
                win.FeatRoutingCheck.IsChecked = true;
                win.FeatXdpCheck.IsChecked = true;
                win.FeatSimCheck.IsChecked = true;
                win.CrateBridgeCheck.IsChecked = true;
                win.CrateFfiCheck.IsChecked = true;
                Assert.True(win.CurrentPlan.CustomConfig.FeatureRouting);
                Assert.True(win.CurrentPlan.CustomConfig.FeatureXdp);
                Assert.True(win.CurrentPlan.CustomConfig.FeatureSim);
                Assert.True(win.CurrentPlan.CustomConfig.IncludeBridgeCrate);
                Assert.True(win.CurrentPlan.CustomConfig.IncludeFfiCrate);

                // Cycle every ComboBox index on Step 4
                for (var i = 0; i < win.CustomTlsModeCombo.Items.Count; i++)
                {
                    win.CustomTlsModeCombo.SelectedIndex = i;
                }
                Assert.Equal(TlsEdgeMode.NginxTls13Tunnel, win.CurrentPlan.CustomConfig.TlsMode);

                for (var i = 0; i < win.CustomBindHostCombo.Items.Count; i++)
                {
                    win.CustomBindHostCombo.SelectedIndex = i;
                }
                Assert.Equal("::1", win.CurrentPlan.CustomConfig.BindHost);
                win.CustomBindHostCombo.SelectedIndex = 1; // 0.0.0.0
                Assert.Equal("0.0.0.0", win.CurrentPlan.CustomConfig.BindHost);

                for (var i = 0; i < win.CustomMaxFrameCombo.Items.Count; i++)
                {
                    win.CustomMaxFrameCombo.SelectedIndex = i;
                }
                Assert.Equal(16384, win.CurrentPlan.CustomConfig.MaxFrameSizeKb);

                for (var i = 0; i < win.CustomWorkersCombo.Items.Count; i++)
                {
                    win.CustomWorkersCombo.SelectedIndex = i;
                }
                Assert.Equal(16, win.CurrentPlan.CustomConfig.WorkerThreads);

                for (var i = 0; i < win.CustomCpcpCombo.Items.Count; i++)
                {
                    win.CustomCpcpCombo.SelectedIndex = i;
                }
                Assert.Equal(CpcpPriorityProfile.HighThroughputBulkP3, win.CurrentPlan.CustomConfig.CpcpProfile);

                for (var i = 0; i < win.CustomTaintCombo.Items.Count; i++)
                {
                    win.CustomTaintCombo.SelectedIndex = i;
                }
                Assert.Equal(TaintPolicyMode.SanitizerPipelineHook, win.CurrentPlan.CustomConfig.TaintPolicy);

                win.CustomWasmAttenCheck.IsChecked = false;
                Assert.False(win.CurrentPlan.CustomConfig.EnableOfflineWasmAttenuation);
                win.CustomWasmAttenCheck.IsChecked = true;
                win.CustomHitlGateCheck.IsChecked = false;
                Assert.False(win.CurrentPlan.CustomConfig.EnableHumanEnclaveGate);
                win.CustomHitlGateCheck.IsChecked = true;

                // Exhaustive lower/upper/non-numeric boundary validation on all 5 numeric boxes
                AssertNumericBoundary(win, win.CustomPortBox, "1023", "1024", "65535", "65536", "abc", "4000");
                AssertNumericBoundary(win, win.CustomFlipTtlBox, "4", "5", "86400", "86401", "xyz", "60");
                AssertNumericBoundary(win, win.CustomCcbfMsBox, "49", "50", "60000", "60001", "nan", "1000");
                AssertNumericBoundary(win, win.CustomRateLimitBox, "9", "10", "1000000", "1000001", "bad", "1000");
                AssertNumericBoundary(win, win.CustomMaxConnsBox, "15", "16", "1000000", "1000001", "bad", "4096");

                // === Step 5 (Custom Infra — All 8 DBs, 4 Brokers, 3 Obs, 8 DevOps, Destination Guards) ===
                win.NextBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); // -> Step 5
                Assert.Equal(5, win.CurrentStepNumber);
                Assert.Equal(Visibility.Visible, win.Step5CustomInfraPanel.Visibility);
                Assert.Equal(8, win.CustomDbCombo.Items.Count);
                Assert.Equal(4, win.CustomBrokerCombo.Items.Count);
                Assert.Equal(3, win.CustomObsCombo.Items.Count);

                for (var i = 0; i < win.CustomDbCombo.Items.Count; i++)
                {
                    win.CustomDbCombo.SelectedIndex = i;
                    Assert.Equal((DatabaseBackend)i, win.CurrentPlan.CustomConfig.Database);
                }

                for (var i = 0; i < win.CustomBrokerCombo.Items.Count; i++)
                {
                    win.CustomBrokerCombo.SelectedIndex = i;
                    Assert.Equal((CacheBrokerAddOn)i, win.CurrentPlan.CustomConfig.CacheBroker);
                }

                for (var i = 0; i < win.CustomObsCombo.Items.Count; i++)
                {
                    win.CustomObsCombo.SelectedIndex = i;
                    Assert.Equal((ObservabilityStack)i, win.CurrentPlan.CustomConfig.Observability);
                }

                win.CustomDockerCheck.IsChecked = true;
                win.CustomNginxCheck.IsChecked = true;
                win.CustomK8sCheck.IsChecked = true;
                win.CustomDevContainerCheck.IsChecked = true;
                win.CustomCiCheck.IsChecked = true;
                win.CustomGitCheck.IsChecked = true;
                Assert.True(win.CurrentPlan.CustomConfig.GenerateKubernetesManifests);
                Assert.True(win.CurrentPlan.CustomConfig.GenerateDevContainer);
                Assert.Contains("k8s.yaml", win.WorkspaceTreePreviewText.Text);
                Assert.Contains("devcontainer.json", win.WorkspaceTreePreviewText.Text);

                // Test invalid slug & non-empty folder guard + overwrite unlock
                win.BaseDirBox.Text = tempBase;
                win.ProjectNameBox.Text = "Invalid Space Name!";
                Assert.False(win.NextBtn.IsEnabled);
                Assert.Equal(Visibility.Visible, win.DestValidationBorder.Visibility);

                win.ProjectNameBox.Text = "non-empty-proj";
                win.AllowOverwriteCheck.IsChecked = false;
                Assert.False(win.NextBtn.IsEnabled);

                win.AllowOverwriteCheck.IsChecked = true;
                Assert.True(win.NextBtn.IsEnabled);
                Assert.Equal(Visibility.Collapsed, win.DestValidationBorder.Visibility);

                win.ProjectNameBox.Text = "clean-enterprise-app";
                win.AllowOverwriteCheck.IsChecked = false;
                Assert.True(win.NextBtn.IsEnabled);
                Assert.Contains("Volume Capacity", win.DriveSpaceTitleText.Text);

                // === Step 6 (Frontend 6 Frameworks, 3 Styles, Angular TS Lock, Polyglot & .hcs) ===
                win.NextBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); // -> Step 6
                Assert.Equal(6, win.CurrentStepNumber);
                Assert.Equal(Visibility.Visible, win.Step6CustomPolyglotPanel.Visibility);

                // Toggle IncludeFrontend OFF and back ON
                win.IncludeFrontendCheck.IsChecked = false;
                Assert.False(win.CurrentPlan.IncludeFrontend);
                Assert.False(win.FrontendOptionsPanel.IsEnabled);
                win.IncludeFrontendCheck.IsChecked = true;
                Assert.True(win.CurrentPlan.IncludeFrontend);
                Assert.True(win.FrontendOptionsPanel.IsEnabled);

                // Select all 6 frameworks and verify Angular locks JavaScript cleanly
                win.FwNextJs.IsChecked = true;
                Assert.Equal(FrontendFramework.NextJs, win.CurrentPlan.FrontendFramework);
                win.FwVueVite.IsChecked = true;
                Assert.Equal(FrontendFramework.VueVite, win.CurrentPlan.FrontendFramework);
                win.FwNuxt3.IsChecked = true;
                Assert.Equal(FrontendFramework.Nuxt3, win.CurrentPlan.FrontendFramework);
                win.FwAngular.IsChecked = true;
                Assert.Equal(FrontendFramework.Angular, win.CurrentPlan.FrontendFramework);
                Assert.False(win.LangJs.IsEnabled);
                Assert.Equal(Visibility.Visible, win.AngularTsNote.Visibility);
                win.FwSvelteVite.IsChecked = true;
                Assert.Equal(FrontendFramework.SvelteVite, win.CurrentPlan.FrontendFramework);
                Assert.True(win.LangJs.IsEnabled);
                Assert.Equal(Visibility.Collapsed, win.AngularTsNote.Visibility);
                win.FwReactVite.IsChecked = true;

                // All 3 styling pills
                win.StyleModernCss.IsChecked = true;
                Assert.Equal(StylingOption.ModernCustomCss, win.CurrentPlan.Styling);
                win.StyleCssModules.IsChecked = true;
                Assert.Equal(StylingOption.CssModules, win.CurrentPlan.Styling);
                win.StyleTailwind.IsChecked = true;
                Assert.Equal(StylingOption.TailwindCss, win.CurrentPlan.Styling);

                // Polyglot clients + .hcs operation validation
                win.CustomNodeClientCheck.IsChecked = true;
                win.CustomPythonFfiCheck.IsChecked = true;
                win.CustomC99FfiCheck.IsChecked = true;
                Assert.True(win.CurrentPlan.CustomConfig.IncludeNodeHeadlessClient);
                Assert.True(win.CurrentPlan.CustomConfig.IncludePythonFfiClient);
                Assert.True(win.CurrentPlan.CustomConfig.IncludeC99FfiClient);

                win.CustomOpsBox.Text = "Bad-Op-Name";
                Assert.False(win.NextBtn.IsEnabled);
                Assert.Equal(Visibility.Visible, win.CustomOpsErrorText.Visibility);

                win.CustomOpsBox.Text = "create_tx, get_tx, delete_tx";
                Assert.True(win.NextBtn.IsEnabled);
                Assert.Equal(Visibility.Collapsed, win.CustomOpsErrorText.Visibility);

                // === Step 7 (Ready Summary Cards & Console Toggle) ===
                win.NextBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent)); // -> Step 7
                Assert.Equal(7, win.CurrentStepNumber);
                Assert.Equal("Install Now", win.NextBtn.Content);
                Assert.Contains("CUSTOM MANUAL", win.SumWorkspaceText.Text);
                Assert.Contains("create_tx, get_tx, delete_tx", win.SumWorkspaceText.Text);
                Assert.Contains("0.0.0.0:4000", win.SumCoreText.Text);
                Assert.Contains("C99=Yes", win.SumFrontendText.Text);
                Assert.Contains("K8s=Y", win.SumSystemText.Text);
                Assert.Contains("DevC=Y", win.SumSystemText.Text);
                Assert.Contains("LEAST-PRIVILEGE USER MODE", win.SystemChangeNoticeTitle.Text);

                // Toggle Console Show/Hide button
                win.ShowDetailsBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal(Visibility.Collapsed, win.ConsoleContainer.Visibility);
                Assert.Equal("Show Console", win.ShowDetailsBtn.Content);
                win.ShowDetailsBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                Assert.Equal(Visibility.Visible, win.ConsoleContainer.Visibility);
                Assert.Equal("Hide Console", win.ShowDetailsBtn.Content);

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

        try
        {
            Assert.Null(staException);
        }
        finally
        {
            if (Directory.Exists(tempBase)) Directory.Delete(tempBase, recursive: true);
        }
    }

    private static void AssertNumericBoundary(
        MainWindow win,
        System.Windows.Controls.TextBox box,
        string belowMin,
        string exactMin,
        string exactMax,
        string aboveMax,
        string nonNumeric,
        string restoreValid)
    {
        box.Text = belowMin;
        Assert.False(win.NextBtn.IsEnabled, $"Expected Next disabled for {box.Name}={belowMin}");
        box.Text = exactMin;
        Assert.True(win.NextBtn.IsEnabled, $"Expected Next enabled for {box.Name}={exactMin}");
        box.Text = exactMax;
        Assert.True(win.NextBtn.IsEnabled, $"Expected Next enabled for {box.Name}={exactMax}");
        box.Text = aboveMax;
        Assert.False(win.NextBtn.IsEnabled, $"Expected Next disabled for {box.Name}={aboveMax}");
        box.Text = nonNumeric;
        Assert.False(win.NextBtn.IsEnabled, $"Expected Next disabled for {box.Name}={nonNumeric}");
        box.Text = restoreValid;
        Assert.True(win.NextBtn.IsEnabled, $"Expected Next restored for {box.Name}={restoreValid}");
    }

    [Fact]
    [Trait("Category", "LiveE2E")]
    public async Task LiveHealthAudit_ScenarioA_RecommendedHeadlessApiService_Passes()
    {
        var tempBase = Path.Combine(Path.GetTempPath(), $"hyperii_live_rec_api_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempBase);

        try
        {
            var plan = new InstallPlan
            {
                BaseDirectory = tempBase,
                ProjectName = "rec-api-audit",
                UseCase = ProjectUseCase.HeadlessApiService,
                Mode = SetupMode.Recommended,
                DemoProfile = SecurityDemoProfile.StandardStarter
            };
            SurveyAdvisor.ApplyRecommendations(plan);
            Assert.False(plan.IncludeFrontend);

            var logs = new List<string>();
            var outcome = await new InstallOrchestrator().ExecuteAsync(
                plan,
                null,
                new Progress<InstallLogEntry>(e => logs.Add(e.Formatted)));

            if (!outcome.Succeeded)
            {
                _output.WriteLine(string.Join(Environment.NewLine, logs.TakeLast(30)));
            }

            Assert.True(outcome.Succeeded, $"Scenario A failed: {outcome.SummaryMessage} | {outcome.ErrorDetails}");
            Assert.Null(outcome.FrontendDirectory);
            Assert.True(File.Exists(outcome.ManifestPath));
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "hyperii-install.log")));
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "hyperii.defense.profile.json")));
            Assert.True(Directory.Exists(Path.Combine(outcome.TargetDirectory, ".git")));

            using var manifestDoc = JsonDocument.Parse(await File.ReadAllTextAsync(outcome.ManifestPath));
            Assert.Equal("3.0.0", manifestDoc.RootElement.GetProperty("hyperIIVersion").GetString());
            Assert.Equal("api-service", manifestDoc.RootElement.GetProperty("preset").GetString());
            _output.WriteLine($"[PASS] Scenario A Recommended api-service completed in {outcome.ElapsedDuration:mm\\:ss}");
        }
        finally
        {
            await Task.Delay(250);
            if (Directory.Exists(tempBase))
            {
                try { Directory.Delete(tempBase, recursive: true); } catch { /* ignore */ }
            }
        }
    }

    [Fact]
    [Trait("Category", "LiveE2E")]
    public async Task LiveHealthAudit_ScenarioB_CustomManualFullEnterpriseStack_MySqlNatsK8sSvelteCargoAndPython_Passes()
    {
        var tempBase = Path.Combine(Path.GetTempPath(), $"hyperii_live_custom_full_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempBase);

        try
        {
            var plan = new InstallPlan
            {
                Mode = SetupMode.Custom,
                BaseDirectory = tempBase,
                ProjectName = "full-enterprise-audit",
                InstallRustBackend = true,
                InstallClientSdk = true,
                InstallSecurityMetadata = true,
                InitializeGitRepository = true,
                SaveInstallLogToProject = true,
                IncludeFrontend = true,
                FrontendFramework = FrontendFramework.SvelteVite,
                Styling = StylingOption.ModernCustomCss,
                Language = ScriptLanguage.TypeScript,
                InjectHyperIIDashboard = true,
                RunFrontendBuildCheck = true
            };

            plan.CustomConfig.Database = DatabaseBackend.MySql84;
            plan.CustomConfig.CacheBroker = CacheBrokerAddOn.NatsJetStream;
            plan.CustomConfig.Observability = ObservabilityStack.FullOtelGrafanaLgtm;
            plan.CustomConfig.TlsMode = TlsEdgeMode.NginxTls13Tunnel;
            plan.CustomConfig.BindHost = "0.0.0.0";
            plan.CustomConfig.ServerPort = 4545;
            plan.CustomConfig.MaxFrameSizeKb = 1024;
            plan.CustomConfig.RateLimitPerIdentityRps = 2000;
            plan.CustomConfig.MaxConcurrentConnections = 8192;
            plan.CustomConfig.WorkerThreads = 4;
            plan.CustomConfig.GenerateDockerfile = true;
            plan.CustomConfig.GenerateNginxConfig = true;
            plan.CustomConfig.GenerateKubernetesManifests = true;
            plan.CustomConfig.GenerateDevContainer = true;
            plan.CustomConfig.GenerateGitHubActionsCi = true;
            plan.CustomConfig.IncludeNodeHeadlessClient = true;
            plan.CustomConfig.IncludePythonFfiClient = true;
            plan.CustomConfig.IncludeC99FfiClient = true;
            plan.CustomConfig.CustomOperationsCsv = "create_tx, get_tx, delete_tx";

            var logs = new List<string>();
            var outcome = await new InstallOrchestrator().ExecuteAsync(
                plan,
                null,
                new Progress<InstallLogEntry>(e => logs.Add(e.Formatted)));

            if (!outcome.Succeeded)
            {
                _output.WriteLine(string.Join(Environment.NewLine, logs.TakeLast(40)));
            }

            Assert.True(outcome.Succeeded, $"Scenario B failed: {outcome.SummaryMessage} | {outcome.ErrorDetails}");
            var dir = outcome.TargetDirectory;

            // 1. Validate all generated JSON artifacts parse cleanly
            foreach (var relJson in new[]
                     {
                         "hyperii.install.manifest.json",
                         "hyperii.custom.blueprint.json",
                         "hyperii.defense.profile.json",
                         Path.Combine(".devcontainer", "devcontainer.json"),
                         Path.Combine("client-node", "package.json")
                     })
            {
                var full = Path.Combine(dir, relJson);
                Assert.True(File.Exists(full), $"Missing expected JSON file: {relJson}");
                using var _ = JsonDocument.Parse(await File.ReadAllTextAsync(full));
            }

            // 2. Verify MySQL 8.4 + NATS + Grafana + Nginx + K8s + C99 + .hcs contents
            var compose = await File.ReadAllTextAsync(Path.Combine(dir, "deploy", "docker-compose.yml"));
            Assert.Contains("mysql:8.4", compose);
            Assert.Contains("nats:2.10-alpine", compose);
            Assert.Contains("grafana/otel-lgtm", compose);
            Assert.Contains("nginx:1.27-alpine", compose);

            var k8s = await File.ReadAllTextAsync(Path.Combine(dir, "deploy", "k8s.yaml"));
            Assert.Contains("kind: Deployment", k8s);
            Assert.Contains("containerPort: 4545", k8s);

            var c99 = await File.ReadAllTextAsync(Path.Combine(dir, "client-c", "main.c"));
            Assert.Contains("int main(void)", c99);

            // 3. Verify REAL Rust cargo check against crates.io hyperii 3.0.0
            var runner = new ProcessRunner();
            var cargoRes = await runner.RunCaptureAsync("cargo", "check --manifest-path backend/Cargo.toml", dir, TimeSpan.FromMinutes(6));
            _output.WriteLine($"[Scenario B] cargo check exit={cargoRes.ExitCode}");
            if (cargoRes.ExitCode != 0)
            {
                _output.WriteLine(cargoRes.StdOut);
                _output.WriteLine(cargoRes.StdErr);
            }
            Assert.Equal(0, cargoRes.ExitCode);

            // 4. Verify Python syntax cleanly via py_compile if python is installed
            var pyProbe = await runner.RunCaptureAsync("python", "--version", dir, TimeSpan.FromSeconds(5));
            if (pyProbe.ExitCode == 0)
            {
                var pyCheck = await runner.RunCaptureAsync("python", "-m py_compile client-python/hyperii_ffi_client.py", dir, TimeSpan.FromSeconds(15));
                _output.WriteLine($"[Scenario B] python -m py_compile exit={pyCheck.ExitCode}");
                Assert.Equal(0, pyCheck.ExitCode);
            }

            _output.WriteLine($"[PASS] Scenario B Custom Manual Full Enterprise Stack (MySQL 8.4 + NATS + K8s + Svelte+Vite + Rust + Python + C99) verified in {outcome.ElapsedDuration:mm\\:ss}");
        }
        finally
        {
            await Task.Delay(300);
            if (Directory.Exists(tempBase))
            {
                try { Directory.Delete(tempBase, recursive: true); } catch { /* ignore */ }
            }
        }
    }
}
