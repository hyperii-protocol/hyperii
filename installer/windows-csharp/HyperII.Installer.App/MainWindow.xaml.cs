using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using HyperII.Installer.Core.Models;
using HyperII.Installer.Core.Services;
using Microsoft.Win32;

namespace HyperII.Installer.App;

public partial class MainWindow : Window
{
    private sealed record PreflightRow(
        string Name,
        string StatusBadge,
        string VersionOrStatus,
        Brush BadgeBg,
        Brush BadgeFg);

    private sealed record StepperItem(
        int StepNumber,
        string Title,
        string CircleText,
        Brush RowBackground,
        Brush RowBorder,
        Brush IndicatorBrush,
        Brush CircleBackground,
        Brush CircleBorder,
        Brush CircleForeground,
        Brush TitleForeground,
        FontWeight TitleWeight,
        Cursor StepCursor);

    private readonly InstallPlan _plan = new();
    private readonly EnvironmentInspector _inspector = new();
    private readonly InstallOrchestrator _orchestrator = new();
    private readonly StringBuilder _plainLogBuffer = new();
    private readonly DispatcherTimer _elapsedTimer = new() { Interval = TimeSpan.FromSeconds(1) };

    private EnvironmentReport? _envReport;
    private InstallOutcome? _outcome;
    private CancellationTokenSource? _installCts;
    private Stopwatch? _installStopwatch;
    private int _currentStep = 1;
    private int _highestVisitedStep = 1;
    private bool _isInstalling;
    private bool _installFinished;
    private bool _consoleVisible = true;
    private bool _isSyncingUi;
    private bool _isInitialized;

    internal InstallPlan CurrentPlan => _plan;
    internal int CurrentStepNumber => _currentStep;

    public MainWindow()
    {
        InitializeComponent();
        _elapsedTimer.Tick += (_, _) =>
        {
            if (_installStopwatch is not null)
            {
                ElapsedTimerText.Text = _installStopwatch.Elapsed.ToString(@"mm\:ss");
            }
        };

        LoadLicenseText();
        InitializeDefaults();
        _isInitialized = true;
        Loaded += async (_, _) => await RunPreflightScanAsync();
        RenderStep(animate: false, forward: true);
    }

    private (int Step, string Title)[] GetStepDefinitions()
    {
        var isCustom = _plan.Mode == SetupMode.Custom;
        return
        [
            (1, "Welcome"),
            (2, "License & System"),
            (3, "Project Survey"),
            (4, isCustom ? "Crates & 5-Layer Wire" : "Components"),
            (5, isCustom ? "Infra, DevOps & Path" : "Destination"),
            (6, isCustom ? "Polyglot, UI & .hcs" : "Frontend Stack"),
            (7, "Install"),
            (8, "Complete")
        ];
    }

    private void LoadLicenseText()
    {
        LicenseTextBox.Text = """
            HYPERII v3.1.0 GA — DUAL OPEN-SOURCE LICENSE (APACHE-2.0 OR MIT)
            Copyright (c) 2026 hyperii-protocol (hyperii-team)

            Permission is hereby granted, free of charge, to any person obtaining a copy of this
            software and associated documentation files (the "Software"), to deal in the Software
            without restriction, including without limitation the rights to use, copy, modify, merge,
            publish, distribute, sublicense, and/or sell copies of the Software, subject to the
            conditions of either the MIT License or the Apache License, Version 2.0, at your option.

            OFFICIAL OPEN-SOURCE ARTIFACTS INSTALLED BY THIS WIZARD:
            - Rust Core Workspace: crates.io/crates/hyperii (v3.1.0, #![forbid(unsafe_code)])
            - Browser WASM & TypeScript SDK: npmjs.com/package/@hyperii/client (v3.1.0, SLSA L3)
            - Optional Frontend Framework & Styling Toolchain fetched from official npm registries

            THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED.
            """;
    }

    private void InitializeDefaults()
    {
        _isSyncingUi = true;
        try
        {
            BaseDirBox.Text = _plan.BaseDirectory;
            ProjectNameBox.Text = _plan.ProjectName;
            SurveyAdvisor.ApplyRecommendations(_plan);
            SyncPlanToUi();
        }
        finally
        {
            _isSyncingUi = false;
        }

        var isAdmin = EnvironmentInspector.IsCurrentProcessAdministrator();
        if (isAdmin)
        {
            RailAdminText.Text = "✓ Administrator Elevated (UAC)";
        }
        else
        {
            RailAdminBadge.Background = new SolidColorBrush(Color.FromRgb(45, 32, 12));
            RailAdminBadge.BorderBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
            RailAdminText.Foreground = new SolidColorBrush(Color.FromRgb(253, 224, 71));
            RailAdminText.Text = "Standard User Mode (asInvoker)";
        }
    }

    private async Task RunPreflightScanAsync()
    {
        RefreshPreflightBtn.IsEnabled = false;
        PreflightSummaryText.Text = "Scanning...";
        PreflightItemsControl.ItemsSource = new[]
        {
            new PreflightRow(
                "Scanning system...",
                "RUNNING",
                "Checking Administrator, Node.js, npm, Rust, Git, hyperii-cli & registries",
                new SolidColorBrush(Color.FromRgb(224, 242, 254)),
                new SolidColorBrush(Color.FromRgb(3, 105, 161)))
        };

        try
        {
            _envReport = await _inspector.InspectAsync();
            var okBg = new SolidColorBrush(Color.FromRgb(220, 252, 231));
            var okFg = new SolidColorBrush(Color.FromRgb(22, 101, 52));
            var warnBg = new SolidColorBrush(Color.FromRgb(254, 243, 199));
            var warnFg = new SolidColorBrush(Color.FromRgb(146, 64, 14));
            var errBg = new SolidColorBrush(Color.FromRgb(254, 226, 226));
            var errFg = new SolidColorBrush(Color.FromRgb(185, 28, 28));

            var rows = _envReport.Tools.Select(t => new PreflightRow(
                t.Name,
                t.IsAvailable ? "✓ READY" : (t.RequiredForCore ? "✗ MISSING" : "• OPTIONAL"),
                t.VersionOrStatus,
                t.IsAvailable ? okBg : (t.RequiredForCore ? errBg : warnBg),
                t.IsAvailable ? okFg : (t.RequiredForCore ? errFg : warnFg))).ToList();

            rows.Add(new PreflightRow(
                "Official Registries",
                _envReport.RegistriesReachable ? "✓ ONLINE" : "! OFFLINE",
                _envReport.RegistryStatusText,
                _envReport.RegistriesReachable ? okBg : warnBg,
                _envReport.RegistriesReachable ? okFg : warnFg));

            PreflightItemsControl.ItemsSource = rows;

            var readyCount = _envReport.Tools.Count(t => t.IsAvailable);
            PreflightSummaryText.Text = $"{readyCount}/{_envReport.Tools.Count} Tools Ready";
            RailRegistryText.Text = _envReport.RegistriesReachable
                ? "● Registries Online (v3.1.0)"
                : "● Offline / Local Mode";

            var missingNode = !_envReport.Tools.First(t => t.Name == "Node.js").IsAvailable;
            var missingRust = !_envReport.Tools.First(t => t.Name == "Rust / Cargo").IsAvailable;
            var missingGit = !_envReport.Tools.First(t => t.Name == "Git").IsAvailable;

            AutoNodeCheck.Visibility = missingNode ? Visibility.Visible : Visibility.Collapsed;
            AutoRustCheck.Visibility = missingRust ? Visibility.Visible : Visibility.Collapsed;
            AutoGitCheck.Visibility = missingGit ? Visibility.Visible : Visibility.Collapsed;
            WingetFixPanel.Visibility = _envReport.HasWinget && (missingNode || missingRust || missingGit)
                ? Visibility.Visible
                : Visibility.Collapsed;

            ActionOpenVsCodeCheck.IsEnabled = _envReport.HasVsCode;
            ActionVsCodeLabel.Text = _envReport.HasVsCode
                ? "Open project workspace in Visual Studio Code"
                : "Open project workspace in Visual Studio Code (VS Code not detected)";
        }
        finally
        {
            RefreshPreflightBtn.IsEnabled = true;
            UpdateNavigationButtons();
        }
    }

    private void ApplyStep3ModeVisuals()
    {
        var isCustom = _plan.Mode == SetupMode.Custom;

        // Lock all 4 upper preset workload cards immediately when Custom Manual is chosen!
        UseCaseCardsPanel.IsEnabled = !isCustom;
        UseCaseCardsPanel.Opacity = isCustom ? 0.38 : 1.0;
        UseCaseLockedBadge.Visibility = isCustom ? Visibility.Visible : Visibility.Collapsed;

        SurveyProfileGroup.IsEnabled = !isCustom;
        SurveyProfileGroup.Opacity = isCustom ? 0.45 : 1.0;

        if (isCustom)
        {
            SurveyRecommendationBanner.BorderBrush = new SolidColorBrush(Color.FromRgb(124, 58, 237));
            SurveyPreviewHeader.Foreground = new SolidColorBrush(Color.FromRgb(196, 181, 253));
            SurveyPreviewHeader.Text = "CUSTOM ARCHITECT STUDIO UNLOCKED (STEPS 4–6)";
            SurveyPreviewText.Text =
                "Preset templates locked. Proceeding enters the full algorithmic HyperII v3.1.0 Custom Architecture Studio.";
            SurveyPreviewSubtext.Text =
                "Configure Rust crate features (client/server/ai-safety/routing/xdp/sim/bridge/ffi), 5-layer wire & runtime tuning, 8 enterprise DBs (PostgreSQL 18, MySQL 8.4, MariaDB 11.4, MongoDB 7, Oracle 23ai, SQLite), Redis/NATS/Kafka, K8s/Docker/DevContainer/Nginx/CI, polyglot Node/Python/C99 FFI clients, 6 frontend stacks & custom .hcs operations.";
        }
        else
        {
            SurveyRecommendationBanner.BorderBrush = new SolidColorBrush(Color.FromRgb(29, 107, 255));
            SurveyPreviewHeader.Foreground = new SolidColorBrush(Color.FromRgb(56, 189, 248));
            SurveyPreviewHeader.Text = "SMART ADVISOR RECOMMENDATION";
            SurveyPreviewText.Text = SurveyAdvisor.DescribeRecommendation(_plan);
            SurveyPreviewSubtext.Text = "All defaults remain 100% customizable on the upcoming Components & Frontend steps.";
        }
    }

    private void SyncPlanToUi()
    {
        var prevSync = _isSyncingUi;
        _isSyncingUi = true;
        try
        {
            CompRustBackendCheck.IsChecked = _plan.InstallRustBackend;
            CompClientSdkCheck.IsChecked = _plan.InstallClientSdk;
            CompSecurityMetaCheck.IsChecked = _plan.InstallSecurityMetadata;
            CompGitInitCheck.IsChecked = _plan.InitializeGitRepository;
            CompGlobalCliCheck.IsChecked = _plan.InstallGlobalCliAndPath;
            CompDesktopShortcutCheck.IsChecked = _plan.CreateDesktopShortcut;

            // Custom Manual Studio bindings
            var cfg = _plan.CustomConfig;
            CustomRustBackendCheck.IsChecked = _plan.InstallRustBackend;
            FeatClientCheck.IsChecked = cfg.FeatureClient;
            FeatServerCheck.IsChecked = cfg.FeatureServer;
            FeatAiSafetyCheck.IsChecked = cfg.FeatureAiSafety;
            FeatRoutingCheck.IsChecked = cfg.FeatureRouting;
            FeatXdpCheck.IsChecked = cfg.FeatureXdp;
            FeatSimCheck.IsChecked = cfg.FeatureSim;
            CrateBridgeCheck.IsChecked = cfg.IncludeBridgeCrate;
            CrateFfiCheck.IsChecked = cfg.IncludeFfiCrate;
            CustomTlsModeCombo.SelectedIndex = cfg.TlsMode == TlsEdgeMode.NginxTls13Tunnel ? 1 : 0;
            CustomBindHostCombo.SelectedIndex = cfg.BindHost switch
            {
                "0.0.0.0" => 1,
                "::1" => 2,
                _ => 0
            };
            CustomPortBox.Text = cfg.ServerPort.ToString();
            CustomMaxFrameCombo.SelectedIndex = cfg.MaxFrameSizeKb switch
            {
                <= 64 => 0,
                <= 256 => 1,
                <= 1024 => 2,
                _ => 3
            };
            CustomFlipTtlBox.Text = cfg.FlipLeaseTtlSeconds.ToString();
            CustomCcbfMsBox.Text = cfg.CcbfSyncIntervalMs.ToString();
            CustomRateLimitBox.Text = cfg.RateLimitPerIdentityRps.ToString();
            CustomMaxConnsBox.Text = cfg.MaxConcurrentConnections.ToString();
            CustomWorkersCombo.SelectedIndex = cfg.WorkerThreads switch
            {
                4 => 1,
                8 => 2,
                16 => 3,
                _ => 0
            };
            CustomCpcpCombo.SelectedIndex = (int)cfg.CpcpProfile;
            CustomTaintCombo.SelectedIndex = (int)cfg.TaintPolicy;
            CustomWasmAttenCheck.IsChecked = cfg.EnableOfflineWasmAttenuation;
            CustomHitlGateCheck.IsChecked = cfg.EnableHumanEnclaveGate;

            CustomDbCombo.SelectedIndex = (int)cfg.Database;
            CustomBrokerCombo.SelectedIndex = (int)cfg.CacheBroker;
            CustomObsCombo.SelectedIndex = (int)cfg.Observability;
            CustomDockerCheck.IsChecked = cfg.GenerateDockerfile;
            CustomNginxCheck.IsChecked = cfg.GenerateNginxConfig;
            CustomK8sCheck.IsChecked = cfg.GenerateKubernetesManifests;
            CustomDevContainerCheck.IsChecked = cfg.GenerateDevContainer;
            CustomCiCheck.IsChecked = cfg.GenerateGitHubActionsCi;
            CustomGitCheck.IsChecked = _plan.InitializeGitRepository;
            CustomGlobalCliCheck.IsChecked = _plan.InstallGlobalCliAndPath;
            CustomShortcutCheck.IsChecked = _plan.CreateDesktopShortcut;

            CustomNodeClientCheck.IsChecked = cfg.IncludeNodeHeadlessClient;
            CustomPythonFfiCheck.IsChecked = cfg.IncludePythonFfiClient;
            CustomC99FfiCheck.IsChecked = cfg.IncludeC99FfiClient;
            CustomOpsBox.Text = cfg.CustomOperationsCsv;

            IncludeFrontendCheck.IsChecked = _plan.IncludeFrontend;
            FrontendOptionsPanel.IsEnabled = _plan.IncludeFrontend;
            FrontendOptionsPanel.Opacity = _plan.IncludeFrontend ? 1.0 : 0.42;

            FwReactVite.IsChecked = _plan.FrontendFramework == FrontendFramework.ReactVite;
            FwNextJs.IsChecked = _plan.FrontendFramework == FrontendFramework.NextJs;
            FwVueVite.IsChecked = _plan.FrontendFramework == FrontendFramework.VueVite;
            FwNuxt3.IsChecked = _plan.FrontendFramework == FrontendFramework.Nuxt3;
            FwAngular.IsChecked = _plan.FrontendFramework == FrontendFramework.Angular;
            FwSvelteVite.IsChecked = _plan.FrontendFramework == FrontendFramework.SvelteVite;

            StyleTailwind.IsChecked = _plan.Styling == StylingOption.TailwindCss;
            StyleModernCss.IsChecked = _plan.Styling == StylingOption.ModernCustomCss;
            StyleCssModules.IsChecked = _plan.Styling == StylingOption.CssModules;

            LangTs.IsChecked = _plan.EffectiveLanguage == ScriptLanguage.TypeScript;
            LangJs.IsChecked = _plan.EffectiveLanguage == ScriptLanguage.JavaScript;
            LangJs.IsEnabled = _plan.FrontendFramework != FrontendFramework.Angular;
            AngularTsNote.Visibility = _plan.FrontendFramework == FrontendFramework.Angular ? Visibility.Visible : Visibility.Collapsed;

            InjectDashboardCheck.IsChecked = _plan.InjectHyperIIDashboard;
            RunBuildCheckBox.IsChecked = _plan.RunFrontendBuildCheck;
            ApplyStep3ModeVisuals();
        }
        finally
        {
            _isSyncingUi = prevSync;
        }

        UpdateEstimateAndDestinationPreview();
    }

    private void ReadUiIntoPlan()
    {
        if (_isSyncingUi) return;

        _plan.AutoInstallMissingNode = AutoNodeCheck.IsChecked == true;
        _plan.AutoInstallMissingRust = AutoRustCheck.IsChecked == true;
        _plan.AutoInstallMissingGit = AutoGitCheck.IsChecked == true;

        _plan.Mode = ModeCustomRadio.IsChecked == true ? SetupMode.Custom : SetupMode.Recommended;

        if (_plan.Mode == SetupMode.Custom)
        {
            var cfg = _plan.CustomConfig;
            _plan.InstallRustBackend = CustomRustBackendCheck.IsChecked == true;
            _plan.InstallClientSdk = true;
            _plan.InstallSecurityMetadata = true;
            _plan.SaveInstallLogToProject = true;
            _plan.InitializeGitRepository = CustomGitCheck.IsChecked == true;
            _plan.InstallGlobalCliAndPath = CustomGlobalCliCheck.IsChecked == true;
            _plan.CreateDesktopShortcut = CustomShortcutCheck.IsChecked == true;

            cfg.FeatureClient = FeatClientCheck.IsChecked == true;
            cfg.FeatureServer = FeatServerCheck.IsChecked == true;
            cfg.FeatureAiSafety = FeatAiSafetyCheck.IsChecked == true;
            cfg.FeatureRouting = FeatRoutingCheck.IsChecked == true;
            cfg.FeatureXdp = FeatXdpCheck.IsChecked == true;
            cfg.FeatureSim = FeatSimCheck.IsChecked == true;
            cfg.IncludeBridgeCrate = CrateBridgeCheck.IsChecked == true;
            cfg.IncludeFfiCrate = CrateFfiCheck.IsChecked == true;

            cfg.TlsMode = CustomTlsModeCombo.SelectedIndex == 1 ? TlsEdgeMode.NginxTls13Tunnel : TlsEdgeMode.NativeEndToEndXWing;
            cfg.BindHost = CustomBindHostCombo.SelectedIndex switch
            {
                1 => "0.0.0.0",
                2 => "::1",
                _ => "127.0.0.1"
            };
            cfg.ServerPort = int.TryParse(CustomPortBox.Text.Trim(), out var port) ? port : -1;
            cfg.MaxFrameSizeKb = CustomMaxFrameCombo.SelectedIndex switch
            {
                0 => 64,
                2 => 1024,
                3 => 16384,
                _ => 256
            };
            cfg.FlipLeaseTtlSeconds = int.TryParse(CustomFlipTtlBox.Text.Trim(), out var ttl) ? ttl : -1;
            cfg.CcbfSyncIntervalMs = int.TryParse(CustomCcbfMsBox.Text.Trim(), out var ccbf) ? ccbf : -1;
            cfg.RateLimitPerIdentityRps = int.TryParse(CustomRateLimitBox.Text.Trim(), out var rps) ? rps : -1;
            cfg.MaxConcurrentConnections = int.TryParse(CustomMaxConnsBox.Text.Trim(), out var maxConns) ? maxConns : -1;
            cfg.WorkerThreads = CustomWorkersCombo.SelectedIndex switch
            {
                1 => 4,
                2 => 8,
                3 => 16,
                _ => 0
            };
            cfg.CpcpProfile = (CpcpPriorityProfile)Math.Clamp(CustomCpcpCombo.SelectedIndex, 0, 2);
            cfg.TaintPolicy = (TaintPolicyMode)Math.Clamp(CustomTaintCombo.SelectedIndex, 0, 1);
            cfg.EnableOfflineWasmAttenuation = CustomWasmAttenCheck.IsChecked == true;
            cfg.EnableHumanEnclaveGate = CustomHitlGateCheck.IsChecked == true;

            cfg.Database = (DatabaseBackend)Math.Clamp(CustomDbCombo.SelectedIndex, 0, 7);
            cfg.CacheBroker = (CacheBrokerAddOn)Math.Clamp(CustomBrokerCombo.SelectedIndex, 0, 3);
            cfg.Observability = (ObservabilityStack)Math.Clamp(CustomObsCombo.SelectedIndex, 0, 2);
            cfg.GenerateDockerfile = CustomDockerCheck.IsChecked == true;
            cfg.GenerateNginxConfig = CustomNginxCheck.IsChecked == true;
            cfg.GenerateKubernetesManifests = CustomK8sCheck.IsChecked == true;
            cfg.GenerateDevContainer = CustomDevContainerCheck.IsChecked == true;
            cfg.GenerateGitHubActionsCi = CustomCiCheck.IsChecked == true;

            cfg.IncludeNodeHeadlessClient = CustomNodeClientCheck.IsChecked == true;
            cfg.IncludePythonFfiClient = CustomPythonFfiCheck.IsChecked == true;
            cfg.IncludeC99FfiClient = CustomC99FfiCheck.IsChecked == true;
            cfg.CustomOperationsCsv = CustomOpsBox.Text ?? string.Empty;
        }
        else
        {
            _plan.InstallRustBackend = CompRustBackendCheck.IsChecked == true;
            _plan.InstallClientSdk = CompClientSdkCheck.IsChecked == true;
            _plan.InstallSecurityMetadata = CompSecurityMetaCheck.IsChecked == true;
            _plan.SaveInstallLogToProject = CompSecurityMetaCheck.IsChecked == true;
            _plan.InitializeGitRepository = CompGitInitCheck.IsChecked == true;
            _plan.InstallGlobalCliAndPath = CompGlobalCliCheck.IsChecked == true;
            _plan.CreateDesktopShortcut = CompDesktopShortcutCheck.IsChecked == true;
        }

        _plan.ProjectName = ProjectNameBox.Text.Trim();
        _plan.BaseDirectory = BaseDirBox.Text.Trim();
        _plan.AllowOverwriteExisting = AllowOverwriteCheck.IsChecked == true;

        _plan.IncludeFrontend = IncludeFrontendCheck.IsChecked == true;
        _plan.FrontendFramework = FwNextJs.IsChecked == true ? FrontendFramework.NextJs
            : FwVueVite.IsChecked == true ? FrontendFramework.VueVite
            : FwNuxt3.IsChecked == true ? FrontendFramework.Nuxt3
            : FwAngular.IsChecked == true ? FrontendFramework.Angular
            : FwSvelteVite.IsChecked == true ? FrontendFramework.SvelteVite
            : FrontendFramework.ReactVite;

        _plan.Styling = StyleModernCss.IsChecked == true ? StylingOption.ModernCustomCss
            : StyleCssModules.IsChecked == true ? StylingOption.CssModules
            : StylingOption.TailwindCss;

        _plan.Language = LangJs.IsChecked == true && _plan.FrontendFramework != FrontendFramework.Angular
            ? ScriptLanguage.JavaScript
            : ScriptLanguage.TypeScript;

        _plan.InjectHyperIIDashboard = InjectDashboardCheck.IsChecked == true;
        _plan.RunFrontendBuildCheck = RunBuildCheckBox.IsChecked == true;
    }

    private void RefreshCustomSolverBanner()
    {
        if (_plan.Mode != SetupMode.Custom) return;

        var report = CustomArchitectureEngine.ResolveAndValidate(_plan);
        if (report.IsValid)
        {
            CustomSolverBanner.BorderBrush = new SolidColorBrush(Color.FromRgb(29, 107, 255));
            CustomSolverTitle.Foreground = new SolidColorBrush(Color.FromRgb(74, 222, 128));
            CustomSolverTitle.Text = $"✓ ALGORITHMIC CONSTRAINT SOLVER · VALID · {report.PlannedFiles.Count} ARTIFACTS (~{report.EstimatedDiskMb} MB)";

            var sb = new StringBuilder();
            sb.Append($"Resolved Cargo Features: [{string.Join(", ", report.ActiveCargoFeatures)}]");
            if (report.AutoResolutions.Count > 0)
            {
                sb.AppendLine();
                foreach (var a in report.AutoResolutions) sb.AppendLine($"• Auto-resolved: {a}");
            }
            if (report.Warnings.Count > 0)
            {
                if (report.AutoResolutions.Count == 0) sb.AppendLine();
                foreach (var w in report.Warnings) sb.AppendLine($"! Note: {w}");
            }
            CustomSolverDetails.Text = sb.ToString().TrimEnd();
            CustomOpsErrorText.Visibility = Visibility.Collapsed;
        }
        else
        {
            CustomSolverBanner.BorderBrush = new SolidColorBrush(Color.FromRgb(239, 68, 68));
            CustomSolverTitle.Foreground = new SolidColorBrush(Color.FromRgb(248, 113, 113));
            CustomSolverTitle.Text = $"✗ CONFIGURATION CONFLICT ({report.Errors.Count} ERROR(S))";
            CustomSolverDetails.Text = string.Join(Environment.NewLine, report.Errors.Select(e => $"• {e}"));

            var opErrors = report.Errors.Where(e => e.Contains(".hcs", StringComparison.OrdinalIgnoreCase)).ToList();
            CustomOpsErrorText.Visibility = opErrors.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            CustomOpsErrorText.Text = string.Join(" ", opErrors);
        }
    }

    private void RenderStep(bool animate, bool forward)
    {
        if (_currentStep > _highestVisitedStep)
        {
            _highestVisitedStep = _currentStep;
        }

        var isCustom = _plan.Mode == SetupMode.Custom;

        Step1Panel.Visibility = _currentStep == 1 ? Visibility.Visible : Visibility.Collapsed;
        Step2Panel.Visibility = _currentStep == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3Panel.Visibility = _currentStep == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4Panel.Visibility = _currentStep == 4 ? Visibility.Visible : Visibility.Collapsed;
        Step5Panel.Visibility = _currentStep == 5 ? Visibility.Visible : Visibility.Collapsed;
        Step6Panel.Visibility = _currentStep == 6 ? Visibility.Visible : Visibility.Collapsed;
        Step7Panel.Visibility = _currentStep == 7 ? Visibility.Visible : Visibility.Collapsed;
        Step8Panel.Visibility = _currentStep == 8 ? Visibility.Visible : Visibility.Collapsed;

        // Toggle Custom Manual Architect views cleanly across Steps 4, 5, and 6
        Step4RecommendedView.Visibility = isCustom ? Visibility.Collapsed : Visibility.Visible;
        Step4CustomArchitectView.Visibility = isCustom ? Visibility.Visible : Visibility.Collapsed;
        Step5CustomInfraPanel.Visibility = isCustom ? Visibility.Visible : Visibility.Collapsed;
        Step6CustomPolyglotPanel.Visibility = isCustom ? Visibility.Visible : Visibility.Collapsed;

        HeaderStepBadge.Text = isCustom && _currentStep is >= 4 and <= 6
            ? $"CUSTOM STUDIO · STEP {_currentStep} OF 8"
            : $"STEP {_currentStep} OF 8";

        (HeaderTitle.Text, HeaderSubtitle.Text) = _currentStep switch
        {
            1 => ("Welcome to HyperII v3.1.0", "Enterprise post-quantum, zero-copy, capability-secured full-stack provisioning."),
            2 => ("License Agreement & System Pre-Flight", "Accept the dual Apache-2.0 OR MIT license and verify local toolchains & registries."),
            3 => ("Smart Project Setup Survey", "Pick a Recommended preset or switch to Custom Manual to unlock the full Architect Studio."),
            4 => isCustom
                ? ("Custom Architect — Crates & 5-Layer Wire Studio", "Configure exact HyperII v3.1.0 Rust crate features and Layer 1–5 wire security parameters.")
                : ("Select Components & Features", "Fine-tune every HyperII v3.1.0 workspace module, Git init, and User PATH option."),
            5 => isCustom
                ? ("Custom Architect — Storage, DevOps & Destination", "Select persistence, OpenTelemetry/Grafana, Docker/Nginx/CI, and verify target drive capacity.")
                : ("Workspace Identity & Destination", "Configure your project slug, target drive capacity, and workspace folder layout."),
            6 => isCustom
                ? ("Custom Architect — Frontend, Polyglot Clients & .hcs", "Mix modern web frameworks with Node/Python clients and custom .hcs contract operations.")
                : ("Optional frontend/ Stack & Dashboard", "Provision a modern web framework pre-wired to @hyperii/client@3.1.0."),
            7 => (_isInstalling ? "Installing HyperII v3.1.0 Workspace" : "Review & Confirm Installation",
                  _isInstalling ? "Provisioning official v3.1.0 GA resources with live stage verification." : "Verify all selected options below and click Install Now to begin."),
            8 => (_outcome?.Succeeded == true ? "Setup Completed Successfully" : "Setup Interrupted",
                  _outcome?.Succeeded == true ? "Your HyperII v3.1.0 workspace is provisioned and verified." : "Review diagnostic details below or click Retry to run again."),
            _ => (string.Empty, string.Empty)
        };

        if (_currentStep is 4 or 5 or 6)
        {
            RefreshCustomSolverBanner();
            UpdateEstimateAndDestinationPreview();
        }

        if (_currentStep == 7 && !_isInstalling && !_installFinished)
        {
            ReadUiIntoPlan();
            ReadySummaryView.Visibility = Visibility.Visible;
            LiveProgressView.Visibility = Visibility.Collapsed;
            PopulateReadySummaryCards();
        }

        RebuildStepper();
        UpdateNavigationButtons();

        if (animate)
        {
            PlayStepTransition(forward);
        }
    }

    private void PlayStepTransition(bool forward)
    {
        var startX = forward ? 18.0 : -18.0;
        var slide = new DoubleAnimation(startX, 0, TimeSpan.FromMilliseconds(180))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        var fade = new DoubleAnimation(0.55, 1.0, TimeSpan.FromMilliseconds(180))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        StepSlideTransform.BeginAnimation(TranslateTransform.XProperty, slide);
        AnimatedContentHost.BeginAnimation(OpacityProperty, fade);
    }

    private void RebuildStepper()
    {
        var accentBrush = (Brush)FindResource("AngledAccentBrush");
        var transparent = Brushes.Transparent;
        var items = new List<StepperItem>();

        foreach (var (step, title) in GetStepDefinitions())
        {
            var isActive = step == _currentStep;
            var isDone = step < _currentStep || (_currentStep == 8 && _outcome?.Succeeded == true);
            var canJump = !_isInstalling && step <= _highestVisitedStep && step != _currentStep && _currentStep != 8;

            items.Add(new StepperItem(
                StepNumber: step,
                Title: title,
                CircleText: isDone && !isActive ? "✓" : step.ToString(),
                RowBackground: isActive ? new SolidColorBrush(Color.FromRgb(17, 24, 42)) : transparent,
                RowBorder: isActive ? new SolidColorBrush(Color.FromRgb(30, 58, 138)) : transparent,
                IndicatorBrush: isActive ? accentBrush : transparent,
                CircleBackground: isActive ? accentBrush
                    : isDone ? new SolidColorBrush(Color.FromRgb(22, 163, 74))
                    : new SolidColorBrush(Color.FromRgb(15, 23, 42)),
                CircleBorder: isActive ? new SolidColorBrush(Color.FromRgb(56, 189, 248))
                    : isDone ? new SolidColorBrush(Color.FromRgb(34, 197, 94))
                    : new SolidColorBrush(Color.FromRgb(51, 65, 85)),
                CircleForeground: isActive || isDone ? Brushes.White : new SolidColorBrush(Color.FromRgb(148, 163, 184)),
                TitleForeground: isActive ? Brushes.White
                    : isDone ? new SolidColorBrush(Color.FromRgb(203, 213, 225))
                    : new SolidColorBrush(Color.FromRgb(100, 116, 139)),
                TitleWeight: isActive ? FontWeights.SemiBold : FontWeights.Normal,
                StepCursor: canJump ? Cursors.Hand : Cursors.Arrow));
        }

        StepperControl.ItemsSource = items;
    }

    private void PopulateReadySummaryCards()
    {
        UpdateSystemChangeNoticeBanner();

        if (_plan.Mode == SetupMode.Custom)
        {
            var cfg = _plan.CustomConfig;
            var rep = CustomArchitectureEngine.ResolveAndValidate(_plan);

            SumWorkspaceText.Text =
                $"Project: {_plan.ProjectName} (CUSTOM MANUAL)\n" +
                $"Path: {Path.GetFullPath(_plan.TargetProjectDirectory)}\n" +
                $"Operations (.hcs): {string.Join(", ", cfg.ParseOperations())}";

            SumCoreText.Text =
                $"Features: [{string.Join(", ", rep.ActiveCargoFeatures)}]\n" +
                $"Bind: {cfg.BindHost}:{cfg.ServerPort} · {cfg.MaxFrameSizeKb} KiB · {cfg.RateLimitPerIdentityRps} rps\n" +
                $"L2/L4/L5: FLIP {cfg.FlipLeaseTtlSeconds}s · CCBF {cfg.CcbfSyncIntervalMs}ms · HITL={(cfg.EnableHumanEnclaveGate ? "ON" : "OFF")}";

            SumFrontendText.Text = _plan.IncludeFrontend
                ? $"Web UI: {_plan.FrontendStackDisplayName} ({_plan.StylingDisplayName}, {_plan.EffectiveLanguage})\n" +
                  $"Dashboard: {(_plan.InjectHyperIIDashboard ? "Dynamic HyperII Dashboard" : "Framework Default")}\n" +
                  $"Polyglot: Node={(cfg.IncludeNodeHeadlessClient ? "Yes" : "No")} · Py={(cfg.IncludePythonFfiClient ? "Yes" : "No")} · C99={(cfg.IncludeC99FfiClient ? "Yes" : "No")}"
                : $"Web UI: Skipped (Backend / Polyglot Focused)\n" +
                  $"Node={(cfg.IncludeNodeHeadlessClient ? "Yes" : "No")} · Python FFI={(cfg.IncludePythonFfiClient ? "Yes" : "No")}\n" +
                  $"C99 FFI={(cfg.IncludeC99FfiClient ? "Yes" : "No")}";

            SumSystemText.Text =
                $"DB: {CustomArchitectureConfig.GetDatabaseDisplayName(cfg.Database)}\n" +
                $"Broker / Obs: {cfg.CacheBroker} / {cfg.Observability}\n" +
                $"DevOps: Docker={(cfg.GenerateDockerfile ? "Y" : "N")} · K8s={(cfg.GenerateKubernetesManifests ? "Y" : "N")} · DevC={(cfg.GenerateDevContainer ? "Y" : "N")} · ~{rep.EstimatedDiskMb} MB";
            return;
        }

        SumWorkspaceText.Text =
            $"Project: {_plan.ProjectName}\n" +
            $"Preset: {_plan.PresetSlug} ({_plan.UseCase})\n" +
            $"Path: {Path.GetFullPath(_plan.TargetProjectDirectory)}";

        SumCoreText.Text =
            $"HyperII Baseline: v{InstallPlan.HyperIIVersion} GA\n" +
            $"Rust Backend: {(_plan.InstallRustBackend ? "Included (hyperii 3.1.0)" : "Contracts only")}\n" +
            $"WASM SDK: {(_plan.InstallClientSdk ? "@hyperii/client@3.1.0" : "Skipped")}";

        SumFrontendText.Text = _plan.IncludeFrontend
            ? $"Stack: {_plan.FrontendStackDisplayName}\n" +
              $"Styling / Lang: {_plan.StylingDisplayName} ({_plan.EffectiveLanguage})\n" +
              $"Dashboard: {(_plan.InjectHyperIIDashboard ? "Dynamic HyperII Dashboard" : "Framework Default")}"
            : "Frontend Folder: Skipped\nMode: Backend / CLI focused\nEstimated Footprint: Minimal";

        SumSystemText.Text =
            $"Est. Disk Size: ~{_plan.EstimatedSizeMb} MB\n" +
            $"Git Repo Init: {(_plan.InitializeGitRepository ? "Yes (main)" : "No")} · Build Check: {(_plan.RunFrontendBuildCheck ? "Yes" : "No")}\n" +
            $"Global CLI / PATH: {(_plan.InstallGlobalCliAndPath ? "Enabled (User PATH)" : "Not selected")}";
    }

    private void UpdateSystemChangeNoticeBanner()
    {
        var sysChanges = new List<string>();
        if (_plan.InstallGlobalCliAndPath)
        {
            sysChanges.Add("Global hyperii-cli installation + Windows Machine PATH entry (%USERPROFILE%\\.cargo\\bin)");
        }
        if (_plan.AutoInstallMissingNode) sysChanges.Add("winget install OpenJS.NodeJS.LTS");
        if (_plan.AutoInstallMissingRust) sysChanges.Add("winget install Rustlang.Rustup");
        if (_plan.AutoInstallMissingGit) sysChanges.Add("winget install Git.Git");

        if (sysChanges.Count > 0)
        {
            SystemChangeNoticeBorder.Background = new SolidColorBrush(Color.FromRgb(255, 251, 235));
            SystemChangeNoticeBorder.BorderBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
            SystemChangeNoticeTitle.Foreground = new SolidColorBrush(Color.FromRgb(146, 64, 14));
            SystemChangeNoticeTitle.Text = "SYSTEM-LEVEL CHANGES SELECTED (REVIEW BEFORE INSTALL)";
            SystemChangeNoticeText.Foreground = new SolidColorBrush(Color.FromRgb(120, 53, 15));
            SystemChangeNoticeText.Text =
                $"You explicitly enabled: {string.Join("; ", sysChanges)}. " +
                "All other files stay inside your project folder with zero telemetry or background services. " +
                "Uninstall cleanly anytime by deleting the project folder, running 'cargo uninstall hyperii-cli', and removing the optional PATH entry.";
        }
        else
        {
            SystemChangeNoticeBorder.Background = new SolidColorBrush(Color.FromRgb(239, 246, 255));
            SystemChangeNoticeBorder.BorderBrush = new SolidColorBrush(Color.FromRgb(191, 219, 254));
            SystemChangeNoticeTitle.Foreground = new SolidColorBrush(Color.FromRgb(29, 78, 216));
            SystemChangeNoticeTitle.Text = "WORKSPACE-ONLY INSTALLATION · ZERO SYSTEM PATH CHANGES";
            SystemChangeNoticeText.Foreground = new SolidColorBrush(Color.FromRgb(30, 58, 138));
            SystemChangeNoticeText.Text =
                "Files will be written strictly inside your selected project directory (no Machine PATH modifications, no winget installs, zero telemetry, zero background services). " +
                "Uninstall cleanly anytime simply by deleting the generated project folder.";
        }
    }

    private void UpdateEstimateAndDestinationPreview()
    {
        if (ResolvedPathText is null || ProjectNameBox is null || BaseDirBox is null) return;

        ReadUiIntoPlan();
        var modeTag = _plan.Mode == SetupMode.Custom ? "CUSTOM" : "PRESET";
        TitlebarEstimateBadge.Text = $"  ·  {modeTag}  ·  {_plan.SelectedComponentCount} items  ·  Est. ~{_plan.EstimatedSizeMb} MB";
        FooterStepIndicator.Text = $"Step {_currentStep} of 8  ·  {_plan.SelectedComponentCount} items  ·  Est. ~{_plan.EstimatedSizeMb} MB";

        try
        {
            ResolvedPathText.Text = $"Target: {Path.GetFullPath(_plan.TargetProjectDirectory)}";
        }
        catch
        {
            ResolvedPathText.Text = $"Target: {_plan.TargetProjectDirectory}";
        }

        WorkspaceTreePreviewText.Text = _plan.BuildWorkspaceTreePreview();

        var drive = EnvironmentInspector.GetDriveSpaceInfo(_plan.BaseDirectory, _plan.EstimatedSizeMb * 1024L * 1024L);
        if (drive is not null)
        {
            DriveSpaceTitleText.Text = $"Volume Capacity ({drive.DriveName}) — {drive.FormattedAvailable} free of {drive.FormattedTotal}";
            DriveSpaceNumbersText.Text = drive.HasSufficientSpace
                ? $"Required: ~{_plan.EstimatedSizeMb} MB ✓"
                : $"Insufficient space (~{_plan.EstimatedSizeMb} MB needed)";
            DriveSpaceNumbersText.Foreground = drive.HasSufficientSpace
                ? new SolidColorBrush(Color.FromRgb(22, 163, 74))
                : new SolidColorBrush(Color.FromRgb(220, 38, 38));
            DriveUsageBar.Value = drive.UsedPercent;
        }
        else
        {
            DriveSpaceTitleText.Text = "Volume Capacity";
            DriveSpaceNumbersText.Text = $"Required: ~{_plan.EstimatedSizeMb} MB";
            DriveUsageBar.Value = 0;
        }

        var (ok, err) = _plan.ValidateDestination();
        DestValidationBorder.Visibility = ok ? Visibility.Collapsed : Visibility.Visible;
        DestValidationText.Text = err ?? string.Empty;
        UpdateNavigationButtons();
    }

    private void UpdateNavigationButtons()
    {
        if (BackBtn is null || NextBtn is null || CancelBtn is null) return;

        BackBtn.Visibility = _currentStep == 8 ? Visibility.Collapsed : Visibility.Visible;
        CancelBtn.Visibility = _currentStep == 8 ? Visibility.Collapsed : Visibility.Visible;

        BackBtn.IsEnabled = _currentStep > 1 && !_isInstalling;
        CancelBtn.Content = _isInstalling ? "Abort" : "Cancel";

        if (_currentStep == 8)
        {
            NextBtn.Content = "Finish";
            NextBtn.IsEnabled = true;
            return;
        }

        if (_currentStep == 7)
        {
            NextBtn.Content = _isInstalling ? "Installing..." : "Install Now";
            NextBtn.IsEnabled = !_isInstalling;
            return;
        }

        NextBtn.Content = "Next →";
        var customValid = _plan.Mode != SetupMode.Custom || CustomArchitectureEngine.ResolveAndValidate(_plan).IsValid;
        NextBtn.IsEnabled = _currentStep switch
        {
            2 => AcceptLicenseCheck.IsChecked == true,
            4 => customValid,
            5 => _plan.ValidateDestination().IsValid && customValid,
            6 => customValid,
            _ => true
        };
    }

    private void UpdateStagePipeline(int activePhase, bool completedAll = false)
    {
        var pills = new[] { StagePill1, StagePill2, StagePill3, StagePill4, StagePill5 };
        var texts = new[] { StageText1, StageText2, StageText3, StageText4, StageText5 };
        var labels = new[] { "Pre-Flight", "HyperII Core", "Frontend", "Verify & Git", "Finalize" };

        for (var i = 0; i < pills.Length; i++)
        {
            var stageNum = i + 1;
            if (completedAll || stageNum < activePhase)
            {
                pills[i].Background = new SolidColorBrush(Color.FromRgb(220, 252, 231));
                pills[i].BorderBrush = new SolidColorBrush(Color.FromRgb(34, 197, 94));
                texts[i].Foreground = new SolidColorBrush(Color.FromRgb(22, 101, 52));
                texts[i].Text = $"✓ {labels[i]}";
            }
            else if (stageNum == activePhase)
            {
                pills[i].Background = new SolidColorBrush(Color.FromRgb(239, 246, 255));
                pills[i].BorderBrush = new SolidColorBrush(Color.FromRgb(29, 107, 255));
                texts[i].Foreground = new SolidColorBrush(Color.FromRgb(29, 78, 216));
                texts[i].Text = $"● {labels[i]}";
            }
            else
            {
                pills[i].Background = Brushes.White;
                pills[i].BorderBrush = new SolidColorBrush(Color.FromRgb(203, 213, 225));
                texts[i].Foreground = new SolidColorBrush(Color.FromRgb(100, 116, 139));
                texts[i].Text = $"{stageNum}. {labels[i]}";
            }
        }
    }

    private void AppendColoredLog(InstallLogEntry entry)
    {
        _plainLogBuffer.AppendLine(entry.Formatted);

        var color = entry.Level switch
        {
            "CMD" => Color.FromRgb(56, 189, 248),
            "OK" or "DONE" => Color.FromRgb(74, 222, 128),
            "WARN" => Color.FromRgb(251, 191, 36),
            "ERR" or "ERROR" => Color.FromRgb(248, 113, 113),
            _ => Color.FromRgb(203, 213, 225)
        };

        var p = new Paragraph { Margin = new Thickness(0, 0, 0, 2) };
        p.Inlines.Add(new Run($"[{entry.Timestamp:HH:mm:ss}] ") { Foreground = new SolidColorBrush(Color.FromRgb(100, 116, 139)) });
        p.Inlines.Add(new Run($"[{entry.Level}] ") { Foreground = new SolidColorBrush(color), FontWeight = FontWeights.Bold });
        p.Inlines.Add(new Run(entry.Message) { Foreground = new SolidColorBrush(entry.Level == "CMD" ? Color.FromRgb(224, 242, 254) : Color.FromRgb(226, 232, 240)) });

        LiveLogConsole.Document.Blocks.Add(p);
        LiveLogConsole.ScrollToEnd();
    }

    private void OnMinimizeClick(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void OnMaxRestoreClick(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        MaxRestoreBtn.Content = WindowState == WindowState.Maximized ? "❐" : "▢";
    }

    private void OnExportProfileClick(object sender, RoutedEventArgs e)
    {
        ReadUiIntoPlan();
        var dlg = new SaveFileDialog
        {
            Title = "Export HyperII Custom Architect Profile JSON",
            FileName = $"{_plan.ProjectName}-hyperii-profile.json",
            Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*"
        };

        if (dlg.ShowDialog(this) == true)
        {
            File.WriteAllText(dlg.FileName, CustomArchitectureEngine.ExportProfileJson(_plan.CustomConfig), Encoding.UTF8);
        }
    }

    private void OnImportProfileClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "Import HyperII Custom Architect Profile JSON",
            Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*"
        };

        if (dlg.ShowDialog(this) == true)
        {
            try
            {
                var loaded = CustomArchitectureEngine.ImportProfileJson(File.ReadAllText(dlg.FileName, Encoding.UTF8));
                CopyCustomConfig(loaded, _plan.CustomConfig);
                SyncPlanToUi();
                RefreshCustomSolverBanner();
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not import profile JSON: {ex.Message}", "Invalid Profile", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }

    private static void CopyCustomConfig(CustomArchitectureConfig src, CustomArchitectureConfig dst)
    {
        dst.FeatureClient = src.FeatureClient;
        dst.FeatureServer = src.FeatureServer;
        dst.FeatureAiSafety = src.FeatureAiSafety;
        dst.FeatureRouting = src.FeatureRouting;
        dst.FeatureXdp = src.FeatureXdp;
        dst.FeatureSim = src.FeatureSim;
        dst.IncludeBridgeCrate = src.IncludeBridgeCrate;
        dst.IncludeFfiCrate = src.IncludeFfiCrate;
        dst.TlsMode = src.TlsMode;
        dst.BindHost = src.BindHost;
        dst.ServerPort = src.ServerPort;
        dst.FlipLeaseTtlSeconds = src.FlipLeaseTtlSeconds;
        dst.CcbfSyncIntervalMs = src.CcbfSyncIntervalMs;
        dst.MaxFrameSizeKb = src.MaxFrameSizeKb;
        dst.RateLimitPerIdentityRps = src.RateLimitPerIdentityRps;
        dst.MaxConcurrentConnections = src.MaxConcurrentConnections;
        dst.WorkerThreads = src.WorkerThreads;
        dst.CpcpProfile = src.CpcpProfile;
        dst.TaintPolicy = src.TaintPolicy;
        dst.EnableOfflineWasmAttenuation = src.EnableOfflineWasmAttenuation;
        dst.EnableHumanEnclaveGate = src.EnableHumanEnclaveGate;
        dst.Database = src.Database;
        dst.CacheBroker = src.CacheBroker;
        dst.Observability = src.Observability;
        dst.GenerateDockerfile = src.GenerateDockerfile;
        dst.GenerateNginxConfig = src.GenerateNginxConfig;
        dst.GenerateKubernetesManifests = src.GenerateKubernetesManifests;
        dst.GenerateDevContainer = src.GenerateDevContainer;
        dst.GenerateGitHubActionsCi = src.GenerateGitHubActionsCi;
        dst.IncludeNodeHeadlessClient = src.IncludeNodeHeadlessClient;
        dst.IncludePythonFfiClient = src.IncludePythonFfiClient;
        dst.IncludeC99FfiClient = src.IncludeC99FfiClient;
        dst.CustomOperationsCsv = src.CustomOperationsCsv;
    }

    private void OnStepperItemClick(object sender, RoutedEventArgs e)
    {
        if (_isInstalling || _currentStep == 8) return;
        if (sender is Button { Tag: int targetStep } && targetStep <= _highestVisitedStep && targetStep != _currentStep)
        {
            var forward = targetStep > _currentStep;
            ReadUiIntoPlan();
            _currentStep = targetStep;
            RenderStep(animate: true, forward: forward);
        }
    }

    private void OnLicenseChanged(object sender, RoutedEventArgs e) => UpdateNavigationButtons();

    private async void OnRefreshPreflightClick(object sender, RoutedEventArgs e) => await RunPreflightScanAsync();

    private void OnSurveyChanged(object sender, RoutedEventArgs e)
    {
        if (!_isInitialized || _isSyncingUi) return;

        _plan.UseCase = SurveyApiRadio.IsChecked == true ? ProjectUseCase.HeadlessApiService
            : SurveyAiRadio.IsChecked == true ? ProjectUseCase.AiAgentEnclave
            : SurveyCliRadio.IsChecked == true ? ProjectUseCase.CliAutomationTool
            : ProjectUseCase.FullStackWebApp;

        _plan.Mode = ModeCustomRadio.IsChecked == true ? SetupMode.Custom : SetupMode.Recommended;
        _plan.DemoProfile = ProfileStandardRadio.IsChecked == true ? SecurityDemoProfile.StandardStarter : SecurityDemoProfile.FullDemoPack;

        if (_plan.Mode == SetupMode.Recommended)
        {
            SurveyAdvisor.ApplyRecommendations(_plan);
            SyncPlanToUi();
        }
        else
        {
            ApplyStep3ModeVisuals();
            UpdateEstimateAndDestinationPreview();
        }

        RebuildStepper();
    }

    private void OnCustomArchitectChanged(object sender, RoutedEventArgs e)
    {
        if (!_isInitialized || _isSyncingUi) return;
        ReadUiIntoPlan();
        RefreshCustomSolverBanner();
        UpdateEstimateAndDestinationPreview();
    }

    private void OnCustomArchitectSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_isInitialized || _isSyncingUi) return;
        ReadUiIntoPlan();
        RefreshCustomSolverBanner();
        UpdateEstimateAndDestinationPreview();
    }

    private void OnCustomArchitectTextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isInitialized || _isSyncingUi) return;
        ReadUiIntoPlan();
        RefreshCustomSolverBanner();
        UpdateEstimateAndDestinationPreview();
    }

    private void OnComponentOptionChanged(object sender, RoutedEventArgs e)
    {
        if (!_isInitialized || _isSyncingUi) return;
        UpdateEstimateAndDestinationPreview();
    }

    private void OnDestinationChanged(object sender, RoutedEventArgs e)
    {
        if (!_isInitialized || _isSyncingUi) return;
        UpdateEstimateAndDestinationPreview();
    }

    private void OnBrowseFolderClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Select Parent Folder for Your HyperII v3.1.0 Workspace",
            InitialDirectory = Directory.Exists(BaseDirBox.Text)
                ? BaseDirBox.Text
                : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        };

        if (dialog.ShowDialog(this) == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            BaseDirBox.Text = dialog.FolderName;
            UpdateEstimateAndDestinationPreview();
        }
    }

    private void OnFrontendToggleChanged(object sender, RoutedEventArgs e)
    {
        if (FrontendOptionsPanel is null) return;
        var enabled = IncludeFrontendCheck.IsChecked == true;
        FrontendOptionsPanel.IsEnabled = enabled;
        FrontendOptionsPanel.Opacity = enabled ? 1.0 : 0.42;
        if (_isInitialized && !_isSyncingUi)
        {
            ReadUiIntoPlan();
            RefreshCustomSolverBanner();
            UpdateEstimateAndDestinationPreview();
        }
    }

    private void OnFrameworkChanged(object sender, RoutedEventArgs e)
    {
        if (!_isInitialized || _isSyncingUi) return;
        var isAngular = FwAngular.IsChecked == true;
        if (isAngular)
        {
            LangTs.IsChecked = true;
            LangJs.IsEnabled = false;
            AngularTsNote.Visibility = Visibility.Visible;
        }
        else
        {
            LangJs.IsEnabled = true;
            AngularTsNote.Visibility = Visibility.Collapsed;
        }
        ReadUiIntoPlan();
        RefreshCustomSolverBanner();
        UpdateEstimateAndDestinationPreview();
    }

    private void OnToggleDetailsClick(object sender, RoutedEventArgs e)
    {
        _consoleVisible = !_consoleVisible;
        ConsoleContainer.Visibility = _consoleVisible ? Visibility.Visible : Visibility.Collapsed;
        ShowDetailsBtn.Content = _consoleVisible ? "Hide Console" : "Show Console";
    }

    private void OnCopyLogClick(object sender, RoutedEventArgs e)
    {
        try
        {
            Clipboard.SetText(_plainLogBuffer.ToString());
        }
        catch
        {
            // Clipboard may be locked by another process.
        }
    }

    private void OnSaveLogClick(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog
        {
            Title = "Save HyperII Installation Log",
            FileName = $"hyperii-install-{_plan.ProjectName}.log",
            Filter = "Log Files (*.log;*.txt)|*.log;*.txt|All Files (*.*)|*.*"
        };

        if (dlg.ShowDialog(this) == true)
        {
            File.WriteAllText(dlg.FileName, _plainLogBuffer.ToString(), Encoding.UTF8);
        }
    }

    private void OnCopyPathClick(object sender, RoutedEventArgs e)
    {
        if (_outcome is null) return;
        try
        {
            Clipboard.SetText(_outcome.TargetDirectory);
            CopyPathBtn.Content = "Copied ✓";
        }
        catch
        {
            // Ignore clipboard error.
        }
    }

    private async void OnRetryInstallClick(object sender, RoutedEventArgs e)
    {
        _currentStep = 7;
        _installFinished = false;
        RenderStep(animate: true, forward: false);
        await StartInstallationAsync();
    }

    private void OnBackClick(object sender, RoutedEventArgs e)
    {
        if (_currentStep > 1 && !_isInstalling)
        {
            ReadUiIntoPlan();
            _currentStep--;
            RenderStep(animate: true, forward: false);
        }
    }

    private async void OnNextClick(object sender, RoutedEventArgs e)
    {
        if (_currentStep == 8)
        {
            ExecutePostInstallActions();
            Close();
            return;
        }

        if (_currentStep == 7)
        {
            await StartInstallationAsync();
            return;
        }

        if (_currentStep == 5)
        {
            UpdateEstimateAndDestinationPreview();
            if (!_plan.ValidateDestination().IsValid)
            {
                return;
            }
        }

        ReadUiIntoPlan();
        if (_plan.Mode == SetupMode.Custom && _currentStep is 4 or 5 or 6)
        {
            var rep = CustomArchitectureEngine.ResolveAndValidate(_plan);
            if (!rep.IsValid)
            {
                RefreshCustomSolverBanner();
                return;
            }
        }

        _currentStep++;
        RenderStep(animate: true, forward: true);
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        if (_isInstalling)
        {
            var confirm = MessageBox.Show(
                "Abort the active HyperII v3.1.0 installation?",
                "Abort Installation",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (confirm == MessageBoxResult.Yes)
            {
                _installCts?.Cancel();
            }
            return;
        }

        if (_currentStep == 8)
        {
            Close();
            return;
        }

        var exitConfirm = MessageBox.Show(
            "Exit the HyperII v3.1.0 Smart Setup Wizard?",
            "Cancel Setup",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (exitConfirm == MessageBoxResult.Yes)
        {
            Close();
        }
    }

    private async Task StartInstallationAsync()
    {
        ReadUiIntoPlan();
        _isInstalling = true;
        _installFinished = false;
        _installCts = new CancellationTokenSource();
        _plainLogBuffer.Clear();
        LiveLogConsole.Document.Blocks.Clear();

        ReadySummaryView.Visibility = Visibility.Collapsed;
        LiveProgressView.Visibility = Visibility.Visible;
        InstallProgressBar.Value = 4;
        ProgressPercentText.Text = "4%";
        ElapsedTimerText.Text = "00:00";
        UpdateStagePipeline(1);

        _installStopwatch = Stopwatch.StartNew();
        _elapsedTimer.Start();
        RenderStep(animate: false, forward: true);

        var progress = new Progress<InstallProgressReport>(rep =>
        {
            InstallProgressBar.Value = rep.Percent;
            ProgressPercentText.Text = $"{rep.Percent}%";
            ProgressPhaseText.Text = rep.PhaseTitle;
            ProgressActionText.Text = rep.CurrentAction;
            UpdateStagePipeline(rep.PhaseIndex, completedAll: rep.Percent >= 100);
        });

        var log = new Progress<InstallLogEntry>(AppendColoredLog);

        _outcome = await Task.Run(() => _orchestrator.ExecuteAsync(_plan, progress, log, _installCts.Token));

        _elapsedTimer.Stop();
        _installStopwatch.Stop();
        _isInstalling = false;
        _installFinished = true;
        _installCts.Dispose();
        _installCts = null;

        PopulateFinishPage(_outcome);
        _currentStep = 8;
        RenderStep(animate: true, forward: true);
    }

    private void PopulateFinishPage(InstallOutcome outcome)
    {
        var items = new ObservableCollection<string>();
        FinishPathText.Text = outcome.TargetDirectory;
        CopyPathBtn.Content = "Copy Path";
        FinishTimeText.Text = $"Elapsed {outcome.ElapsedDuration:mm\\:ss}";

        if (outcome.Succeeded)
        {
            FinishHeroCard.Background = new SolidColorBrush(Color.FromRgb(11, 31, 22));
            FinishHeroCard.BorderBrush = new SolidColorBrush(Color.FromRgb(34, 197, 94));
            FinishTimeBadge.Background = new SolidColorBrush(Color.FromRgb(20, 83, 45));
            FinishTimeText.Foreground = new SolidColorBrush(Color.FromRgb(187, 247, 208));
            FinishTitle.Text = $"HyperII v{InstallPlan.HyperIIVersion} Workspace Ready";
            FinishSubtitle.Text = outcome.SummaryMessage;

            foreach (var m in outcome.CompletedMilestones)
            {
                items.Add($"✓  {m}");
            }

            PostActionsPanel.Visibility = Visibility.Visible;
            RetryBarPanel.Visibility = Visibility.Collapsed;
            var hasFrontend = !string.IsNullOrWhiteSpace(outcome.FrontendDirectory) && Directory.Exists(outcome.FrontendDirectory);
            ActionLaunchDevCheck.Visibility = hasFrontend ? Visibility.Visible : Visibility.Collapsed;
            ActionLaunchDevCheck.IsChecked = hasFrontend;
        }
        else
        {
            FinishHeroCard.Background = new SolidColorBrush(Color.FromRgb(45, 14, 18));
            FinishHeroCard.BorderBrush = new SolidColorBrush(Color.FromRgb(239, 68, 68));
            FinishTimeBadge.Background = new SolidColorBrush(Color.FromRgb(127, 29, 29));
            FinishTimeText.Foreground = new SolidColorBrush(Color.FromRgb(254, 202, 202));
            FinishTitle.Text = "HyperII Setup Did Not Complete";
            FinishSubtitle.Text = outcome.SummaryMessage;

            foreach (var m in outcome.CompletedMilestones)
            {
                items.Add($"✓  {m}");
            }
            if (!string.IsNullOrWhiteSpace(outcome.ErrorDetails))
            {
                items.Add($"✗  {outcome.ErrorDetails}");
            }

            PostActionsPanel.Visibility = Visibility.Collapsed;
            RetryBarPanel.Visibility = Visibility.Visible;
        }

        MilestonesList.ItemsSource = items;
    }

    private void ExecutePostInstallActions()
    {
        if (_outcome is null || !_outcome.Succeeded) return;

        if (ActionOpenExplorerCheck.IsChecked == true && Directory.Exists(_outcome.TargetDirectory))
        {
            TryStartShell("explorer.exe", $"\"{_outcome.TargetDirectory}\"");
        }

        if (ActionOpenVsCodeCheck.IsChecked == true && _envReport?.HasVsCode == true)
        {
            TryStartShell("cmd.exe", $"/c code \"{_outcome.TargetDirectory}\"");
        }

        if (ActionLaunchDevCheck.IsChecked == true && !string.IsNullOrWhiteSpace(_outcome.FrontendDirectory) && Directory.Exists(_outcome.FrontendDirectory))
        {
            TryStartShell("cmd.exe", $"/k \"cd /d \"{_outcome.FrontendDirectory}\" && npm run dev\"");
        }
    }

    private static void TryStartShell(string fileName, string arguments)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true
            });
        }
        catch
        {
            // Non-fatal post-install launch attempt.
        }
    }
}
