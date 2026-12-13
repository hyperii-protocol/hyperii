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

    private static readonly (int Step, string Title)[] StepDefinitions =
    [
        (1, "Welcome"),
        (2, "License & System"),
        (3, "Project Survey"),
        (4, "Components"),
        (5, "Destination"),
        (6, "Frontend Stack"),
        (7, "Install"),
        (8, "Complete")
    ];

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
        Loaded += async (_, _) => await RunPreflightScanAsync();
        RenderStep(animate: false, forward: true);
    }

    private void LoadLicenseText()
    {
        LicenseTextBox.Text = """
            HYPERII v3.0.0 GA — DUAL OPEN-SOURCE LICENSE (APACHE-2.0 OR MIT)
            Copyright (c) 2026 HyperII Protocol Working Group

            Permission is hereby granted, free of charge, to any person obtaining a copy of this
            software and associated documentation files (the "Software"), to deal in the Software
            without restriction, including without limitation the rights to use, copy, modify, merge,
            publish, distribute, sublicense, and/or sell copies of the Software, subject to the
            conditions of either the MIT License or the Apache License, Version 2.0, at your option.

            OFFICIAL OPEN-SOURCE ARTIFACTS INSTALLED BY THIS WIZARD:
            - Rust Core Workspace: crates.io/crates/hyperii (v3.0.0, #![forbid(unsafe_code)])
            - Browser WASM & TypeScript SDK: npmjs.com/package/@hyperii/client (v3.0.0, SLSA L3)
            - Optional Frontend Framework & Styling Toolchain fetched from official npm registries

            THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED.
            """;
    }

    private void InitializeDefaults()
    {
        BaseDirBox.Text = _plan.BaseDirectory;
        ProjectNameBox.Text = _plan.ProjectName;
        SurveyAdvisor.ApplyRecommendations(_plan);
        SyncPlanToUi();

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
            RailAdminText.Text = "! Standard User Context";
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
                ? "● Registries Online (v3.0.0)"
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

    private void SyncPlanToUi()
    {
        CompRustBackendCheck.IsChecked = _plan.InstallRustBackend;
        CompClientSdkCheck.IsChecked = _plan.InstallClientSdk;
        CompSecurityMetaCheck.IsChecked = _plan.InstallSecurityMetadata;
        CompGitInitCheck.IsChecked = _plan.InitializeGitRepository;
        CompGlobalCliCheck.IsChecked = _plan.InstallGlobalCliAndPath;
        CompDesktopShortcutCheck.IsChecked = _plan.CreateDesktopShortcut;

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
        SurveyPreviewText.Text = SurveyAdvisor.DescribeRecommendation(_plan);
        UpdateEstimateAndDestinationPreview();
    }

    private void ReadUiIntoPlan()
    {
        _plan.AutoInstallMissingNode = AutoNodeCheck.IsChecked == true;
        _plan.AutoInstallMissingRust = AutoRustCheck.IsChecked == true;
        _plan.AutoInstallMissingGit = AutoGitCheck.IsChecked == true;

        _plan.InstallRustBackend = CompRustBackendCheck.IsChecked == true;
        _plan.InstallClientSdk = CompClientSdkCheck.IsChecked == true;
        _plan.InstallSecurityMetadata = CompSecurityMetaCheck.IsChecked == true;
        _plan.SaveInstallLogToProject = CompSecurityMetaCheck.IsChecked == true;
        _plan.InitializeGitRepository = CompGitInitCheck.IsChecked == true;
        _plan.InstallGlobalCliAndPath = CompGlobalCliCheck.IsChecked == true;
        _plan.CreateDesktopShortcut = CompDesktopShortcutCheck.IsChecked == true;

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

    private void RenderStep(bool animate, bool forward)
    {
        if (_currentStep > _highestVisitedStep)
        {
            _highestVisitedStep = _currentStep;
        }

        Step1Panel.Visibility = _currentStep == 1 ? Visibility.Visible : Visibility.Collapsed;
        Step2Panel.Visibility = _currentStep == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3Panel.Visibility = _currentStep == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4Panel.Visibility = _currentStep == 4 ? Visibility.Visible : Visibility.Collapsed;
        Step5Panel.Visibility = _currentStep == 5 ? Visibility.Visible : Visibility.Collapsed;
        Step6Panel.Visibility = _currentStep == 6 ? Visibility.Visible : Visibility.Collapsed;
        Step7Panel.Visibility = _currentStep == 7 ? Visibility.Visible : Visibility.Collapsed;
        Step8Panel.Visibility = _currentStep == 8 ? Visibility.Visible : Visibility.Collapsed;

        HeaderStepBadge.Text = $"STEP {_currentStep} OF 8";
        (HeaderTitle.Text, HeaderSubtitle.Text) = _currentStep switch
        {
            1 => ("Welcome to HyperII v3.0.0", "Enterprise post-quantum, zero-copy, capability-secured full-stack provisioning."),
            2 => ("License Agreement & System Pre-Flight", "Accept the dual Apache-2.0 OR MIT license and verify local toolchains & registries."),
            3 => ("Smart Project Setup Survey", "Select your target workload so the wizard pre-configures optimal defaults."),
            4 => ("Select Components & Features", "Fine-tune every HyperII v3.0.0 workspace module, Git init, and System PATH option."),
            5 => ("Workspace Identity & Destination", "Configure your project slug, target drive capacity, and workspace folder layout."),
            6 => ("Optional frontend/ Stack & Dashboard", "Provision a modern web framework pre-wired to @hyperii/client@3.0.0."),
            7 => (_isInstalling ? "Installing HyperII v3.0.0 Workspace" : "Review & Confirm Installation",
                  _isInstalling ? "Provisioning official v3.0.0 GA resources with live stage verification." : "Verify all selected options below and click Install Now to begin."),
            8 => (_outcome?.Succeeded == true ? "Setup Completed Successfully" : "Setup Interrupted",
                  _outcome?.Succeeded == true ? "Your HyperII v3.0.0 workspace is provisioned and verified." : "Review diagnostic details below or click Retry to run again."),
            _ => (string.Empty, string.Empty)
        };

        FooterStepIndicator.Text = $"Step {_currentStep} of 8  ·  {_plan.SelectedComponentCount} components  ·  Est. ~{_plan.EstimatedSizeMb} MB";

        if (_currentStep == 5)
        {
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

        foreach (var (step, title) in StepDefinitions)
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
        SumWorkspaceText.Text =
            $"Project: {_plan.ProjectName}\n" +
            $"Preset: {_plan.PresetSlug} ({_plan.UseCase})\n" +
            $"Path: {Path.GetFullPath(_plan.TargetProjectDirectory)}";

        SumCoreText.Text =
            $"HyperII Baseline: v{InstallPlan.HyperIIVersion} GA\n" +
            $"Rust Backend: {(_plan.InstallRustBackend ? "Included (hyperii 3.0.0)" : "Contracts only")}\n" +
            $"WASM SDK: {(_plan.InstallClientSdk ? "@hyperii/client@3.0.0" : "Skipped")}";

        SumFrontendText.Text = _plan.IncludeFrontend
            ? $"Stack: {_plan.FrontendStackDisplayName}\n" +
              $"Styling / Lang: {_plan.StylingDisplayName} ({_plan.EffectiveLanguage})\n" +
              $"Dashboard: {(_plan.InjectHyperIIDashboard ? "Dynamic HyperII Dashboard" : "Framework Default")}"
            : "Frontend Folder: Skipped\nMode: Backend / CLI focused\nEstimated Footprint: Minimal";

        SumSystemText.Text =
            $"Est. Disk Size: ~{_plan.EstimatedSizeMb} MB\n" +
            $"Git Repo Init: {(_plan.InitializeGitRepository ? "Yes (main)" : "No")} · Build Check: {(_plan.RunFrontendBuildCheck ? "Yes" : "No")}\n" +
            $"Global CLI / PATH: {(_plan.InstallGlobalCliAndPath ? "Enabled (Admin)" : "Not selected")}";
    }

    private void UpdateEstimateAndDestinationPreview()
    {
        if (ResolvedPathText is null || ProjectNameBox is null || BaseDirBox is null) return;

        ReadUiIntoPlan();
        TitlebarEstimateBadge.Text = $"  ·  {_plan.SelectedComponentCount} components  ·  Est. ~{_plan.EstimatedSizeMb} MB";
        FooterStepIndicator.Text = $"Step {_currentStep} of 8  ·  {_plan.SelectedComponentCount} components  ·  Est. ~{_plan.EstimatedSizeMb} MB";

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
        NextBtn.IsEnabled = _currentStep switch
        {
            2 => AcceptLicenseCheck.IsChecked == true,
            5 => _plan.ValidateDestination().IsValid,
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
        if (!IsLoaded) return;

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
            SurveyPreviewText.Text = SurveyAdvisor.DescribeRecommendation(_plan);
        }
    }

    private void OnComponentOptionChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        UpdateEstimateAndDestinationPreview();
    }

    private void OnDestinationChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        UpdateEstimateAndDestinationPreview();
    }

    private void OnBrowseFolderClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Select Parent Folder for Your HyperII v3.0.0 Workspace",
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
        if (IsLoaded) UpdateEstimateAndDestinationPreview();
    }

    private void OnFrameworkChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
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
        _currentStep++;
        RenderStep(animate: true, forward: true);
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        if (_isInstalling)
        {
            var confirm = MessageBox.Show(
                "Abort the active HyperII v3.0.0 installation?",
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
            "Exit the HyperII v3.0.0 Smart Setup Wizard?",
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
