using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Media;
using HyperII.Installer.Core.Models;
using HyperII.Installer.Core.Services;
using Microsoft.Win32;

namespace HyperII.Installer.App;

public partial class MainWindow : Window
{
    private sealed record PreflightRow(string Name, string StatusBadge, string VersionOrStatus);

    private readonly InstallPlan _plan = new();
    private readonly EnvironmentInspector _inspector = new();
    private readonly InstallOrchestrator _orchestrator = new();

    private EnvironmentReport? _envReport;
    private InstallOutcome? _outcome;
    private CancellationTokenSource? _installCts;
    private int _currentStep = 1;
    private bool _isInstalling;
    private bool _installFinished;

    public MainWindow()
    {
        InitializeComponent();
        LoadLicenseText();
        InitializeDefaults();
        Loaded += async (_, _) => await RunPreflightScanAsync();
        RenderStep();
    }

    private void LoadLicenseText()
    {
        LicenseTextBox.Text = """
            HYPERII v3.0.0 — DUAL LICENSE (APACHE-2.0 OR MIT)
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
            WelcomeAdminText.Text = "✓ Administrator Elevated (UAC)";
        }
        else
        {
            WelcomeAdminBadge.Background = new SolidColorBrush(Color.FromRgb(45, 32, 12));
            WelcomeAdminBadge.BorderBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
            WelcomeAdminText.Foreground = new SolidColorBrush(Color.FromRgb(253, 224, 71));
            WelcomeAdminText.Text = "! Standard User Context";
        }
    }

    private async Task RunPreflightScanAsync()
    {
        RefreshPreflightBtn.IsEnabled = false;
        PreflightGrid.ItemsSource = new[] { new PreflightRow("Scanning system...", "...", "Checking Administrator, Node.js, npm, Rust, Git, hyperii-cli") };

        try
        {
            _envReport = await _inspector.InspectAsync();
            var rows = _envReport.Tools
                .Select(t => new PreflightRow(
                    t.Name,
                    t.IsAvailable ? "✓ Ready" : (t.RequiredForCore ? "✗ Missing" : "• Optional"),
                    t.VersionOrStatus))
                .ToList();
            PreflightGrid.ItemsSource = rows;

            // Offer winget auto-install checkboxes only for missing tools when winget is available.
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
            ActionOpenVsCodeCheck.Content = _envReport.HasVsCode
                ? "Open workspace in Visual Studio Code"
                : "Open workspace in Visual Studio Code (not detected)";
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
        CompGlobalCliCheck.IsChecked = _plan.InstallGlobalCliAndPath;
        CompDesktopShortcutCheck.IsChecked = _plan.CreateDesktopShortcut;

        IncludeFrontendCheck.IsChecked = _plan.IncludeFrontend;
        FrontendOptionsPanel.IsEnabled = _plan.IncludeFrontend;
        FrontendOptionsPanel.Opacity = _plan.IncludeFrontend ? 1.0 : 0.45;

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
        SurveyPreviewText.Text = SurveyAdvisor.DescribeRecommendation(_plan);
        UpdateDestinationPreview();
    }

    private void ReadUiIntoPlan()
    {
        _plan.AutoInstallMissingNode = AutoNodeCheck.IsChecked == true;
        _plan.AutoInstallMissingRust = AutoRustCheck.IsChecked == true;
        _plan.AutoInstallMissingGit = AutoGitCheck.IsChecked == true;

        _plan.InstallRustBackend = CompRustBackendCheck.IsChecked == true;
        _plan.InstallClientSdk = CompClientSdkCheck.IsChecked == true;
        _plan.InstallSecurityMetadata = CompSecurityMetaCheck.IsChecked == true;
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
    }

    private void RenderStep()
    {
        Step1Panel.Visibility = _currentStep == 1 ? Visibility.Visible : Visibility.Collapsed;
        InnerStepsHost.Visibility = _currentStep is >= 2 and <= 7 ? Visibility.Visible : Visibility.Collapsed;
        Step8Panel.Visibility = _currentStep == 8 ? Visibility.Visible : Visibility.Collapsed;

        Step2Panel.Visibility = _currentStep == 2 ? Visibility.Visible : Visibility.Collapsed;
        Step3Panel.Visibility = _currentStep == 3 ? Visibility.Visible : Visibility.Collapsed;
        Step4Panel.Visibility = _currentStep == 4 ? Visibility.Visible : Visibility.Collapsed;
        Step5Panel.Visibility = _currentStep == 5 ? Visibility.Visible : Visibility.Collapsed;
        Step6Panel.Visibility = _currentStep == 6 ? Visibility.Visible : Visibility.Collapsed;
        Step7Panel.Visibility = _currentStep == 7 ? Visibility.Visible : Visibility.Collapsed;

        (HeaderTitle.Text, HeaderSubtitle.Text) = _currentStep switch
        {
            2 => ("License Agreement & System Pre-Flight", "Accept the dual MIT / Apache-2.0 license and inspect detected toolchains."),
            3 => ("Smart Project Setup Survey", "Answer 3 quick questions so the wizard pre-selects optimal components."),
            4 => ("Select Components & Optional Features", "Review or customize every HyperII v3.0.0 workspace component."),
            5 => ("Project Identity & Destination Folder", "Choose your project slug and target installation directory."),
            6 => ("Optional frontend/ Folder & Stack Selection", "Add a modern web framework pre-wired to @hyperii/client@3.0.0."),
            7 => (_isInstalling ? "Installing HyperII v3.0.0 Workspace" : "Ready to Install",
                  _isInstalling ? "Fetching official packages and provisioning your project..." : "Confirm your configuration summary and click Install."),
            _ => (string.Empty, string.Empty)
        };

        FooterStepIndicator.Text = $"Step {_currentStep} of 8  ·  HyperII v{InstallPlan.HyperIIVersion} Smart Windows Installer";

        if (_currentStep == 7 && !_isInstalling && !_installFinished)
        {
            ReadUiIntoPlan();
            ReadySummaryView.Visibility = Visibility.Visible;
            LiveProgressView.Visibility = Visibility.Collapsed;
            ReadySummaryText.Text = BuildSummaryText();
        }

        UpdateNavigationButtons();
    }

    private string BuildSummaryText()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"HyperII Version    : v{InstallPlan.HyperIIVersion} GA");
        sb.AppendLine($"Project Name       : {_plan.ProjectName}");
        sb.AppendLine($"Destination Path   : {Path.GetFullPath(_plan.TargetProjectDirectory)}");
        sb.AppendLine($"HyperII Preset     : {_plan.PresetSlug} ({_plan.UseCase})");
        sb.AppendLine($"Rust Backend       : {(_plan.InstallRustBackend ? "Included" : "Skipped")}");
        sb.AppendLine($"Browser WASM SDK   : {(_plan.InstallClientSdk ? "@hyperii/client@3.0.0" : "Skipped")}");
        sb.AppendLine($"Global hyperii-cli : {(_plan.InstallGlobalCliAndPath ? "Install + Register System PATH" : "Not selected")}");
        sb.AppendLine($"Security Profile   : {(_plan.InstallSecurityMetadata ? "5-Layer Inspection Metadata" : "Standard")}");
        sb.AppendLine($"Desktop Shortcut   : {(_plan.CreateDesktopShortcut ? "Yes" : "No")}");
        sb.AppendLine("---------------------------------------------------------------");
        if (_plan.IncludeFrontend)
        {
            sb.AppendLine($"Frontend Folder    : {Path.GetFullPath(_plan.FrontendDirectory)}");
            sb.AppendLine($"Framework Stack    : {_plan.FrontendStackDisplayName}");
            sb.AppendLine($"Styling & Language : {_plan.StylingDisplayName} / {_plan.EffectiveLanguage}");
            sb.AppendLine($"Custom Dashboard   : {(_plan.InjectHyperIIDashboard ? "Inject HyperII Dynamic Dashboard (Replaces Default Page)" : "Keep Framework Default")}");
        }
        else
        {
            sb.AppendLine("Frontend Folder    : Skipped (Backend / CLI focused)");
        }

        return sb.ToString();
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
            NextBtn.Content = _isInstalling ? "Installing..." : "Install";
            NextBtn.IsEnabled = !_isInstalling;
            return;
        }

        NextBtn.Content = "Next >";
        NextBtn.IsEnabled = _currentStep switch
        {
            2 => AcceptLicenseCheck.IsChecked == true,
            5 => _plan.ValidateDestination().IsValid,
            _ => true
        };
    }

    private void UpdateDestinationPreview()
    {
        if (ResolvedPathText is null || ProjectNameBox is null || BaseDirBox is null) return;
        _plan.ProjectName = ProjectNameBox.Text.Trim();
        _plan.BaseDirectory = BaseDirBox.Text.Trim();
        _plan.AllowOverwriteExisting = AllowOverwriteCheck.IsChecked == true;

        try
        {
            ResolvedPathText.Text = Path.GetFullPath(_plan.TargetProjectDirectory);
        }
        catch
        {
            ResolvedPathText.Text = _plan.TargetProjectDirectory;
        }

        var (ok, err) = _plan.ValidateDestination();
        DestValidationBorder.Visibility = ok ? Visibility.Collapsed : Visibility.Visible;
        DestValidationText.Text = err ?? string.Empty;
        UpdateNavigationButtons();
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

    private void OnDestinationChanged(object sender, RoutedEventArgs e) => UpdateDestinationPreview();

    private void OnBrowseFolderClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Select Parent Folder for Your HyperII v3.0.0 Project",
            InitialDirectory = Directory.Exists(BaseDirBox.Text)
                ? BaseDirBox.Text
                : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        };

        if (dialog.ShowDialog(this) == true && !string.IsNullOrWhiteSpace(dialog.FolderName))
        {
            BaseDirBox.Text = dialog.FolderName;
            UpdateDestinationPreview();
        }
    }

    private void OnFrontendToggleChanged(object sender, RoutedEventArgs e)
    {
        if (FrontendOptionsPanel is null) return;
        var enabled = IncludeFrontendCheck.IsChecked == true;
        FrontendOptionsPanel.IsEnabled = enabled;
        FrontendOptionsPanel.Opacity = enabled ? 1.0 : 0.45;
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
    }

    private void OnToggleDetails(object sender, RoutedEventArgs e)
    {
        if (LiveLogConsole is null) return;
        LiveLogConsole.Visibility = ShowDetailsToggle.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ShowDetailsToggle.Content = ShowDetailsToggle.IsChecked == true ? "Hide details" : "Show details";
    }

    private void OnBackClick(object sender, RoutedEventArgs e)
    {
        if (_currentStep > 1 && !_isInstalling)
        {
            _currentStep--;
            RenderStep();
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
            UpdateDestinationPreview();
            if (!_plan.ValidateDestination().IsValid)
            {
                return;
            }
        }

        ReadUiIntoPlan();
        _currentStep++;
        RenderStep();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        if (_isInstalling)
        {
            var confirm = MessageBox.Show(
                "Abort the active HyperII installation?",
                "Abort Installation",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (confirm == MessageBoxResult.Yes)
            {
                _installCts?.Cancel();
            }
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

        ReadySummaryView.Visibility = Visibility.Collapsed;
        LiveProgressView.Visibility = Visibility.Visible;
        LiveLogConsole.Clear();
        InstallProgressBar.Value = 2;
        ProgressPercentText.Text = "2%";
        RenderStep();

        var progress = new Progress<InstallProgressReport>(rep =>
        {
            InstallProgressBar.Value = rep.Percent;
            ProgressPercentText.Text = $"{rep.Percent}%";
            ProgressPhaseText.Text = rep.PhaseTitle;
            ProgressActionText.Text = rep.CurrentAction;
        });

        var log = new Progress<InstallLogEntry>(entry =>
        {
            LiveLogConsole.AppendText(entry.Formatted + Environment.NewLine);
            LiveLogConsole.ScrollToEnd();
        });

        _outcome = await Task.Run(() => _orchestrator.ExecuteAsync(_plan, progress, log, _installCts.Token));

        _isInstalling = false;
        _installFinished = true;
        _installCts.Dispose();
        _installCts = null;

        PopulateFinishPage(_outcome);
        _currentStep = 8;
        RenderStep();
    }

    private void PopulateFinishPage(InstallOutcome outcome)
    {
        var items = new ObservableCollection<string>();
        if (outcome.Succeeded)
        {
            FinishStatusBadge.Background = new SolidColorBrush(Color.FromRgb(12, 31, 23));
            FinishStatusBadge.BorderBrush = new SolidColorBrush(Color.FromRgb(34, 197, 94));
            FinishStatusBadgeText.Foreground = new SolidColorBrush(Color.FromRgb(134, 239, 172));
            FinishStatusBadgeText.Text = "✓ SETUP VERIFIED";
            FinishTitle.Text = "HyperII v3.0.0 Setup Completed Successfully";
            FinishSubtitle.Text = $"{outcome.SummaryMessage}\nLocation: {outcome.TargetDirectory}";
            foreach (var m in outcome.CompletedMilestones)
            {
                items.Add($"✓  {m}");
            }

            PostActionsPanel.Visibility = Visibility.Visible;
            var hasFrontend = !string.IsNullOrWhiteSpace(outcome.FrontendDirectory) && Directory.Exists(outcome.FrontendDirectory);
            ActionLaunchDevCheck.Visibility = hasFrontend ? Visibility.Visible : Visibility.Collapsed;
            ActionLaunchDevCheck.IsChecked = hasFrontend;
        }
        else
        {
            FinishStatusBadge.Background = new SolidColorBrush(Color.FromRgb(45, 14, 18));
            FinishStatusBadge.BorderBrush = new SolidColorBrush(Color.FromRgb(239, 68, 68));
            FinishStatusBadgeText.Foreground = new SolidColorBrush(Color.FromRgb(252, 165, 165));
            FinishStatusBadgeText.Text = "✗ SETUP INTERRUPTED";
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
