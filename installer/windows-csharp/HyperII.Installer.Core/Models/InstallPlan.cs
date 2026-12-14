using System.Text.RegularExpressions;

namespace HyperII.Installer.Core.Models;

public enum ProjectUseCase
{
    FullStackWebApp,
    HeadlessApiService,
    AiAgentEnclave,
    CliAutomationTool
}

public enum SetupMode
{
    Recommended,
    Custom
}

public enum SecurityDemoProfile
{
    StandardStarter,
    FullDemoPack
}

public enum FrontendFramework
{
    ReactVite,
    NextJs,
    VueVite,
    Nuxt3,
    Angular,
    SvelteVite
}

public enum StylingOption
{
    TailwindCss,
    ModernCustomCss,
    CssModules
}

public enum ScriptLanguage
{
    TypeScript,
    JavaScript
}

public sealed record InstallLogEntry(DateTimeOffset Timestamp, string Level, string Message)
{
    public string Formatted => $"[{Timestamp:HH:mm:ss}] [{Level}] {Message}";
}

public sealed record InstallProgressReport(
    int Percent,
    string PhaseTitle,
    string CurrentAction,
    int PhaseIndex = 1);

public sealed record ToolCheckResult(
    string Name,
    bool IsAvailable,
    string VersionOrStatus,
    string? WingetPackageId,
    bool RequiredForCore,
    bool RequiredForFrontend);

public sealed record DriveSpaceInfo(
    string DriveName,
    long AvailableBytes,
    long TotalBytes,
    string FormattedAvailable,
    string FormattedTotal,
    double UsedPercent,
    bool HasSufficientSpace);

public sealed record EnvironmentReport(
    bool IsLeastPrivilegeUserMode,
    string OsDescription,
    IReadOnlyList<ToolCheckResult> Tools,
    bool HasVsCode,
    bool HasWinget,
    bool RegistriesReachable = true,
    string RegistryStatusText = "Online");

public sealed record InstallOutcome(
    bool Succeeded,
    string TargetDirectory,
    string? FrontendDirectory,
    string ManifestPath,
    string SummaryMessage,
    IReadOnlyList<string> CompletedMilestones,
    string? ErrorDetails = null,
    TimeSpan ElapsedDuration = default,
    string? InstallLogPath = null);

public sealed class InstallPlan
{
    public const string HyperIIVersion = "3.0.0";

    // Survey inputs
    public ProjectUseCase UseCase { get; set; } = ProjectUseCase.FullStackWebApp;
    public SetupMode Mode { get; set; } = SetupMode.Recommended;
    public SecurityDemoProfile DemoProfile { get; set; } = SecurityDemoProfile.FullDemoPack;
    public CustomArchitectureConfig CustomConfig { get; } = new();

    // Optional prerequisite auto-install via winget
    public bool AutoInstallMissingNode { get; set; }
    public bool AutoInstallMissingRust { get; set; }
    public bool AutoInstallMissingGit { get; set; }

    // Component selections
    public bool InstallCoreContracts { get; set; } = true;
    public bool InstallRustBackend { get; set; } = true;
    public bool InstallClientSdk { get; set; } = true;
    public bool InstallGlobalCliAndPath { get; set; }
    public bool InstallSecurityMetadata { get; set; } = true;
    public bool CreateDesktopShortcut { get; set; }
    public bool InitializeGitRepository { get; set; } = true;
    public bool SaveInstallLogToProject { get; set; } = true;

    // Destination & identity
    public string ProjectName { get; set; } = "my-hyperii-app";
    public string BaseDirectory { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        "HyperIIProjects");
    public bool AllowOverwriteExisting { get; set; }

    // Optional Frontend
    public bool IncludeFrontend { get; set; } = true;
    public FrontendFramework FrontendFramework { get; set; } = FrontendFramework.ReactVite;
    public StylingOption Styling { get; set; } = StylingOption.TailwindCss;
    public ScriptLanguage Language { get; set; } = ScriptLanguage.TypeScript;
    public bool InjectHyperIIDashboard { get; set; } = true;
    public bool RunFrontendBuildCheck { get; set; }

    public string PresetSlug => Mode == SetupMode.Custom
        ? "custom-manual"
        : UseCase switch
        {
            ProjectUseCase.FullStackWebApp => "web-app",
            ProjectUseCase.HeadlessApiService => "api-service",
            ProjectUseCase.AiAgentEnclave => "ai-agent",
            ProjectUseCase.CliAutomationTool => "tool-cli",
            _ => "web-app"
        };

    public string TargetProjectDirectory => Path.Combine(BaseDirectory.Trim(), ProjectName.Trim());
    public string FrontendDirectory => Path.Combine(TargetProjectDirectory, "frontend");

    public ScriptLanguage EffectiveLanguage =>
        FrontendFramework == FrontendFramework.Angular ? ScriptLanguage.TypeScript : Language;

    public string FrontendStackDisplayName => FrontendFramework switch
    {
        FrontendFramework.ReactVite => "React + Vite",
        FrontendFramework.NextJs => "React + Next.js",
        FrontendFramework.VueVite => "Vue 3 + Vite",
        FrontendFramework.Nuxt3 => "Nuxt 3",
        FrontendFramework.Angular => "Angular + TypeScript",
        FrontendFramework.SvelteVite => "Svelte + Vite",
        _ => "React + Vite"
    };

    public string StylingDisplayName => Styling switch
    {
        StylingOption.TailwindCss => "Tailwind CSS",
        StylingOption.ModernCustomCss => "Modern Custom CSS",
        StylingOption.CssModules => "CSS Modules",
        _ => "Modern Custom CSS"
    };

    public int EstimatedSizeMb
    {
        get
        {
            if (Mode == SetupMode.Custom)
            {
                return Services.CustomArchitectureEngine.ResolveAndValidate(this).EstimatedDiskMb;
            }

            var mb = 16; // Core contracts & manifests
            if (InstallRustBackend) mb += 42;
            if (InstallClientSdk) mb += 14;
            if (InstallGlobalCliAndPath) mb += 36;
            if (IncludeFrontend)
            {
                mb += FrontendFramework switch
                {
                    FrontendFramework.NextJs => 340,
                    FrontendFramework.Angular => 320,
                    FrontendFramework.Nuxt3 => 290,
                    _ => 175
                };
                if (Styling == StylingOption.TailwindCss) mb += 35;
            }
            return mb;
        }
    }

    public int SelectedComponentCount
    {
        get
        {
            if (Mode == SetupMode.Custom)
            {
                var rep = Services.CustomArchitectureEngine.ResolveAndValidate(this);
                return rep.PlannedFiles.Count;
            }

            var count = 1; // Core contracts required
            if (InstallRustBackend) count++;
            if (InstallClientSdk) count++;
            if (InstallSecurityMetadata) count++;
            if (InstallGlobalCliAndPath) count++;
            if (InitializeGitRepository) count++;
            if (CreateDesktopShortcut) count++;
            if (IncludeFrontend) count++;
            return count;
        }
    }

    public string BuildWorkspaceTreePreview()
    {
        var name = string.IsNullOrWhiteSpace(ProjectName) ? "my-hyperii-app" : ProjectName.Trim();
        if (Mode == SetupMode.Custom)
        {
            var rep = Services.CustomArchitectureEngine.ResolveAndValidate(this);
            var customLines = new List<string> { $"{name}/  [Custom Manual Architecture · {rep.PlannedFiles.Count} artifacts]" };
            for (var i = 0; i < rep.PlannedFiles.Count; i++)
            {
                var branch = i == rep.PlannedFiles.Count - 1 ? "└─" : "├─";
                customLines.Add($"  {branch} {rep.PlannedFiles[i]}");
            }
            return string.Join(Environment.NewLine, customLines);
        }

        var lines = new List<string>
        {
            $"{name}/",
            "  ├─ contracts/app.hcs              (HCS v3 wire contract)",
            InstallRustBackend
                ? "  ├─ backend/Cargo.toml             (hyperii = \"3.0.0\" Rust workspace)"
                : "  ├─ TEMPLATE_NOTICE.md             (Customization & upgrade guide)",
            "  ├─ hyperii.install.manifest.json  (Provisioning provenance manifest)"
        };

        if (InstallSecurityMetadata)
        {
            lines.Add("  ├─ hyperii.defense.profile.json   (5-Layer defense metadata)");
        }

        if (IncludeFrontend)
        {
            var dashNote = InjectHyperIIDashboard ? " + Dynamic HyperII Dashboard" : string.Empty;
            lines.Add($"  └─ frontend/                      ({FrontendStackDisplayName}{dashNote})");
        }
        else
        {
            lines.Add("  └─ AGENTS.md                      (AI coding agent invariants)");
        }

        return string.Join(Environment.NewLine, lines);
    }

    public static (bool IsValid, string? Error) ValidateProjectName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return (false, "Project name is required.");
        }

        var trimmed = name.Trim();
        if (trimmed.Length < 2 || trimmed.Length > 48)
        {
            return (false, "Project name must be between 2 and 48 characters.");
        }

        if (!Regex.IsMatch(trimmed, "^[a-z][a-z0-9-]*$"))
        {
            return (false, "Use lowercase letters, numbers, and hyphens only (must start with a letter).");
        }

        if (trimmed.EndsWith('-'))
        {
            return (false, "Project name cannot end with a hyphen.");
        }

        return (true, null);
    }

    public (bool IsValid, string? Error) ValidateDestination()
    {
        var (nameOk, nameErr) = ValidateProjectName(ProjectName);
        if (!nameOk)
        {
            return (false, nameErr);
        }

        if (string.IsNullOrWhiteSpace(BaseDirectory))
        {
            return (false, "Destination parent folder is required.");
        }

        try
        {
            var full = Path.GetFullPath(TargetProjectDirectory);
            if (Directory.Exists(full) && Directory.EnumerateFileSystemEntries(full).Any() && !AllowOverwriteExisting)
            {
                return (false, $"Destination folder already exists and is not empty: {full}. Enable overwrite or choose a new name.");
            }
        }
        catch (Exception ex)
        {
            return (false, $"Invalid destination path: {ex.Message}");
        }

        return (true, null);
    }
}

public sealed record InstallManifest(
    string Installer,
    string HyperIIVersion,
    string ProjectName,
    string Preset,
    string UseCase,
    string SecurityProfile,
    string InstalledAtUtc,
    string TargetDirectory,
    bool HasRustBackend,
    bool HasClientSdk,
    bool HasGlobalCli,
    bool HasFrontend,
    string? FrontendFramework,
    string? FrontendStyling,
    string? FrontendLanguage,
    bool CustomDashboardInjected);
