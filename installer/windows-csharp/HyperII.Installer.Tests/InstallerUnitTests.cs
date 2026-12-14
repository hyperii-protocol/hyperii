using System.Text.Json;
using HyperII.Installer.Core.Models;
using HyperII.Installer.Core.Services;
using Xunit;

namespace HyperII.Installer.Tests;

public sealed class InstallerUnitTests
{
    [Theory]
    [InlineData("my-hyperii-app", true)]
    [InlineData("a1", true)]
    [InlineData("edge-gateway-2026", true)]
    [InlineData("", false)]
    [InlineData("a", false)]
    [InlineData("MyApp", false)]
    [InlineData("123-app", false)]
    [InlineData("bad_name", false)]
    [InlineData("trailing-", false)]
    [InlineData("has space", false)]
    public void ValidateProjectName_EnforcesSlugRules(string name, bool expectedValid)
    {
        var (ok, err) = InstallPlan.ValidateProjectName(name);
        Assert.Equal(expectedValid, ok);
        if (!expectedValid)
        {
            Assert.False(string.IsNullOrWhiteSpace(err));
        }
    }

    [Fact]
    public void ValidateDestination_RejectsNonEmptyFolderUnlessOverwriteEnabled()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"hii_unit_dest_{Guid.NewGuid():N}");
        var projectDir = Path.Combine(tempRoot, "demo-app");
        Directory.CreateDirectory(projectDir);
        File.WriteAllText(Path.Combine(projectDir, "existing.txt"), "occupied");

        try
        {
            var plan = new InstallPlan
            {
                BaseDirectory = tempRoot,
                ProjectName = "demo-app",
                AllowOverwriteExisting = false
            };

            var (okBlocked, errBlocked) = plan.ValidateDestination();
            Assert.False(okBlocked);
            Assert.Contains("not empty", errBlocked, StringComparison.OrdinalIgnoreCase);

            plan.AllowOverwriteExisting = true;
            var (okAllowed, _) = plan.ValidateDestination();
            Assert.True(okAllowed);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
        }
    }

    [Fact]
    public void SurveyAdvisor_AppliesTailoredDefaultsForAllUseCases()
    {
        var webPlan = new InstallPlan { UseCase = ProjectUseCase.FullStackWebApp };
        SurveyAdvisor.ApplyRecommendations(webPlan);
        Assert.True(webPlan.IncludeFrontend);
        Assert.Equal("web-app", webPlan.PresetSlug);
        Assert.Equal(FrontendFramework.ReactVite, webPlan.FrontendFramework);

        var apiPlan = new InstallPlan { UseCase = ProjectUseCase.HeadlessApiService };
        SurveyAdvisor.ApplyRecommendations(apiPlan);
        Assert.False(apiPlan.IncludeFrontend);
        Assert.Equal("api-service", apiPlan.PresetSlug);

        var aiPlan = new InstallPlan { UseCase = ProjectUseCase.AiAgentEnclave };
        SurveyAdvisor.ApplyRecommendations(aiPlan);
        Assert.True(aiPlan.IncludeFrontend);
        Assert.Equal("ai-agent", aiPlan.PresetSlug);
        Assert.Equal(FrontendFramework.NextJs, aiPlan.FrontendFramework);

        var cliPlan = new InstallPlan { UseCase = ProjectUseCase.CliAutomationTool };
        SurveyAdvisor.ApplyRecommendations(cliPlan);
        Assert.False(cliPlan.IncludeFrontend);
        Assert.Equal("tool-cli", cliPlan.PresetSlug);
    }

    [Fact]
    public void AngularFramework_AlwaysEnforcesTypeScript()
    {
        var plan = new InstallPlan
        {
            FrontendFramework = FrontendFramework.Angular,
            Language = ScriptLanguage.JavaScript
        };

        Assert.Equal(ScriptLanguage.TypeScript, plan.EffectiveLanguage);
    }

    [Fact]
    public async Task EnvironmentInspector_ReturnsAllCoreToolsWithoutThrowing()
    {
        var inspector = new EnvironmentInspector();
        var report = await inspector.InspectAsync();

        Assert.NotEmpty(report.OsDescription);
        Assert.True(report.IsLeastPrivilegeUserMode);
        Assert.Contains(report.Tools, t => t.Name == "Execution Mode" && t.VersionOrStatus.Contains("Least-Privilege User Mode"));
        Assert.Contains(report.Tools, t => t.Name == "Node.js");
        Assert.Contains(report.Tools, t => t.Name == "npm");
        Assert.Contains(report.Tools, t => t.Name == "Rust / Cargo");
        Assert.Contains(report.Tools, t => t.Name == "Git");
        Assert.Contains(report.Tools, t => t.Name == "hyperii-cli");
    }

    [Fact]
    public async Task WriteInstallManifestAsync_CreatesValidStructuredJson()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"hii_unit_manifest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            var plan = new InstallPlan
            {
                BaseDirectory = tempRoot,
                ProjectName = "quantum-portal",
                UseCase = ProjectUseCase.FullStackWebApp,
                IncludeFrontend = true,
                FrontendFramework = FrontendFramework.ReactVite,
                Styling = StylingOption.TailwindCss
            };

            var provisioner = new HyperIIProvisioner();
            var manifestPath = await provisioner.WriteInstallManifestAsync(tempRoot, plan);
            Assert.True(File.Exists(manifestPath));

            var json = await File.ReadAllTextAsync(manifestPath);
            using var doc = JsonDocument.Parse(json);
            Assert.Equal("3.0.0", doc.RootElement.GetProperty("hyperIIVersion").GetString());
            Assert.Equal("quantum-portal", doc.RootElement.GetProperty("projectName").GetString());
            Assert.Equal("web-app", doc.RootElement.GetProperty("preset").GetString());
            Assert.Equal("React + Vite", doc.RootElement.GetProperty("frontendFramework").GetString());
            Assert.True(doc.RootElement.GetProperty("customDashboardInjected").GetBoolean());
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
        }
    }

    [Theory]
    [InlineData(FrontendFramework.ReactVite, StylingOption.TailwindCss, ScriptLanguage.TypeScript)]
    [InlineData(FrontendFramework.ReactVite, StylingOption.ModernCustomCss, ScriptLanguage.JavaScript)]
    [InlineData(FrontendFramework.NextJs, StylingOption.TailwindCss, ScriptLanguage.TypeScript)]
    [InlineData(FrontendFramework.VueVite, StylingOption.ModernCustomCss, ScriptLanguage.TypeScript)]
    [InlineData(FrontendFramework.Nuxt3, StylingOption.ModernCustomCss, ScriptLanguage.TypeScript)]
    [InlineData(FrontendFramework.Angular, StylingOption.ModernCustomCss, ScriptLanguage.TypeScript)]
    [InlineData(FrontendFramework.SvelteVite, StylingOption.CssModules, ScriptLanguage.TypeScript)]
    public async Task DashboardInjector_GeneratesCleanZeroExternalIconDashboardAcrossAllStacks(
        FrontendFramework framework,
        StylingOption styling,
        ScriptLanguage language)
    {
        var tempFrontend = Path.Combine(Path.GetTempPath(), $"hii_unit_dash_{framework}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempFrontend);

        try
        {
            // Simulate framework skeleton folders
            if (framework == FrontendFramework.NextJs)
                Directory.CreateDirectory(Path.Combine(tempFrontend, "src", "app"));
            if (framework == FrontendFramework.Nuxt3)
                Directory.CreateDirectory(Path.Combine(tempFrontend, "app"));
            if (framework == FrontendFramework.Angular)
                Directory.CreateDirectory(Path.Combine(tempFrontend, "src", "app"));

            var plan = new InstallPlan
            {
                ProjectName = "hyperii-audit-app",
                UseCase = ProjectUseCase.FullStackWebApp,
                IncludeFrontend = true,
                FrontendFramework = framework,
                Styling = styling,
                Language = language,
                InjectHyperIIDashboard = true
            };

            var injector = new DashboardInjector();
            var res = await injector.InjectAsync(tempFrontend, plan);

            Assert.True(File.Exists(res.PrimaryComponentPath), $"Missing primary component: {res.PrimaryComponentPath}");
            Assert.True(File.Exists(res.StylesheetPath), $"Missing stylesheet: {res.StylesheetPath}");
            Assert.True(File.Exists(res.BridgeModulePath), $"Missing bridge module: {res.BridgeModulePath}");

            var compText = await File.ReadAllTextAsync(res.PrimaryComponentPath);
            var cssText = await File.ReadAllTextAsync(res.StylesheetPath);
            var bridgeText = await File.ReadAllTextAsync(res.BridgeModulePath);

            // Top replace-freely comment banner
            Assert.Contains("REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD", compText);
            Assert.Contains("REPLACE FREELY — HYPERII SMART INSTALLER DYNAMIC DASHBOARD", bridgeText);

            // Dynamic metadata & 5-Layer Defense Explorer present
            Assert.Contains("hyperii-audit-app", bridgeText);
            Assert.Contains("@hyperii/client@3.0.0", bridgeText);
            Assert.Contains("X-Wing", bridgeText);
            Assert.Contains("REPLAY_DROPPED", bridgeText);
            Assert.Contains("HES-Aligned v3", bridgeText);
            Assert.Contains("HCapTokenV3", bridgeText);
            Assert.Contains("Tainted<T>", bridgeText);
            Assert.Contains("Simulate Wire Verification", compText.Contains("Simulate Wire Verification") ? compText : File.ReadAllText(Path.Combine(Path.GetDirectoryName(res.PrimaryComponentPath)!, "app.component.html")));

            // Tailwind directive presence matches selected styling
            if (styling == StylingOption.TailwindCss)
                Assert.Contains("@import \"tailwindcss\";", cssText);
            else
                Assert.DoesNotContain("@import \"tailwindcss\";", cssText);

            // Zero external icon library dependencies
            Assert.DoesNotContain("lucide-react", compText);
            Assert.DoesNotContain("@heroicons", compText);
            Assert.DoesNotContain("react-icons", compText);
            Assert.DoesNotContain("fontawesome", compText);

            // Zero unreplaced template markers
            Assert.DoesNotContain("{{PROJECT_NAME}}", bridgeText);
            Assert.DoesNotContain("{{STACK}}", bridgeText);
        }
        finally
        {
            if (Directory.Exists(tempFrontend)) Directory.Delete(tempFrontend, true);
        }
    }

    [Fact]
    public async Task DashboardInjector_DetectsAngular20AppTsNaming()
    {
        var tempFrontend = Path.Combine(Path.GetTempPath(), $"hii_unit_ng20_{Guid.NewGuid():N}");
        var appDir = Path.Combine(tempFrontend, "src", "app");
        Directory.CreateDirectory(appDir);
        await File.WriteAllTextAsync(Path.Combine(appDir, "app.ts"), "export class App {}");

        try
        {
            var plan = new InstallPlan
            {
                ProjectName = "ng20-portal",
                FrontendFramework = FrontendFramework.Angular,
                Styling = StylingOption.ModernCustomCss
            };

            var res = await new DashboardInjector().InjectAsync(tempFrontend, plan);
            Assert.EndsWith("app.ts", res.PrimaryComponentPath);
            Assert.True(File.Exists(Path.Combine(appDir, "app.html")));
            Assert.Contains("export class App", await File.ReadAllTextAsync(res.PrimaryComponentPath));
        }
        finally
        {
            if (Directory.Exists(tempFrontend)) Directory.Delete(tempFrontend, true);
        }
    }

    [Fact]
    public void DriveSpaceInfo_ReportsValidVolumeMetricsForSystemTempPath()
    {
        var info = EnvironmentInspector.GetDriveSpaceInfo(Path.GetTempPath(), 64L * 1024L * 1024L);
        Assert.NotNull(info);
        Assert.True(info!.TotalBytes > 0);
        Assert.True(info.AvailableBytes > 0);
        Assert.False(string.IsNullOrWhiteSpace(info.FormattedAvailable));
        Assert.InRange(info.UsedPercent, 0.0, 100.0);
    }

    [Fact]
    public void InstallPlan_ComputesEstimatedSizeAndWorkspaceTreePreview()
    {
        var plan = new InstallPlan
        {
            ProjectName = "enterprise-edge",
            IncludeFrontend = true,
            FrontendFramework = FrontendFramework.NextJs,
            Styling = StylingOption.TailwindCss,
            InjectHyperIIDashboard = true,
            InstallRustBackend = true,
            InstallSecurityMetadata = true
        };

        Assert.True(plan.EstimatedSizeMb >= 350);
        Assert.True(plan.SelectedComponentCount >= 5);

        var tree = plan.BuildWorkspaceTreePreview();
        Assert.Contains("enterprise-edge/", tree);
        Assert.Contains("contracts/app.hcs", tree);
        Assert.Contains("hyperii.install.manifest.json", tree);
        Assert.Contains("React + Next.js + Dynamic HyperII Dashboard", tree);
    }
}
