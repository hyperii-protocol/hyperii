using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

public static class SurveyAdvisor
{
    /// <summary>
    /// Applies smart defaults from the 3-question Setup Survey to an InstallPlan.
    /// Users can still override every single checkbox in Step 4 and Step 6.
    /// </summary>
    public static void ApplyRecommendations(InstallPlan plan)
    {
        plan.InstallCoreContracts = true;
        plan.InstallSecurityMetadata = true;

        switch (plan.UseCase)
        {
            case ProjectUseCase.FullStackWebApp:
                plan.InstallRustBackend = true;
                plan.InstallClientSdk = true;
                plan.IncludeFrontend = true;
                plan.FrontendFramework = FrontendFramework.ReactVite;
                plan.Styling = StylingOption.TailwindCss;
                plan.Language = ScriptLanguage.TypeScript;
                plan.InjectHyperIIDashboard = true;
                break;

            case ProjectUseCase.HeadlessApiService:
                plan.InstallRustBackend = true;
                plan.InstallClientSdk = false;
                plan.IncludeFrontend = false;
                plan.InjectHyperIIDashboard = false;
                break;

            case ProjectUseCase.AiAgentEnclave:
                plan.InstallRustBackend = true;
                plan.InstallClientSdk = true;
                plan.IncludeFrontend = true;
                plan.FrontendFramework = FrontendFramework.NextJs;
                plan.Styling = StylingOption.TailwindCss;
                plan.Language = ScriptLanguage.TypeScript;
                plan.InjectHyperIIDashboard = true;
                break;

            case ProjectUseCase.CliAutomationTool:
                plan.InstallRustBackend = true;
                plan.InstallClientSdk = true;
                plan.IncludeFrontend = false;
                plan.InjectHyperIIDashboard = false;
                break;
        }

        if (plan.DemoProfile == SecurityDemoProfile.FullDemoPack)
        {
            plan.InstallSecurityMetadata = true;
            if (plan.IncludeFrontend)
            {
                plan.InjectHyperIIDashboard = true;
            }
        }
    }

    public static string DescribeRecommendation(InstallPlan plan)
    {
        var frontendNote = plan.IncludeFrontend
            ? $"{plan.FrontendStackDisplayName} ({plan.StylingDisplayName}, {plan.EffectiveLanguage})"
            : "No frontend folder (backend/CLI focused)";

        return $"Preset: {plan.PresetSlug} | Backend: {(plan.InstallRustBackend ? "Rust HyperII v3.0.0" : "Contracts only")} | Frontend: {frontendNote}";
    }
}
