using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

public sealed class InstallOrchestrator
{
    private readonly ProcessRunner _runner;
    private readonly HyperIIProvisioner _hyperiiProvisioner;
    private readonly FrontendProvisioner _frontendProvisioner;

    public InstallOrchestrator(
        ProcessRunner? runner = null,
        HyperIIProvisioner? hyperiiProvisioner = null,
        FrontendProvisioner? frontendProvisioner = null)
    {
        _runner = runner ?? new ProcessRunner();
        _hyperiiProvisioner = hyperiiProvisioner ?? new HyperIIProvisioner(_runner);
        _frontendProvisioner = frontendProvisioner ?? new FrontendProvisioner(_runner);
    }

    public async Task<InstallOutcome> ExecuteAsync(
        InstallPlan plan,
        IProgress<InstallProgressReport>? progress,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct = default)
    {
        var milestones = new List<string>();
        var targetDir = Path.GetFullPath(plan.TargetProjectDirectory);
        string? frontendDir = null;
        var manifestPath = Path.Combine(targetDir, "hyperii.install.manifest.json");

        try
        {
            // Phase 1: Validate & optional winget prerequisite auto-install
            progress?.Report(new InstallProgressReport(8, "Phase 1/5 — Environment & Prerequisites", "Validating destination path and toolchain..."));
            var (valid, err) = plan.ValidateDestination();
            if (!valid)
            {
                throw new InvalidOperationException(err ?? "Invalid installation plan.");
            }

            await InstallRequestedPrerequisitesAsync(plan, log, ct);
            milestones.Add("Environment pre-flight & destination verified");

            // Phase 2: Provision official HyperII v3.0.0 core workspace & contracts
            progress?.Report(new InstallProgressReport(28, "Phase 2/5 — HyperII v3.0.0 Core", $"Scaffolding official {plan.PresetSlug} preset & .hcs contracts..."));
            manifestPath = await _hyperiiProvisioner.ProvisionCoreAsync(plan, log, ct);
            milestones.Add($"HyperII v{InstallPlan.HyperIIVersion} backend/contracts provisioned ({plan.PresetSlug})");

            // Phase 3 & 4: Optional Frontend stack + @hyperii/client + Custom HyperII Dashboard
            if (plan.IncludeFrontend)
            {
                progress?.Report(new InstallProgressReport(56, "Phase 3/5 — Frontend Provisioning", $"Installing {plan.FrontendStackDisplayName} + {plan.StylingDisplayName} + @hyperii/client..."));
                frontendDir = await _frontendProvisioner.ProvisionFrontendAsync(plan, log, ct);
                milestones.Add($"Frontend provisioned: {plan.FrontendStackDisplayName} ({plan.StylingDisplayName}, {plan.EffectiveLanguage})");
                milestones.Add($"Official @hyperii/client@{InstallPlan.HyperIIVersion} WASM/TS SDK installed");
                if (plan.InjectHyperIIDashboard)
                {
                    milestones.Add("Default landing page replaced with HyperII Dynamic Dashboard");
                }
            }
            else
            {
                progress?.Report(new InstallProgressReport(75, "Phase 3/5 — Frontend Skipped", "Headless / backend-only configuration selected."));
            }

            // Phase 5: Finalize manifest & verify outputs
            progress?.Report(new InstallProgressReport(92, "Phase 5/5 — Finalizing Workspace", "Verifying manifest and project layout..."));
            if (!File.Exists(manifestPath))
            {
                throw new InvalidOperationException("Expected hyperii.install.manifest.json was not found after provisioning.");
            }

            milestones.Add("hyperii.install.manifest.json verified");
            progress?.Report(new InstallProgressReport(100, "Installation Complete", $"HyperII v{InstallPlan.HyperIIVersion} workspace ready at {targetDir}"));
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "DONE", "All selected components installed and verified successfully."));

            return new InstallOutcome(
                Succeeded: true,
                TargetDirectory: targetDir,
                FrontendDirectory: frontendDir,
                ManifestPath: manifestPath,
                SummaryMessage: $"HyperII v{InstallPlan.HyperIIVersion} project '{plan.ProjectName}' is ready.",
                CompletedMilestones: milestones);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "WARN", "Installation cancelled by user."));
            return new InstallOutcome(
                Succeeded: false,
                TargetDirectory: targetDir,
                FrontendDirectory: frontendDir,
                ManifestPath: manifestPath,
                SummaryMessage: "Installation was cancelled.",
                CompletedMilestones: milestones,
                ErrorDetails: "Cancelled by user.");
        }
        catch (OperationCanceledException)
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "ERROR", "An external package manager command timed out."));
            return new InstallOutcome(
                Succeeded: false,
                TargetDirectory: targetDir,
                FrontendDirectory: frontendDir,
                ManifestPath: manifestPath,
                SummaryMessage: "Installation failed: an external package manager command timed out.",
                CompletedMilestones: milestones,
                ErrorDetails: "Command timeout exceeded.");
        }
        catch (Exception ex)
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "ERROR", ex.Message));
            return new InstallOutcome(
                Succeeded: false,
                TargetDirectory: targetDir,
                FrontendDirectory: frontendDir,
                ManifestPath: manifestPath,
                SummaryMessage: $"Installation failed: {ex.Message}",
                CompletedMilestones: milestones,
                ErrorDetails: ex.ToString());
        }
    }

    private async Task InstallRequestedPrerequisitesAsync(InstallPlan plan, IProgress<InstallLogEntry>? log, CancellationToken ct)
    {
        var wingetTargets = new List<(string Label, string Id)>();
        if (plan.AutoInstallMissingNode) wingetTargets.Add(("Node.js LTS", "OpenJS.NodeJS.LTS"));
        if (plan.AutoInstallMissingRust) wingetTargets.Add(("Rustup", "Rustlang.Rustup"));
        if (plan.AutoInstallMissingGit) wingetTargets.Add(("Git", "Git.Git"));

        foreach (var (label, pkgId) in wingetTargets)
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO", $"Installing {label} via winget ({pkgId})..."));
            var exit = await _runner.RunStreamingAsync(
                "winget",
                $"install --id {pkgId} --exact --silent --accept-package-agreements --accept-source-agreements",
                Environment.CurrentDirectory,
                log,
                TimeSpan.FromMinutes(8),
                ct);
            if (exit != 0)
            {
                log?.Report(new InstallLogEntry(DateTimeOffset.Now, "WARN", $"winget install for {label} returned exit {exit}."));
            }
        }
    }
}
