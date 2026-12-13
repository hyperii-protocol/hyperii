using System.Diagnostics;
using System.Text;
using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

public sealed class InstallOrchestrator
{
    private readonly ProcessRunner _runner;
    private readonly HyperIIProvisioner _hyperiiProvisioner;
    private readonly CustomWorkspaceGenerator _customGenerator;
    private readonly FrontendProvisioner _frontendProvisioner;

    public InstallOrchestrator(
        ProcessRunner? runner = null,
        HyperIIProvisioner? hyperiiProvisioner = null,
        FrontendProvisioner? frontendProvisioner = null,
        CustomWorkspaceGenerator? customGenerator = null)
    {
        _runner = runner ?? new ProcessRunner();
        _hyperiiProvisioner = hyperiiProvisioner ?? new HyperIIProvisioner(_runner);
        _customGenerator = customGenerator ?? new CustomWorkspaceGenerator(_hyperiiProvisioner);
        _frontendProvisioner = frontendProvisioner ?? new FrontendProvisioner(_runner);
    }

    public async Task<InstallOutcome> ExecuteAsync(
        InstallPlan plan,
        IProgress<InstallProgressReport>? progress,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var milestones = new List<string>();
        var capturedLogs = new StringBuilder();
        var logLock = new object();

        var teeLog = new Progress<InstallLogEntry>(entry =>
        {
            lock (logLock)
            {
                capturedLogs.AppendLine(entry.Formatted);
            }
            log?.Report(entry);
        });

        void LogLine(string level, string msg)
        {
            var entry = new InstallLogEntry(DateTimeOffset.Now, level, msg);
            lock (logLock)
            {
                capturedLogs.AppendLine(entry.Formatted);
            }
            log?.Report(entry);
        }

        var targetDir = Path.GetFullPath(plan.TargetProjectDirectory);
        string? frontendDir = null;
        var manifestPath = Path.Combine(targetDir, "hyperii.install.manifest.json");
        string? installLogPath = null;

        try
        {
            ct.ThrowIfCancellationRequested();

            // Phase 1: Validate destination, disk capacity & optional winget prerequisite auto-install
            progress?.Report(new InstallProgressReport(8, "Phase 1/5 — Environment & Prerequisites", "Validating destination path, disk space, and toolchain...", 1));
            var (valid, err) = plan.ValidateDestination();
            if (!valid)
            {
                throw new InvalidOperationException(err ?? "Invalid installation plan.");
            }

            var driveInfo = EnvironmentInspector.GetDriveSpaceInfo(targetDir, plan.EstimatedSizeMb * 1024L * 1024L);
            if (driveInfo is not null)
            {
                LogLine("INFO", $"Target volume {driveInfo.DriveName}: {driveInfo.FormattedAvailable} free ({plan.EstimatedSizeMb} MB estimated).");
                if (!driveInfo.HasSufficientSpace)
                {
                    throw new InvalidOperationException(
                        $"Insufficient disk space on {driveInfo.DriveName}. Required ~{plan.EstimatedSizeMb} MB, available {driveInfo.FormattedAvailable}.");
                }
            }

            await InstallRequestedPrerequisitesAsync(plan, teeLog, ct);
            milestones.Add("Environment pre-flight, disk capacity & destination verified");

            ct.ThrowIfCancellationRequested();

            // Phase 2: Provision HyperII v3.0.0 Core (Recommended Preset OR Custom Manual Architecture)
            if (plan.Mode == SetupMode.Custom)
            {
                var resolution = CustomArchitectureEngine.ResolveAndValidate(plan);
                if (!resolution.IsValid)
                {
                    throw new InvalidOperationException("Custom Architecture validation failed: " + string.Join("; ", resolution.Errors));
                }

                progress?.Report(new InstallProgressReport(28, "Phase 2/5 — Custom Manual Architecture", $"Synthesizing {resolution.PlannedFiles.Count} custom HyperII v3.0.0 artifacts...", 2));
                manifestPath = await _customGenerator.GenerateCustomWorkspaceAsync(plan, teeLog, ct);
                milestones.Add($"Custom Manual HyperII v{InstallPlan.HyperIIVersion} workspace synthesized ({resolution.PlannedFiles.Count} artifacts)");
                milestones.Add($"Rust features resolved: [{string.Join(", ", resolution.ActiveCargoFeatures)}]");
                if (plan.InstallGlobalCliAndPath || plan.CreateDesktopShortcut)
                {
                    // Reuse global CLI / PATH / Desktop shortcut setup when toggled in Custom Mode
                    await _hyperiiProvisioner.ApplySystemOptionsAsync(plan, targetDir, teeLog, ct);
                }
            }
            else
            {
                progress?.Report(new InstallProgressReport(28, "Phase 2/5 — HyperII v3.0.0 Core", $"Scaffolding official {plan.PresetSlug} preset & .hcs contracts...", 2));
                manifestPath = await _hyperiiProvisioner.ProvisionCoreAsync(plan, teeLog, ct);
                milestones.Add($"HyperII v{InstallPlan.HyperIIVersion} backend/contracts provisioned ({plan.PresetSlug})");
            }

            ct.ThrowIfCancellationRequested();

            // Phase 3: Optional Frontend stack + @hyperii/client + Custom HyperII Dashboard
            if (plan.IncludeFrontend)
            {
                progress?.Report(new InstallProgressReport(52, "Phase 3/5 — Frontend Provisioning", $"Installing {plan.FrontendStackDisplayName} + {plan.StylingDisplayName} + @hyperii/client@3.0.0...", 3));
                frontendDir = await _frontendProvisioner.ProvisionFrontendAsync(plan, teeLog, ct);
                milestones.Add($"Frontend provisioned: {plan.FrontendStackDisplayName} ({plan.StylingDisplayName}, {plan.EffectiveLanguage})");
                milestones.Add($"Official @hyperii/client@{InstallPlan.HyperIIVersion} WASM/TS SDK installed");
                if (plan.InjectHyperIIDashboard)
                {
                    milestones.Add("Default landing page replaced with Dynamic HyperII Dashboard");
                }
            }
            else
            {
                progress?.Report(new InstallProgressReport(68, "Phase 3/5 — Frontend Skipped", "Headless / backend-only configuration selected.", 3));
            }

            ct.ThrowIfCancellationRequested();

            // Phase 4: Optional Production Build Smoke Check & Git Initialization
            progress?.Report(new InstallProgressReport(80, "Phase 4/5 — Verification & Repository Setup", "Running post-scaffold quality checks and Git initialization...", 4));
            if (plan.IncludeFrontend && plan.RunFrontendBuildCheck && !string.IsNullOrWhiteSpace(frontendDir))
            {
                LogLine("INFO", "Running optional frontend production build verification (npm run build)...");
                var buildExit = await _runner.RunStreamingAsync("npm", "run build", frontendDir, teeLog, TimeSpan.FromMinutes(6), ct);
                if (buildExit != 0)
                {
                    throw new InvalidOperationException($"Optional frontend build check failed with exit code {buildExit}.");
                }
                milestones.Add("Frontend production build verified (npm run build exit 0)");
            }

            if (plan.InitializeGitRepository)
            {
                await TryInitializeGitRepositoryAsync(targetDir, plan.ProjectName, teeLog, milestones, ct);
            }

            // Phase 5: Finalize manifest & persist audit log
            progress?.Report(new InstallProgressReport(94, "Phase 5/5 — Finalizing Workspace", "Verifying manifest and writing setup audit log...", 5));
            if (!File.Exists(manifestPath))
            {
                throw new InvalidOperationException("Expected hyperii.install.manifest.json was not found after provisioning.");
            }

            milestones.Add("hyperii.install.manifest.json verified");

            sw.Stop();
            LogLine("DONE", $"All selected components installed and verified in {sw.Elapsed:mm\\:ss}.");

            if (plan.SaveInstallLogToProject && Directory.Exists(targetDir))
            {
                installLogPath = Path.Combine(targetDir, "hyperii-install.log");
                lock (logLock)
                {
                    File.WriteAllText(installLogPath, capturedLogs.ToString(), Encoding.UTF8);
                }
                milestones.Add("Audit log saved (hyperii-install.log)");
            }

            progress?.Report(new InstallProgressReport(100, "Installation Complete", $"HyperII v{InstallPlan.HyperIIVersion} workspace ready at {targetDir}", 5));

            return new InstallOutcome(
                Succeeded: true,
                TargetDirectory: targetDir,
                FrontendDirectory: frontendDir,
                ManifestPath: manifestPath,
                SummaryMessage: $"HyperII v{InstallPlan.HyperIIVersion} project '{plan.ProjectName}' is ready.",
                CompletedMilestones: milestones,
                ElapsedDuration: sw.Elapsed,
                InstallLogPath: installLogPath);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            sw.Stop();
            LogLine("WARN", "Installation cancelled by user.");
            return new InstallOutcome(
                Succeeded: false,
                TargetDirectory: targetDir,
                FrontendDirectory: frontendDir,
                ManifestPath: manifestPath,
                SummaryMessage: "Installation was cancelled.",
                CompletedMilestones: milestones,
                ErrorDetails: "Cancelled by user.",
                ElapsedDuration: sw.Elapsed);
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            LogLine("ERROR", "An external package manager command timed out.");
            return new InstallOutcome(
                Succeeded: false,
                TargetDirectory: targetDir,
                FrontendDirectory: frontendDir,
                ManifestPath: manifestPath,
                SummaryMessage: "Installation failed: an external package manager command timed out.",
                CompletedMilestones: milestones,
                ErrorDetails: "Command timeout exceeded.",
                ElapsedDuration: sw.Elapsed);
        }
        catch (Exception ex)
        {
            sw.Stop();
            LogLine("ERROR", ex.Message);
            return new InstallOutcome(
                Succeeded: false,
                TargetDirectory: targetDir,
                FrontendDirectory: frontendDir,
                ManifestPath: manifestPath,
                SummaryMessage: $"Installation failed: {ex.Message}",
                CompletedMilestones: milestones,
                ErrorDetails: ex.ToString(),
                ElapsedDuration: sw.Elapsed);
        }
    }

    private async Task TryInitializeGitRepositoryAsync(
        string targetDir,
        string projectName,
        IProgress<InstallLogEntry> log,
        List<string> milestones,
        CancellationToken ct)
    {
        var gitProbe = await _runner.RunCaptureAsync("git", "--version", targetDir, TimeSpan.FromSeconds(5), ct);
        if (gitProbe.ExitCode != 0)
        {
            log.Report(new InstallLogEntry(DateTimeOffset.Now, "WARN", "Git not detected; skipping repository initialization."));
            return;
        }

        if (Directory.Exists(Path.Combine(targetDir, ".git")))
        {
            log.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO", "Existing .git repository detected; leaving commit history intact."));
            return;
        }

        var initExit = await _runner.RunStreamingAsync("git", "init -b main", targetDir, log, TimeSpan.FromSeconds(20), ct);
        if (initExit != 0)
        {
            initExit = await _runner.RunStreamingAsync("git", "init", targetDir, log, TimeSpan.FromSeconds(20), ct);
        }

        if (initExit == 0)
        {
            milestones.Add($"Initialized local Git repository for '{projectName}'");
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
