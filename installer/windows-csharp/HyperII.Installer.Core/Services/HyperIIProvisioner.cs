using System.Diagnostics;
using System.Text.Json;
using HyperII.Installer.Core.Models;
using Microsoft.Win32;

namespace HyperII.Installer.Core.Services;

public sealed class HyperIIProvisioner
{
    private readonly ProcessRunner _runner;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public HyperIIProvisioner(ProcessRunner? runner = null)
    {
        _runner = runner ?? new ProcessRunner();
    }

    public async Task<string> ProvisionCoreAsync(
        InstallPlan plan,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct = default)
    {
        var targetDir = Path.GetFullPath(plan.TargetProjectDirectory);
        Directory.CreateDirectory(targetDir);

        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO",
            $"Scaffolding official HyperII v{InstallPlan.HyperIIVersion} project ({plan.PresetSlug}) into {targetDir}"));

        // Invoke the published @hyperii/client@3.0.0 universal scaffolder (opt-in CLI).
        var forceFlag = plan.AllowOverwriteExisting ? " --force" : string.Empty;
        var args = $"--yes @hyperii/client@{InstallPlan.HyperIIVersion} init \"{targetDir}\" --preset {plan.PresetSlug}{forceFlag}";

        var exitCode = await _runner.RunStreamingAsync("npx", args, targetDir, log, TimeSpan.FromMinutes(3), ct);
        if (exitCode != 0)
        {
            // Fallback to local hyperii-cli if npx failed (e.g. offline mode with local binary).
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "WARN",
                $"npx @hyperii/client init exited with code {exitCode}; attempting local hyperii-cli fallback..."));
            var cliExit = await _runner.RunStreamingAsync(
                "hyperii",
                $"init \"{targetDir}\" --preset {plan.PresetSlug}{forceFlag}",
                targetDir,
                log,
                TimeSpan.FromMinutes(2),
                ct);

            if (cliExit != 0)
            {
                throw new InvalidOperationException(
                    $"Failed to scaffold HyperII v{InstallPlan.HyperIIVersion} core workspace (npx exit {exitCode}, hyperii-cli exit {cliExit}).");
            }
        }

        if (plan.InstallGlobalCliAndPath)
        {
            await EnsureGlobalCliAndSystemPathAsync(log, ct);
        }

        if (plan.InstallSecurityMetadata)
        {
            await WriteSecurityMetadataAsync(targetDir, plan, ct);
        }

        var manifestPath = await WriteInstallManifestAsync(targetDir, plan, ct);
        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "OK", $"Wrote install manifest: {manifestPath}"));

        if (plan.CreateDesktopShortcut)
        {
            TryCreateDesktopShortcut(plan.ProjectName, targetDir, log);
        }

        return manifestPath;
    }

    public async Task ApplySystemOptionsAsync(
        InstallPlan plan,
        string targetDir,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct = default)
    {
        if (plan.InstallGlobalCliAndPath)
        {
            await EnsureGlobalCliAndSystemPathAsync(log, ct);
        }

        if (plan.CreateDesktopShortcut)
        {
            TryCreateDesktopShortcut(plan.ProjectName, targetDir, log);
        }
    }

    public async Task<string> WriteInstallManifestAsync(string targetDir, InstallPlan plan, CancellationToken ct = default)
    {
        var manifest = new InstallManifest(
            Installer: $"HyperII Smart Windows Installer v{InstallPlan.HyperIIVersion}",
            HyperIIVersion: InstallPlan.HyperIIVersion,
            ProjectName: plan.ProjectName.Trim(),
            Preset: plan.PresetSlug,
            UseCase: plan.UseCase.ToString(),
            SecurityProfile: plan.DemoProfile.ToString(),
            InstalledAtUtc: DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            TargetDirectory: targetDir,
            HasRustBackend: plan.InstallRustBackend,
            HasClientSdk: plan.InstallClientSdk,
            HasGlobalCli: plan.InstallGlobalCliAndPath,
            HasFrontend: plan.IncludeFrontend,
            FrontendFramework: plan.IncludeFrontend ? plan.FrontendStackDisplayName : null,
            FrontendStyling: plan.IncludeFrontend ? plan.StylingDisplayName : null,
            FrontendLanguage: plan.IncludeFrontend ? plan.EffectiveLanguage.ToString() : null,
            CustomDashboardInjected: plan.IncludeFrontend && plan.InjectHyperIIDashboard);

        var manifestPath = Path.Combine(targetDir, "hyperii.install.manifest.json");
        var json = JsonSerializer.Serialize(manifest, JsonOpts);
        await File.WriteAllTextAsync(manifestPath, json, ct);
        return manifestPath;
    }

    private static async Task WriteSecurityMetadataAsync(string targetDir, InstallPlan plan, CancellationToken ct)
    {
        var metadata = new
        {
            schema = "hyperii.defense-profile/v3",
            version = InstallPlan.HyperIIVersion,
            project = plan.ProjectName.Trim(),
            preset = plan.PresetSlug,
            layers = new object[]
            {
                new { id = "L1", name = "Post-Quantum Wire Security", primitives = "X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305 AEAD", overheadBytes = 32, errorCode = "AEAD_TAG_FAIL" },
                new { id = "L2", name = "Replay & Idempotency Guard", primitives = "64-packet anti-replay window + BLAKE3 FLIP fenced lease", errorCode = "REPLAY_DROPPED / FLIP_DEDUPLICATED" },
                new { id = "L3", name = "Zero-Copy Binary Framing", primitives = "HES-Aligned v3 + 4-Tier CPCP (P0..P3)", errorCode = "CPCP_BACKPRESSURE" },
                new { id = "L4", name = "Capability Authorization", primitives = "HgeiV3 holder-of-key HCapTokenV3 + offline WASM attenuation + 512 B CCBF", errorCode = "HCAP_HOLDER_MISMATCH / HCAP_REVOKED_CCBF" },
                new { id = "L5", name = "AI Provenance & Human Enclave", primitives = "Wire Tainted<T> provenance barrier (0x05) + Ed25519 Human Enclave (0x04)", errorCode = "0x05 / 0x04" }
            }
        };

        var secPath = Path.Combine(targetDir, "hyperii.defense.profile.json");
        await File.WriteAllTextAsync(secPath, JsonSerializer.Serialize(metadata, JsonOpts), ct);
    }

    private async Task EnsureGlobalCliAndSystemPathAsync(IProgress<InstallLogEntry>? log, CancellationToken ct)
    {
        var probe = await _runner.RunCaptureAsync("hyperii", "--version", Environment.CurrentDirectory, TimeSpan.FromSeconds(6), ct);
        if (probe.ExitCode == 0)
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "OK", $"Global hyperii-cli already installed: {probe.StdOut}"));
        }
        else
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO", "Installing global hyperii-cli v3.0.0 via cargo..."));
            var exit = await _runner.RunStreamingAsync(
                "cargo",
                $"install hyperii-cli --version {InstallPlan.HyperIIVersion} --locked",
                Environment.CurrentDirectory,
                log,
                TimeSpan.FromMinutes(10),
                ct);
            if (exit != 0)
            {
                log?.Report(new InstallLogEntry(DateTimeOffset.Now, "WARN",
                    $"cargo install hyperii-cli returned exit {exit}. Continuing with workspace setup."));
            }
        }

        // Safely register %USERPROFILE%\.cargo\bin in Windows System PATH when elevated (with User PATH fallback).
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var cargoBin = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".cargo", "bin");
                if (Directory.Exists(cargoBin))
                {
                    if (EnvironmentInspector.IsCurrentProcessAdministrator())
                    {
                        using var envKey = Registry.LocalMachine.OpenSubKey(
                            @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", writable: true);
                        if (envKey is not null)
                        {
                            var current = envKey.GetValue("Path", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? string.Empty;
                            var parts = current.Split(';', StringSplitOptions.RemoveEmptyEntries);
                            if (!parts.Any(p => string.Equals(p.TrimEnd('\\'), cargoBin.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)))
                            {
                                var updated = string.IsNullOrEmpty(current) ? cargoBin : $"{current.TrimEnd(';')};{cargoBin}";
                                envKey.SetValue("Path", updated, RegistryValueKind.ExpandString);
                                log?.Report(new InstallLogEntry(DateTimeOffset.Now, "OK", $"Registered {cargoBin} in Windows System PATH."));
                            }
                        }
                    }
                    else
                    {
                        var current = Environment.GetEnvironmentVariable("Path", EnvironmentVariableTarget.User) ?? string.Empty;
                        var parts = current.Split(';', StringSplitOptions.RemoveEmptyEntries);
                        if (!parts.Any(p => string.Equals(p.TrimEnd('\\'), cargoBin.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)))
                        {
                            var updated = string.IsNullOrEmpty(current) ? cargoBin : $"{current.TrimEnd(';')};{cargoBin}";
                            Environment.SetEnvironmentVariable("Path", updated, EnvironmentVariableTarget.User);
                            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "OK", $"Registered {cargoBin} in Windows User PATH."));
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                log?.Report(new InstallLogEntry(DateTimeOffset.Now, "WARN", $"Could not update PATH: {ex.Message}"));
            }
        }
    }

    private static void TryCreateDesktopShortcut(string projectName, string targetDir, IProgress<InstallLogEntry>? log)
    {
        try
        {
            var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            if (string.IsNullOrWhiteSpace(desktop) || !Directory.Exists(desktop))
            {
                return;
            }

            var shortcutPath = Path.Combine(desktop, $"HyperII - {projectName}.url");
            var uri = new Uri(targetDir).AbsoluteUri;
            File.WriteAllText(shortcutPath, $"[InternetShortcut]\r\nURL={uri}\r\n");
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "OK", $"Created Desktop shortcut: {shortcutPath}"));
        }
        catch (Exception ex)
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "WARN", $"Desktop shortcut skipped: {ex.Message}"));
        }
    }
}
