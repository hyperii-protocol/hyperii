using System.Runtime.InteropServices;
using System.Security.Principal;
using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

public sealed class EnvironmentInspector
{
    private readonly ProcessRunner _runner;

    public EnvironmentInspector(ProcessRunner? runner = null)
    {
        _runner = runner ?? new ProcessRunner();
    }

    public static bool IsCurrentProcessAdministrator()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public async Task<EnvironmentReport> InspectAsync(CancellationToken ct = default)
    {
        var isAdmin = IsCurrentProcessAdministrator();

        var nodeTask = CheckToolAsync("Node.js", "node", "--version", "OpenJS.NodeJS.LTS", true, true, ct);
        var npmTask = CheckToolAsync("npm", "npm", "--version", "OpenJS.NodeJS.LTS", true, true, ct);
        var cargoTask = CheckToolAsync("Rust / Cargo", "cargo", "--version", "Rustlang.Rustup", false, false, ct);
        var gitTask = CheckToolAsync("Git", "git", "--version", "Git.Git", false, false, ct);
        var hyperiiTask = CheckToolAsync("hyperii-cli", "hyperii", "--version", null, false, false, ct);
        var codeTask = ProbeSimpleAsync("code", "--version", ct);
        var wingetTask = ProbeSimpleAsync("winget", "--version", ct);

        await Task.WhenAll(nodeTask, npmTask, cargoTask, gitTask, hyperiiTask, codeTask, wingetTask);

        var tools = new List<ToolCheckResult>
        {
            new(
                "Windows Administrator",
                isAdmin,
                isAdmin ? "Elevated (UAC Verified)" : "Standard User",
                null,
                true,
                false),
            await nodeTask,
            await npmTask,
            await cargoTask,
            await gitTask,
            await hyperiiTask
        };

        return new EnvironmentReport(
            isAdmin,
            RuntimeInformation.OSDescription,
            tools,
            await codeTask,
            await wingetTask);
    }

    private async Task<ToolCheckResult> CheckToolAsync(
        string displayName,
        string executable,
        string arguments,
        string? wingetId,
        bool reqCore,
        bool reqFrontend,
        CancellationToken ct)
    {
        var res = await _runner.RunCaptureAsync(executable, arguments, Environment.CurrentDirectory, TimeSpan.FromSeconds(8), ct);
        if (res.ExitCode == 0 && !string.IsNullOrWhiteSpace(res.StdOut))
        {
            var firstLine = res.StdOut.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? "Detected";
            return new ToolCheckResult(displayName, true, firstLine, wingetId, reqCore, reqFrontend);
        }

        return new ToolCheckResult(displayName, false, "Not detected", wingetId, reqCore, reqFrontend);
    }

    private async Task<bool> ProbeSimpleAsync(string executable, string arguments, CancellationToken ct)
    {
        var res = await _runner.RunCaptureAsync(executable, arguments, Environment.CurrentDirectory, TimeSpan.FromSeconds(6), ct);
        return res.ExitCode == 0;
    }
}
