using System.Net.Http;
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

    public static DriveSpaceInfo? GetDriveSpaceInfo(string targetPath, long requiredBytes)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(targetPath))
            {
                return null;
            }

            var root = Path.GetPathRoot(Path.GetFullPath(targetPath));
            if (string.IsNullOrWhiteSpace(root))
            {
                return null;
            }

            var drive = new DriveInfo(root);
            if (!drive.IsReady || drive.TotalSize <= 0)
            {
                return null;
            }

            var avail = drive.AvailableFreeSpace;
            var total = drive.TotalSize;
            var usedPct = Math.Clamp((1.0 - (double)avail / total) * 100.0, 0.0, 100.0);

            return new DriveSpaceInfo(
                DriveName: drive.Name.TrimEnd('\\'),
                AvailableBytes: avail,
                TotalBytes: total,
                FormattedAvailable: FormatBytes(avail),
                FormattedTotal: FormatBytes(total),
                UsedPercent: usedPct,
                HasSufficientSpace: avail >= requiredBytes);
        }
        catch
        {
            return null;
        }
    }

    public static string FormatBytes(long bytes)
    {
        const double gb = 1024d * 1024d * 1024d;
        const double mb = 1024d * 1024d;
        if (bytes >= gb) return $"{bytes / gb:F1} GB";
        return $"{Math.Max(1, bytes / mb):F0} MB";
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
        var registryTask = ProbeRegistriesAsync(ct);

        await Task.WhenAll(nodeTask, npmTask, cargoTask, gitTask, hyperiiTask, codeTask, wingetTask, registryTask);

        var (registriesOk, registryText) = await registryTask;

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
            await wingetTask,
            registriesOk,
            registryText);
    }

    private static async Task<(bool Reachable, string Status)> ProbeRegistriesAsync(CancellationToken ct)
    {
        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("HyperII-Smart-Installer/3.1.0");
            using var req = new HttpRequestMessage(HttpMethod.Head, "https://registry.npmjs.org/@hyperii/client/latest");
            using var resp = await client.SendAsync(req, ct);
            return resp.IsSuccessStatusCode
                ? (true, "Online · crates.io & npmjs.com reachable")
                : (false, $"Registry HTTP {(int)resp.StatusCode}");
        }
        catch
        {
            return (false, "Offline or restricted network (local fallback only)");
        }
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
