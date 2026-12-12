using System.Diagnostics;
using System.Text;
using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

public sealed record CommandResult(int ExitCode, string StdOut, string StdErr);

public sealed class ProcessRunner
{
    private static readonly HashSet<string> CmdWrappedExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "npm", "npx", "ng", "nuxi", "code", "pnpm", "yarn"
    };

    public async Task<CommandResult> RunCaptureAsync(
        string executable,
        string arguments,
        string workingDirectory,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        var stdout = new StringBuilder();
        var stderr = new StringBuilder();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);

        try
        {
            var exit = await RunStreamingInternalAsync(
                executable,
                arguments,
                workingDirectory,
                line => stdout.AppendLine(line),
                line => stderr.AppendLine(line),
                timeoutCts.Token);

            return new CommandResult(exit, stdout.ToString().Trim(), stderr.ToString().Trim());
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new CommandResult(-1, stdout.ToString().Trim(), "Command timed out.");
        }
        catch (Exception ex)
        {
            return new CommandResult(-1, stdout.ToString().Trim(), ex.Message);
        }
    }

    public async Task<int> RunStreamingAsync(
        string executable,
        string arguments,
        string workingDirectory,
        IProgress<InstallLogEntry>? log,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "CMD", $"> {executable} {arguments}"));

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (timeout.HasValue)
        {
            linkedCts.CancelAfter(timeout.Value);
        }

        return await RunStreamingInternalAsync(
            executable,
            arguments,
            workingDirectory,
            line => log?.Report(new InstallLogEntry(DateTimeOffset.Now, "OUT", line)),
            line => log?.Report(new InstallLogEntry(DateTimeOffset.Now, "ERR", line)),
            linkedCts.Token);
    }

    private static async Task<int> RunStreamingInternalAsync(
        string executable,
        string arguments,
        string workingDirectory,
        Action<string> onStdOut,
        Action<string> onStdErr,
        CancellationToken ct)
    {
        var startInfo = BuildStartInfo(executable, arguments, workingDirectory);

        using var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
        var stdOutClosed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stdErrClosed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null)
            {
                stdOutClosed.TrySetResult(true);
            }
            else if (!string.IsNullOrWhiteSpace(e.Data))
            {
                onStdOut(e.Data);
            }
        };

        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null)
            {
                stdErrClosed.TrySetResult(true);
            }
            else if (!string.IsNullOrWhiteSpace(e.Data))
            {
                onStdErr(e.Data);
            }
        };

        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start process '{executable}'.");
        }

        // Immediately close stdin so interactive CLIs never block waiting for user input.
        try
        {
            process.StandardInput.Close();
        }
        catch
        {
            // Ignore if already closed.
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using var cancelReg = ct.Register(() =>
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Best-effort cleanup.
            }
        });

        await process.WaitForExitAsync(ct);
        await Task.WhenAll(stdOutClosed.Task, stdErrClosed.Task);
        return process.ExitCode;
    }

    private static ProcessStartInfo BuildStartInfo(string executable, string arguments, string workingDirectory)
    {
        var useCmdShim = OperatingSystem.IsWindows() && CmdWrappedExecutables.Contains(executable);

        var psi = new ProcessStartInfo
        {
            FileName = useCmdShim ? "cmd.exe" : executable,
            Arguments = useCmdShim ? $"/d /s /c \"{executable} {arguments}\"" : arguments,
            WorkingDirectory = Directory.Exists(workingDirectory) ? workingDirectory : Environment.CurrentDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        // Ensure Cargo bin and Node paths are visible even in freshly elevated admin sessions.
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var cargoBin = Path.Combine(userProfile, ".cargo", "bin");
        var currentPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        if (Directory.Exists(cargoBin) && !currentPath.Contains(cargoBin, StringComparison.OrdinalIgnoreCase))
        {
            psi.Environment["PATH"] = $"{cargoBin};{currentPath}";
        }

        // Non-interactive CI guarantees across npm, Vite, Next.js, Nuxt, Angular, Svelte.
        psi.Environment["CI"] = "true";
        psi.Environment["NPM_CONFIG_YES"] = "true";
        psi.Environment["npm_config_yes"] = "true";
        psi.Environment["NG_CLI_ANALYTICS"] = "false";
        psi.Environment["NUXT_TELEMETRY_DISABLED"] = "1";
        psi.Environment["NEXT_TELEMETRY_DISABLED"] = "1";
        psi.Environment["FORCE_COLOR"] = "0";
        psi.Environment["NO_COLOR"] = "1";

        return psi;
    }
}
