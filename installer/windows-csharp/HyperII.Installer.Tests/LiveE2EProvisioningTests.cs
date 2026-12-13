using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using HyperII.Installer.Core.Models;
using HyperII.Installer.Core.Services;
using Xunit;
using Xunit.Abstractions;

namespace HyperII.Installer.Tests;

/// <summary>
/// Real live end-to-end provisioning, npm run build, and npm run dev HTTP 200 verification.
/// Tagged with Category=LiveE2E so fast unit runs can filter it or execute it explicitly.
/// </summary>
public sealed class LiveE2EProvisioningTests
{
    private readonly ITestOutputHelper _output;

    public LiveE2EProvisioningTests(ITestOutputHelper output) => _output = output;

    [Theory]
    [Trait("Category", "LiveE2E")]
    [InlineData("e2e-react-tw", FrontendFramework.ReactVite, StylingOption.TailwindCss, ScriptLanguage.TypeScript, 5181)]
    [InlineData("e2e-vue-css", FrontendFramework.VueVite, StylingOption.ModernCustomCss, ScriptLanguage.TypeScript, 5182)]
    [InlineData("e2e-next-tw", FrontendFramework.NextJs, StylingOption.TailwindCss, ScriptLanguage.TypeScript, 5183)]
    public async Task LiveProvision_Build_And_DevServer_ReturnsHttp200(
        string projectSlug,
        FrontendFramework framework,
        StylingOption styling,
        ScriptLanguage language,
        int devPort)
    {
        var tempBase = Path.Combine(Path.GetTempPath(), $"hyperii_exe_audit_{projectSlug}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempBase);

        try
        {
            var plan = new InstallPlan
            {
                BaseDirectory = tempBase,
                ProjectName = projectSlug,
                UseCase = ProjectUseCase.FullStackWebApp,
                Mode = SetupMode.Recommended,
                DemoProfile = SecurityDemoProfile.FullDemoPack,
                InstallCoreContracts = true,
                InstallRustBackend = true,
                InstallClientSdk = true,
                InstallSecurityMetadata = true,
                IncludeFrontend = true,
                FrontendFramework = framework,
                Styling = styling,
                Language = language,
                InjectHyperIIDashboard = true
            };

            var logs = new List<string>();
            var logProgress = new Progress<InstallLogEntry>(e => logs.Add(e.Formatted));
            var orchestrator = new InstallOrchestrator();

            var outcome = await orchestrator.ExecuteAsync(plan, null, logProgress);
            if (!outcome.Succeeded)
            {
                _output.WriteLine(string.Join(Environment.NewLine, logs.TakeLast(40)));
            }

            Assert.True(outcome.Succeeded, $"Provisioning failed: {outcome.SummaryMessage} | {outcome.ErrorDetails}");
            Assert.True(File.Exists(outcome.ManifestPath), "Missing hyperii.install.manifest.json");
            Assert.NotNull(outcome.FrontendDirectory);
            Assert.True(Directory.Exists(outcome.FrontendDirectory), "Missing frontend/");

            // Verify HyperII backend/contract artifacts exist
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "hyperii.defense.profile.json")));

            // Verify @hyperii/client is wired in frontend/package.json
            var pkgJson = await File.ReadAllTextAsync(Path.Combine(outcome.FrontendDirectory!, "package.json"));
            Assert.Contains("\"@hyperii/client\"", pkgJson);

            // Verify npm run build succeeds with exit code 0
            var runner = new ProcessRunner();
            var buildRes = await runner.RunCaptureAsync("npm", "run build", outcome.FrontendDirectory!, TimeSpan.FromMinutes(5));
            _output.WriteLine($"[{projectSlug}] npm run build exit={buildRes.ExitCode}");
            if (buildRes.ExitCode != 0)
            {
                _output.WriteLine(buildRes.StdOut);
                _output.WriteLine(buildRes.StdErr);
            }
            Assert.Equal(0, buildRes.ExitCode);

            // Boot npm run dev briefly on an isolated ephemeral port and verify HTTP 200
            var port = FindFreePort(devPort);
            var devArgs = framework == FrontendFramework.NextJs
                ? $"run dev -- --port {port} --hostname 127.0.0.1"
                : $"run dev -- --port {port} --host 127.0.0.1 --strictPort";

            using var devProc = StartBackgroundCmd("npm", devArgs, outcome.FrontendDirectory!);
            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
                var url = $"http://127.0.0.1:{port}/";
                string? html = null;
                HttpStatusCode lastStatus = 0;

                var deadline = DateTime.UtcNow.AddSeconds(45);
                while (DateTime.UtcNow < deadline)
                {
                    try
                    {
                        var resp = await http.GetAsync(url);
                        lastStatus = resp.StatusCode;
                        if (resp.StatusCode == HttpStatusCode.OK)
                        {
                            html = await resp.Content.ReadAsStringAsync();
                            break;
                        }
                    }
                    catch
                    {
                        // Server still booting
                    }
                    await Task.Delay(750);
                }

                Assert.Equal(HttpStatusCode.OK, lastStatus);
                Assert.False(string.IsNullOrWhiteSpace(html));

                // Next.js SSR renders the full HyperII title/dashboard directly in HTML; Vite serves index.html with our HyperII title
                Assert.Contains("HyperII", html!, StringComparison.OrdinalIgnoreCase);
                _output.WriteLine($"[{projectSlug}] Live dev HTTP 200 verified at {url} ({html!.Length} bytes)");
            }
            finally
            {
                KillProcessTree(devProc);
            }
        }
        finally
        {
            await Task.Delay(400);
            if (Directory.Exists(tempBase))
            {
                try { Directory.Delete(tempBase, recursive: true); } catch { /* retry once */ }
            }
        }
    }

    [Fact]
    [Trait("Category", "LiveE2E")]
    public async Task LiveCustomManual_Provision_CargoCheck_And_FrontendBuild_Passes()
    {
        var tempBase = Path.Combine(Path.GetTempPath(), $"hyperii_custom_e2e_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempBase);

        try
        {
            var plan = new InstallPlan
            {
                Mode = SetupMode.Custom,
                BaseDirectory = tempBase,
                ProjectName = "custom-architect-audit",
                InstallRustBackend = true,
                InstallClientSdk = true,
                InstallSecurityMetadata = true,
                InitializeGitRepository = true,
                SaveInstallLogToProject = true,
                IncludeFrontend = true,
                FrontendFramework = FrontendFramework.ReactVite,
                Styling = StylingOption.TailwindCss,
                Language = ScriptLanguage.TypeScript,
                InjectHyperIIDashboard = true,
                RunFrontendBuildCheck = true
            };

            plan.CustomConfig.Database = DatabaseBackend.PostgreSql18PlusRedis;
            plan.CustomConfig.Observability = ObservabilityStack.FullOtelGrafanaLgtm;
            plan.CustomConfig.TlsMode = TlsEdgeMode.NginxTls13Tunnel;
            plan.CustomConfig.ServerPort = 4242;
            plan.CustomConfig.FlipLeaseTtlSeconds = 90;
            plan.CustomConfig.CcbfSyncIntervalMs = 500;
            plan.CustomConfig.GenerateDockerfile = true;
            plan.CustomConfig.GenerateGitHubActionsCi = true;
            plan.CustomConfig.IncludeNodeHeadlessClient = true;
            plan.CustomConfig.IncludePythonFfiClient = true;
            plan.CustomConfig.CustomOperationsCsv = "create_invoice, query_ledger, approve_payout";

            var logs = new List<string>();
            var outcome = await new InstallOrchestrator().ExecuteAsync(
                plan,
                null,
                new Progress<InstallLogEntry>(e => logs.Add(e.Formatted)));

            if (!outcome.Succeeded)
            {
                _output.WriteLine(string.Join(Environment.NewLine, logs.TakeLast(40)));
            }

            Assert.True(outcome.Succeeded, $"Custom Manual E2E failed: {outcome.SummaryMessage} | {outcome.ErrorDetails}");
            Assert.True(File.Exists(outcome.ManifestPath));
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "hyperii-install.log")));
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "hyperii.config.toml")));
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "deploy", "docker-compose.yml")));
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "deploy", "nginx.conf")));
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "monitoring", "otel-collector.yaml")));
            Assert.True(File.Exists(Path.Combine(outcome.TargetDirectory, "client-python", "hyperii_ffi_client.py")));
            Assert.True(Directory.Exists(Path.Combine(outcome.TargetDirectory, ".git")));

            // Verify generated Custom Rust backend compiles cleanly with REAL cargo check against crates.io hyperii 3.0.0!
            var runner = new ProcessRunner();
            var cargoRes = await runner.RunCaptureAsync(
                "cargo",
                "check --manifest-path backend/Cargo.toml",
                outcome.TargetDirectory,
                TimeSpan.FromMinutes(6));
            _output.WriteLine($"[custom-architect-audit] cargo check exit={cargoRes.ExitCode}");
            if (cargoRes.ExitCode != 0)
            {
                _output.WriteLine(cargoRes.StdOut);
                _output.WriteLine(cargoRes.StdErr);
            }
            Assert.Equal(0, cargoRes.ExitCode);
        }
        finally
        {
            await Task.Delay(300);
            if (Directory.Exists(tempBase))
            {
                try { Directory.Delete(tempBase, recursive: true); } catch { /* ignore */ }
            }
        }
    }

    private static void KillProcessTree(Process proc)
    {
        try
        {
            var pid = proc.Id;
            using var tk = Process.Start(new ProcessStartInfo
            {
                FileName = "taskkill.exe",
                Arguments = $"/F /T /PID {pid}",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            tk?.WaitForExit(4000);
        }
        catch
        {
            // fallback below
        }

        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(3000);
            }
        }
        catch
        {
            // best effort
        }
    }

    private static int FindFreePort(int preferred)
    {
        try
        {
            using var l = new TcpListener(IPAddress.Loopback, preferred);
            l.Start();
            l.Stop();
            return preferred;
        }
        catch
        {
            using var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }
    }

    private static Process StartBackgroundCmd(string exe, string args, string workingDir)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/d /s /c \"{exe} {args} >nul 2>&1\"",
            WorkingDirectory = workingDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true
        };
        psi.Environment["CI"] = "true";
        psi.Environment["NEXT_TELEMETRY_DISABLED"] = "1";
        var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start dev server.");
        proc.StandardInput.Close();
        return proc;
    }
}
