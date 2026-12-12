using HyperII.Installer.Core.Models;

namespace HyperII.Installer.Core.Services;

public sealed class FrontendProvisioner
{
    private readonly ProcessRunner _runner;
    private readonly DashboardInjector _dashboardInjector;

    public FrontendProvisioner(ProcessRunner? runner = null, DashboardInjector? dashboardInjector = null)
    {
        _runner = runner ?? new ProcessRunner();
        _dashboardInjector = dashboardInjector ?? new DashboardInjector();
    }

    public async Task<string> ProvisionFrontendAsync(
        InstallPlan plan,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct = default)
    {
        var targetDir = Path.GetFullPath(plan.TargetProjectDirectory);
        var frontendDir = Path.Combine(targetDir, "frontend");

        if (Directory.Exists(frontendDir))
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO", $"Cleaning existing frontend/ folder before scaffolding..."));
            Directory.Delete(frontendDir, recursive: true);
        }

        var isTs = plan.EffectiveLanguage == ScriptLanguage.TypeScript;
        var useTailwind = plan.Styling == StylingOption.TailwindCss;

        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO",
            $"Scaffolding {plan.FrontendStackDisplayName} ({plan.StylingDisplayName}, {plan.EffectiveLanguage}) in {frontendDir}..."));

        switch (plan.FrontendFramework)
        {
            case FrontendFramework.ReactVite:
                await ScaffoldViteStackAsync(targetDir, frontendDir, isTs ? "react-ts" : "react", useTailwind, log, ct);
                break;

            case FrontendFramework.VueVite:
                await ScaffoldViteStackAsync(targetDir, frontendDir, isTs ? "vue-ts" : "vue", useTailwind, log, ct);
                break;

            case FrontendFramework.SvelteVite:
                await ScaffoldViteStackAsync(targetDir, frontendDir, isTs ? "svelte-ts" : "svelte", useTailwind, log, ct);
                break;

            case FrontendFramework.NextJs:
                await ScaffoldNextJsAsync(targetDir, frontendDir, isTs, useTailwind, log, ct);
                break;

            case FrontendFramework.Nuxt3:
                await ScaffoldNuxtAsync(targetDir, frontendDir, useTailwind, log, ct);
                break;

            case FrontendFramework.Angular:
                await ScaffoldAngularAsync(targetDir, frontendDir, useTailwind, log, ct);
                break;

            default:
                throw new NotSupportedException($"Unsupported frontend framework: {plan.FrontendFramework}");
        }

        // Wire official @hyperii/client@3.0.0 SDK into frontend/package.json
        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO",
            $"Installing official @hyperii/client@{InstallPlan.HyperIIVersion} WASM/TS SDK into frontend/..."));
        var sdkExit = await _runner.RunStreamingAsync(
            "npm",
            $"install @hyperii/client@{InstallPlan.HyperIIVersion} --no-audit --no-fund",
            frontendDir,
            log,
            TimeSpan.FromMinutes(4),
            ct);
        if (sdkExit != 0)
        {
            throw new InvalidOperationException($"Failed to install @hyperii/client@{InstallPlan.HyperIIVersion} (exit {sdkExit}).");
        }

        if (plan.InjectHyperIIDashboard)
        {
            await _dashboardInjector.InjectAsync(frontendDir, plan, log, ct);
        }

        return frontendDir;
    }

    private async Task ScaffoldViteStackAsync(
        string targetDir,
        string frontendDir,
        string viteTemplate,
        bool useTailwind,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct)
    {
        var args = $"--yes create-vite@latest frontend --template {viteTemplate} --no-interactive --no-immediate --overwrite";
        var exit = await _runner.RunStreamingAsync("npx", args, targetDir, log, TimeSpan.FromMinutes(3), ct);
        if (exit != 0)
        {
            throw new InvalidOperationException($"create-vite ({viteTemplate}) failed with exit code {exit}.");
        }

        var installExit = await _runner.RunStreamingAsync("npm", "install --no-audit --no-fund", frontendDir, log, TimeSpan.FromMinutes(5), ct);
        if (installExit != 0)
        {
            throw new InvalidOperationException($"npm install inside frontend/ failed with exit code {installExit}.");
        }

        if (useTailwind)
        {
            log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO", "Installing Tailwind CSS v4 (@tailwindcss/vite)..."));
            var twExit = await _runner.RunStreamingAsync(
                "npm",
                "install -D tailwindcss @tailwindcss/vite --no-audit --no-fund",
                frontendDir,
                log,
                TimeSpan.FromMinutes(4),
                ct);
            if (twExit != 0)
            {
                throw new InvalidOperationException($"Failed to install Tailwind CSS v4 (exit {twExit}).");
            }

            await PatchViteConfigForTailwindAsync(frontendDir, ct);
        }
    }

    private async Task ScaffoldNextJsAsync(
        string targetDir,
        string frontendDir,
        bool isTs,
        bool useTailwind,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct)
    {
        var langFlag = isTs ? "--ts" : "--js";
        var twFlag = useTailwind ? "--tailwind" : "--no-tailwind";
        var args = $"--yes create-next-app@latest frontend {langFlag} {twFlag} --eslint --app --src-dir --import-alias \"@/*\" --use-npm --skip-install --disable-git --no-agent-feedback --yes";
        var exit = await _runner.RunStreamingAsync("npx", args, targetDir, log, TimeSpan.FromMinutes(4), ct);
        if (exit != 0)
        {
            throw new InvalidOperationException($"create-next-app failed with exit code {exit}.");
        }

        log?.Report(new InstallLogEntry(DateTimeOffset.Now, "INFO", "Installing Next.js dependencies (npm install --no-audit --no-fund --prefer-offline)..."));
        var installExit = await _runner.RunStreamingAsync(
            "npm",
            "install --no-audit --no-fund --prefer-offline",
            frontendDir,
            log,
            TimeSpan.FromMinutes(12),
            ct);
        if (installExit != 0)
        {
            throw new InvalidOperationException($"Next.js npm install failed with exit code {installExit}.");
        }
    }

    private async Task ScaffoldNuxtAsync(
        string targetDir,
        string frontendDir,
        bool useTailwind,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct)
    {
        var args = "--yes nuxi@latest init frontend --packageManager npm --gitInit false --no-install";
        var exit = await _runner.RunStreamingAsync("npx", args, targetDir, log, TimeSpan.FromMinutes(4), ct);
        if (exit != 0)
        {
            throw new InvalidOperationException($"nuxi init failed with exit code {exit}.");
        }

        var installExit = await _runner.RunStreamingAsync("npm", "install --no-audit --no-fund", frontendDir, log, TimeSpan.FromMinutes(6), ct);
        if (installExit != 0)
        {
            throw new InvalidOperationException($"Nuxt npm install failed with exit code {installExit}.");
        }

        if (useTailwind)
        {
            var twExit = await _runner.RunStreamingAsync(
                "npm",
                "install -D tailwindcss @tailwindcss/vite --no-audit --no-fund",
                frontendDir,
                log,
                TimeSpan.FromMinutes(4),
                ct);
            if (twExit != 0)
            {
                log?.Report(new InstallLogEntry(DateTimeOffset.Now, "WARN", $"Tailwind install for Nuxt exited {twExit}; continuing with built-in HyperII CSS."));
            }
        }
    }

    private async Task ScaffoldAngularAsync(
        string targetDir,
        string frontendDir,
        bool useTailwind,
        IProgress<InstallLogEntry>? log,
        CancellationToken ct)
    {
        var args = "--yes @angular/cli@latest new frontend --routing --style=css --ssr=false --defaults --skip-git --package-manager=npm";
        var exit = await _runner.RunStreamingAsync("npx", args, targetDir, log, TimeSpan.FromMinutes(7), ct);
        if (exit != 0)
        {
            throw new InvalidOperationException($"Angular CLI scaffolding failed with exit code {exit}.");
        }

        if (useTailwind)
        {
            await _runner.RunStreamingAsync(
                "npm",
                "install -D tailwindcss @tailwindcss/postcss postcss --no-audit --no-fund",
                frontendDir,
                log,
                TimeSpan.FromMinutes(4),
                ct);
        }
    }

    private static async Task PatchViteConfigForTailwindAsync(string frontendDir, CancellationToken ct)
    {
        var candidates = new[] { "vite.config.ts", "vite.config.js", "vite.config.mts", "vite.config.mjs" };
        var configPath = candidates.Select(c => Path.Combine(frontendDir, c)).FirstOrDefault(File.Exists);
        if (configPath is null) return;

        var content = await File.ReadAllTextAsync(configPath, ct);
        if (content.Contains("@tailwindcss/vite", StringComparison.Ordinal))
        {
            return;
        }

        var importLine = "import tailwindcss from '@tailwindcss/vite'\n";
        content = importLine + content;

        // Inject tailwindcss() cleanly into plugins: [ ... ]
        var pluginsIdx = content.IndexOf("plugins:", StringComparison.Ordinal);
        if (pluginsIdx >= 0)
        {
            var bracketIdx = content.IndexOf('[', pluginsIdx);
            if (bracketIdx >= 0)
            {
                content = content.Insert(bracketIdx + 1, "tailwindcss(), ");
            }
        }

        await File.WriteAllTextAsync(configPath, content, ct);
    }
}
