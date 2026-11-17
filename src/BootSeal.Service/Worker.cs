using BootSeal.Cli;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BootSeal.Service;

/// <summary>
/// Runs verify at service start (i.e., right after boot - before the user has a chance
/// to launch anything) and then on a slow interval. Results land in the same history
/// file the CLI writes. Register as a scheduled task or service to run at boot; see
/// README for the one-liner.
/// </summary>
public sealed class VerifyWorker : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromHours(6);
    private readonly ILogger<VerifyWorker> _logger;

    public VerifyWorker(ILogger<VerifyWorker> logger) => _logger = logger;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                int exitCode = BootSeal.Cli.Program.Main(["verify"]);
                _logger.LogInformation("BootSeal verify completed with exit code {ExitCode}", exitCode);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "BootSeal verify failed");
            }
            try
            {
                await Task.Delay(Interval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
