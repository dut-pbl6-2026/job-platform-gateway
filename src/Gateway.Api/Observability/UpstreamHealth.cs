using System.Diagnostics;

namespace Gateway.Api.Observability;

/// <summary>One upstream's state as shown to admins. The upstream address is deliberately not part of it.</summary>
public sealed record UpstreamStatus(string Name, string Status, long LatencyMs);

/// <summary>
/// Probes every upstream's <c>/health</c> and shares the result for <see cref="CacheWindow"/>, so repeated
/// <c>/health</c> or <c>/api/health</c> calls cannot each fan out to all services. Concurrent callers inside
/// the window await the same probe.
/// </summary>
public sealed class UpstreamHealth
{
    public static readonly TimeSpan CacheWindow = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(3);

    private readonly IHttpClientFactory _clientFactory;
    private readonly IConfiguration _config;
    private readonly ILogger<UpstreamHealth> _logger;
    private readonly Lock _gate = new();
    private Task<IReadOnlyList<UpstreamStatus>>? _current;
    private long _expiresAt;

    public UpstreamHealth(IHttpClientFactory clientFactory, IConfiguration config, ILogger<UpstreamHealth> logger)
    {
        _clientFactory = clientFactory;
        _config = config;
        _logger = logger;
    }

    public Task<IReadOnlyList<UpstreamStatus>> GetAsync()
    {
        lock (_gate)
        {
            if (_current is null || Environment.TickCount64 >= _expiresAt)
            {
                _current = ProbeAllAsync();
                _expiresAt = Environment.TickCount64 + (long)CacheWindow.TotalMilliseconds;
            }

            return _current;
        }
    }

    private async Task<IReadOnlyList<UpstreamStatus>> ProbeAllAsync()
    {
        var upstreams = new Dictionary<string, string>
        {
            { "auth", _config["GATEWAY_UPSTREAM_AUTH"] ?? "http://localhost:5001" },
            { "job", _config["GATEWAY_UPSTREAM_JOB"] ?? "http://localhost:5002" },
            { "search", _config["GATEWAY_UPSTREAM_SEARCH"] ?? "http://localhost:5003" },
            { "app", _config["GATEWAY_UPSTREAM_APP"] ?? "http://localhost:5004" },
            { "profile", _config["GATEWAY_UPSTREAM_PROFILE"] ?? "http://localhost:5005" },
            { "notif", _config["GATEWAY_UPSTREAM_NOTIF"] ?? "http://localhost:5006" },
            { "mcp", _config["GATEWAY_UPSTREAM_MCP"] ?? "http://localhost:5007" },
            { "ai", _config["GATEWAY_UPSTREAM_AI"] ?? "http://localhost:6000" }
        };

        var client = _clientFactory.CreateClient();
        client.Timeout = ProbeTimeout;

        return await Task.WhenAll(upstreams.Select(u => ProbeAsync(client, u.Key, u.Value)));
    }

    private async Task<UpstreamStatus> ProbeAsync(HttpClient client, string name, string baseUrl)
    {
        var sw = Stopwatch.StartNew();
        var status = "DOWN";
        try
        {
            using var response = await client.GetAsync($"{baseUrl}/health");
            if (response.IsSuccessStatusCode)
            {
                status = "UP";
            }
        }
        catch (Exception ex)
        {
            // Reported as DOWN; logged at Debug so a down service does not flood the log on every probe.
            _logger.LogDebug(ex, "Upstream {Name} health check failed", name);
        }

        sw.Stop();
        return new UpstreamStatus(name, status, sw.ElapsedMilliseconds);
    }
}
