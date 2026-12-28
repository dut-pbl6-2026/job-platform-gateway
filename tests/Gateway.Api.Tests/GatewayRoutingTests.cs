using System.Collections.Concurrent;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Xunit;
using Yarp.ReverseProxy.Configuration;

namespace Gateway.Api.Tests;

/// <summary>
/// End-to-end tests for the gateway HTTP pipeline (YARP routing, JWT validation and
/// the claim -> X-User-Id/X-User-Role request transform).
///
/// A lightweight Kestrel "downstream" stub is started on a random port and injected
/// through the GATEWAY_UPSTREAM_PROFILE / GATEWAY_UPSTREAM_APP environment variables,
/// so requests that pass auth are actually forwarded and their injected headers can
/// be asserted. Tests in this class run sequentially (single class = single collection).
/// </summary>
public sealed class GatewayRoutingTests : IAsyncLifetime
{
    private const string Issuer = "job-platform";
    private const string Audience = "job-platform";
    // The shared HMAC secret that HS256 used to rely on. Tokens signed with it must be rejected.
    private const string RetiredHmacSecret = "dev-jwt-secret-change-me-32chars-min";

    private WebApplication _stub = null!;
    private string _stubAddress = null!;
    private GatewayTestFactory _factory = null!;
    // Held open after the first SSE frame so a test can prove the gateway forwarded it instead of buffering.
    private TaskCompletionSource _sseGate = null!;
    // "METHOD /path" for every request the downstream stub receives, so tests can prove a request was not forwarded.
    private readonly ConcurrentQueue<string> _forwarded = new();

    public async Task InitializeAsync()
    {
        _sseGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        _stub = builder.Build();
        var forwarded = _forwarded;
        _stub.Run(async ctx =>
        {
            forwarded.Enqueue($"{ctx.Request.Method} {ctx.Request.Path}");
            if (ctx.Request.Path == "/api/ai/chat")
            {
                // ai-svc's SSE shape: text/event-stream, no Content-Length, no-cache, one block per event.
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "text/event-stream";
                ctx.Response.Headers.CacheControl = "no-cache";
                ctx.Response.Headers["X-Accel-Buffering"] = "no";
                await ctx.Response.WriteAsync("event: token\ndata: {\"delta\":\"Một\"}\n\n");
                await ctx.Response.Body.FlushAsync();
                await _sseGate.Task.WaitAsync(TimeSpan.FromSeconds(10)); // 10 s cap so a failure cannot hang the suite
                await ctx.Response.WriteAsync("event: done\ndata: {\"sessionId\":\"s-1\",\"done\":true}\n\n");
                return;
            }
            if (ctx.Request.Path == "/api/auth/refresh")
            {
                // auth-svc's cookie mode: rotates the HttpOnly refresh cookie and echoes what it received.
                ctx.Response.Headers.Append("Set-Cookie", "__Secure-jp_rt=rotated; expires=Thu, 31 Dec 2026 00:00:00 GMT; path=/api/auth; secure; samesite=strict; httponly");
                await ctx.Response.WriteAsJsonAsync(new
                {
                    cookie = ctx.Request.Headers.Cookie.ToString(),
                    transport = ctx.Request.Headers["X-Auth-Transport"].ToString(),
                });
                return;
            }
            if (ctx.Request.Path == "/mcp")
            {
                foreach (var header in ctx.Request.Headers)
                {
                    if (header.Key.StartsWith("Mcp-", StringComparison.OrdinalIgnoreCase) || header.Key == "Last-Event-ID")
                        ctx.Response.Headers[$"X-Seen-{header.Key}"] = header.Value;
                }
                ctx.Response.Headers["Mcp-Session-Id"] = "session-1";
                if (ctx.Request.Method == HttpMethods.Delete)
                    return;
                if (!ctx.Request.Headers.ContainsKey("Authorization"))
                {
                    ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    ctx.Response.Headers.WWWAuthenticate = McpChallenge;
                    return;
                }
                ctx.Response.ContentType = "text/event-stream";
                ctx.Response.Headers["X-Seen-Authorization"] = ctx.Request.Headers.Authorization.ToString();
                await ctx.Response.WriteAsync("event: message\ndata: {}\n\n");
                await ctx.Response.Body.FlushAsync();
                await _sseGate.Task.WaitAsync(TimeSpan.FromSeconds(10));
                return;
            }
            if (ctx.Request.Path == "/api/internal/email/inbound")
            {
                ctx.Response.Headers["X-Seen-Signature"] = ctx.Request.Headers["X-Email-Signature"].ToString();
                ctx.Response.Headers["X-Seen-Timestamp"] = ctx.Request.Headers["X-Email-Timestamp"].ToString();
                ctx.Response.ContentType = ctx.Request.ContentType;
                await ctx.Request.Body.CopyToAsync(ctx.Response.Body);
                return;
            }
            ctx.Response.StatusCode = StatusCodes.Status200OK;
            await ctx.Response.WriteAsJsonAsync(new
            {
                path = ctx.Request.Path.Value,
                userId = ctx.Request.Headers["X-User-Id"].ToString(),
                userRole = ctx.Request.Headers["X-User-Role"].ToString(),
                authorization = ctx.Request.Headers.Authorization.ToString()
            });
        });
        await _stub.StartAsync();
        _stubAddress = _stub.Urls.First();

        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_AUTH", _stubAddress);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_PROFILE", _stubAddress);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_APP", _stubAddress);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_NOTIF", _stubAddress);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_JOB", _stubAddress);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_AI", _stubAddress);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_SEARCH", _stubAddress);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_MCP", _stubAddress);

        _factory = new GatewayTestFactory();
    }

    public async Task DisposeAsync()
    {
        _factory.Dispose();
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_AUTH", null);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_PROFILE", null);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_APP", null);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_NOTIF", null);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_JOB", null);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_AI", null);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_SEARCH", null);
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_MCP", null);
        await _stub.DisposeAsync();
    }

    private HttpClient CreateClient() => _factory.CreateClient();

    private static string CreateToken(
        string sub = "user-123",
        string role = "User",
        string issuer = Issuer,
        string audience = Audience,
        TimeSpan? lifetime = null,
        TimeSpan? notBefore = null,
        DateTimeOffset? issuedAt = null,
        RSA? signingKey = null,
        string? kid = TestSigningKeys.Kid)
    {
        var key = new RsaSecurityKey(signingKey ?? TestSigningKeys.Current) { KeyId = kid };
        var credentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);
        return WriteToken(credentials, sub, role, issuer, audience, lifetime, notBefore, issuedAt);
    }

    private static string CreateHs256Token(string sub = "user-123", string role = "User") =>
        WriteToken(
            new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(RetiredHmacSecret)), SecurityAlgorithms.HmacSha256),
            sub, role, Issuer, Audience, lifetime: null, notBefore: null, issuedAt: null);

    private static string WriteToken(
        SigningCredentials credentials,
        string sub,
        string role,
        string issuer,
        string audience,
        TimeSpan? lifetime,
        TimeSpan? notBefore,
        DateTimeOffset? issuedAt)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, sub),
            new(ClaimTypes.Role, role),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };
        if (issuedAt is { } iat)
            claims.Add(new Claim(JwtRegisteredClaimNames.Iat, iat.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
        var token = new JwtSecurityToken(
            issuer: issuer,
            audience: audience,
            claims: claims,
            notBefore: DateTime.UtcNow.Add(notBefore ?? TimeSpan.FromMinutes(-1)),
            expires: DateTime.UtcNow.Add(lifetime ?? TimeSpan.FromMinutes(30)),
            signingCredentials: credentials);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    [Fact]
    public async Task Health_ReturnsOk()
    {
        using var client = CreateClient();

        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Health_Anonymous_ReturnsStatusWithoutServiceList()
    {
        using var client = CreateClient();

        var response = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = System.Text.Json.JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.True(json.RootElement.TryGetProperty("status", out _));
        Assert.False(json.RootElement.TryGetProperty("services", out _));
    }

    [Fact]
    public async Task ApiHealth_Anonymous_Returns401()
    {
        using var client = CreateClient();

        var response = await client.GetAsync("/api/health");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ApiHealth_NonAdmin_Returns403()
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/health", "User"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task ApiHealth_Admin_ListsServicesWithoutUpstreamAddresses()
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/health", "Admin"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        using var json = System.Text.Json.JsonDocument.Parse(body);
        var services = json.RootElement.GetProperty("services");
        Assert.Equal(8, services.GetArrayLength());
        foreach (var service in services.EnumerateArray())
        {
            Assert.True(service.TryGetProperty("name", out _));
            Assert.True(service.TryGetProperty("status", out _));
            Assert.True(service.TryGetProperty("latencyMs", out _));
            Assert.False(service.TryGetProperty("url", out _));
        }
        Assert.DoesNotContain(_stubAddress, body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Health_RepeatedWithinCacheWindow_ProbesUpstreamsOnce()
    {
        using var client = CreateClient();

        await client.SendAsync(Request("GET", "/api/health", "Admin"));
        var probesAfterFirst = _forwarded.Count(f => f == "GET /health");
        await client.SendAsync(Request("GET", "/api/health", "Admin"));
        await client.GetAsync("/health");
        var probesAfterThird = _forwarded.Count(f => f == "GET /health");

        Assert.True(probesAfterFirst > 0);
        Assert.Equal(probesAfterFirst, probesAfterThird);
    }

    [Theory]
    [InlineData("/api/profiles/me")]
    [InlineData("/api/applications/me")]
    [InlineData("/api/notifications/history?page=1&size=5")]
    [InlineData("/api/ai/health")]
    public async Task ProtectedRoute_WithoutToken_Returns401(string path)
    {
        using var client = CreateClient();

        var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("/api/auth/login")]
    [InlineData("/api/applications/status-flow")]
    public async Task AnonymousRoute_PassesAuthorization(string path)
    {
        using var client = CreateClient();

        var response = await client.GetAsync(path);

        Assert.NotEqual(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [InlineData("/api/auth/register-company")]
    [InlineData("/api/auth/verify-email")]
    public async Task AnonymousAuthSignupRoutes_PassWithoutToken(string path)
    {
        // Whatever the upstream answers, the gateway itself must not refuse these anonymous routes.
        using var client = CreateClient();
        var response = await client.PostAsync(path, new StringContent("{}", Encoding.UTF8, "application/json"));
        Assert.NotEqual(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotEqual(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task AuthRefresh_ForwardsTheRefreshCookieAndReturnsTheRotatedOne()
    {
        // The web client keeps its refresh token in an HttpOnly cookie (auth-svc cookie mode). The gateway
        // must pass the cookie and the opt-in header up, and the rotated Set-Cookie back, untouched.
        using var client = CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/auth/refresh");
        request.Headers.Add("Cookie", "__Secure-jp_rt=current");
        request.Headers.Add("X-Auth-Transport", "cookie");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"cookie\":\"__Secure-jp_rt=current\"", body);
        Assert.Contains("\"transport\":\"cookie\"", body);
        var setCookie = Assert.Single(response.Headers.GetValues("Set-Cookie"));
        Assert.Equal("__Secure-jp_rt=rotated; expires=Thu, 31 Dec 2026 00:00:00 GMT; path=/api/auth; secure; samesite=strict; httponly", setCookie);
    }

    [Fact]
    public async Task PublicProfileRoute_WithoutToken_ForwardsToProfileCluster()
    {
        using var client = CreateClient();
        var userId = Guid.NewGuid();

        // The public profile DTO is PII-free and profile-svc allows anonymous reads, so guests can open it.
        var unauthResponse = await client.GetAsync($"/api/profiles/{userId}");
        Assert.Equal(HttpStatusCode.OK, unauthResponse.StatusCode);
        Assert.Contains($"/api/profiles/{userId}", await unauthResponse.Content.ReadAsStringAsync());

        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(sub: "user-1", role: "User"));
        var response = await client.GetAsync($"/api/profiles/{userId}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains($"/api/profiles/{userId}", body);
    }

    [Theory]
    [InlineData("/api/profiles/me")]
    [InlineData("/api/notifications/history")]
    [InlineData("/api/ai/health")]
    public async Task ProtectedRoute_WithValidToken_ForwardsAndInjectsUserHeaders(string path)
    {
        using var client = CreateClient();
        var token = CreateToken(sub: "user-abc", role: "Recruiter");
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains($"\"path\":\"{path}\"", body);
        Assert.Contains("\"userId\":\"user-abc\"", body);
        Assert.Contains("\"userRole\":\"Recruiter\"", body);
    }

    private static HttpRequestMessage WithAccessCookie(string path, string token, bool transportHeader = true)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", $"__Host-jp_at={token}");
        if (transportHeader) request.Headers.Add("X-Auth-Transport", "cookie");
        return request;
    }

    [Fact]
    public async Task ProtectedRoute_WithTheAccessCookieInCookieMode_AuthenticatesAndForwardsItAsBearer()
    {
        using var client = CreateClient();
        var token = CreateToken(sub: "cookie-user", role: "User");

        var response = await client.SendAsync(WithAccessCookie("/api/profiles/me", token));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"userId\":\"cookie-user\"", body);
        Assert.Contains($"\"authorization\":\"Bearer {token}\"", body);
    }

    [Fact]
    public async Task ProtectedRoute_WithTheAccessCookieButNoTransportHeader_Returns401()
    {
        using var client = CreateClient();
        var token = CreateToken(sub: "cookie-user", role: "User");

        var response = await client.SendAsync(WithAccessCookie("/api/profiles/me", token, transportHeader: false));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain("GET /api/profiles/me", _forwarded);
    }

    [Fact]
    public async Task ProtectedRoute_WithAnAuthorizationHeader_IgnoresTheAccessCookie()
    {
        using var client = CreateClient();
        var headerToken = CreateToken(sub: "header-user", role: "User");
        using var request = WithAccessCookie("/api/profiles/me", CreateToken(sub: "cookie-user", role: "User"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", headerToken);

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"userId\":\"header-user\"", body);
        Assert.Contains($"\"authorization\":\"Bearer {headerToken}\"", body);
    }

    [Fact]
    public async Task AnonymousAuthRoute_WithTheAccessCookieInCookieMode_ForwardsItAsBearer()
    {
        // /api/auth/me is anonymous at the gateway; auth-svc validates the bearer itself.
        using var client = CreateClient();
        var token = CreateToken(sub: "cookie-user", role: "User");

        var response = await client.SendAsync(WithAccessCookie("/api/auth/me", token));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"\"authorization\":\"Bearer {token}\"", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task ProtectedRoute_WithExpiredToken_Returns401()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(
                lifetime: TimeSpan.FromMinutes(-5),
                notBefore: TimeSpan.FromMinutes(-10)));

        var response = await client.GetAsync("/api/profiles/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedRoute_Hs256Token_Returns401()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateHs256Token(role: "Admin"));

        var response = await client.GetAsync("/api/admin/stats");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedRoute_Rs256TokenFromUnknownKey_Returns401()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(role: "Admin", signingKey: TestSigningKeys.Foreign));

        var response = await client.GetAsync("/api/admin/stats");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedRoute_Rs256TokenWithoutKid_Returns401()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(role: "Admin", kid: null));

        var response = await client.GetAsync("/api/admin/stats");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedRoute_Rs256TokenWithUnpublishedKid_Returns401()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(role: "Admin", kid: "not-published"));

        var response = await client.GetAsync("/api/admin/stats");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedRoute_ValidRs256TokenFromJwks_IsForwarded()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(sub: "cand-jwks", role: "User"));

        var response = await client.GetAsync("/api/applications/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedRoute_ValidTokenWhileJwksUnavailable_Returns401()
    {
        // Fail closed: with no key set loaded, even a correctly signed token must be refused.
        using var unavailable = GatewayTestFactory.WithUnavailableJwks();
        using var client = unavailable.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(role: "User"));

        var response = await client.GetAsync("/api/applications/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ProtectedRoute_WithWrongIssuer_Returns401()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(issuer: "not-job-platform"));

        var response = await client.GetAsync("/api/profiles/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public void RouteConfig_RoutesApplicationsAndProfilesWithPolicies()
    {
        var provider = _factory.Services.GetRequiredService<IProxyConfigProvider>();
        var config = provider.GetConfig();

        var routes = config.Routes.ToDictionary(r => r.RouteId);
        Assert.Equal("app", routes["apps"].ClusterId);
        Assert.Equal("Authenticated", routes["apps"].AuthorizationPolicy);
        Assert.Equal("profile", routes["profiles"].ClusterId);
        Assert.Equal("Authenticated", routes["profiles"].AuthorizationPolicy);
        Assert.Equal("notif", routes["notifications"].ClusterId);
        Assert.Equal("Authenticated", routes["notifications"].AuthorizationPolicy);

        // status-flow must stay anonymous (exact match, no policy) while the
        // apps catch-all stays protected.
        Assert.Null(routes["app-status-flow"].AuthorizationPolicy);

        // SEC-08: GET /api/profiles/{userId} is a public, PII-free profile; guests may read it.
        // /api/profiles/me stays authenticated through its exact route, which wins over the parameter route.
        Assert.Equal("profile", routes["public-profile"].ClusterId);
        Assert.Null(routes["public-profile"].AuthorizationPolicy);
        Assert.Equal("/api/profiles/{userId}", routes["public-profile"].Match.Path);
        Assert.Equal("profile", routes["profile-me"].ClusterId);
        Assert.Equal("Authenticated", routes["profile-me"].AuthorizationPolicy);
        Assert.Equal("/api/profiles/me", routes["profile-me"].Match.Path);

        var clusters = config.Clusters.ToDictionary(c => c.ClusterId);
        Assert.True(clusters.ContainsKey("app"));
        Assert.True(clusters.ContainsKey("profile"));
        Assert.True(clusters.ContainsKey("notif"));
        Assert.Contains(clusters["app"].Destinations!, d => d.Value.Address == _stubAddress);
        Assert.Contains(clusters["profile"].Destinations!, d => d.Value.Address == _stubAddress);
        Assert.Contains(clusters["notif"].Destinations!, d => d.Value.Address == _stubAddress);
    }

    [Fact]
    public void RouteConfig_RoutesAiToAiClusterWithAuthenticatedPolicy()
    {
        var config = _factory.Services.GetRequiredService<IProxyConfigProvider>().GetConfig();

        var routes = config.Routes.ToDictionary(r => r.RouteId);
        Assert.Equal("ai", routes["ai"].ClusterId);
        Assert.Equal("Authenticated", routes["ai"].AuthorizationPolicy);
        Assert.Equal("/api/ai/{**catch-all}", routes["ai"].Match.Path);

        var clusters = config.Clusters.ToDictionary(c => c.ClusterId);
        Assert.Contains(clusters["ai"].Destinations!, d => d.Value.Address == _stubAddress);

        // SSE: response buffering must stay off and the idle window must outlast YARP's 100 s default.
        var aiRequest = clusters["ai"].HttpRequest;
        Assert.NotNull(aiRequest);
        Assert.False(aiRequest.AllowResponseBuffering);
        Assert.Equal(TimeSpan.FromMinutes(5), aiRequest.ActivityTimeout);
    }

    [Fact]
    public async Task AiScoreResume_WithToken_ForwardsMultipartPathUnchanged()
    {
        using var client = CreateClient();
        using var form = new MultipartFormDataContent
        {
            { new ByteArrayContent(new byte[1024]), "cv_file", "cv.pdf" },
            { new StringContent(Guid.NewGuid().ToString()), "job_id" }
        };

        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(sub: "cand-1", role: "User"));
        var forbidden = await client.PostAsync("/api/ai/score-resume", form);
        Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);

        using var recruiterForm = new MultipartFormDataContent
        {
            { new ByteArrayContent(new byte[1024]), "cv_file", "cv.pdf" },
            { new StringContent(Guid.NewGuid().ToString()), "job_id" }
        };
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(sub: "rec-1", role: "Recruiter"));
        var response = await client.PostAsync("/api/ai/score-resume", recruiterForm);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"path\":\"/api/ai/score-resume\"", body);
        Assert.Contains("\"userId\":\"rec-1\"", body);
    }

    [Fact]
    public async Task AiChat_StreamsSseThroughTheGatewayWithoutBuffering()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", CreateToken(sub: "cand-sse", role: "User"));
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/ai/chat")
        {
            Content = JsonContent.Create(new { message = "tìm việc Java ở Hà Nội", stream = true })
        };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("text/event-stream", response.Content.Headers.ContentType?.MediaType);
        Assert.Null(response.Content.Headers.ContentLength); // chunked: SSE has no length up front
        Assert.Contains("no-cache", response.Headers.CacheControl?.ToString() ?? string.Empty);
        Assert.Equal("no", Assert.Single(response.Headers.GetValues("X-Accel-Buffering")));

        await using var stream = await response.Content.ReadAsStreamAsync(cts.Token);
        using var reader = new StreamReader(stream);
        Assert.Equal("event: token", await reader.ReadLineAsync(cts.Token));
        Assert.Equal("data: {\"delta\":\"Một\"}", await reader.ReadLineAsync(cts.Token));

        // The stub is still holding the stream open, so the first frame can only be here now if the
        // gateway forwarded it as it arrived instead of buffering the whole response.
        Assert.False(_sseGate.Task.IsCompleted);
        Assert.Contains("POST /api/ai/chat", _forwarded);

        _sseGate.SetResult();
        var rest = await reader.ReadToEndAsync(cts.Token);
        Assert.Contains("event: done", rest);
        Assert.Contains("\"sessionId\":\"s-1\"", rest);
    }

    // ---- PBL6-44: role policies -------------------------------------------------

    private static HttpRequestMessage Request(string method, string path, string? role)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (role is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", CreateToken(role: role));
        }

        return request;
    }

    public static TheoryData<string, string> RecruiterRoutes => new()
    {
        { "POST", "/api/jobs" },
        { "GET", "/api/jobs/recruiter" },
        { "PUT", "/api/jobs/6f1b2c3d-0000-4000-8000-000000000001" },
        { "DELETE", "/api/jobs/6f1b2c3d-0000-4000-8000-000000000001" },
        { "POST", "/api/jobs/6f1b2c3d-0000-4000-8000-000000000001/close" },
        { "POST", "/api/jobs/6f1b2c3d-0000-4000-8000-000000000001/reopen" },
        { "POST", "/api/companies" },
        { "PUT", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002" },
        { "POST", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002/invite-codes" },
        { "GET", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002/join-requests" },
        { "POST", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002/join-requests/6f1b2c3d-0000-4000-8000-000000000008/approve" },
        { "POST", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002/join-requests/6f1b2c3d-0000-4000-8000-000000000008/reject" },
    };

    public static TheoryData<string, string> CandidateRoutes => new()
    {
        { "POST", "/api/applications" },
        { "GET", "/api/applications/me" },
        { "GET", "/api/jobs/recommended" },
    };

    [Theory]
    [MemberData(nameof(RecruiterRoutes))]
    public async Task RecruiterRoute_Anonymous_Returns401(string method, string path)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, role: null));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [MemberData(nameof(RecruiterRoutes))]
    public async Task RecruiterRoute_WrongRole_Returns403(string method, string path)
    {
        using var client = CreateClient();
        foreach (var role in new[] { "User", "Admin" })
        {
            var response = await client.SendAsync(Request(method, path, role));
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }
    }

    [Theory]
    [MemberData(nameof(RecruiterRoutes))]
    public async Task RecruiterRoute_RecruiterRole_IsForwarded(string method, string path)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, "Recruiter"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"userRole\":\"Recruiter\"", body);
    }

    [Theory]
    [MemberData(nameof(CandidateRoutes))]
    public async Task CandidateRoute_Anonymous_Returns401(string method, string path)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, role: null));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Theory]
    [MemberData(nameof(CandidateRoutes))]
    public async Task CandidateRoute_WrongRole_Returns403(string method, string path)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, "Recruiter"));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Theory]
    [MemberData(nameof(CandidateRoutes))]
    public async Task CandidateRoute_UserRole_IsForwarded(string method, string path)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, "User"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"userRole\":\"User\"", body);
    }

    [Fact]
    public async Task JobsRecommended_AdminRole_Returns403()
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request("GET", "/api/jobs/recommended", "Admin"));
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task JobsRecommended_PostIsNotForwardedAnonymously()
    {
        // Only GET is restricted to job seekers. The anonymous `jobs` catch-all is GET/HEAD only,
        // so POST to this path must not reach job-svc without a token.
        using var client = CreateClient();
        var response = await client.SendAsync(Request("POST", "/api/jobs/recommended", role: null));
        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
    }

    [Theory]
    [InlineData("GET", "/api/jobs")]
    [InlineData("GET", "/api/jobs/6f1b2c3d-0000-4000-8000-000000000001")]
    [InlineData("GET", "/api/companies")]
    [InlineData("GET", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002")]
    public async Task PublicJobRoutes_Anonymous_StayOpen(string method, string path)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, role: null));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("User")]
    [InlineData("Recruiter")]
    [InlineData("Admin")]
    public async Task AmbiguousApplicationRoutes_StayOnAuthenticated_AnyRoleForwarded(string role)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request("PUT",
            "/api/applications/6f1b2c3d-0000-4000-8000-000000000003/status", role));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public void RouteConfig_RolePoliciesAreAssigned()
    {
        var routes = _factory.Services.GetRequiredService<IProxyConfigProvider>()
            .GetConfig().Routes.ToDictionary(r => r.RouteId);
        foreach (var id in new[] { "jobs-create", "jobs-recruiter", "jobs-write", "jobs-close", "jobs-reopen", "companies-create", "companies-update", "companies-join-requests", "companies-join-requests-decide" })
            Assert.Equal("Recruiter", routes[id].AuthorizationPolicy);
        foreach (var id in new[] { "companies-me-join-request", "companies-me-join-request-escalate" })
            Assert.Equal("Authenticated", routes[id].AuthorizationPolicy);
        foreach (var id in new[] { "apps-apply", "apps-me", "jobs-recommended" })
            Assert.Equal("User", routes[id].AuthorizationPolicy);
        // Catch-alls stay as before.
        Assert.Null(routes["jobs"].AuthorizationPolicy);
        Assert.Equal("Authenticated", routes["apps"].AuthorizationPolicy);
    }

    [Theory]
    [InlineData("PATCH", "/api/jobs/6f1b2c3d-0000-4000-8000-000000000001")]
    [InlineData("DELETE", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002")]
    [InlineData("PATCH", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002")]
    [InlineData("POST", "/api/jobs/6f1b2c3d-0000-4000-8000-000000000001")]
    [InlineData("DELETE", "/api/categories/6f1b2c3d-0000-4000-8000-000000000004")]
    [InlineData("POST", "/api/categories")]
    public async Task CatalogRoutes_UnsupportedWriteVerbs_AreNotForwarded(string method, string path)
    {
        // job-svc has no such endpoint, and the anonymous catch-all is GET/HEAD only. YARP answers 405
        // for a matched path with a disallowed method, so nothing is forwarded, with or without a token.
        using var client = CreateClient();

        var anonymous = await client.SendAsync(Request(method, path, role: null));
        Assert.Equal(HttpStatusCode.MethodNotAllowed, anonymous.StatusCode);

        var recruiter = await client.SendAsync(Request(method, path, "Recruiter"));
        Assert.Equal(HttpStatusCode.MethodNotAllowed, recruiter.StatusCode);
    }

    [Theory]
    [InlineData("HEAD", "/api/jobs")]
    [InlineData("GET", "/api/categories")]
    public async Task CatalogRoutes_ReadMethods_StayOpen(string method, string path)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, role: null));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task TelegramWebhook_IsAnonymousAndForwarded_WhileNotificationsStayProtected()
    {
        using var client = CreateClient();

        // Telegram calls the webhook without a JWT; the notif service validates its own secret header.
        var webhook = await client.SendAsync(Request("POST", "/api/notifications/telegram/webhook", role: null));
        Assert.Equal(HttpStatusCode.OK, webhook.StatusCode);

        // Every other notifications path still requires a JWT.
        var history = await client.SendAsync(Request("GET", "/api/notifications/history", role: null));
        Assert.Equal(HttpStatusCode.Unauthorized, history.StatusCode);
    }

    [Fact]
    public void RouteConfig_TelegramWebhookIsAnonymousAndOrderedFirst()
    {
        var routes = _factory.Services.GetRequiredService<IProxyConfigProvider>()
            .GetConfig().Routes.ToDictionary(r => r.RouteId);
        Assert.Null(routes["notifications-telegram-webhook"].AuthorizationPolicy);
        Assert.Equal("notif", routes["notifications-telegram-webhook"].ClusterId);
        Assert.Equal("Authenticated", routes["notifications"].AuthorizationPolicy);
        // Unset Order sorts last in YARP, so the webhook (Order -1) must beat the unordered catch-all.
        Assert.True(routes["notifications-telegram-webhook"].Order < (routes["notifications"].Order ?? int.MaxValue));
    }

    // ---- Company join requests (AUTH-01-12..14): requester routes are Authenticated, admin routes are Recruiter ----

    public static TheoryData<string, string> RequesterRoutes => new()
    {
        { "GET", "/api/companies/me/join-request" },
        { "HEAD", "/api/companies/me/join-request" },
        { "POST", "/api/companies/me/join-request" },
        { "POST", "/api/companies/me/join-request/escalate" },
        { "GET", "/api/companies/me/join-request/escalate" },
        { "HEAD", "/api/companies/me/join-request/escalate" },
    };

    [Theory]
    [MemberData(nameof(RequesterRoutes))]
    public async Task RequesterRoute_Anonymous_Returns401AndIsNotForwarded(string method, string path)
    {
        // The anonymous `companies` catch-all (GET/HEAD) must not capture these paths.
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, role: null));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain($"{method} {path}", _forwarded);
    }

    [Theory]
    [InlineData("User")]
    [InlineData("Recruiter")]
    [InlineData("Admin")]
    public async Task RequesterRoute_AnyRole_IsForwarded(string role)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request("GET", "/api/companies/me/join-request", role));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("GET /api/companies/me/join-request", _forwarded);

        var escalate = await client.SendAsync(Request("POST", "/api/companies/me/join-request/escalate", role));
        Assert.Equal(HttpStatusCode.OK, escalate.StatusCode);
        Assert.Contains("POST /api/companies/me/join-request/escalate", _forwarded);
    }

    [Theory]
    [InlineData("GET", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002/join-requests")]
    [InlineData("HEAD", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002/join-requests")]
    [InlineData("POST", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002/join-requests/6f1b2c3d-0000-4000-8000-000000000008/approve")]
    [InlineData("GET", "/api/companies/6f1b2c3d-0000-4000-8000-000000000002/join-requests/6f1b2c3d-0000-4000-8000-000000000008/reject")]
    public async Task JoinRequestAdminRoute_Anonymous_Returns401AndIsNotForwarded(string method, string path)
    {
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, role: null));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain($"{method} {path}", _forwarded);
    }

    [Fact]
    public void RouteConfig_CompanyRoutesAreNotOnTheAnonymousCatchAll()
    {
        var routes = _factory.Services.GetRequiredService<IProxyConfigProvider>()
            .GetConfig().Routes.ToDictionary(r => r.RouteId);
        Assert.Null(routes["companies"].AuthorizationPolicy);
        Assert.Equal(new[] { "GET", "HEAD" }, routes["companies"].Match.Methods!.OrderBy(m => m, StringComparer.Ordinal));
        // GET /api/companies/mine carries identity and must not fall into that anonymous catch-all.
        Assert.Equal("Recruiter", routes["companies-mine"].AuthorizationPolicy);
        Assert.Equal("job", routes["companies-mine"].ClusterId);
    }

    // ---- GET /api/companies/mine: recruiter-only, so the anonymous companies catch-all cannot swallow it ----

    [Fact]
    public async Task CompaniesMine_Anonymous_Returns401AndIsNotForwarded()
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/companies/mine", role: null));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain("GET /api/companies/mine", _forwarded);
    }

    [Theory]
    [InlineData("User")]
    [InlineData("Admin")]
    public async Task CompaniesMine_NonRecruiter_Returns403AndIsNotForwarded(string role)
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/companies/mine", role));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain("GET /api/companies/mine", _forwarded);
    }

    [Fact]
    public async Task CompaniesMine_Recruiter_IsForwardedWithIdentity()
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/companies/mine", "Recruiter"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("GET /api/companies/mine", _forwarded);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("\"userRole\":\"Recruiter\"", body);
        Assert.Contains("\"userId\":\"user-123\"", body);
    }

    // ---- Invite codes: issue is a Recruiter write on the job cluster; auth-svc's internal endpoints are never public ----

    [Fact]
    public async Task IssueInviteCode_RecruiterToken_ForwardsToJobCluster()
    {
        var companyId = "6f1b2c3d-0000-4000-8000-000000000006";
        var path = $"/api/companies/{companyId}/invite-codes";
        using var client = CreateClient();

        var response = await client.SendAsync(Request("POST", path, "Recruiter"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"POST {path}", _forwarded);
    }

    [Fact]
    public async Task IssueInviteCode_Anonymous_IsRejectedAndNotForwarded()
    {
        var path = "/api/companies/6f1b2c3d-0000-4000-8000-000000000006/invite-codes";
        using var client = CreateClient();

        var response = await client.SendAsync(Request("POST", path, role: null));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain($"POST {path}", _forwarded);
    }

    [Theory]
    [InlineData("POST", "/api/internal/invite-codes/check")]
    [InlineData("POST", "/api/internal/invite-codes/redeem")]
    [InlineData("POST", "/api/internal/invite-codes/6f1b2c3d-0000-4000-8000-000000000007/release")]
    [InlineData("POST", "/api/internal/companies")]
    [InlineData("POST", "/api/internal/companies/domain-match")]
    [InlineData("GET", "/api/internal/companies/availability?companyName=Acme")]
    [InlineData("POST", "/api/internal/company-join-requests")]
    [InlineData("POST", "/api/internal/company-join-requests/6f1b2c3d-0000-4000-8000-000000000008/support-decision")]
    [InlineData("POST", "/api/internal/users/6f1b2c3d-0000-4000-8000-000000000009/link-company")]
    public async Task InternalInviteCodeEndpoints_AreNotRouted_WithOrWithoutToken(string method, string path)
    {
        using var client = CreateClient();

        var anonymous = await client.SendAsync(Request(method, path, role: null));
        var admin = await client.SendAsync(Request(method, path, "Admin"));

        Assert.Equal(HttpStatusCode.NotFound, anonymous.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, admin.StatusCode);
        Assert.DoesNotContain($"{method} {path}", _forwarded);
    }

    [Fact]
    public void RouteConfig_OnlyTheSignedEmailWebhookMatchesAnInternalPath()
    {
        var config = _factory.Services.GetRequiredService<IProxyConfigProvider>().GetConfig();

        var internalRoute = Assert.Single(
            config.Routes, r => r.Match.Path?.StartsWith("/api/internal", StringComparison.Ordinal) == true);
        Assert.Equal("/api/internal/email/inbound", internalRoute.Match.Path);
        Assert.Equal(["POST"], internalRoute.Match.Methods);
    }

    // ---- MCP platform (SRS Part 11) ----------------------------------------------

    private const string McpChallenge =
        "Bearer resource_metadata=\"https://jobs.test/.well-known/oauth-protected-resource/mcp\"";

    [Theory]
    [InlineData("GET", "/.well-known/oauth-authorization-server")]
    [InlineData("GET", "/.well-known/oauth-protected-resource")]
    [InlineData("GET", "/.well-known/oauth-protected-resource/mcp")]
    [InlineData("GET", "/oauth/authorize?client_id=a")]
    [InlineData("POST", "/oauth/authorize/login")]
    [InlineData("POST", "/oauth/register")]
    [InlineData("POST", "/oauth/token")]
    public async Task OAuthRoutes_AreAnonymousAndForwardedUnchanged(string method, string path)
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request(method, path, role: null));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"{method} {path.Split('?')[0]}", _forwarded);
    }

    [Theory]
    [InlineData("/.well-known/openid-configuration")]
    [InlineData("/.well-known/jwks.json")]
    [InlineData("/api/internal/companies/6f1b2c3d-0000-4000-8000-000000000002/members")]
    [InlineData("/api/internal/email")]
    [InlineData("/api/internal/email/inbound/extra")]
    public async Task OtherWellKnownAndInternalPaths_AreNotRouted(string path)
    {
        using var client = CreateClient();

        var response = await client.PostAsync(path, new StringContent("{}"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(_forwarded);
    }

    [Fact]
    public async Task OAuthPages_MayLoadTheirOwnAssets_AndOtherResponsesMayNot()
    {
        using var client = CreateClient();

        var consent = await client.GetAsync("/oauth/authorize");
        var api = await client.GetAsync("/api/jobs");

        var policy = Assert.Single(consent.Headers.GetValues("Content-Security-Policy"));
        Assert.Contains("style-src 'self'; font-src 'self'; img-src 'self'", policy);
        Assert.DoesNotContain("unsafe", policy);
        Assert.Equal(
            "default-src 'none'; frame-ancestors 'none'",
            Assert.Single(api.Headers.GetValues("Content-Security-Policy")));
    }

    [Fact]
    public async Task Mcp_WithoutToken_PassesTheServersOwnChallengeThrough()
    {
        using var client = CreateClient();

        var response = await client.PostAsync("/mcp", JsonContent.Create(new { jsonrpc = "2.0" }));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(McpChallenge, response.Headers.WwwAuthenticate.ToString());
        Assert.Contains("POST /mcp", _forwarded);
    }

    [Fact]
    public async Task Mcp_ForwardsTheMcpAudienceTokenAndStreamsTheAnswer()
    {
        using var client = CreateClient();
        var token = CreateToken(audience: "https://jobs.test/mcp");
        using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp") { Content = JsonContent.Create(new { }) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal($"Bearer {token}", Assert.Single(response.Headers.GetValues("X-Seen-Authorization")));
        await using var stream = await response.Content.ReadAsStreamAsync(cts.Token);
        using var reader = new StreamReader(stream);
        Assert.Equal("event: message", await reader.ReadLineAsync(cts.Token));
        Assert.False(_sseGate.Task.IsCompleted);
        _sseGate.SetResult();
    }

    [Fact]
    public async Task Mcp_ForwardsProtocolHeadersInBothDirections()
    {
        using var client = CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Delete, "/mcp");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", CreateToken(audience: "https://jobs.test/mcp"));
        var sent = new Dictionary<string, string>
        {
            ["Mcp-Session-Id"] = "session-1",
            ["Mcp-Protocol-Version"] = "2025-11-25",
            ["Mcp-Method"] = "tools/call",
            ["Mcp-Name"] = "jobs_search",
            ["Last-Event-ID"] = "42",
        };
        foreach (var (name, value) in sent)
            request.Headers.Add(name, value);

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("DELETE /mcp", _forwarded);
        Assert.All(sent, header => Assert.Equal(
            header.Value, Assert.Single(response.Headers.GetValues($"X-Seen-{header.Key}"))));
        Assert.Equal("session-1", Assert.Single(response.Headers.GetValues("Mcp-Session-Id")));
    }

    [Fact]
    public void Mcp_ClusterTargetsPort5007_WithoutBufferingOrIdleTimeout()
    {
        using var factory = new GatewayTestFactory();
        Environment.SetEnvironmentVariable("GATEWAY_UPSTREAM_MCP", null);
        var cluster = factory.Services.GetRequiredService<IProxyConfigProvider>().GetConfig()
            .Clusters.Single(c => c.ClusterId == "mcp");

        Assert.Equal("http://localhost:5007", cluster.Destinations!.Values.Single().Address);
        Assert.Equal(Timeout.InfiniteTimeSpan, cluster.HttpRequest!.ActivityTimeout);
        Assert.False(cluster.HttpRequest.AllowResponseBuffering);
    }

    [Fact]
    public async Task McpAudienceToken_IsRefusedByRestRoutes()
    {
        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Bearer", CreateToken(audience: "https://jobs.test/mcp"));

        var response = await client.GetAsync("/api/profiles/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task InboundEmail_IsAnonymous_AndKeepsTheRawBodyAndSignatureHeaders()
    {
        using var client = CreateClient();
        // Spacing and key order matter to the signature, so the bytes must arrive untouched.
        var body = Encoding.UTF8.GetBytes("{ \"b\": 2,\r\n  \"a\": \"Đ\" }");
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/internal/email/inbound")
        {
            Content = new ByteArrayContent(body),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Headers.Add("X-Email-Signature", "sha256=abc123");
        request.Headers.Add("X-Email-Timestamp", "1766000000");

        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(body, await response.Content.ReadAsByteArrayAsync());
        Assert.Equal("sha256=abc123", Assert.Single(response.Headers.GetValues("X-Seen-Signature")));
        Assert.Equal("1766000000", Assert.Single(response.Headers.GetValues("X-Seen-Timestamp")));
    }

    [Fact]
    public async Task SavedJobs_NeedAToken()
    {
        using var client = CreateClient();

        var anonymous = await client.SendAsync(Request("GET", "/api/saved-jobs", role: null));
        var signedIn = await client.SendAsync(Request("PUT", "/api/saved-jobs/6f1b2c3d", "User"));

        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.Equal(HttpStatusCode.OK, signedIn.StatusCode);
        Assert.Contains("PUT /api/saved-jobs/6f1b2c3d", _forwarded);
    }

    [Fact]
    public async Task JobActivity_IsNotCapturedByThePublicJobsRoute()
    {
        using var client = CreateClient();
        const string path = "/api/jobs/6f1b2c3d-0000-4000-8000-000000000003/activity";

        var anonymous = await client.SendAsync(Request("GET", path, role: null));
        var signedIn = await client.SendAsync(Request("GET", path, "Recruiter"));

        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.Equal(HttpStatusCode.OK, signedIn.StatusCode);
        Assert.Contains($"GET {path}", _forwarded);
    }

    [Fact]
    public async Task RateLimit_CountsSignedInUsersSeparately_AndAnonymousCallersByAddress()
    {
        using var limited = new GatewayTestFactory().WithWebHostBuilder(
            builder => builder.UseSetting("GATEWAY_RATE_LIMIT_PER_MINUTE", "2"));
        using var client = limited.CreateClient();
        async Task<HttpStatusCode> Send(string? bearer)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, "/api/jobs");
            if (bearer is not null)
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            return (await client.SendAsync(request)).StatusCode;
        }
        var first = CreateToken(sub: "user-a");
        var second = CreateToken(sub: "user-b");

        Assert.Equal(HttpStatusCode.OK, await Send(first));
        Assert.Equal(HttpStatusCode.OK, await Send(first));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Send(first));
        Assert.Equal(HttpStatusCode.OK, await Send(second));
        Assert.Equal(HttpStatusCode.OK, await Send(null));
        Assert.Equal(HttpStatusCode.OK, await Send(null));
        Assert.Equal(HttpStatusCode.TooManyRequests, await Send(null));
        // A forged token is not an identity: it falls in the anonymous bucket.
        Assert.Equal(HttpStatusCode.TooManyRequests, await Send(CreateToken(sub: "user-c", signingKey: TestSigningKeys.Foreign)));
    }

    // ---- Search: index writes are internal-only and must not be routed through the public gateway ----

    [Theory]
    [InlineData("POST", "/api/search/index")]
    [InlineData("POST", "/api/search/bulk-index")]
    [InlineData("DELETE", "/api/search/index/6f1b2c3d-0000-4000-8000-000000000005")]
    public async Task SearchIndexWrites_AreNotForwarded_WithOrWithoutToken(string method, string path)
    {
        // The search catch-all is GET/HEAD only, so YARP answers 405 and nothing reaches search-svc.
        using var client = CreateClient();

        var anonymous = await client.SendAsync(Request(method, path, role: null));
        Assert.Equal(HttpStatusCode.MethodNotAllowed, anonymous.StatusCode);

        var admin = await client.SendAsync(Request(method, path, "Admin"));
        Assert.Equal(HttpStatusCode.MethodNotAllowed, admin.StatusCode);

        Assert.DoesNotContain($"{method} {path}", _forwarded);
    }

    [Theory]
    [InlineData("GET", "/api/search/jobs")]
    [InlineData("HEAD", "/api/search/suggest")]
    public async Task SearchReads_StayOpenAndAreForwarded(string method, string path)
    {
        // Positive control for the test above: read methods on the same route still reach search-svc.
        using var client = CreateClient();
        var response = await client.SendAsync(Request(method, path, role: null));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"{method} {path}", _forwarded);
    }

    [Fact]
    public void RouteConfig_SearchRoutesAreReadOnly_AndOnlySemanticNeedsAdmin()
    {
        var config = _factory.Services.GetRequiredService<IProxyConfigProvider>().GetConfig();

        var searchRoutes = config.Routes
            .Where(r => r.Match.Path?.StartsWith("/api/search", StringComparison.Ordinal) == true)
            .ToDictionary(r => r.RouteId);
        Assert.Equal(new[] { "search", "search-semantic" }, searchRoutes.Keys.OrderBy(k => k, StringComparer.Ordinal));
        foreach (var route in searchRoutes.Values)
        {
            Assert.Equal("search", route.ClusterId);
            Assert.NotNull(route.Match.Methods);
            Assert.Equal(new[] { "GET", "HEAD" }, route.Match.Methods.OrderBy(m => m, StringComparer.Ordinal));
        }
        Assert.Null(searchRoutes["search"].AuthorizationPolicy);
        Assert.Equal("Admin", searchRoutes["search-semantic"].AuthorizationPolicy);
    }

    private static string RevocationKey(Guid userId) => $"job-platform:auth:revoked-after:{userId:D}";

    [Fact]
    public async Task RevokedUser_TokenIssuedBeforeRevocation_Returns401()
    {
        var userId = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var cache = _factory.Services.GetRequiredService<IDistributedCache>();
        await cache.SetStringAsync(RevocationKey(userId), now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));

        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            CreateToken(sub: userId.ToString(), issuedAt: now.AddHours(-1)));

        var response = await client.GetAsync("/api/profiles/me");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task RevokedUser_TokenIssuedAfterRevocation_Returns200()
    {
        // Proves the iat claim is read: the same revocation entry does not reject a newer token.
        var userId = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var cache = _factory.Services.GetRequiredService<IDistributedCache>();
        await cache.SetStringAsync(RevocationKey(userId), now.AddHours(-1).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));

        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            CreateToken(sub: userId.ToString(), issuedAt: now));

        var response = await client.GetAsync("/api/profiles/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task OtherUsersToken_IsNotAffectedByRevocation_Returns200()
    {
        var revokedUser = Guid.NewGuid();
        var otherUser = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var cache = _factory.Services.GetRequiredService<IDistributedCache>();
        await cache.SetStringAsync(RevocationKey(revokedUser), now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));

        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            CreateToken(sub: otherUser.ToString(), issuedAt: now.AddHours(-1)));

        var response = await client.GetAsync("/api/profiles/me");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task RevokedJti_RejectsOnlyThatToken_Returns401()
    {
        var userId = Guid.NewGuid().ToString();
        var token1 = CreateToken(sub: userId);
        var token2 = CreateToken(sub: userId);
        var jti1 = new JwtSecurityTokenHandler().ReadJwtToken(token1).Id;
        var cache = _factory.Services.GetRequiredService<IDistributedCache>();
        await cache.SetStringAsync($"job-platform:auth:revoked-jti:{jti1}", "1");

        using var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token1);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/profiles/me")).StatusCode);

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token2);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/profiles/me")).StatusCode);
    }

    // ---- GET /api/search/jobs/semantic: raw kNN evaluation endpoint, admins only (each call runs the embedding model) ----

    [Fact]
    public async Task SemanticSearch_Anonymous_Returns401AndIsNotForwarded()
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/search/jobs/semantic?q=java", role: null));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain("GET /api/search/jobs/semantic", _forwarded);
    }

    [Fact]
    public async Task SemanticSearch_NonAdmin_Returns403AndIsNotForwarded()
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/search/jobs/semantic?q=java", "User"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain("GET /api/search/jobs/semantic", _forwarded);
    }

    [Fact]
    public async Task SemanticSearch_Admin_IsForwarded()
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/search/jobs/semantic?q=java", "Admin"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("GET /api/search/jobs/semantic", _forwarded);
    }

    [Fact]
    public async Task JobSearch_StaysAnonymous()
    {
        using var client = CreateClient();

        var response = await client.SendAsync(Request("GET", "/api/search/jobs?q=java", role: null));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("GET /api/search/jobs", _forwarded);
    }
}
