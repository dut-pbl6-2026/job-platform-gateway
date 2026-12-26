namespace Gateway.Api.Auth;

/// <summary>
/// The web client's access token as an HttpOnly cookie, set by auth-svc in cookie mode so no script on the
/// page can read it. The gateway authenticates with it and forwards it upstream as
/// <c>Authorization: Bearer</c>, so the services behind it keep reading the header.
/// <para>
/// Read only when the request carries <c>X-Auth-Transport: cookie</c> and no Authorization header. A
/// cross-origin page cannot add that header without a CORS preflight, which only the configured origins
/// pass, so a cross-site request cannot ride on the cookie (CSRF guard on top of <c>SameSite=Strict</c>).
/// </para>
/// </summary>
public static class AccessTokenCookie
{
    public const string Name = "__Host-jp_at";
    public const string TransportHeader = "X-Auth-Transport";

    public static string? Read(HttpRequest request)
    {
        if (request.Headers.ContainsKey("Authorization"))
            return null;
        if (!string.Equals(request.Headers[TransportHeader].ToString(), "cookie", StringComparison.OrdinalIgnoreCase))
            return null;
        return request.Cookies.TryGetValue(Name, out var token) && !string.IsNullOrWhiteSpace(token) ? token : null;
    }
}
