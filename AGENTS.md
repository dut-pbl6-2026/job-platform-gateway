# AGENTS - job-platform-gateway

- Routes and clusters: `src/Gateway.Api/appsettings.json`. Upstreams can be overridden with `GATEWAY_UPSTREAM_<SERVICE>`.
- Tokens: the gateway holds no signing key. It validates RS256 tokens with auth-svc's public keys, refreshed at most every 15 minutes and on an unknown `kid`; without a key set every token is refused (401).
- Web cookie mode (`Auth/AccessTokenCookie.cs`): the cookie `__Host-jp_at` is used as the bearer token only when the request has `X-Auth-Transport: cookie` and no `Authorization` header (CSRF guard), and is forwarded as `Authorization: Bearer`.
- Identity headers: client-supplied `X-User-Id`, `X-User-Role`, `X-User-Company`, `X-User-Email` and `X-User-Name` are stripped and set from verified claims; the name is percent-encoded. Only services that trust the gateway alone may rely on them.
- Redis (`REDIS_URL`, `REDIS_PASSWORD`, `REDIS_DB`): without it outside Production, in-memory stores are used (single instance). Redis errors fail open with a warning.
- Forwarded IPs: only peers in `ForwardedHeaders__KnownNetworks` may set `X-Forwarded-For`/`-Proto`; outside Production, unset means loopback only.
- Health: `/health` is public; `/api/health` adds per-service status (Admin only, no upstream addresses); `/health/ready` checks routes, and upstreams too with `HEALTH_READY_CHECK_UPSTREAMS=true`.
- Never log tokens or `Authorization` headers.
