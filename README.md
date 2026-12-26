# job-platform-gateway

API gateway for the Vietnam Job Platform, built on .NET YARP. It validates access tokens, rate-limits and routes requests to the services.

## Run

Prerequisites: `mise`, a running auth-svc, and `GITHUB_TOKEN` with `read:packages` for NuGet restore.

```bash
mise trust && mise install
export Jwt__MetadataAddress=http://localhost:5001/.well-known/openid-configuration
mise run run          # http://localhost:5194/health
```

## Test

```bash
mise run build && mise run test && mise run format
```

## Configuration

| Variable | Notes |
|---|---|
| `Jwt__MetadataAddress` | Required. auth-svc discovery URL; the gateway does not start without it |
| `REDIS_URL` | Required in Production (revocation, rate limits). Optional locally |
| `ForwardedHeaders__KnownNetworks` | Required in Production. Proxy networks in front of the gateway |

## More

- Behaviour and other settings: [AGENTS.md](AGENTS.md)
- Full stack: [job-platform-infra](https://github.com/dut-pbl6-2026/job-platform-infra#readme)
- Specification: [job-platform-docs](https://github.com/dut-pbl6-2026/job-platform-docs)
