# job-platform-gateway

API gateway for the Vietnam Job Platform, built on .NET YARP. It validates access tokens, rate-limits and routes requests to the services.

## Run

Prerequisites: `mise`, a running auth-svc, and `GITHUB_TOKEN` with `read:packages` for NuGet restore.

```bash
mise trust && mise install
mise run sync-env     # optional: writes .env with the dev values
mise run run          # http://localhost:5000/health
```

## Test

```bash
mise run build && mise run test && mise run format
```

## Configuration

`mise run run` loads the repo-root `.env` if it exists (its values override exported variables); a bare `dotnet run` does not. `mise run sync-env` (with the infra repo cloned next to this one; Git for Windows on Windows) writes `.env` with the dev values. It also defaults `Jwt__MetadataAddress` to the local auth-svc.

| Variable | Notes |
|---|---|
| `Jwt__MetadataAddress` | Required. auth-svc discovery URL; the gateway does not start without it |
| `REDIS_URL` | Required in Production (revocation, rate limits). Optional locally |
| `ForwardedHeaders__KnownNetworks` | Required in Production. Proxy networks in front of the gateway |

## More

- Behaviour and other settings: [AGENTS.md](AGENTS.md)
- Full stack: [job-platform-infra](https://github.com/dut-pbl6-2026/job-platform-infra#readme)
- Specification: [job-platform-docs](https://github.com/dut-pbl6-2026/job-platform-docs)
