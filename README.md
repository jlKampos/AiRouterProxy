# AiRouterProxy — Security Gateway for AI Coding Agents

*Your AI agent can read your code. It doesn't need to expose your secrets.*

Local HTTPS proxy for the AI Router with a **multi-upstream router**: a per-path route table
forwards to several OpenAI-compatible providers, each with its own key.
**Current version:** 2.8.1 ([releases](https://github.com/jlKampos/AiRouterProxy/releases)).

☕ Found this useful? [**Support the project**](https://buymeacoffee.com/jlkampos) with a coffee — every cup keeps the redaction growing.

> **Fastest way to try it — Docker:** `.\scripts\docker-setup.ps1` (Windows) · `./scripts/docker-setup.sh` (Linux/macOS) → [Docker](#docker-linux-containers)

## What it is

- **Security gateway** between your AI coding agents and the AI Router (any OpenAI-compatible
  upstream), running locally over HTTPS on port 4000.
- **Redaction, fail-closed inspection and per-client rate limiting** on every outgoing request, so
  secrets never reach the model provider.
- **Admin dashboard, admin REST API v1, detection forensics and transport/endpoint attestation**
  (v2.8.0) - all protected by the primary local key.

| At a glance | |
|---|---|
| Runtime | .NET 10 / ASP.NET Core, self-contained `win-x64` or a Linux container |
| Listens on | HTTPS `:4000` (Kestrel + TLS; self-signed cert trusted by your CA) |
| Config | `appsettings*.json`, `routes.json`, `redaction.json` - hot reload for routes/redaction/keys |
| Admin | Blazor dashboard `/admin/ui` + REST API `/admin/api/v1/*` (primary local key only) |

## Docker (Linux containers)

The same binary runs in a Linux container. **Recommended: the setup script** - it seeds
`config/` + `data/`, copies the default configs, generates a trusted mkcert certificate
when available, and starts the stack.

### Quick start (script - recommended)

**Windows (PowerShell):**

```powershell
.\scripts\docker-setup.ps1
```

**Linux / macOS:**

```bash
./scripts/docker-setup.sh
```

With real keys and/or another host port:

```powershell
.\scripts\docker-setup.ps1 -UpstreamKey '<upstream-key>' -LocalKey '<local-key>' -HostPort 5000
```

### Manual (without the script)

```bash
docker compose up -d --build
```

The entrypoint seeds `config/` from the image defaults and generates a certificate if
none is mounted. Keys default to `dummy` (smoke test; upstream returns 401) - override
with `AIROUTER_API_KEY` / `LOCAL_PROXY_KEY`. Host port: `HOST_PORT=5000` (default 4000).

### Access

- Proxy + dashboard: `https://localhost:4000` (`/admin/ui`, log in with the primary local key).
- Logs: `docker compose logs -f`. Stop: `docker compose down`.

### OpenCode / Node (certificate trust)

Node/Bun do not use the Windows store. Set the mkcert CA and **reopen the terminal
(and OpenCode)** - variables defined after the process starts are ignored:

```powershell
$env:NODE_EXTRA_CA_CERTS = "$(mkcert -CAROOT)\rootCA.pem"
```

- `DEPTH_ZERO_SELF_SIGNED_CERT` = a self-signed cert is being served (run the script with
  mkcert installed, or provide a trusted cert in `config/`).
- `UNABLE_TO_VERIFY_LEAF_SIGNATURE` = mkcert cert served but the CA is missing in the
  running process (set `NODE_EXTRA_CA_CERTS`, restart OpenCode).

Full guide: [`docs/docker.md`](docs/docker.md).

## Quick start (5 minutes)

**Prerequisites:** .NET 10 SDK (to build and run from source) or Docker (Linux container).

1. **Keys.** Create `src/AiRouterProxy/appsettings.Server.json` from the template
   `src/AiRouterProxy/Config/appsettings.Server.example.json` and fill `Proxy:Keys:UpstreamKey` +
   `Proxy:Keys:LocalKey` (generate the local key with `scripts\genApiKey.ps1`). Alternatively leave
   the config values empty and set the environment variables `AIROUTER_API_KEY` / `LOCAL_PROXY_KEY`.
   Details: [docs/configuration.md](docs/configuration.md).
2. **Certificate.** The proxy only speaks HTTPS. Generate a trusted local certificate with mkcert
   and place `proxy-cert.pem` / `proxy-key.pem` in `src/AiRouterProxy/` (copied to the output
   `config/` folder on build). Details: [docs/certificates.md](docs/certificates.md).
3. **Run it.** Development: `dotnet run --project src/AiRouterProxy/AIRouterProxy.csproj`.
   As an installed Windows Service: [docs/operations.md](docs/operations.md).
   In Docker: [docs/docker.md](docs/docker.md).
4. **Use it.** Open the dashboard at `https://localhost:4000/admin/ui` and log in with the primary
   local key; then point OpenCode at the proxy by copying a ready-made config from
   `opencode_configs/`. Details: [docs/opencode.md](docs/opencode.md).
5. **Verify.** With the primary local key:
   ```powershell
   curl.exe --ssl-no-revoke https://localhost:4000/admin/api/v1/status -H "Authorization: Bearer <LocalKey>"
   # {"status":"ok","version":"2.8.1","routes":N,"redactionEnabled":true,...}
   ```

## Admin dashboard

A Blazor dashboard served by the proxy itself at `https://<host>:4000/admin/ui`, protected by
the **primary local key**. It is a *helper* — every write goes through the same config files the
proxy hot-reloads, so the proxy works fully without it and the JSON files remain the source of truth.
Full reference: [docs/admin.md](docs/admin.md).

<table>
  <tr>
    <td><img src="images/proxy_routes_keys.png" alt="Routes &amp; Keys" width="100%" />
        <p><em>Routes &amp; Keys — edit the route table (<code>routes.json</code>, hot-reloaded) and manage key references. Key values are write-only: they leave the browser once and are never shown again.</em></p></td>
    <td><img src="images/proxy_security.png" alt="Security" width="100%" />
        <p><em>Security — redaction, inspection and rate-limit settings (the same knobs as <code>redaction.json</code>). Five status cards show the saved state: local keys, rate limit, redaction, forensics, inspection.</em></p></td>
  </tr>
  <tr>
    <td><img src="images/proxy_activity.png" alt="Activity" width="100%" />
        <p><em>Activity — in-memory request log (500 newest entries), metadata only: hashes, status, duration and redaction counts. Keys and payloads never appear here.</em></p></td>
    <td><img src="images/proxy_attestation.png" alt="Attestation" width="100%" />
        <p><em>Attestation — per-route endpoint cards (observed IP, SPKI, cert SHA-256, issuer, TLS version/cipher/ALPN, validity), the drift feed and the destructive actions (Accept (pin), Learn now, Clear pins, Clear drift).</em></p></td>
  </tr>
</table>

## Why

AiRouterProxy enforces that **secrets never leave the machine** - in personal and corporate
development environments alike. Instructions (`AGENTS.md`) and client-side permissions are layers
1 and 2; this proxy is the edge filter (layer 3) that inspects every outgoing request and masks
what slipped through: a key pasted in free text, a secret in a code block, a config dumped into a
prompt. It is provider-agnostic, so it also fits EU-resident / zero-data-retention gateway policies.

The full story, the defense-in-depth model and exactly what gets masked:
[docs/overview.md](docs/overview.md).

### How it started

AiRouterProxy started as a personal local HTTPS guardrail between my own coding agents and the
model providers, to make sure secrets never left the machine. As it proved itself in real use —
redaction, fail-closed inspection, per-client rate limiting, SSE streaming — the utility was
clearly bigger than one machine, so the project went public: the repo layout (`src/`, `tests/`,
`scripts/`), the full configuration reference and these docs exist so anyone can adopt and trust
the same guardrail. Full story: [docs/overview.md](docs/overview.md).

## Documentation

| Document | What it covers |
|---|---|
| [docs/overview.md](docs/overview.md) | Why it exists, defense in depth, what gets masked, demo, stack and the detailed repo structure |
| [docs/configuration.md](docs/configuration.md) | Every config file (`appsettings*.json`, `routes.json`, `redaction.json`), inspection, rate limiting, `/admin` access, hot reload |
| [docs/attestation.md](docs/attestation.md) | Transport / endpoint attestation (v2.8.0): observation, pins, drift, enforce modes and limitations |
| [docs/admin.md](docs/admin.md) | Local keys / `genApiKey.ps1`, the Blazor dashboard and the admin REST API v1 |
| [docs/forensics.md](docs/forensics.md) | Triaging detection forensics (metadata only: JSON path, layer, kind, fingerprint) |
| [docs/certificates.md](docs/certificates.md) | mkcert setup, trusting the CA on client machines, PFX alternative, validity/rotation |
| [docs/opencode.md](docs/opencode.md) | Ready-made `opencode.json` configs, `watcher`/`permissions`, the Anthropic route and troubleshooting |
| [docs/testing.md](docs/testing.md) | Unit, dashboard and integration harnesses (551 / 403 / 24 PASS) |
| [docs/operations.md](docs/operations.md) | Interactive menu (`proxy-menu.ps1`) and deploying/moving the installed Windows Service |
| [docs/docker.md](docs/docker.md) | Running the same binary in a Linux container |

## Structure

```
AiRouterProxy/
|-- src/AiRouterProxy/            # host: pipeline, detection, routing, SSE, transport, observability, admin
|-- src/AiRouterProxy.Dashboard/  # Blazor Web App served under /admin/ui
|-- tests/                        # Unit, Dashboard.Tests, Integration harnesses
|-- scripts/                      # proxy-menu.ps1, deploy-update.ps1, genApiKey.ps1
|-- docs/                         # detailed documentation (this README links into it)
|-- images/                       # screenshots used by the docs
|-- opencode_configs/             # ready-made opencode.json examples
|-- Dockerfile, docker-compose.yml
`-- AIRouterProxy.slnx, LICENSE, README.md
```

## Tests

Offline unit harness: **551 PASS**; dashboard harness: **403 PASS**; black-box integration
harness: **24 PASS** (last known run). How to run them: [docs/testing.md](docs/testing.md).

## License

[MIT](LICENSE).
