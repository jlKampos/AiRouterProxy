# AIRouterProxy in Docker

[← Back to README](../README.md)

Runs the local HTTPS proxy (the same binary as the `AIRouterProxy` Windows service) in a
container, with the configuration and runtime data placed in host folders. Nothing changes
in behaviour: secret redaction, routes, rate limit, the dashboard (`/admin/ui`) and the
Transport/Endpoint Attestation features (v2.8.0) are the same.

## Prerequisites

- Docker with `Dockerfile` and Compose v2 (`docker compose`) support.
- **Nothing else.** The TLS certificate is generated automatically on first start and the
  keys have `dummy` defaults (see [Keys](#keys)). For a *trusted* certificate in the
  browser (no warning) [`mkcert`](https://github.com/FiloSottile/mkcert) is recommended —
  it is optional.

## File structure

| Folder | Contents | Notes |
|---|---|---|
| `config/` | `routes.json`, `redaction.json`, `appsettings.json` and the TLS certificates (`proxy-cert.pem` + `proxy-key.pem`) | Mounted at `/config` inside the container. The cert is created automatically if missing |
| `data/` | Created **automatically**: `endpoint-baseline.json`, `pins.json`, `audit.log`, `key-meta.json`, `backups/` | Mounted at `/data` (volume) |

Detections/forensics are **in memory** (ring buffer) — never written to `data/`.

`config/`, `data/` and `docker-compose.override.yml` are **local** (bind mounts) and are in
`.gitignore` (`/config/`, `/data/`, `/docker-compose.override.yml`): they do not come from
the repo and never enter the build context (`.dockerignore`).

## Included files

The `Dockerfile` and `docker-compose.yml` live in the repo **root** (next to
`AIRouterProxy.slnx`), not in `docker/` — this guide lives in `docs/docker.md`.
`docker/entrypoint.sh` is the container entrypoint (it creates the folders, seeds `config/`
from the image defaults, fixes ownership, generates the cert and drops privileges to the
`app` user).

## Setup scripts (recommended)

They do the same as the manual steps, non-interactively: they create `config/`/`data/`, copy
the JSON templates **only if they do not exist** (never overwrite edits) and run
`docker compose up -d --build`. Keys/port are only exported when you pass them explicitly:
the rest is left to the compose `${VAR:-default}`, and a value already defined in the
environment or in a `.env` **is not overwritten**.

Windows (PowerShell):

```powershell
.\scripts\docker-setup.ps1
.\scripts\docker-setup.ps1 -UpstreamKey 'sk-real' -LocalKey 'sk-local' -HostPort 5000
.\scripts\docker-setup.ps1 -SkipUp      # only prepares folders/config (exports nothing)
```

Linux (bash):

```bash
chmod +x scripts/docker-setup.sh     # once (the exec bit is lost on Windows checkouts)
./scripts/docker-setup.sh
./scripts/docker-setup.sh --upstream-key sk-real --local-key sk-local --host-port 5000
AIROUTER_API_KEY=sk-real LOCAL_PROXY_KEY=sk-local HOST_PORT=5000 ./scripts/docker-setup.sh
./scripts/docker-setup.sh --skip-up     # prepares folders/config only (still exports any keys/port you pass; no docker up)
sudo ./scripts/docker-setup.sh          # as root: also fixes ACLs + installs the system trust
sudo ./scripts/docker-setup.sh --no-fix-perms --no-trust-cert   # root, but skip both fixes
```

On Linux, running the script **as root** (`sudo ./scripts/docker-setup.sh`) also fixes the
host-side access and the TLS trust automatically (see [Linux permissions](#linux-permissions)
and [System trust](#system-trust-update-ca-certificates)): it grants the invoking host user
ACL write access on `config/`/`data/` with `setfacl` (ownership stays 1654) and installs
`config/proxy-cert.pem` into the system trust store. Both are best-effort, only run when the
script already runs as root (it **never** invokes `sudo` itself — without root it just
prints the manual commands) and can be skipped with `--no-fix-perms` / `--no-trust-cert`.

Both print at the end the URLs with the port that Compose actually resolved (read from
`docker compose config`, so a `.env`/override already counts), the self-signed cert warning
and the stop command.

## Quick start (zero steps / manual)

At the repo root:

```bash
docker compose up -d --build
```

There are no manual steps: the container

1. creates `config/` and `data/` if they do not exist (bind mounts);
2. **seeds** `config/` with `appsettings.json`, `routes.json` and `redaction.json` from the
   defaults already shipped in the image (`/app/config`), only the missing ones — it never
   overwrites edited files. Without this seed the proxy started without `AllowedPaths` and
   `/v1/*` answered `404`;
3. generates a **self-signed** certificate in `config/` if `proxy-cert.pem`/`proxy-key.pem`
   are missing;
4. uses `dummy` keys and port `4000` by default.

Then open:

- Dashboard: `https://localhost:4000/admin/ui` (the browser warns about the certificate — continue).
- Proxy: `https://localhost:4000` (upstream calls reach the provider and return `401` with
  the dummy key; `502` if the upstream is unreachable — no longer `404`).

To stop: `docker compose down`.

> Seeding is done by the entrypoint, not by compose: an empty `config/` on the host is
> filled on the first `up`. Anything already in `config/` is always preserved. The setup
> scripts above copy the same JSON from the repo before `up`, which gives the same result
> with the file already visible on the host.

## Certificate

The entrypoint generates a self-signed cert (`CN=localhost`, SAN `DNS:localhost,IP:127.0.0.1`,
365 days) when it does not find `config/proxy-cert.pem` + `config/proxy-key.pem`:

```
[entrypoint] No TLS certificate in /config - generating a self-signed one...
[entrypoint] Self-signed certificate generated (the browser will warn; use mkcert for a trusted cert).
```

Self-signed: the browser shows the certificate warning (continue) and `curl -k` works.
OpenCode/Node does **not** accept this cert — see
[the next section](#opencode--node-depth_zero_self_signed_cert).

### Trusted certificate (mkcert)

For a browser without warnings, generate the cert with mkcert **before** the first `up` (the
entrypoint respects existing files):

```bash
mkcert -install
mkcert -cert-file config/proxy-cert.pem -key-file config/proxy-key.pem localhost 127.0.0.1 ::1
docker compose restart
```

If `config/` is not writable, the entrypoint warns (`mount config writable or provide the
certs`) and exits with an error — in that case fix the permissions (see
[Linux permissions](#linux-permissions)) or provide the PEM files manually.

### System trust (update-ca-certificates)

The system trust store decides what `curl`, `git` and most other CLI tools accept. The
entrypoint's self-signed cert is never trusted there, so those tools fail with a TLS error
on `https://localhost` unless you pass `-k`. To trust the proxy certificate system-wide,
copy the **public** certificate into the distro trust store and refresh it:

```bash
# Debian / Ubuntu
sudo cp config/proxy-cert.pem /usr/local/share/ca-certificates/airouter.crt
sudo update-ca-certificates

# Fedora / RHEL
sudo cp config/proxy-cert.pem /etc/pki/ca-trust/source/anchors/airouter.crt
sudo update-ca-trust
```

When run **as root**, `scripts/docker-setup.sh` does this automatically: it detects the
store layout, copies the cert and refreshes the store, and reports it in the final summary.
`--no-trust-cert` skips it; without root the script prints the exact commands to run.

Notes:

- **Only the public certificate (`proxy-cert.pem`) is copied** — the private key
  (`proxy-key.pem`) never leaves `config/`.
- The trust is valid only while the installed cert is the same one you copied: after
  regenerating the certificate (mkcert or the entrypoint), re-run the script or re-copy the
  `.crt` and refresh the store.
- `curl` and most tools pick up the new store immediately; **browsers may need a restart**
  to reload it.
- `update-ca-certificates` is the Debian/Ubuntu variant; Fedora/RHEL uses
  `update-ca-trust`.

## OpenCode / Node: DEPTH_ZERO_SELF_SIGNED_CERT

OpenCode runs on Node/Bun, which **does not use the system certificate store** (Windows
"Trusted Root Certification Authorities", Keychain, `ca-certificates`). That is why the
browser (with the warning accepted) and `curl -k` work, but the Node TLS client rejects the
entrypoint's self-signed cert with `DEPTH_ZERO_SELF_SIGNED_CERT` (sometimes
`UNABLE_TO_VERIFY_LEAF_SIGNATURE` or `self signed certificate in certificate chain`). It is
not a proxy problem — it is Node not seeing the CA.

Solution: serve a *trusted* cert (mkcert) and point Node at the local CA with
`NODE_EXTRA_CA_CERTS`.

```bash
# 1. trusted cert in config/ (the entrypoint respects existing files)
mkcert -install
mkcert -cert-file config/proxy-cert.pem -key-file config/proxy-key.pem localhost 127.0.0.1 ::1
docker compose restart      # the cert is only read when the container starts

# 2. in the environment that opens OpenCode (Linux/macOS)
export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"
```

```powershell
# Windows: mkcert -install trusts the store, but Node only sees the CA through this env var
$env:NODE_EXTRA_CA_CERTS = "$(mkcert -CAROOT)\rootCA.pem"
```

`NODE_EXTRA_CA_CERTS` must be set **before** opening OpenCode (it is read when the process
starts). The setup scripts (`scripts/docker-setup.ps1` / `scripts/docker-setup.sh`) generate
the cert with mkcert when it is installed and `config/` has no cert yet, and print this
command in the final summary.

**Setting the env var is not enough: reopening the terminal/OpenCode is mandatory.** The
variable only applies to processes launched **after** it is set — an OpenCode that is
already open (and the server/daemon the TUI uses) stays without the CA. Persistent, set
once:

```powershell
# Windows (User scope - applies to new terminals after they are reopened)
[Environment]::SetEnvironmentVariable('NODE_EXTRA_CA_CERTS', "$(mkcert -CAROOT)\rootCA.pem", 'User')
Get-Process opencode -ErrorAction SilentlyContinue | Stop-Process -Force   # kills the open instances
# open a NEW terminal, confirm and only then start:
echo $env:NODE_EXTRA_CA_CERTS
opencode
```

```bash
# Linux/macOS: in the shell profile (~/.bashrc, ~/.zshrc), then open a new terminal
export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"
```

**The background service is affected too.** OpenCode's background service (the process the
TUI talks to) starts before your terminal variables exist, so a shell `export` — or even a
persistent profile change — never reaches it, and it keeps failing with
`DEPTH_ZERO_SELF_SIGNED_CERT`. Set the variable for the service itself (as your normal user,
no `sudo`; the PEM only needs to be readable by that user) and restart the service:

```bash
# mkcert CA on this machine
opencode service set env NODE_EXTRA_CA_CERTS "$(mkcert -CAROOT)/rootCA.pem"
opencode service restart

# no mkcert: the repo's self-signed leaf (config/proxy-cert.pem, at the repo root)
opencode service set env NODE_EXTRA_CA_CERTS <repo>/config/proxy-cert.pem
opencode service restart
```

The restart is mandatory — the service only reads `NODE_EXTRA_CA_CERTS` when it starts. Both
settings stay valid while the certificate (and the CA, in the mkcert case) does not change:
regenerating the cert, or a new `mkcert -install`, means re-running the commands. Check what
the service currently has with `opencode service env`.

If, after the mkcert cert, the error changes from `DEPTH_ZERO_SELF_SIGNED_CERT` to
`UNABLE_TO_VERIFY_LEAF_SIGNATURE` (or `unable to verify the first certificate`), the symptom
is exactly that: the mkcert leaf is already being served, but the CA (`rootCA.pem`) is not
in the Node/Bun process that is running — the env var above **and** the restart of the
consumer are missing. Confirm with `curl -s https://localhost:4000/admin/health`: a `401`
(and not a TLS error) confirms that the cert is fine on the proxy side.

> `NODE_TLS_REJECT_UNAUTHORIZED=0` disables TLS verification **for the whole OpenCode
> process** — it is only good for a quick test, never for normal use (the proxy also
> validates the TLS of upstreams).

> The cert is **per machine**: each host generates its own pair with its own
> `mkcert -install`. Do not copy `config/proxy-cert.pem`/`proxy-key.pem` between machines and
> **never share `proxy-key.pem`** (it is the private key of your cert).

## Keys

`docker-compose.yml` uses `dummy` defaults for `AIROUTER_API_KEY` and `LOCAL_PROXY_KEY`:
the first start never fails because of interpolation and serves as a smoke test. Health,
dashboard and attestation work; upstream calls return `401` (expected — the dummy key is
rejected by the provider). The dummy local key (`dummy`) is the one you use for the
dashboard login.

> **Important:** on a fresh `config/` there is **no `appsettings.Server.json`** — the dummy
> values come from Compose's `${VAR:-dummy}` defaults, **not** from a file, and the
> entrypoint does not create one. The dashboard and `/admin/*` keep accepting `dummy` until
> you change the key: set real values below, or rotate with `genApiKey.ps1 -Write`
> ([see Rotating the primary key](#rotating-the-primary-key-genapikeyps1)). The file is only
> created when the dashboard saves something (Routes & Keys), which writes it into `config/`.

For real keys, define them in the host environment, in a `.env` at the root (not versioned)
or inline:

```bash
AIROUTER_API_KEY=... LOCAL_PROXY_KEY=... docker compose up -d
```

```powershell
$env:AIROUTER_API_KEY='...'; $env:LOCAL_PROXY_KEY='...'; docker compose up -d
```

The `.env` is in `.gitignore` and in `.dockerignore` — the keys never enter the image.

### Changing the keys on an existing container

`.env` / inline variables are read when Compose renders the file, so they only apply to the
**next** `docker compose up -d` — Compose recreates the container with the new values, and a
key edited in `.env` while the container is running has no effect until that happens.

Example `.env` at the repo root (not versioned):

```bash
AIROUTER_API_KEY=sk-your-upstream-key
LOCAL_PROXY_KEY=sk-your-local-key
HOST_PORT=4000
```

```bash
docker compose up -d   # recreates the container so the new env values are used
```

Verify which key the running proxy actually accepts (the local key) — from the **host**,
where the port is published on `127.0.0.1` (see [Port](#port)); `curl` is not guaranteed
inside the image (the Dockerfile only installs `openssl` and `gosu`):

```bash
curl -sk https://localhost:4000/admin/health -H "Authorization: Bearer <key>"
```

Use `localhost:<HOST_PORT>` if you configured a different `HOST_PORT`.

`200` means the new value is active; `401` means the container still runs the old key —
Compose may not have recreated the service: run `docker compose up -d` again (or
`docker compose restart` on Docker Desktop for Windows, which sometimes keeps the old
container) and, if it still answers `401`, `docker compose up -d --force-recreate`.

### Can I change the local key from the dashboard?

| Key | Value editable in the dashboard? | How to change |
|---|---|---|
| **Primary local key** (dashboard login, `/admin/*`) | **No** — the UI is write-only on values: it only shows hashes and edits labels/metadata (`SetLocalKeyLabel` / `UpdateKeyMeta`) | [Rotate with `genApiKey.ps1`](#rotating-the-primary-key-genapikeyps1) or set it in `.env` / the mounted `appsettings.Server.json` |
| **Extra keys** (`Proxy:Keys:LocalKeys`, `/v1/*` **only**, no `/admin/*`) | **Yes** — add/remove in Routes & Keys | Dashboard (written to `config/`, hot reload) |
| **Upstream key** (`AIROUTER_API_KEY` / `Proxy:Keys:UpstreamKey`) | **Yes** — Routes & Keys → "Global upstream key" → **Set** | Dashboard (written to `config/`, hot reload) |

The primary local key has no value-editing UI at all: it is changed outside the dashboard,
on the file or environment the proxy reads (see below).

### Rotating the primary key (genApiKey.ps1)

`scripts/genApiKey.ps1 -Write` rotates the primary local key on a given installation: it
backs up the target `appsettings.Server.json` to `.bak`, writes the new
`Proxy:Keys:LocalKey`, saves `LOCAL_KEY.txt` next to it for the client and immediately tests
`https://localhost:4000/v1/models` with the new key. For the Windows service you point it at
`C:\Services\AIRouterProxy`; for Docker you point it at the repo `config/` folder — the one
mounted at `/config`:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\genApiKey.ps1 -Write -DeployDir C:\path\to\repo\config
```

> **Prerequisite:** `-Write` requires `appsettings.Server.json` to **already exist** in the
> target folder. The Docker entrypoint does **not** seed that file — it only seeds
> `appsettings.json`, `routes.json` and `redaction.json` — so on a fresh `config/` the script
> exits with `ERROR: could not find ...\config\appsettings.Server.json` before writing
> anything. Create the file first: save any setting from the dashboard (Routes & Keys), which
> writes `config/appsettings.Server.json`, or copy the safe example template
> (`appsettings.Server.example.json`) into `config/` and edit it.

Why that works:

- The script writes `config/appsettings.Server.json` **on the host** — the file mounted at
  `/config`, which **wins over the env vars**: `Program.cs` (`LoadProxyOptions`) only falls
  back to `AIROUTER_API_KEY` / `LOCAL_PROXY_KEY` when the config value is empty, so a value
  written by the script takes effect even when the same key is also set in `.env`.
- `appsettings.Server.json` is loaded with `reloadOnChange: true` (the same file the
  dashboard edits), so the new key is activated **without a restart**.
- The script does **not** touch `.env` or any environment variable — it only edits the file
  in the folder you gave it.
- The key is **never printed**: the script only reports the length (46, `sk-` format) and the
  SHA-256 hash; the actual value goes to the `LOCAL_KEY.txt` created next to the config.
- It finishes by calling `/v1/models` expecting `200`. If it reports `401`, restart the
  container (`docker compose restart`).

> Small caveat: the script's test call does not pass `-k`, so against the entrypoint's
> **self-signed** certificate it may print `000` (TLS failure) — that is not a key problem.
> Verify with the `curl -sk` health check above (or `/v1/models`); a `200` with `-k`
> confirms the rotation.

## Port

The compose file publishes `127.0.0.1:${HOST_PORT:-4000}:4000` — the internal port is always
`4000` (`Proxy__Port` in compose), the host one is configurable:

```bash
HOST_PORT=5000 docker compose up -d
```

```powershell
$env:HOST_PORT='5000'; docker compose up -d
```

If `4000` is taken on the host (e.g. the proxy's Windows service is already there), use
`HOST_PORT`; no `docker-compose.override.yml` is needed. The bind is only on `127.0.0.1`
(no LAN exposure).

## Linux permissions

The container starts as root only so the entrypoint can prepare the mounts, and then drops
to the `app` user (UID 1654) via `gosu`. The `chown` is **conditional**:

- `/data` is always container-owned (bind mount created by compose or named volume) — it is
  re-owned to `app` unconditionally.
- `/config` is a host bind mount: the entrypoint first tests whether `app` can write and
  **only runs `chown -R app:app /config` when it cannot**. If your host user can already
  write in `config/`, nothing is changed.

When that chown happens on a Linux host, the files in `config/` and `data/` become owned by
**1654:1654** on the host — and your user can no longer edit them directly.

`docker-setup.sh` automates option 1 below when you run it **as root**
(`sudo ./scripts/docker-setup.sh`): it applies the `setfacl` commands with `-m` and `-d` —
the default ACL also keeps the files the container creates later writable by your user —
while the owner stays 1654. Opt out with `--no-fix-perms`; without root the script only
prints the manual commands.

Alternatives (in order of preference, also usable as a fallback when the automatic fix is
not possible — no root, no `setfacl`, or an undetermined host user):

```bash
# 1. ACLs: keep the 1654 owner and give yourself access without changing the owner
#    (the same fix docker-setup.sh applies automatically when run as root)
sudo setfacl -R -m u:$(id -u):rwX config data

# 2. Edit the configuration through the dashboard (https://localhost:4000/admin/ui),
#    which saves as the "app" user
# 3. Run the container with your UID/GID (docker-compose.override.yml), without chown:
#      services:
#        airouterproxy:
#          user: "1000:1000"
#          group_add: ["1654"]
```

`sudo chown 1654:1654 config data` **does not fix it** when the owner is already 1654 — in
that case what is missing is your user's access, not the container's. If the dashboard
cannot save (the entrypoint prints `WARNING: /config is not writable by 'app'`), use the
`setfacl` above.

If `config/` remains non-writable after the chown (rootless Docker, mount with restrictive
options), the entrypoint warns and finishes the setup without the cert — fix the permissions
on the host with ACLs.

**SELinux** (Fedora/RHEL): a bind mount with `:z`/`:Z` is relabelled for the container.
`docker-compose.yml` does not use `:z`; if SELinux blocks writing to `config/`/`data/`, add
`:z` in the override (`./config:/config:z`) — avoid `:Z` if the folder is shared with other
host processes.

## Hot reload

- **Linux**: reliable — `routes.json` / `redaction.json` are reloaded automatically (file
  polling). Changes made in the dashboard are written to `/config` (visible on the host).
- **Windows Desktop (Docker Desktop)**: less reliable — if a change is not picked up,
  restart the container (`docker compose restart`).
- **Keys** (`appsettings.Server.json` — see [Keys](#keys)) *are* reloaded automatically
  with `reloadOnChange: true`, so a key written by the dashboard or by
  `genApiKey.ps1 -Write` is picked up without a restart.
- `appsettings.json` and certificates require a restart.

## What works (v2.8.0)

| Area | Status |
|---|---|
| Automatic secret redaction (4 layers) + notice in the response | ✔ |
| Multi routes/upstreams + rate limit + fail-closed inspection | ✔ |
| Dashboard `/admin/ui` (routes, keys, security, activity, settings, attestation) | ✔ |
| Forensics detections (metadata, in memory) | ✔ |
| Transport/Endpoint Attestation: baseline, pins, probe and drift | ✔ |
| Backups `data/backups`, audit `data/audit.log` | ✔ |
| Windows Event Log | ✘ (see next section) |

## Event Log

The Windows Event Log does not exist in the container (Linux):

- The proxy writes to **stdout** — `docker logs -f airouterproxy`.
- `GET /admin/logs` responds `{ count: 0, entries: [], note: "Event Log is Windows-only; use 'docker logs'." }`.
- `DELETE /admin/api/v1/logs/eventlog` records `unavailable` in the audit (it does not fail).
- Persist `data/` in a volume (already configured in compose) so baseline/pins/audit survive
  `docker compose down` — only `-v` (not used here) deletes them.

## Useful commands

```bash
docker compose up -d --build   # build + start
docker compose logs -f         # follow the logs (stdout)
docker compose restart         # restart (configs/certs that require a restart)
docker compose down            # stop (the config/ + data/ volumes stay on the host)
docker compose ps              # status
docker exec -it airouterproxy sh   # shell inside the container (debug)
```

> **Note:** the compose defaults (`dummy`) avoid interpolation failures — `logs`, `ps` and
> `down` work without exporting keys. To use real keys, just export them (or a `.env` at the
> root) before any compose command.

## Final note (security)

`appsettings.Server.json` is **never** committed or published
(`CopyToPublishDirectory=Never` in the csproj) and is excluded from the Docker build. Keys
enter through environment variables (`.env`, inline) **or** through an `appsettings.Server.json`
mounted on the host at `config/` — when the file exists, its values win over the env vars
(`Program.cs` only falls back to `AIROUTER_API_KEY` / `LOCAL_PROXY_KEY` when the config value
is empty). Either way it is a host-side file: it never enters the image. The certificates are
host files mounted at `config/` (or generated by the entrypoint on first start), never copied
into the image.
