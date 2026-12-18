#!/usr/bin/env bash
# Zero-step Docker setup for AIRouterProxy (Linux).
#
# Creates config/ and data/, copies the non-secret config templates (never
# overwriting existing files), generates a trusted local TLS certificate with mkcert
# when it is installed and config/ has no cert yet (existing certs are kept) and runs
# `docker compose up -d --build`. Without mkcert the container seeds config/ from the
# image defaults and generates a self-signed TLS certificate on first start.
#
# Keys and the host port are exported ONLY when they are already in the environment or
# passed as options. Otherwise docker-compose.yml applies its own ${VAR:-default}
# (dummy keys, port 4000) and a .env keeps precedence - this script never overwrites a
# value that is already defined.
#
# When run as root (e.g. `sudo ./scripts/docker-setup.sh`) this script also fixes the
# host-side access and the TLS trust:
#   1. ACLs (--no-fix-perms to skip): grants the invoking host user (SUDO_UID, or logname
#      as fallback) write access on config/ and data/ with setfacl -m and -d, so files
#      the container creates later stay editable; ownership stays UID 1654 so the
#      container user keeps working;
#   2. System trust (--no-trust-cert to skip): installs config/proxy-cert.pem as
#      airouter.crt in the system trust store (update-ca-certificates on Debian/Ubuntu,
#      update-ca-trust on Fedora/RHEL) - only the public cert, never proxy-key.pem.
# Both are best-effort and ONLY run when the script already runs as root: this script
# NEVER invokes sudo itself. Without root it prints the exact manual commands.
#
# Usage:
#   ./scripts/docker-setup.sh              # prepare + build + start
#   ./scripts/docker-setup.sh --skip-up    # prepare only
#   sudo ./scripts/docker-setup.sh         # as root: also fixes ACLs + system trust
#   ./scripts/docker-setup.sh --no-fix-perms --no-trust-cert  # skip both fixes
#   ./scripts/docker-setup.sh --upstream-key sk-... --local-key sk-... --host-port 5000
#   AIROUTER_API_KEY=sk-... LOCAL_PROXY_KEY=sk-... HOST_PORT=5000 ./scripts/docker-setup.sh
set -euo pipefail

usage() {
    cat <<'EOF'
docker-setup.sh - zero-step Docker setup for AIRouterProxy (Linux)

USAGE:
  ./scripts/docker-setup.sh [options]

OPTIONS:
  --upstream-key <key>   Upstream (AI Router) key -> AIROUTER_API_KEY  (default: unset)
  --local-key <key>      Local client/dashboard key -> LOCAL_PROXY_KEY (default: unset)
  --host-port <port>     Host port on 127.0.0.1                       (default: unset)
  --skip-up              Prepare folders/config/env only (no docker compose up)
  --no-fix-perms         Skip the ACL fix on config/ and data/ (root only)
  --no-trust-cert        Skip installing the cert in the system trust store (root only)
  -h, --help             Show this help

ENVIRONMENT:
  AIROUTER_API_KEY   Upstream key; exported as-is when already set.
  LOCAL_PROXY_KEY    Local client/dashboard key; exported as-is when already set.
  HOST_PORT          Host port; exported as-is when already set.

Keys/port not provided are left to docker-compose.yml, which applies ${VAR:-default}
(dummy keys, port 4000). A .env file keeps precedence and is never overwritten here.

When mkcert is installed and config/ has no cert yet, this script runs `mkcert -install`
and generates config/proxy-cert.pem + config/proxy-key.pem BEFORE the up (existing
certs are never overwritten). It then prints the NODE_EXTRA_CA_CERTS command to run
before opening OpenCode: Node/Bun do not use the system trust store.

Without mkcert the container generates a self-signed certificate on first start and
the browser warns.

When run as root (sudo), this script also grants the invoking host user ACL write
access on config/ and data/ (setfacl -m/-d, ownership stays UID 1654) and installs
config/proxy-cert.pem in the system trust store (airouter.crt + update-ca-certificates
on Debian/Ubuntu, update-ca-trust on Fedora/RHEL). Both are best-effort and can be
skipped with --no-fix-perms / --no-trust-cert. The script NEVER invokes sudo itself:
run it WITH sudo to get the fixes, otherwise the manual commands are printed.
EOF
}

SKIP_UP=0
NO_FIX_PERMS=0
NO_TRUST_CERT=0
UPSTREAM_KEY=""
LOCAL_KEY=""
HOST_PORT_ARG=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --skip-up) SKIP_UP=1; shift ;;
        --no-fix-perms) NO_FIX_PERMS=1; shift ;;
        --no-trust-cert) NO_TRUST_CERT=1; shift ;;
        --upstream-key)
            [ "$#" -ge 2 ] || { echo "Missing value for --upstream-key" >&2; usage >&2; exit 1; }
            UPSTREAM_KEY="$2"; shift 2 ;;
        --local-key)
            [ "$#" -ge 2 ] || { echo "Missing value for --local-key" >&2; usage >&2; exit 1; }
            LOCAL_KEY="$2"; shift 2 ;;
        --host-port)
            [ "$#" -ge 2 ] || { echo "Missing value for --host-port" >&2; usage >&2; exit 1; }
            HOST_PORT_ARG="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PERMS_FIXED=0
TRUST_INSTALLED=0
TRUST_TOOL=""

# Host-side convenience helpers. IMPORTANT: these functions only act when this script
# ALREADY runs as root (EUID 0) - they NEVER invoke sudo. The user decides to run the
# script with sudo; here we only use the privileges the script already has, and every
# step is best-effort (never fails the script).

# Resolve the host user UID that should keep direct write access on config/ and data/:
# - via sudo: the invoking user (SUDO_UID);
# - otherwise: the login user (logname), refused when it is root or cannot be resolved.
resolve_host_uid() {
    if [ -n "${SUDO_UID:-}" ]; then
        printf '%s\n' "$SUDO_UID"
        return 0
    fi
    local login_user resolved_uid
    login_user="$(logname 2>/dev/null || true)"
    if [ -z "$login_user" ] || [ "$login_user" = "root" ]; then
        return 1
    fi
    resolved_uid="$(id -u "$login_user" 2>/dev/null || true)"
    if [ -z "$resolved_uid" ] || [ "$resolved_uid" = "0" ]; then
        return 1
    fi
    printf '%s\n' "$resolved_uid"
    return 0
}

# Best-effort ACL fix (root only, opt-out --no-fix-perms): give the host user rwX on
# config/ and data/ while the owner stays 1654 (the container user keeps working).
# Default ACLs (-d) also make files the dashboard/proxy create later editable by the
# host user. Falls back to manual instructions, never fails the script.
fix_host_permissions() {
    if [ "$NO_FIX_PERMS" -eq 1 ] || [ "$(id -u)" -ne 0 ]; then
        return 0
    fi
    local host_uid
    if ! host_uid="$(resolve_host_uid)"; then
        echo "NOTE: running as root but could not determine the host user to grant ACL access."
        echo "      Grant yourself ACL access manually:"
        echo "        sudo setfacl -R -m u:\$(id -u):rwX config data"
        echo "        sudo setfacl -R -d -m u:\$(id -u):rwX config data"
        return 0
    fi
    if ! command -v setfacl >/dev/null 2>&1; then
        echo "NOTE: setfacl not found - ACL fix on config/ and data/ skipped."
        echo "      Install the acl package, or grant ACL access manually:"
        echo "        sudo setfacl -R -m u:${host_uid}:rwX config data"
        echo "        sudo setfacl -R -d -m u:${host_uid}:rwX config data"
        return 0
    fi
    if setfacl -R -m "u:${host_uid}:rwX" config data 2>/dev/null \
        && setfacl -R -d -m "u:${host_uid}:rwX" config data 2>/dev/null; then
        PERMS_FIXED=1
        echo "Granted write access on config/ and data/ to UID ${host_uid} (ACLs); ownership stays 1654 so the container keeps working."
    else
        echo "NOTE: could not apply ACLs - your filesystem may not support POSIX ACLs"
        echo "      (virtiofs, vfat, NFS, noacl mount). Grant yourself ACL access manually:"
        echo "        sudo setfacl -R -m u:${host_uid}:rwX config data"
        echo "        sudo setfacl -R -d -m u:${host_uid}:rwX config data"
    fi
}

# Best-effort system trust install (root only, opt-out --no-trust-cert): copy the
# PUBLIC cert (config/proxy-cert.pem, never proxy-key.pem) into the distro trust store
# and refresh it. Falls back to manual instructions, never fails the script.
install_system_trust() {
    if [ "$NO_TRUST_CERT" -eq 1 ] || [ "$(id -u)" -ne 0 ]; then
        return 0
    fi
    if [ ! -f config/proxy-cert.pem ]; then
        if [ "$SKIP_UP" -eq 1 ]; then
            echo "NOTE: config/proxy-cert.pem does not exist yet - it is generated on the first"
            echo "      'docker compose up'. After that, re-run this script (as root) to install"
            echo "      it in the system trust store, or use the manual commands in the summary."
        else
            echo "NOTE: config/proxy-cert.pem was not found after the up - skipped the system"
            echo "      trust install. Install it manually once the cert exists - use the manual"
            echo "      commands in the summary below."
        fi
        return 0
    fi
    if [ -d /usr/local/share/ca-certificates ]; then
        TRUST_TOOL="update-ca-certificates"
        if cp config/proxy-cert.pem /usr/local/share/ca-certificates/airouter.crt 2>/dev/null; then
            if command -v update-ca-certificates >/dev/null 2>&1; then
                if update-ca-certificates >/dev/null 2>&1; then
                    TRUST_INSTALLED=1
                    echo "Installed config/proxy-cert.pem as airouter.crt in the system trust store"
                    echo "(update-ca-certificates); curl and most tools now trust the proxy cert."
                else
                    echo "NOTE: update-ca-certificates failed - run it manually: sudo update-ca-certificates"
                fi
            else
                echo "NOTE: copied config/proxy-cert.pem to /usr/local/share/ca-certificates/airouter.crt,"
                echo "      but update-ca-certificates was not found. Run it manually: sudo update-ca-certificates"
            fi
        else
            echo "NOTE: could not copy config/proxy-cert.pem to /usr/local/share/ca-certificates/airouter.crt."
            echo "      Install it manually:"
            echo "        sudo cp \"$REPO_ROOT/config/proxy-cert.pem\" /usr/local/share/ca-certificates/airouter.crt"
            echo "        sudo update-ca-certificates"
        fi
        return 0
    fi
    if [ -d /etc/pki/ca-trust/source/anchors ]; then
        TRUST_TOOL="update-ca-trust"
        if cp config/proxy-cert.pem /etc/pki/ca-trust/source/anchors/airouter.crt 2>/dev/null; then
            if command -v update-ca-trust >/dev/null 2>&1; then
                if update-ca-trust >/dev/null 2>&1; then
                    TRUST_INSTALLED=1
                    echo "Installed config/proxy-cert.pem as airouter.crt in the system trust store"
                    echo "(update-ca-trust); curl and most tools now trust the proxy cert."
                else
                    echo "NOTE: update-ca-trust failed - run it manually: sudo update-ca-trust"
                fi
            else
                echo "NOTE: copied config/proxy-cert.pem to /etc/pki/ca-trust/source/anchors/airouter.crt,"
                echo "      but update-ca-trust was not found. Run it manually: sudo update-ca-trust"
            fi
        else
            echo "NOTE: could not copy config/proxy-cert.pem to /etc/pki/ca-trust/source/anchors/airouter.crt."
            echo "      Install it manually:"
            echo "        sudo cp \"$REPO_ROOT/config/proxy-cert.pem\" /etc/pki/ca-trust/source/anchors/airouter.crt"
            echo "        sudo update-ca-trust"
        fi
        return 0
    fi
    echo "NOTE: could not detect a system trust store layout (Debian/Ubuntu:"
    echo "      /usr/local/share/ca-certificates; Fedora/RHEL: /etc/pki/ca-trust/source/anchors)."
    echo "      The distro cannot be determined here - install the cert manually for yours:"
    echo "      Debian/Ubuntu:"
    echo "        sudo cp \"$REPO_ROOT/config/proxy-cert.pem\" /usr/local/share/ca-certificates/airouter.crt"
    echo "        sudo update-ca-certificates"
    echo "      Fedora/RHEL:"
    echo "        sudo cp \"$REPO_ROOT/config/proxy-cert.pem\" /etc/pki/ca-trust/source/anchors/airouter.crt"
    echo "        sudo update-ca-trust"
}

# Print the manual commands to trust config/proxy-cert.pem system-wide, matched to the
# host store layout: Fedora/RHEL (anchors + update-ca-trust) vs the Debian/Ubuntu default
# (ca-certificates + update-ca-certificates). Prints text only, never runs anything; the
# final summary uses it so the manual fallback stays distro-aware.
print_manual_trust_commands() {
    if [ -d /etc/pki/ca-trust/source/anchors ]; then
        echo "                sudo cp \"$REPO_ROOT/config/proxy-cert.pem\" /etc/pki/ca-trust/source/anchors/airouter.crt"
        echo "                sudo update-ca-trust"
    else
        echo "                sudo cp \"$REPO_ROOT/config/proxy-cert.pem\" /usr/local/share/ca-certificates/airouter.crt"
        echo "                sudo update-ca-certificates"
    fi
}

# 1. Folders (config is editable; data is created by the proxy too)
mkdir -p config data
echo "Folders ready: $REPO_ROOT/config, $REPO_ROOT/data"

# 2. Non-secret config templates - never overwrite an existing (edited) file
for name in appsettings.json routes.json redaction.json; do
    if [ -f "config/$name" ]; then
        echo "Kept existing config/$name"
    else
        cp "src/AiRouterProxy/Config/$name" "config/$name"
        echo "Copied config/$name"
    fi
done

# 3. Trusted local TLS certificate - only when mkcert exists AND config/ has no cert.
#    An existing cert (yours, another machine's, or one the entrypoint generated) is
#    always kept: never overwrite the user's certificate/key pair.
HAS_CERT=0
if [ -f config/proxy-cert.pem ] && [ -f config/proxy-key.pem ]; then
    HAS_CERT=1
fi
MKCERT_AVAILABLE=0
if command -v mkcert >/dev/null 2>&1; then
    MKCERT_AVAILABLE=1
fi
CERT_ACTION=none
if [ "$MKCERT_AVAILABLE" -eq 1 ] && [ "$HAS_CERT" -eq 0 ]; then
    echo "Generating a trusted local certificate with mkcert..."
    mkcert -install
    mkcert -cert-file config/proxy-cert.pem -key-file config/proxy-key.pem localhost 127.0.0.1 ::1
    CERT_ACTION=generated
    echo "trusted local cert generated with mkcert"
elif [ "$HAS_CERT" -eq 1 ]; then
    CERT_ACTION=kept
    echo "Kept existing config/proxy-cert.pem + config/proxy-key.pem"
fi

# 3.5 Host permissions (ACLs): root can edit anything, so grant the host user write
#      access on config/ and data/ while the owner stays 1654 (best-effort, root only).
fix_host_permissions

# 4. Keys + host port for Compose interpolation. Export ONLY values that already exist
#    in the environment or were passed explicitly: docker-compose.yml applies
#    ${VAR:-default} itself (dummy keys, port 4000) and a .env keeps precedence.
if [ -n "$UPSTREAM_KEY" ]; then
    export AIROUTER_API_KEY="$UPSTREAM_KEY"
    echo "Exported AIROUTER_API_KEY (from --upstream-key)"
elif [ -n "${AIROUTER_API_KEY:-}" ]; then
    export AIROUTER_API_KEY
    echo "Exported AIROUTER_API_KEY (from the environment)"
fi

if [ -n "$LOCAL_KEY" ]; then
    export LOCAL_PROXY_KEY="$LOCAL_KEY"
    echo "Exported LOCAL_PROXY_KEY (from --local-key)"
elif [ -n "${LOCAL_PROXY_KEY:-}" ]; then
    export LOCAL_PROXY_KEY
    echo "Exported LOCAL_PROXY_KEY (from the environment)"
fi

if [ -n "$HOST_PORT_ARG" ]; then
    export HOST_PORT="$HOST_PORT_ARG"
    echo "Exported HOST_PORT=$HOST_PORT (from --host-port)"
elif [ -n "${HOST_PORT:-}" ]; then
    export HOST_PORT
    echo "Exported HOST_PORT=$HOST_PORT (from the environment)"
fi

# 5. Build + start (the entrypoint seeds config, creates the cert and fixes the volumes)
if [ "$SKIP_UP" -eq 0 ]; then
    echo "Running: docker compose up -d --build"
    docker compose up -d --build
else
    echo "Skipping docker compose up (--skip-up)."
fi

# Re-apply the ACLs after the up (idempotent - covers files the entrypoint seeded/generated).
fix_host_permissions

# 6. Summary. Show the port Compose actually resolved (environment, .env, override).
EFFECTIVE_PORT=""
PORT_RESOLVED=0
if command -v docker >/dev/null 2>&1; then
    PORT_LINE="$(docker compose config 2>/dev/null | grep -m1 'published:' || true)"
    if [ -n "$PORT_LINE" ]; then
        EFFECTIVE_PORT="$(printf '%s\n' "$PORT_LINE" | sed -n 's/.*published: *"\?\([0-9][0-9]*\)"\?.*/\1/p')"
    fi
    if [ -n "$EFFECTIVE_PORT" ]; then
        PORT_RESOLVED=1
    fi
fi
if [ "$PORT_RESOLVED" -eq 0 ]; then
    EFFECTIVE_PORT="${HOST_PORT:-4000}"
fi

cat <<EOF

------------------------------------------------------------
 AIRouterProxy (Docker)
------------------------------------------------------------
 Proxy:     https://localhost:${EFFECTIVE_PORT}
 Dashboard: https://localhost:${EFFECTIVE_PORT}/admin/ui
EOF

if [ "$PORT_RESOLVED" -eq 0 ]; then
    cat <<'EOF'
 Port:  HOST_PORT/4000 assumed - a docker-compose.override.yml or .env can
        still publish a different port.
EOF
fi

# 6.1 System trust (root only, best-effort): install config/proxy-cert.pem in the distro
#      trust store so curl and most tools accept https://localhost without -k.
install_system_trust

if [ "$MKCERT_AVAILABLE" -eq 1 ]; then
    if [ "$CERT_ACTION" = "generated" ]; then
        cat <<'EOF'

 Certificate: trusted local cert generated with mkcert
             (config/proxy-cert.pem, config/proxy-key.pem).
EOF
    else
        cat <<'EOF'

 Certificate: config/proxy-cert.pem + config/proxy-key.pem (existing certs kept).
             mkcert is installed; the Node hint below points at its local CA.
EOF
    fi
    cat <<'EOF'

 OpenCode / Node: run this BEFORE opening OpenCode (Node does not use the system store):
   export NODE_EXTRA_CA_CERTS="$(mkcert -CAROOT)/rootCA.pem"
   # then reopen your terminal (and OpenCode) - variables defined after start are not picked up

 OpenCode service (fixes DEPTH_ZERO_SELF_SIGNED_CERT on the background service - the
   service reads NODE_EXTRA_CA_CERTS at start, so set it for the service and restart):
     opencode service set env NODE_EXTRA_CA_CERTS "$(mkcert -CAROOT)/rootCA.pem"
     opencode service restart
EOF
elif [ "$HAS_CERT" -eq 0 ]; then
    cat <<'EOF'

 Certificate: mkcert not found - the entrypoint will generate a SELF-SIGNED cert on
             first start. The browser warns and OpenCode/Node REJECTS it
             (DEPTH_ZERO_SELF_SIGNED_CERT). Two options:
             a) install mkcert (https://github.com/FiloSottile/mkcert) and re-run this
                script - it generates a trusted cert and prints the Node hint;
             b) for a quick test ONLY, disable TLS verification in the OpenCode process
                (never for normal use):
                  export NODE_TLS_REJECT_UNAUTHORIZED=0
             c) after the first start (when config/proxy-cert.pem exists), point the
                OpenCode service at that self-signed leaf - valid while that cert is the
                one being served (regenerated certs need re-running this):
                  opencode service set env NODE_EXTRA_CA_CERTS "$REPO_ROOT/config/proxy-cert.pem"
                  opencode service restart
EOF
else
    cat <<'EOF'

 Certificate: using the existing config/proxy-cert.pem + config/proxy-key.pem.
             OpenCode's service: trust that leaf directly (while the cert does not
             change - re-run after cert rotation):
               opencode service set env NODE_EXTRA_CA_CERTS "$REPO_ROOT/config/proxy-cert.pem"
               opencode service restart
EOF
fi

if [ -z "$UPSTREAM_KEY" ] && [ -z "$LOCAL_KEY" ] \
    && [ -z "${AIROUTER_API_KEY:-}" ] && [ -z "${LOCAL_PROXY_KEY:-}" ]; then
    cat <<'EOF'

 Keys: this script exported none - docker-compose.yml falls back to dummy keys
       unless AIROUTER_API_KEY/LOCAL_PROXY_KEY already exist in the environment
       or .env. Dummy is fine for a smoke test, but upstream calls return 401;
       pass --upstream-key/--local-key for real keys.
EOF
fi

# 7. Permissions + system trust summary. The automatic fixes (root only) ran earlier;
#    here we confirm them or print the exact manual fallback commands. This script NEVER
#    invokes sudo: run it WITH sudo to get the fixes automatically, otherwise it can
#    only tell you which commands to run. ("Never run sudo automatically" - the fixes
#    only ever act on the privileges the process already has.)
if [ "$PERMS_FIXED" -eq 1 ]; then
    cat <<'EOF'

 Permissions: config/ and data/ are ACL-writable by your host user (owner stays 1654).
EOF
elif [ ! -w config ] || [ ! -w data ]; then
    echo ""
    echo "NOTE: config/ or data/ is not writable by your host user and the automatic ACL fix"
    echo "      was not applied (not run as root, --no-fix-perms, or setfacl/user could not"
    echo "      be resolved). Grant ACL access manually:"
    echo "        sudo setfacl -R -m u:$(id -u):rwX config data"
    echo "        sudo setfacl -R -d -m u:$(id -u):rwX config data"
    echo ""
fi

if [ "$TRUST_INSTALLED" -eq 1 ]; then
    cat <<EOF

 System trust: airouter.crt installed (${TRUST_TOOL}) - curl and most tools
              accept https://localhost:${EFFECTIVE_PORT} without -k.
EOF
elif [ -f config/proxy-cert.pem ]; then
    cat <<'EOF'

 System trust: not installed automatically (not run as root, --no-trust-cert, or the
              cert/store was not available). To trust the proxy cert system-wide, with
              config/proxy-cert.pem present, run:
EOF
    print_manual_trust_commands
else
    cat <<'EOF'

 System trust: config/proxy-cert.pem does not exist yet - it is generated on the first
              'docker compose up'. When it exists, trust it system-wide with:
EOF
    print_manual_trust_commands
    echo "              (or re-run this script as root - it installs it automatically.)"
fi

cat <<'EOF'

 Logs:  docker compose logs -f
 Stop:  docker compose down
------------------------------------------------------------
EOF
