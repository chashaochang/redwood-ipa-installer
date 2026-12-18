#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAR_FILE="$ROOT/dist/redwood-ipa-installer.tar.gz"
HOT_PY=""
COM_PORT=""
SSH_TARGET=""
SSH_PORT="22"

while [ $# -gt 0 ]; do
    case "$1" in
        --hot-py)
            HOT_PY="$2"
            shift 2
            ;;
        --port)
            COM_PORT="$2"
            shift 2
            ;;
        --ssh)
            SSH_TARGET="$2"
            shift 2
            ;;
        --ssh-port)
            SSH_PORT="$2"
            shift 2
            ;;
        --tar)
            TAR_FILE="$2"
            shift 2
            ;;
        -h|--help)
            cat <<'EOF'
Usage:
  scripts/deploy_device.sh [--hot-py <path/to/hot.py>] [--port <COMx|/dev/cu.*>] [--tar <dist/redwood-ipa-installer.tar.gz>]
  scripts/deploy_device.sh --ssh <root@host> [--ssh-port <port>] [--tar <dist/redwood-ipa-installer.tar.gz>]
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [ ! -f "$TAR_FILE" ]; then
    echo "ERROR: Missing package archive $TAR_FILE. Run ./scripts/build_macos.sh first." >&2
    exit 1
fi

REMOTE_TAR="/private/var/tmp/redwood-ipa-installer.tar.gz"
REMOTE_INSTALL_CMD='set -e; mkdir -p /var/jb/Applications; gzip -dc /private/var/tmp/redwood-ipa-installer.tar.gz | tar -xpf - -C /var/jb; chown -R 0:0 /var/jb/Applications/RedwoodIPAInstaller.app; chmod 0755 /var/jb/Applications/RedwoodIPAInstaller.app/RedwoodIPAInstaller; chmod 04755 /var/jb/Applications/RedwoodIPAInstaller.app/rw-ipainst-helper; mkdir -p /private/var/jb/var/lib/rw_ipainst; chmod 0755 /private/var/jb/var/lib/rw_ipainst; rm -f /private/var/tmp/redwood-ipa-installer.tar.gz; /var/jb/usr/bin/uicache -p /var/jb/Applications/RedwoodIPAInstaller.app; /var/jb/usr/bin/uicache -l | grep -i RedwoodIPAInstaller; /var/jb/Applications/RedwoodIPAInstaller.app/rw-ipainst-helper list'

if [ -n "$SSH_TARGET" ]; then
    echo "=== Deploying via SSH ($SSH_TARGET:$SSH_PORT) ==="
    scp -P "$SSH_PORT" "$TAR_FILE" "${SSH_TARGET}:${REMOTE_TAR}"
    ssh -p "$SSH_PORT" "$SSH_TARGET" "/var/jb/bin/sh -c '$REMOTE_INSTALL_CMD'"
    echo "DEPLOY_SSH_OK"
    exit 0
fi

if [ -z "$HOT_PY" ]; then
    for CAND in \
        "$ROOT/../nx789j-hakios-ios26/scripts/host/hot.py" \
        "$HOME/nx789j-hakios-ios26/scripts/host/hot.py"; do
        if [ -f "$CAND" ]; then
            HOT_PY="$CAND"
            break
        fi
    done
fi

if [ -z "$HOT_PY" ] || [ ! -f "$HOT_PY" ]; then
    echo "ERROR: Specify --hot-py <path/to/hot.py> or --ssh <root@host>." >&2
    exit 1
fi

echo "=== Deploying via hot.py ($HOT_PY) ==="
if [ -n "$COM_PORT" ]; then
    python3 "$HOT_PY" --port "$COM_PORT" push "$TAR_FILE" "$REMOTE_TAR" --mode 0644
    python3 "$HOT_PY" --port "$COM_PORT" run /var/jb/bin/sh -c "$REMOTE_INSTALL_CMD"
else
    python3 "$HOT_PY" push "$TAR_FILE" "$REMOTE_TAR" --mode 0644
    python3 "$HOT_PY" run /var/jb/bin/sh -c "$REMOTE_INSTALL_CMD"
fi
echo "DEPLOY_HOT_OK"
