#!/usr/bin/env bash
set -euo pipefail

# Build and real-sign RedwoodIPAInstaller.app + .deb + .tar.gz inside `loh` Linux host.
VERSION="${1:-1.2.0}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SDK="${SDK:-/var/tmp/sdk/iPhoneOS16.5.sdk}"
CLANG="${CLANG:-/opt/unixnu-linux/llvm/bin/clang}"
OTOOL="${OTOOL:-/opt/unixnu-linux/CommandLineTools/usr/bin/otool}"
LDID="${LDID:-/var/tmp/host-bin/ldid}"
LLD="${LLD:-/usr/bin/ld64.lld}"

for req in "$CLANG" "$OTOOL" "$LDID" "$LLD"; do
    if [ ! -x "$req" ]; then
        echo "Missing required toolchain binary: $req" >&2
        exit 1
    fi
done
if [ ! -d "$SDK" ]; then
    echo "Missing iPhoneOS SDK directory: $SDK" >&2
    exit 1
fi

WORK_TMP="$(mktemp -d /tmp/rw_ipainst_loh.XXXXXX)"
cleanup() {
    rm -rf "$WORK_TMP"
}
trap cleanup EXIT

LDW="$WORK_TMP/ldw"
APP_DIR="$WORK_TMP/RedwoodIPAInstaller.app"
DIST_DIR="$REPO_ROOT/dist"
mkdir -p "$LDW" "$APP_DIR" "$DIST_DIR"

printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$LLD" > "$LDW/ld"
chmod 0755 "$LDW/ld"

echo "=== [1/5] Static policy audit on UI source ==="
python3 - "$REPO_ROOT/src/RedwoodIPAInstallerApp.m" <<'PY'
import re, sys
from pathlib import Path
txt = Path(sys.argv[1]).read_text(encoding="utf-8")
nc = re.sub(r"//.*", "", re.sub(r"/\*.*?\*/", "", txt, flags=re.S))
for forbidden in ("PrivateFrameworks", "NSTimer", "dispatch_source_set_timer"):
    assert forbidden not in nc, f"Forbidden token in source: {forbidden}"
print("  source audit OK (0 PrivateFrameworks, 0 polling timers)")
PY

echo "=== [2/5] Compiling RedwoodIPAInstaller (arm64, -Werror) ==="
"$CLANG" \
    -target arm64-apple-ios16.0 \
    -isysroot "$SDK" \
    -B"$LDW" -fuse-ld=lld \
    -Os -fobjc-arc -fblocks \
    -Wall -Wextra -Werror \
    -framework Foundation \
    -framework UIKit \
    -framework CoreGraphics \
    -framework QuartzCore \
    -framework UniformTypeIdentifiers \
    -lobjc \
    "$REPO_ROOT/src/RedwoodIPAInstallerApp.m" \
    -o "$APP_DIR/RedwoodIPAInstaller"

echo "=== [3/5] Compiling rw-ipainst-helper (arm64, -Werror) ==="
"$CLANG" \
    -target arm64-apple-ios16.0 \
    -isysroot "$SDK" \
    -B"$LDW" -fuse-ld=lld \
    -Os -std=c11 \
    -Wall -Wextra -Werror \
    -I"$REPO_ROOT/src" \
    -framework CoreFoundation \
    -lobjc \
    -lz \
    "$REPO_ROOT/src/rw_ipainst_helper.c" \
    -o "$APP_DIR/rw-ipainst-helper"

echo "=== [4/5] Bundle resources & real ldid signing ==="
python3 "$REPO_ROOT/resources/gen_app_icon.py" --out-dir "$APP_DIR"
cp "$REPO_ROOT/src/Info.plist" "$APP_DIR/Info.plist"

"$LDID" -Cadhoc -Hsha256 -S"$REPO_ROOT/src/entitlements_app.plist" "$APP_DIR/RedwoodIPAInstaller"
"$LDID" -Cadhoc -Hsha256 -S"$REPO_ROOT/src/entitlements_helper.plist" "$APP_DIR/rw-ipainst-helper"

for bin in "$APP_DIR/RedwoodIPAInstaller" "$APP_DIR/rw-ipainst-helper"; do
    echo "--- otool -L $(basename "$bin") ---"
    OT="$("$OTOOL" -L "$bin")"
    echo "$OT"
    if echo "$OT" | grep -q "PrivateFrameworks"; then
        echo "REDLINE VIOLATION: PrivateFrameworks linkage in $bin" >&2
        exit 1
    fi
    "$LDID" -e "$bin" >/dev/null
    file "$bin"
done

echo "=== [5/5] Packaging .deb & .tar.gz ==="
DEB_OUT="$DIST_DIR/com.redwood.ipainstaller_${VERSION}_iphoneos-arm64.deb"
TAR_OUT="$DIST_DIR/RedwoodIPAInstaller_${VERSION}_rootless.tar.gz"
python3 "$REPO_ROOT/scripts/make_deb.py" \
    --app-dir "$APP_DIR" \
    --version "$VERSION" \
    --deb-out "$DEB_OUT" \
    --tar-out "$TAR_OUT"

echo "BUILD_LOH_OK deb=$DEB_OUT tar=$TAR_OUT"
