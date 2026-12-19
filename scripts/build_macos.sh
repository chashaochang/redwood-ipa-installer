#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$ROOT/build"
APP_DIR="$BUILD_DIR/RedwoodIPAInstaller.app"
DIST_DIR="$ROOT/dist"
VERSION="${VERSION:-1.0.0}"

if [ "$(uname -s)" != "Darwin" ]; then
    echo "ERROR: scripts/build_macos.sh requires macOS with Xcode Command Line Tools / iPhoneOS SDK." >&2
    exit 1
fi

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG="$(xcrun --sdk iphoneos -f clang)"
OTOOL="$(xcrun --sdk iphoneos -f otool)"
CODESIGN="/usr/bin/codesign"

if [ ! -d "$SDK" ] || [ ! -x "$CLANG" ] || [ ! -x "$CODESIGN" ]; then
    echo "ERROR: Missing Xcode iPhoneOS SDK or clang/codesign." >&2
    exit 1
fi

rm -rf "$BUILD_DIR"
mkdir -p "$APP_DIR" "$DIST_DIR"

echo "=== [1/5] Generating app icons ==="
python3 "$ROOT/resources/gen_app_icon.py" --out-dir "$APP_DIR"

echo "=== [2/5] Compiling arm64e binaries (-Wall -Wextra -Werror) ==="
"$CLANG" -arch arm64e -miphoneos-version-min=17.0 -isysroot "$SDK" \
    -O2 -fobjc-arc -fstack-protector-strong -Wall -Wextra -Werror \
    -framework UIKit -framework Foundation -framework CoreGraphics -framework UniformTypeIdentifiers \
    -lobjc \
    "$ROOT/src/RedwoodIPAInstallerApp.m" \
    -o "$APP_DIR/RedwoodIPAInstaller"

"$CLANG" -arch arm64e -miphoneos-version-min=17.0 -isysroot "$SDK" \
    -std=gnu11 -O2 -fstack-protector-strong -Wall -Wextra -Werror \
    -framework CoreFoundation -lobjc -lz \
    "$ROOT/src/rw_ipainst_helper.c" \
    -o "$APP_DIR/rw-ipainst-helper"

cp -f "$ROOT/src/Info.plist" "$APP_DIR/Info.plist"
chmod 0644 "$APP_DIR/Info.plist" "$APP_DIR"/AppIcon*.png

echo "=== [3/5] Ad-hoc signing with entitlements ==="
"$CODESIGN" -s - -f \
    --identifier com.redwood.ipainstaller.helper \
    --entitlements "$ROOT/src/entitlements_helper.plist" \
    "$APP_DIR/rw-ipainst-helper"
"$CODESIGN" -s - -f \
    --identifier com.redwood.RedwoodIPAInstaller \
    --entitlements "$ROOT/src/entitlements_app.plist" \
    "$APP_DIR/RedwoodIPAInstaller"

"$CODESIGN" -v "$APP_DIR/rw-ipainst-helper"
"$CODESIGN" -v "$APP_DIR/RedwoodIPAInstaller"

chmod 0755 "$APP_DIR/RedwoodIPAInstaller"
chmod 04755 "$APP_DIR/rw-ipainst-helper"

echo "=== [4/5] Auditing otool -L (ZERO PrivateFrameworks gate) ==="
for BIN in "$APP_DIR/RedwoodIPAInstaller" "$APP_DIR/rw-ipainst-helper"; do
    echo "--- $BIN ---"
    file "$BIN"
    DEPS="$("$OTOOL" -L "$BIN")"
    echo "$DEPS"
    if printf '%s\n' "$DEPS" | grep -q "PrivateFrameworks"; then
        echo "REDLINE VIOLATION: PrivateFrameworks found in $BIN" >&2
        exit 1
    fi
    BAD_DEP="$(printf '%s\n' "$DEPS" | tail -n +2 | awk '{print $1}' | grep -vE '^(/System/Library/Frameworks/|/usr/lib/)' || true)"
    if [ -n "$BAD_DEP" ]; then
        echo "REDLINE VIOLATION: Non-system dylib dependency in $BIN: $BAD_DEP" >&2
        exit 1
    fi
done

echo "=== [5/5] Packaging .tar.gz and rootless .deb ==="
TAR_OUT="$DIST_DIR/redwood-ipa-installer.tar.gz"
DEB_OUT="$DIST_DIR/com.redwood.ipainstaller_${VERSION}_iphoneos-arm64.deb"

python3 "$ROOT/scripts/make_deb.py" \
    --app-dir "$APP_DIR" \
    --version "$VERSION" \
    --tar-out "$TAR_OUT" \
    --deb-out "$DEB_OUT"

python3 - "$TAR_OUT" "$DEB_OUT" "$DIST_DIR/SHA256SUMS.txt" <<'PY'
import hashlib, sys
from pathlib import Path

out_file = Path(sys.argv[-1])
lines = []
for p_str in sys.argv[1:-1]:
    p = Path(p_str)
    h = hashlib.sha256(p.read_bytes()).hexdigest()
    lines.append(f"{h}  {p.name}")
out_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
PY

echo "MACOS_BUILD_AND_PACKAGE_OK"
