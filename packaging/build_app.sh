#!/bin/bash
# Build Bloom.app — a double-clickable menu-bar app bundle.
# Uses rsvg-convert (brew install librsvg) to render the icon when available,
# but falls back to the pre-built packaging/AppIcon.icns + committed menu-bar
# PNGs so it also builds on a Mac without librsvg (e.g. Brieanna's).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
DIST="$ROOT/build.noindex"
APP="$DIST/Bloom.app"
WEB="$ROOT/bloom/web"

echo "◈ Building Bloom.app…"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

# --- 1. App icon (.icns) — render if we can, else use the pre-built one ---
if command -v rsvg-convert >/dev/null; then
  ICONSET="$DIST/Bloom.iconset"
  rm -rf "$ICONSET"; mkdir -p "$ICONSET"
  gen() { rsvg-convert -w "$1" -h "$1" "$HERE/icon.svg" -o "$ICONSET/icon_$2.png"; }
  gen 16 16x16; gen 32 16x16@2x; gen 32 32x32; gen 64 32x32@2x; gen 128 128x128
  gen 256 128x128@2x; gen 256 256x256; gen 512 256x256@2x; gen 512 512x512; gen 1024 512x512@2x
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
  cp "$APP/Contents/Resources/AppIcon.icns" "$HERE/AppIcon.icns"  # refresh prebuilt
  rm -rf "$ICONSET"
  echo "  • icon rendered"
elif [ -f "$HERE/AppIcon.icns" ]; then
  cp "$HERE/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
  echo "  • icon (pre-built)"
else
  echo "Need librsvg (brew install librsvg) or a pre-built packaging/AppIcon.icns"; exit 1
fi

# --- 2. Menu-bar template icons — render if we can, else keep committed PNGs ---
if command -v rsvg-convert >/dev/null; then
  rsvg-convert -w 36 -h 36 "$HERE/emblem_mono.svg" -o "$WEB/menubar_icon.png"
  rsvg-convert -w 72 -h 72 "$HERE/emblem_mono.svg" -o "$WEB/menubar_icon@2x.png"
  echo "  • menu-bar icon rendered"
else
  echo "  • menu-bar icon (committed)"
fi

# --- 3. Bundled Python + launcher ---
# Full Disk Access (TCC) attributes permissions to the process's EXECUTABLE.
# If we exec'd the system python, the grant would attach to Python, not Bloom.
# Note: bin/python3.9 is a stub that re-execs Resources/Python.app — so we must
# bundle THAT binary (the one that actually stays running), and rewrite its
# @executable_path-relative dylib reference to an absolute path.
PYFW="/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9"
if [ ! -x "$PYFW/Resources/Python.app/Contents/MacOS/Python" ]; then
  PYREAL="$(/usr/bin/python3 -c 'import os,sys;print(os.path.realpath(sys.executable))')"
  PYFW="$(dirname "$(dirname "$PYREAL")")"
fi
# CRITICAL: macOS ties the Full Disk Access grant to this binary's exact code
# signature. If an already-granted copy is installed, REUSE it byte-for-byte so
# rebuilds never invalidate the user's grant. Only mint a fresh one when none
# exists (first install), or when FORCE_NEW_PYTHON=1.
INSTALLED="/Applications/Bloom.app/Contents/MacOS/bloom-python"
if [ -f "$INSTALLED" ] && [ "${FORCE_NEW_PYTHON:-0}" != "1" ]; then
  cp "$INSTALLED" "$APP/Contents/MacOS/bloom-python"
  echo "  • reusing installed bloom-python (preserves Full Disk Access grant)"
else
  cp "$PYFW/Resources/Python.app/Contents/MacOS/Python" "$APP/Contents/MacOS/bloom-python"
  REL_DYLIB="$(otool -L "$APP/Contents/MacOS/bloom-python" | awk '/@executable_path.*Python3/{print $1; exit}')"
  if [ -n "$REL_DYLIB" ]; then
    install_name_tool -change "$REL_DYLIB" "$PYFW/Python3" "$APP/Contents/MacOS/bloom-python"
  fi
  codesign --force -s - "$APP/Contents/MacOS/bloom-python" 2>/dev/null || true
  echo "  • minted new bloom-python (Full Disk Access must be re-granted)"
fi

cat > "$APP/Contents/MacOS/Bloom" <<LAUNCH
#!/bin/bash
# Bloom launcher — runs the BUNDLED python so macOS attributes Full Disk
# Access to Bloom.app itself.
cd "\$HOME/Bloom" || { osascript -e 'display alert "Bloom" message "~/Bloom not found. Reinstall Bloom."'; exit 1; }
export PYTHONHOME="$PYFW"
export PYTHONPATH="\$HOME/Bloom/.venv/lib/python3.9/site-packages:\$HOME/Bloom"
export PYTHONUNBUFFERED=1   # log lines land immediately, so failures are visible
# The login agent sets BLOOM_SILENT=1 (no window). A real double-click opens it.
[ "\$BLOOM_SILENT" = "1" ] || export BLOOM_OPEN_DASHBOARD=1
DIR="\$(cd "\$(dirname "\$0")" && pwd)"
exec "\$DIR/bloom-python" -m bloom.menubar
LAUNCH
chmod +x "$APP/Contents/MacOS/Bloom"

# --- 4. Info.plist ---
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Bloom</string>
  <key>CFBundleDisplayName</key><string>Bloom</string>
  <key>CFBundleIdentifier</key><string>com.bloom.app</string>
  <key>CFBundleVersion</key><string>1.0.0</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleExecutable</key><string>Bloom</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
</dict>
</plist>
PLIST

rm -rf "$ICONSET"

# --- 5. Ad-hoc bundle signature (NO --deep: bloom-python's own signature is
# what the Full Disk Access grant is keyed to and must never be re-minted here)
codesign --force -s - "$APP" 2>/dev/null && echo "  • bundle signed (bloom-python signature preserved)" || echo "  • (codesign unavailable — skipping)"

echo "✓ Built: $APP"
