#!/bin/bash
# Bloom installer — one command sets up everything on THIS Mac:
#   • a private Python environment
#   • builds Bloom.app and installs it to /Applications
#   • starts Bloom automatically at login (silently)
#   • optionally installs the ClamAV virus scanner
# Designed to run on any Mac (e.g. Brieanna's) — it figures out the paths itself.
set -e
cd "$(dirname "$0")"

# The app expects to live at ~/Bloom. However you got this folder (a GitHub
# download unzips as "bloom-mac-main", etc.), relocate to ~/Bloom and continue.
SELF="$(pwd)"
if [ "$SELF" != "$HOME/Bloom" ]; then
  echo "🌸 Setting up Bloom in your Home folder…"
  rm -rf "$HOME/Bloom"
  cp -R "$SELF" "$HOME/Bloom"
  exec "$HOME/Bloom/install.sh"
fi

ROOT="$(pwd)"
USER_HOME="$HOME"
UID_NUM="$(id -u)"

echo "🌸 Installing Bloom for you…"
echo ""

# --- 0. Prerequisite: python3 (ships with Xcode Command Line Tools) ---
if ! command -v python3 >/dev/null 2>&1; then
  echo "  ✗ Python 3 isn't available yet. A one-time Apple install is needed."
  echo "    Run this, click 'Install', wait, then run ./install.sh again:"
  echo "        xcode-select --install"
  exit 1
fi

# --- 1. Private virtual environment (always fresh — a venv copied from another
#        Mac has the wrong paths baked in, so rebuild it here) ---
echo "  • Setting up Bloom's private environment…"
rm -rf .venv
python3 -m venv .venv
./.venv/bin/pip install --quiet --upgrade pip
./.venv/bin/pip install --quiet -r requirements.txt

# --- 2. Build + install the app ---
echo "  • Building Bloom.app…"
./packaging/build_app.sh >/dev/null
echo "  • Installing to /Applications…"
rm -rf /Applications/Bloom.app
cp -R build.noindex/Bloom.app /Applications/
xattr -dr com.apple.quarantine /Applications/Bloom.app 2>/dev/null || true

# --- 3. Start-at-login agent (paths filled in for THIS Mac) ---
echo "  • Setting Bloom to start at login…"
PLIST="$USER_HOME/Library/LaunchAgents/com.bloom.app.plist"
mkdir -p "$USER_HOME/Library/LaunchAgents" "$USER_HOME/Library/Logs"
cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.bloom.app</string>
  <key>ProgramArguments</key>
  <array><string>/Applications/Bloom.app/Contents/MacOS/Bloom</string></array>
  <key>EnvironmentVariables</key><dict><key>BLOOM_SILENT</key><string>1</string></dict>
  <key>StandardOutPath</key><string>$USER_HOME/Library/Logs/Bloom.log</string>
  <key>StandardErrorPath</key><string>$USER_HOME/Library/Logs/Bloom.log</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Interactive</string>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict>
</plist>
PLISTEOF
launchctl bootout "gui/$UID_NUM/com.bloom.app" 2>/dev/null || true
launchctl bootstrap "gui/$UID_NUM" "$PLIST"

# --- 4. Optional: ClamAV virus scanner ---
if ! command -v clamscan >/dev/null 2>&1 && [ ! -x /opt/homebrew/bin/clamscan ]; then
  if command -v brew >/dev/null 2>&1; then
    read -r -p "  • Install the ClamAV virus scanner now? [y/N] " ans
    if [[ "$ans" =~ ^[Yy]$ ]]; then
      brew install clamav
      ETC="$(brew --prefix)/etc/clamav"; mkdir -p "$ETC"
      [ -f "$ETC/freshclam.conf" ] || sed 's/^Example/#Example/' "$ETC/freshclam.conf.sample" > "$ETC/freshclam.conf" 2>/dev/null || true
      "$(brew --prefix)/bin/freshclam" || echo "    (Update signatures later from the Security tab.)"
    fi
  else
    echo "  • (Optional) Install Homebrew from https://brew.sh to enable virus scanning."
  fi
fi

echo ""
echo "✓ Bloom is installed and running! Look for the 🌸 spark in your menu bar."
echo ""
echo "  ONE more step so Bloom can see your files:"
echo "   1. Open  System Settings ▸ Privacy & Security ▸ Full Disk Access"
echo "   2. Click +, add  /Applications/Bloom.app,  turn it ON"
echo "   3. Quit & reopen Bloom (click the spark ▸ Quit, then open it again)"
