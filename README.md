# 🌸 Bloom — for Brieanna

A menu-bar app that keeps your Mac fast, clean, and protected. It greets you by
name with a fresh quote from a trailblazing Black woman each time you open it.
Open, local, no subscription. Nothing phones home; nothing is deleted without
your OK.

## Install it (about 2 minutes)

**Easiest — one line.** Open the **Terminal** app (press ⌘-Space, type
“Terminal”, press Return), then paste this and press Return:

```bash
cd ~ && curl -fsSL https://github.com/wdixon357-beep/bloom-mac/archive/refs/heads/main.tar.gz | tar xz && ~/bloom-mac-main/install.sh
```

That downloads Bloom, installs it, and starts it — a **🌸 spark** appears in your
menu bar. (If it says Python is missing, run `xcode-select --install` first,
click Install, wait, then paste the line again.)

**Or the click-y way:**
1. On this page, click the green **Code** button ▸ **Download ZIP**.
2. Double-click the downloaded ZIP to unzip it.
3. Open **Terminal**, type `cd ` (with a space), drag the unzipped folder onto
   the Terminal window, press Return. Then run:  `./install.sh`

**Last step — let Bloom see your files:** it shows a banner with a button, or go
to System Settings ▸ Privacy & Security ▸ **Full Disk Access** ▸ **+** ▸ add
`/Applications/Bloom.app` ▸ turn it **on** ▸ quit & reopen Bloom.

That's it! Click the 🌸 in your menu bar any time, or open **Bloom** from
Spotlight. 💗

---

A menu-bar app that keeps your Mac fast and uncongested — an open, local,
no-subscription answer to CleanMyMac, built from standard tools you can trust.

## What it does

| Area | What you get |
|------|--------------|
| **Smart Scan** | One click checks junk, storage, and security and summarizes what it found. |
| **Cleanup** | Reclaims space from caches, logs, trash, browser caches, Xcode/dev junk, crash reports. Category-by-category, you tick what to remove. |
| **Storage** | A visual disk map (drill into folders) plus a "large & old files" finder — the DaisyDisk idea. |
| **Uninstaller** | Removes an app **and** its scattered support files — to the Trash, so it's recoverable (the AppCleaner idea). |
| **Maintenance** | Flush DNS, free inactive memory, run macOS periodic scripts, rebuild Spotlight / Launch Services, empty Trash (the OnyX idea). |
| **Security** | Real **ClamAV** virus scanning with auto-updating signatures, a startup-item (persistence) inspector that flags unsigned / non-Apple launch agents, and your Mac's built-in Gatekeeper / SIP / XProtect status. |

## Install

```bash
cd ~/Bloom
./install.sh      # creates an isolated venv, installs the menu-bar dep,
                  # and offers to install ClamAV via Homebrew
./run.sh          # launches the ◈ menu-bar app
```

Click the **◈** icon in your menu bar → **Open Dashboard**.

Prefer no menu bar? Run the dashboard directly:
```bash
./.venv/bin/python -m bloom.server   # opens the dashboard in your browser
```

## Launch at login (optional)

1. Open **System Settings → General → Login Items**.
2. Under "Open at Login", click **+** and add `~/Bloom/run.sh`
   (or a small `Bloom.app` wrapper — see `packaging` note below).

## How the safety model works

- **Read-only by default.** Every scan just measures; deletion happens only when
  you press a button and confirm.
- **Whitelist-enforced cleaning.** Each junk category can only touch a fixed set
  of cache/log directories. Before removing anything, Bloom re-checks that the
  *symlink-resolved* path is inside that category's roots and not a protected
  location (`~`, Documents, Desktop, Downloads, Library root, `/`, `/System`…).
- **Uninstall goes to the Trash**, via Finder — always recoverable.
- **Admin tasks use macOS's own password dialog.** Bloom never sees or stores a
  password; it hands the command to `osascript … with administrator privileges`.
- **The local server is locked down.** It binds to `127.0.0.1`, pins the `Host`
  header to localhost, and requires a random per-session token on every API call,
  so no other process or web page can drive it.

## The honest note on "antivirus"

Bloom does **not** ship a homemade signature database — that would give a false
sense of protection. Instead it wraps **ClamAV**, a real open-source AV engine
with a maintained, auto-updating signature set, and surfaces the status of
macOS's own real-time defenses (Gatekeeper, SIP, XProtect). The persistence
scanner is a *heuristic*: a flag means "an unsigned or non-Apple item starts
automatically — take a look", not a confirmed infection.

## Requirements

- macOS (built and tested on Apple Silicon, macOS 26).
- Python 3.9+ (ships with macOS).
- Homebrew (optional, only for ClamAV virus scanning).

## Layout

```
bloom/
  menubar.py        menu-bar app (rumps) — entry point
  server.py         local HTTP API + static host, token-guarded
  core/
    sysinfo.py      CPU / memory / disk / battery / uptime
    junk.py         junk scanner + category whitelist
    cleaner.py      the only module that deletes junk (guarded)
    diskmap.py      space map + large-&-old finder
    uninstall.py    app + leftover removal (to Trash)
    maintenance.py  tune-up scripts
    security.py     ClamAV wrapper + persistence + OS status
  web/              dashboard (index.html, styles.css, app.js)
```
