<p align="center">
  <img src="docs/icon.png" width="96" alt="NetTray Monitor icon">
</p>

<h1 align="center">NetTray Monitor</h1>

<p align="center">
  Live download/upload speed next to the Windows clock, per-program network usage,<br>
  and an <b>allow-list mode</b> that blocks the internet for every program except the ones you choose.
</p>

<p align="center">
  <b>Designed &amp; developed by Mohammad Haqqi</b>
</p>

---

## Why

On a limited data plan, background programs (updaters, sync clients, launchers, telemetry…) can quietly eat your quota.
NetTray Monitor shows you exactly who is using the network and lets you decide which programs may go online at all.

## Features

- **Live speed next to the clock** – a tray icon plus a small draggable speed bar (↓ download / ↑ upload) that you can park on the taskbar.
- **Per-program usage** – one row per program (all its processes combined) with current download/upload speed and totals.
- **Allow-list protection** – while protection is on, *every* program is blocked from the internet except the ones you tick ✓.
- **Back to normal when closed** – blocking uses a temporary (dynamic) Windows Filtering Platform session. Windows removes the rules automatically the moment NetTray Monitor exits, crashes or the PC restarts. Nothing is written to the Windows Firewall configuration.
- **Safe basics stay allowed** – loopback, DNS and DHCP always work, and (optionally) your local network: router, printer, other home devices.
- **Allow programs that are not running yet** – pick any `.exe`.
- **Start with Windows** – optional, through Task Scheduler (no UAC prompt at every logon).
- No drivers, no services, no installer – a single ~90 KB executable.

## Download & run

1. Download [`dist/NetTrayMonitor.exe`](dist/NetTrayMonitor.exe) and put it in a permanent folder, e.g. `C:\Tools\NetTrayMonitor\`.
2. Run it and accept the administrator (UAC) prompt.
   - If Windows SmartScreen says *"Windows protected your PC"*, click **More info → Run anyway** (the executable is not code-signed).
3. Requirements: Windows 10 or 11 (64-bit) with .NET Framework 4.x (already included in Windows 10/11).

## How to use

| Where | What |
|---|---|
| Tray icon | Green number = download, orange = upload. Blue frame = protection on. Left-click opens the program list. |
| Speed bar | Drag it anywhere (e.g. onto the taskbar next to the clock). Blue strip = protection on. Double-click opens the program list. |
| Right-click menu | Protection on/off, turn protection on at start-up, speed bar, start with Windows, about, exit. |
| Program list | Tick ✓ = allowed to use the internet. Untick = blocked (while protection is on). Click a column header to sort. |

**Tips**

- On first start, tick your browser and anything else you need. The allow-list is saved.
- If you control the PC remotely (remote desktop, an AI assistant, etc.), tick that app too.
- Windows may show a "No internet" globe because Windows' own connectivity check is blocked. Browsers still work; some apps (Office, Microsoft Store) may think they are offline.
- Windows Update and Defender updates are blocked too (good for your data plan). To allow them, tick `svchost.exe` and `MsMpEng.exe` – note that `svchost.exe` lets *all* Windows services through.
- If a program stays connected right after you block it, restart that program.

## How it works

| Part | Technique |
|---|---|
| Per-program traffic | Real-time kernel ETW session (`TCP/IP` and `UDP/IP` send/receive events carry the process id and byte count). |
| Allow-list | Windows Filtering Platform: a dynamic session with a sub-layer containing permit filters (loopback, DNS, DHCP, LAN, allowed apps by `ALE_APP_ID`) and a lowest-weight block filter on `ALE_AUTH_CONNECT` and `ALE_AUTH_RECV_ACCEPT` (IPv4 + IPv6). The block filter is added last, so a failure never leaves the PC offline. |
| UI | WinForms (.NET Framework 4.x), no external dependencies. |

Settings and the allow-list are stored in `%AppData%\NetTrayMonitor`.

## Build from source

**Windows** (uses the C# compiler that ships with .NET Framework):

```bat
build.cmd
```

**Linux/macOS** (Mono):

```sh
./build.sh
```

The output is `build/NetTrayMonitor.exe`. `res/app.res` contains the icon, version info and the manifest (requests administrator rights).

## Uninstall

1. Right-click the tray icon → turn off **Start with Windows**.
2. **Exit** (all programs go back to normal), then delete the folder and `%AppData%\NetTrayMonitor`.

## Author

**Mohammad Haqqi** – design and development.

## License

Copyright © 2026 Mohammad Haqqi.
Released under the [MIT License](LICENSE). You may use, modify and share it, provided the copyright notice and author credit are kept.
