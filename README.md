# Heimdall

**English** · [Русский](README.ru.md)

A free, open-source antivirus and security monitor for Windows, written in Rust. No ads, no
telemetry, no account. It explains what it found and why, and leaves the decision to you.

![Heimdall home page](docs/screenshots/home.jpg)

> **Early version (0.1.0).** Heimdall has not been tested by independent labs, and its
> installer is not signed yet. Use it next to Microsoft Defender, not instead of it: Heimdall
> does not turn Defender off.

## What it does

- **Scans files.** Quick scan, full scan of all fixed drives, or a single file or folder. Four
  modules give their opinion: a hash database, YARA rules, PE heuristics and, if you run it
  locally, ClamAV.
- **Looks inside.** ZIP, 7z, RAR, CAB and ISO, MSI and NSIS installers, self-extracting
  programs, nested archives and NTFS alternate data streams. Everything is unpacked in memory;
  nothing is run and nothing is written to disk.
- **Watches in real time.** Programs are scanned when they start, new files in Downloads,
  Desktop, Temp and Startup right after they are written. A process with a confident detection
  is frozen, not killed: you choose to end it, quarantine it or let it continue.
- **Scores processes.** Each process gets a risk score with the reasons listed: signature,
  disguise, entropy, autorun, connections, signs of a miner.
- **Tracks autorun.** Registry keys, Startup folders, scheduled tasks and services are compared
  with a baseline, so a new entry is noticed.
- **Controls the network.** Shows connections by process and blocks an address, a subnet or a
  program through the Windows Filtering Platform. Command-and-control addresses from the threat
  lists are blocked automatically.
- **Quarantines safely.** Files are stored encrypted and can be restored.
- **Checks device health.** Battery wear, disk SMART data, faulty devices and kernel protection.

| | |
|---|---|
| ![Threat protection](docs/screenshots/protection.jpg) | ![Scanner](docs/screenshots/scanner.jpg) |
| ![Processes with a risk score](docs/screenshots/processes.jpg) | ![Events](docs/screenshots/events.jpg) |

Thirteen color themes, each dark and light, plus your own in
[TOML or JSON](docs/custom-theme.example.toml). The interface is in English and Russian and
follows the Windows language.

![Six of the themes](docs/screenshots/themes.jpg)

All screenshots show made-up data.

## Privacy

Scanning is done entirely on your computer, and Heimdall works offline. It goes online for two
things only:

- **Threat databases.** The service downloads lists and rules from their publishers. On by
  default: Neo23x0/signature-base and Elastic protections-artifacts (GitHub), Feodo Tracker
  (abuse.ch) and Emerging Threats. Each source can be turned off, and a database can be loaded
  from a file instead.
- **VirusTotal.** Off by default. It needs your own API key and only works when you press the
  button. Only the file's hash is sent; the file itself is uploaded only if you choose
  "Upload file…" and confirm, without its path or name.

## What it cannot do

- **It does not block a program before it starts.** That needs a signed kernel driver. A
  dangerous process is frozen right after it starts, so it runs for a moment.
- **Without a key, the hash database is empty.** MalwareBazaar hashes and the URLhaus and
  ThreatFox network lists need a free [abuse.ch](https://auth.abuse.ch/) key, which you enter in
  Settings. Until then, files are checked with YARA rules and heuristics only.
- **Self-protection has limits.** It stops ordinary scripts (`sc stop`, `sc config`, registry
  edits, replaced files). A program running as SYSTEM, or using a driver, can get around it.
- **Some formats are not unpacked:** Inno Setup installers, multi-volume RAR and CAB, and
  VHD/VHDX disk images. Password-protected archives are reported as not checked, never as clean.

## Install

There are no ready-made releases yet, so build the installer yourself (see below for what you
need):

```powershell
.\scripts\build-setup.ps1
```

The result is a single file, `target\dist\heimdall-setup-0.1.0.exe`, with its SHA-256 next to
it. The program goes to `C:\Program Files\Heimdall`, and the service starts with Windows.
Because the installer is not signed, Windows may show a warning.

For a scripted installation without a window:

```powershell
heimdall-setup-0.1.0.exe --quiet [--no-autostart] [--no-shortcut]
```

Remove Heimdall in Windows Settings, or with
`"C:\Program Files\Heimdall\heimdall.exe" --uninstall`. Quarantine and settings in
`C:\ProgramData\Heimdall` are kept unless you choose to delete them.

## Build and develop

You need 64-bit Windows, Visual Studio Build Tools with the C++ workload and a Windows SDK, and
[rustup](https://rustup.rs/), which installs the right Rust version from `rust-toolchain.toml`.
Heimdall is developed and tested on Windows 11.

```powershell
cargo test --workspace
```

Run the service in a console, without administrator rights and with its own data folder:

```powershell
$env:HEIMDALL_DATA_DIR = "$PWD\devdata"; cargo run -p heimdall-daemon -- --console
```

Then the interface, in a second terminal:

```powershell
cargo run -p heimdall-ui
```

Without administrator rights firewall rules are saved but not applied, and scheduled tasks are
not tracked. Self-protection works only in the installed service.

Retake the screenshots on this page:

```powershell
cargo run -p heimdall-ui --features shots -- --shots docs\screenshots readme en
```

### How it is built

```
crates/
  core/     shared types, IPC protocol, configuration, risk scoring
  daemon/   heimdalld: the Windows service (scanner, monitoring, quarantine, firewall, updates)
  ui/       heimdall: the window, tray icon, notifications and installer, built with GPUI
docs/       platform notes (in Russian), sample theme, screenshots
vendor/     gpui and gpui_renderer_d3d11 0.3.0 with glass rendering added
demos/      separate experiments, not part of the program
```

The service runs as SYSTEM and the interface as an ordinary user. They talk over a named pipe,
and the service checks who is asking: a file or folder you choose is opened with your rights,
not the service's, so Heimdall cannot be used to read or delete what you could not reach
yourself.

The [Russian README](README.ru.md) describes the internals in much more detail. Code comments
and commit messages are in Russian too.

## License

Heimdall is free software under the [GNU General Public License](LICENSE), version 3 or, at your
option, any later version. It comes with no warranty.

The libraries it includes keep their own licenses. The installer puts the full list next to the
program as `THIRD-PARTY-LICENSES.txt`. The glass effect uses formulas from
[rust-glass](https://crates.io/crates/rust-glass) (MIT). YARA rules and other threat data are
not part of Heimdall: they are downloaded from their publishers, whose terms apply.
