# Heimdall

**English** · [Русский](README.ru.md)

A free, open-source antivirus and security monitor for Windows, written in Rust. No ads, no
telemetry, no account. It explains what it found and why, and leaves the decision to you.

![Heimdall home page](docs/screenshots/home.jpg)

> **Early version (0.1.2).** Heimdall has not been tested by independent labs, and its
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
  with a baseline, so a new entry is noticed. An ordinary update signed by the same publisher is
  accepted silently.
- **Controls the network.** Shows connections by process, turns Windows Firewall on or off for
  domain, private and public networks, shows which programs may accept incoming connections
  on each of them, and blocks an address, a subnet or a program through the Windows Filtering
  Platform. Command-and-control addresses from the threat lists are blocked automatically.
- **Guards the firewall.** Tells you when something turns Windows Firewall off or opens access
  for a program, and which program did it. Updates and your own changes stay quiet.
- **Quarantines safely.** Files are stored encrypted and can be restored.
- **Checks device health.** Battery wear, disk SMART data, faulty devices and kernel protection.

| | |
|---|---|
| ![Threat protection](docs/screenshots/protection.jpg) | ![Scanner](docs/screenshots/scanner.jpg) |
| ![Processes with a risk score](docs/screenshots/processes.jpg) | ![Events](docs/screenshots/events.jpg) |
| ![Windows Firewall settings of one network](docs/screenshots/firewall.jpg) | ![Device health](docs/screenshots/health.jpg) |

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

You need 64-bit Windows. Heimdall is developed and tested on Windows 11.

1. Download `heimdall-setup-0.1.2.exe` from the [latest release](../../releases/latest).
2. Run it and confirm the administrator prompt. The installer is not signed yet, so Windows may
   warn you about an unknown publisher: choose **More info**, then **Run anyway**.
3. Open Heimdall and add your [abuse.ch](https://auth.abuse.ch/) key in Settings, if you have one.

To make sure the file is the one that was published, compare its SHA-256 with the
`heimdall-setup-0.1.2.exe.sha256` file from the same release:

```powershell
Get-FileHash .\heimdall-setup-0.1.2.exe
```

To update, run the newer installer. To remove Heimdall, use Windows Settings; quarantine and
settings in `C:\ProgramData\Heimdall` are kept unless you choose to delete them.

Without a window, for example from a script run as administrator:

```powershell
.\heimdall-setup-0.1.2.exe --quiet [--no-autostart] [--no-shortcut]
```

## How it works

The service runs as SYSTEM and the interface as an ordinary user. They talk over a named pipe,
and the service checks who is asking: a file or folder you choose is opened with your rights,
not the service's, so Heimdall cannot be used to read or delete what you could not reach
yourself.

The [Russian README](README.ru.md) describes the internals in much more detail, and there are
[notes for developers](docs/development.md), also in Russian.

## License

Heimdall is free software under the [GNU General Public License](LICENSE), version 3 or, at your
option, any later version. It comes with no warranty.

The libraries it includes keep their own licenses. The installer puts the full list next to the
program as `THIRD-PARTY-LICENSES.txt`. The glass effect uses formulas from
[rust-glass](https://crates.io/crates/rust-glass) (MIT). YARA rules and other threat data are
not part of Heimdall: they are downloaded from their publishers, whose terms apply.
