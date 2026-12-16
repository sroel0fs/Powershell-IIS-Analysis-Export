# IIS Compromise Check

A read-only PowerShell triage script for IIS / ASP.NET web servers that have been probed or attacked with the ASP.NET WebAdmin path-traversal and VB code-injection technique used by "NemesIIS"-style scanners.

It answers one question quickly: **did any of these requests actually execute code on this server, and did the attacker leave anything behind?**

The script changes nothing on the server and never prints configuration values. No passwords, keys or connection strings end up in the report.

> Written during real incident response on Windows Server 2016 and 2022 (IIS 10). This consolidated, generic version has had less testing than the original single-host scripts. Try it on a non-production server first and report problems as issues.

## What the attack looks like

Scanners send a `GET` request whose path abuses the ASP.NET WebAdmin files in `WinSxS` (or `ASP.NETWebAdminFiles`) and contains injected VB code between `#If` / `#Const` directives. The usual payload variants are:

| Payload | What it does |
|---|---|
| Canary (`X-VulTriggered`, `BigMul(...)`) | Only tests whether code runs. |
| `NEMESIIS-RCE` | Writes a marker plus the machine name into the response. A **successful** hit returns a very short body. |
| `WScript.Shell` | Runs a command such as `whoami`. |
| `Process.Start("mshta", "http://...")` | Makes the worker process start `mshta.exe` to download and run a remote HTA file. |

Most requests are rejected by ASP.NET request validation (HTTP 400, win32 status `2148734208` = `0x80131500`). Some sites answer a rejected request with a friendly error page and **status 200**, which looks like a success in a log or in a SOC alert. The script helps you tell the two apart.

## Requirements

- Windows Server with IIS, run in an **elevated** PowerShell (Windows PowerShell 5.1 is enough).
- The IIS management module (`WebAdministration`) for the configuration checks. Without it the script still analyses logs, files, events and persistence and tells you what it skipped.
- Read access to the IIS log folder (default `%SystemDrive%\inetpub\logs\LogFiles`).

## Usage

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\IIS-Compromise-Check.ps1
```

The script asks how far back to look:

```
How many hours back should the check cover? (1-8760, press Enter for 48)
```

Or pass it directly (useful for scheduled or remote runs):

```powershell
.\IIS-Compromise-Check.ps1 -HoursBack 72
.\IIS-Compromise-Check.ps1 -HoursBack 24 -LogDir 'D:\Logs\IIS' -ExtraIps 203.0.113.10,198.51.100.7
```

`-ExecutionPolicy Bypass` applies to that one process only. Do not change the machine-wide execution policy for this.

### Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-HoursBack` | asked at start (Enter = 48) | How many hours back to check, 1 to 8760. |
| `-LogDir` | `%SystemDrive%\inetpub\logs\LogFiles` | Root folder of the IIS logs. |
| `-ExtraIps` | none | IP addresses you already know are hostile. Their other requests are listed and any live connection with them is flagged. |
| `-BaselineDays` | 14 | Days of logs before the window that count as "known URLs" for the new-URL check. `0` skips that check and is faster on very large logs. |
| `-OutDir` | current folder | Where the report is written. Never use a web root. |

The report is a text file named `IIS-Compromise-Check-<host>-<timestamp>.txt`. Lines marked `<<<` need a human look. IIS log times are UTC, Windows event times are local.

## What it checks

| Section | Checks |
|---|---|
| 0 | OS build, scope window, boot and shutdown history, cleared event logs |
| 1 | IIS logs: payload requests grouped by source, every `200` to an execution-style payload (with response sizes), requests rejected by .NET, other requests from hostile sources, URLs that appear for the first time inside the window |
| 2 | Compile leftovers in `Temporary ASP.NET Files`, `Windows\Temp` and `inetpub\temp`: payload text in ASCII **and** UTF-16 (compiled .NET strings are UTF-16), unexpected `.vb` sources |
| 3 | Web roots: new or changed files with SHA256 and signature, suspicious strings; IIS configuration: changed `applicationHost.config`, non-Microsoft native modules, custom managed modules and handlers |
| 4 | `mshta` and `.hta` artifacts, files created in cache and temp folders, Prefetch, firewall log |
| 5 | Persistence: scheduled tasks, new services, autostart keys, Winlogon, IFEO, AppInit, WMI subscriptions, BITS, portproxy, hosts file, local accounts and groups |
| 6 | Events: process creation (4688 or Sysmon, for `w3wp.exe` children), Defender, PowerShell logging, Task Scheduler, ASP.NET errors grouped by reason, network logons |
| 7 | Live network state: connections with listed IPs, outbound connections, listeners |
| 8 | Exposure inventory: app pool identities and which config files contain machine keys, connection strings or passwords (names and paths only) |
| 9 | Patch level: hotfixes, Windows Update history with failures flagged, pending reboot |

## How to read the result

**Execution is confirmed** if you see one of these:

- `w3wp.exe` as the parent of `mshta.exe`, `wscript.exe`, `cscript.exe`, `cmd.exe`, `powershell.exe`, `whoami.exe`, `certutil.exe` or `bitsadmin.exe` in section 6a. This is the strongest evidence. `csc.exe` or `vbc.exe` under `w3wp.exe` alone can be a normal ASP.NET compile.
- A `200` to a `NEMESIIS-RCE` payload with a **small** response body in section 1b, with no matching rejection in section 6c.

**Most likely a rejected attempt** if:

- The request got `400` with win32 `2148734208`, or
- The `200` has the same size as a normal page of the site, and section 6c shows an ASP.NET exception (`potentially dangerous Request.Path`, `maxUrlLength` exceeded, `Illegal characters in path`) at the same second.

Section 1b prints the sizes of all `200` responses so you can compare them with your site's normal pages.

**Common false positives** that the script already filters or explains: stock `System.*` and `Microsoft.*` managed modules, Microsoft Defender service paths under `ProgramData`, scheduled task files under `\Microsoft` after updates, Defender configuration events, and the script's own PowerShell logging.

## Limits

- A clean report lowers risk. It does not prove the server is clean.
- A reboot erases memory. ASP.NET also deletes old compile output on recycle. Absence of artifacts is not proof of absence.
- Process history exists only if Security event 4688 auditing (or Sysmon) was enabled **before** the attack. The report tells you if it was not, and how to turn on command-line logging.
- Response-size reasoning is indirect. Where you can, confirm with a packet capture or a perimeter log.
- The check cannot see data that left in a response body. If a payload could read files, treat the secrets listed in section 8 as exposed and rotate them.

## If you find something

1. Isolate the server from the network if you can do so safely, and keep it powered on.
2. Take a disk snapshot before making further changes.
3. Preserve the IIS logs, event logs and `Temporary ASP.NET Files`.
4. Block the source addresses at the perimeter, but do not rely on that alone: scanners rotate addresses quickly.
5. Rotate everything the app pool identity could read (database passwords, machine keys, API keys) from the exposure list in section 8.
6. Patch, restart, and re-run the script. Check that the cumulative update actually installed: a failed update leaves the server vulnerable.
7. Involve your security team and, if personal data may be affected, your data protection officer. This README is not legal advice.

## Reducing the risk going forward

- Install the vendor fix for the vulnerability. Check the Microsoft Security Update Guide for the current advisory and fixed builds. This tool does not depend on any identifier, and its detection is based on the request pattern, not on a CVE number.
- Add Request Filtering rules that deny URL sequences such as `ASP.NETWebAdminFiles`, `aspnet_webadmin`, `WinSxS` and `#If`.
- Turn on **Audit Process Creation** with command-line logging so that `w3wp.exe` children are recorded.
- Make custom error pages return their real status code (400 or 500) so scanners and SOC tools do not read them as success.
- Restrict outbound traffic from web servers. A blocked download is what stopped the second stage in the incident this script was written for.

## Privacy and handling

The report contains host names, IP addresses, user names and file paths. Treat it as sensitive and do not attach it to a public issue. The script itself contains no environment-specific data.

## Contributing

Issues and pull requests are welcome, especially:

- extra false-positive filters,
- support for other log formats,
- additional payload patterns, with a sample log line (redact IP addresses and host names first).

## Disclaimer

Provided as is, without warranty. It is a triage aid, not a forensic tool and not a replacement for an incident response process. It is not affiliated with Microsoft or any security vendor.

## License

Add a `LICENSE` file before publishing (for example MIT or Apache-2.0).
