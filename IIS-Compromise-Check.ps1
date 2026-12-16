<#
.SYNOPSIS
    Read-only compromise triage for IIS / ASP.NET web servers after exploitation attempts of the
    ASP.NET WebAdmin path-traversal + VB code-injection family ("NemesIIS" style scanners).

.DESCRIPTION
    Looks back a number of hours (you are asked, or pass -HoursBack) and checks IIS logs, compiled
    ASP.NET artifacts, web roots, IIS configuration, persistence locations, event logs, network
    state, exposed secrets (names and paths only) and patch level.

    It changes nothing on the server and never prints configuration VALUES (no passwords, keys or
    connection strings end up in the report). It works after a reboot: it relies on disk artifacts,
    event logs and IIS logs, not on memory.

    Lines marked <<< need a human look. IIS log times are UTC, Windows event times are local.
    A clean report lowers risk but does not prove a server is clean.

.PARAMETER HoursBack
    How many hours back to check (1-8760). If omitted, you are prompted (Enter = 48).

.PARAMETER LogDir
    Root folder of the IIS logs. Default: <system drive>\inetpub\logs\LogFiles

.PARAMETER ExtraIps
    Optional list of IP addresses you already know are hostile. Their other requests are listed
    and any current connection with them is flagged.

.PARAMETER BaselineDays
    Days of IIS logs before the scope window that count as "known URLs" for the new-URL check.
    Use 0 to skip that check (faster on very large logs). Default 14.

.PARAMETER OutDir
    Folder for the report. Default: current folder. Do NOT use a web root.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\IIS-Compromise-Check.ps1

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\IIS-Compromise-Check.ps1 -HoursBack 72 -ExtraIps 203.0.113.10,198.51.100.7
#>
[CmdletBinding()]
param(
    [int]$HoursBack,
    [string]$LogDir = "$env:SystemDrive\inetpub\logs\LogFiles",
    [string[]]$ExtraIps = @(),
    [int]$BaselineDays = 14,
    [string]$OutDir = (Get-Location).Path
)

$ErrorActionPreference = 'Continue'
$scriptStart = Get-Date

# ------------------------------------------------------------------ how far back?
$hours = 0
if ($PSBoundParameters.ContainsKey('HoursBack')) {
    if ($HoursBack -lt 1 -or $HoursBack -gt 8760) { throw 'HoursBack must be a whole number between 1 and 8760.' }
    $hours = $HoursBack
}
else {
    while ($hours -eq 0) {
        try { $answer = Read-Host 'How many hours back should the check cover? (1-8760, press Enter for 48)' }
        catch { Write-Host 'No interactive prompt available: using 48 hours. Pass -HoursBack to change it.'; $hours = 48; break }
        if ([string]::IsNullOrWhiteSpace($answer)) { $hours = 48 }
        elseif ($answer.Trim() -match '^\d{1,4}$' -and [int]$answer.Trim() -ge 1 -and [int]$answer.Trim() -le 8760) { $hours = [int]$answer.Trim() }
        else { Write-Host 'Please enter a whole number between 1 and 8760.' }
    }
}

$nowUtc   = (Get-Date).ToUniversalTime()
$sinceUtc = $nowUtc.AddHours(-$hours)
$since    = $sinceUtc.ToLocalTime()
$sinceStr = $sinceUtc.ToString('yyyy-MM-dd HH:mm:ss')
$logFrom  = $since.AddDays(-[Math]::Max(0, $BaselineDays))
$report   = Join-Path $OutDir ("IIS-Compromise-Check-{0}-{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
$script:flags = 0

function W([string]$t) {
    if ($t -match '<<<') { $script:flags++ }
    Write-Host $t
    Add-Content -Path $report -Value $t -Encoding UTF8
}
function Sec([string]$t) { W ("`n==== {0} ====" -f $t) }
function Msg1($e, [int]$n = 220) {
    $m = ($e.Message -split "`r?`n" | Select-Object -First 3) -join ' | '
    if ($m.Length -gt $n) { $m.Substring(0, $n) } else { $m }
}
function Get-Ev([string]$Log, [int[]]$Ids, [int]$Max = 300) {
    try { Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Ids; StartTime = $since } -MaxEvents $Max -ErrorAction Stop }
    catch {
        if ($_.Exception.Message -notmatch 'No events were found|There is not an event log') { W ("   [{0}] not readable: {1}" -f $Log, $_.Exception.Message) }
        @()
    }
}
function Get-EvData($e) {
    $d = @{}
    try { ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' } } catch { }
    $d
}
function Hash([string]$f) { try { (Get-FileHash -LiteralPath $f -Algorithm SHA256 -ErrorAction Stop).Hash } catch { '' } }

# Searches a file for short tokens in ASCII and UTF-16 (strings inside compiled .NET assemblies are UTF-16).
$lat1 = [Text.Encoding]::GetEncoding(28591)
$searchTokens = 'nemesiis', 'x-nemesis', 'x-vultriggered'
function Find-Token([string]$Path, [string[]]$Tokens, [int]$MaxMB = 32) {
    try {
        $fi = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($fi.Length -eq 0 -or $fi.Length -gt ($MaxMB * 1MB)) { return }
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]'ReadWrite,Delete'))
        $ms = New-Object IO.MemoryStream
        $fs.CopyTo($ms); $fs.Close()
        $text = $lat1.GetString($ms.ToArray()).ToLowerInvariant()
        foreach ($t in $Tokens) {
            if ($text.IndexOf($t) -ge 0) { "$t(ascii)" }
            elseif ($text.IndexOf(($t.ToCharArray() -join [string][char]0)) -ge 0) { "$t(utf16)" }
        }
    } catch { }
}

$hasIis = [bool](Get-Module -ListAvailable -Name WebAdministration)
if ($hasIis) { Import-Module WebAdministration -ErrorAction SilentlyContinue }

# Payload markers seen in this attack family (generic, no victim data)
$markers = 'X-VulTriggered|NEMESIIS|X-Nemesis|WScript\.Shell|BigMul|HttpContext\.Current|ASP\.NETWebAdminFiles|aspnet_webadmin|Process\.Start|mshta'
function Get-Kind([string]$l) {
    if ($l -match 'mshta|Process\.Start') { 'mshta/Process.Start' }
    elseif ($l -match 'NEMESIIS|X-Nemesis') { 'NEMESIIS-RCE' }
    elseif ($l -match 'WScript') { 'WScript/whoami' }
    elseif ($l -match 'BigMul') { 'BigMul canary' }
    elseif ($l -match 'X-VulTriggered') { 'VulTriggered canary' }
    else { 'traversal/other' }
}
$execKinds = 'NEMESIIS-RCE', 'mshta/Process.Start', 'WScript/whoami'

# ------------------------------------------------------------------ 0. Context
Sec '0. Context, scope, boot and reboot reason'
try {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { W '<<< NOT RUNNING AS ADMINISTRATOR: Security log, IIS configuration and some folders cannot be read. Start an elevated PowerShell.' }
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    W ("Host {0}  {1} build {2}.{3}" -f $env:COMPUTERNAME, $os.Caption, $cv.CurrentBuild, $cv.UBR)
    W ("Now local {0}  UTC {1}  TimeZone {2}" -f (Get-Date), $nowUtc, (Get-TimeZone).Id)
    W ("Scope: last {0} hours = UTC {1} to {2}  (local {3})" -f $hours, $sinceStr, $nowUtc.ToString('yyyy-MM-dd HH:mm:ss'), $since)
    W ("Last boot: {0}   (a reboot erases memory: runtime evidence is gone, disk and logs remain)" -f $os.LastBootUpTime)
    Get-Ev 'System' 1074, 6005, 6006, 6008, 41 50 | Sort-Object TimeCreated | ForEach-Object { W ("   {0} event {1}: {2}" -f $_.TimeCreated, $_.Id, (Msg1 $_ 260)) }
    Get-Ev 'Security' 1102 5 | ForEach-Object { W ("<<< SECURITY LOG CLEARED {0}" -f $_.TimeCreated) }
    Get-Ev 'System' 104 5 | ForEach-Object { W ("<<< SYSTEM LOG CLEARED {0}" -f $_.TimeCreated) }
} catch { W "Context failed: $_" }

# ------------------------------------------------------------------ 1. IIS logs
Sec '1. IIS logs: payload requests, follow-up requests, URLs first seen inside the scope'
$baseStems = New-Object 'System.Collections.Generic.HashSet[string]'
$newStems  = @{}
$payload   = New-Object System.Collections.Generic.List[object]
$recent    = New-Object System.Collections.Generic.List[object]
if (Test-Path $LogDir) {
    $files = Get-ChildItem $LogDir -Filter *.log -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $logFrom } | Sort-Object LastWriteTime
    W ("Log files read: {0}" -f @($files).Count)
    foreach ($f in $files) {
        try {
            $fs = [System.IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite')
            $sr = New-Object System.IO.StreamReader($fs)
            $tc = 0; $si = 4; $mi = 3; $iIp = 0; $iUa = 0; $iSt = 0; $iW = 0; $iB = -1; $iT = 0
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        # Field layout can change inside one file. Fields from c-ip onward are read from the END of
                        # the line, because an unescaped space in the URL shifts everything before them.
                        $names = $line.Substring(9).Trim().Split(' ')
                        $si = [array]::IndexOf($names, 'cs-uri-stem'); $mi = [array]::IndexOf($names, 'cs-method')
                        $ci = [array]::IndexOf($names, 'c-ip'); $tail = $names[$ci..($names.Count - 1)]; $tc = $tail.Count
                        $iIp = 0; $iUa = [array]::IndexOf($tail, 'cs(User-Agent)'); $iSt = [array]::IndexOf($tail, 'sc-status')
                        $iW = [array]::IndexOf($tail, 'sc-win32-status'); $iB = [array]::IndexOf($tail, 'sc-bytes'); $iT = [array]::IndexOf($tail, 'time-taken')
                    }
                    continue
                }
                if ($tc -eq 0) { continue }
                $p = $line.Split(' ')
                if ($p.Count -lt ($tc + 5)) { continue }
                $ts = $p[0] + ' ' + $p[1]
                $b = $p.Count - $tc
                $ip = $p[$b + $iIp]; $st = $p[$b + $iSt]
                $isPay = $line -match $markers
                if ($isPay) {
                    $payload.Add([pscustomobject]@{
                        Ts = $ts; Ip = $ip; Method = $p[$mi]; Status = $st; Win32 = $p[$b + $iW]
                        Bytes = $(if ($iB -ge 0) { $p[$b + $iB] } else { '' }); Took = $p[$b + $iT]; Ua = $p[$b + $iUa]
                        Kind = (Get-Kind $line)
                    })
                }
                elseif ($BaselineDays -gt 0) {
                    $stem = $p[$si].ToLower()
                    if ($ts -lt $sinceStr) { [void]$baseStems.Add($stem) }
                    elseif (-not $baseStems.Contains($stem)) {
                        if (-not $newStems.ContainsKey($stem)) { $newStems[$stem] = [pscustomobject]@{ Stem = $stem; First = $ts; Ip = $ip; Method = $p[$mi]; Status = $st; Count = 0 } }
                        $newStems[$stem].Count++
                    }
                }
                if ($ts -ge $sinceStr -and $recent.Count -lt 8000) { $recent.Add([pscustomobject]@{ Ts = $ts; Ip = $ip; Pay = $isPay; Line = $line.Substring(0, [Math]::Min(230, $line.Length)) }) }
            }
            $sr.Close(); $fs.Close()
        } catch { W ("   could not read {0}: {1}" -f $f.FullName, $_.Exception.Message) }
    }
    $p2 = @($payload | Where-Object { $_.Ts -ge $sinceStr })
    W ("Payload requests in scope: {0}   (older ones in the baseline window: {1})" -f $p2.Count, ($payload.Count - $p2.Count))

    Sec '1a. Payload sources (UTC). <<< = at least one 200 response to an execution-style payload'
    $p2 | Group-Object Ip | Sort-Object { ($_.Group | Sort-Object Ts)[0].Ts } | ForEach-Object {
        $g = @($_.Group | Sort-Object Ts)
        $n200 = @($g | Where-Object { $_.Status -eq '200' -and $_.Kind -in $execKinds }).Count
        $mark = if ($n200 -gt 0) { '<<< ' } else { '    ' }
        $listed = if ($ExtraIps -contains $_.Name) { ' (in -ExtraIps)' } else { '' }
        W ("{0}{1,-16} x{2,-5} {3} -> {4}  kinds: {5}  statuses: {6}{7}" -f $mark, $_.Name, $g.Count, $g[0].Ts, $g[-1].Ts, (($g.Kind | Select-Object -Unique) -join ','), (($g.Status | Select-Object -Unique) -join ','), $listed)
    }

    Sec '1b. Every 200 response to an execution-style payload (NEMESIIS-RCE, mshta/Process.Start, WScript)'
    W 'How to read this: a working NEMESIIS-RCE payload returns a very short body. A 200 whose size equals a normal page of the site (or the site custom error page) usually means the request was REJECTED and a friendly error page was served with status 200. Confirm with the ASP.NET events in section 6c at the same second.'
    $p2 | Where-Object { $_.Kind -in $execKinds -and $_.Status -eq '200' } | Sort-Object Ts | ForEach-Object {
        $small = if ($_.Bytes -and [int]$_.Bytes -lt 700) { ' (SMALL response: output may have been returned)' } else { '' }
        W ("<<< {0} {1} {2} bytes={3} took={4}ms{5}" -f $_.Ts, $_.Ip, $_.Kind, $(if ($_.Bytes) { $_.Bytes } else { 'not logged' }), $_.Took, $small)
    }
    $bytesGroups = $p2 | Where-Object { $_.Kind -in $execKinds -and $_.Status -eq '200' -and $_.Bytes } | Group-Object Bytes | Sort-Object Count -Descending
    if ($bytesGroups) { W ("   response sizes of those 200s: " + (($bytesGroups | Select-Object -First 8 | ForEach-Object { "$($_.Name) bytes x$($_.Count)" }) -join ', ')) }

    Sec '1c. Payloads rejected by .NET request validation (status 400 with win32 2148734208 = 0x80131500)'
    $rej = @($p2 | Where-Object { $_.Win32 -eq '2148734208' })
    W ("Rejected: {0} request(s) from {1} distinct source(s)" -f $rej.Count, @($rej.Ip | Select-Object -Unique).Count)

    Sec '1d. Other requests from payload sources and from -ExtraIps (first 60)'
    $ipset = @($p2.Ip) + $ExtraIps | Select-Object -Unique
    $recent | Where-Object { -not $_.Pay -and $ipset -contains $_.Ip } | Select-Object -First 60 | ForEach-Object { W ("   " + $_.Line) }

    Sec '1e. URLs first seen inside the scope (never in the baseline window): possible webshell or dropped endpoint'
    if ($BaselineDays -le 0) { W 'Skipped (-BaselineDays 0).' }
    else {
        W 'Scanners request random names (for example nms_scheme_123.aspx) to calibrate soft-404 pages: those are noise. Look for URLs that return 200 and are requested by a source that is not a scanner.'
        $newStems.Values | Sort-Object First | Select-Object -First 80 | ForEach-Object {
            $mark = if (($_.Stem -match '\.(aspx|ashx|asmx|svc|php|jsp|cshtml|dll|exe)$' -or $_.Method -eq 'POST') -and $_.Status -eq '200') { '<<< ' } else { '    ' }
            W ("{0}{1}  {2} {3} from {4} status {5} x{6}" -f $mark, $_.First, $_.Method, $_.Stem, $_.Ip, $_.Status, $_.Count)
        }
    }
}
else { W "Log dir not found: $LogDir (use -LogDir)" }

# ------------------------------------------------------------------ 2. Compile artifacts
Sec '2. Compile artifacts: injected VB is compiled by ASP.NET; look for leftovers on disk'
W 'Note: the payload is VB. A site that only has C# code should not produce .vb sources. A recycle or reboot recompiles every site, so file counts are high and old compiles are cleaned up: finding nothing is not proof.'
$tmpRoots = @("$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files", "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
              "$env:windir\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files", "$env:windir\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files") | Where-Object { Test-Path $_ }
foreach ($r in $tmpRoots) {
    $new = @(Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -ge $since -or $_.LastWriteTime -ge $since })
    W ("{0}: {1} new or changed files" -f $r, $new.Count)
    $new | Group-Object { Split-Path (Split-Path $_.DirectoryName -Parent) -Leaf } | ForEach-Object { W ("   app folder {0}: {1} files" -f $_.Name, $_.Count) }
    $vb = @($new | Where-Object { $_.Extension -eq '.vb' })
    if ($vb.Count -gt 0) { W ("<<< {0} VB source file(s) in scope (check that these applications are really VB): e.g. {1}" -f $vb.Count, $vb[0].FullName) }
    foreach ($f in ($new | Where-Object { $_.Extension -match '^\.(vb|cs|dll|cmdline|out|err|tmp)$' })) {
        $hit = @(Find-Token $f.FullName $searchTokens)
        if ($hit.Count -gt 0) { W ("<<< payload text in compile output: {0} ({1})" -f $f.FullName, ($hit -join ', ')) }
    }
}
foreach ($d in @("$env:windir\Temp", "$env:SystemDrive\inetpub\temp") | Where-Object { Test-Path $_ }) {
    foreach ($f in (Get-ChildItem $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since })) {
        $hit = @(Find-Token $f.FullName $searchTokens 8)
        if ($hit.Count -gt 0) { W ("<<< payload text in temp file: {0} ({1})" -f $f.FullName, ($hit -join ', ')) }
    }
}

# ------------------------------------------------------------------ 3. Web roots
Sec '3. Web roots: new or changed files, unsigned new binaries, suspicious strings'
$roots = @()
if ($hasIis) { try { Get-Website | ForEach-Object { $roots += [Environment]::ExpandEnvironmentVariables($_.PhysicalPath) } } catch { W "Could not list sites: $_" } }
$roots = @($roots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)
W ("Web roots: {0}" -f ($roots -join '; '))
$newFiles = @()
foreach ($r in $roots) { $newFiles += Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -ge $since -or $_.LastWriteTime -ge $since } }
W ("New or changed files in web roots inside the scope: {0}" -f $newFiles.Count)
$newFiles | Sort-Object LastWriteTime | Select-Object -First 150 | ForEach-Object {
    $sig = if ($_.Extension -match '^\.(dll|exe)$') { (Get-AuthenticodeSignature $_.FullName).Status } else { '' }
    $sus = if ($_.Extension -match '^\.(aspx|ashx|asmx|asax|cshtml|php|jsp|asp|exe|ps1|bat|cmd|vbs|hta)$') { '<<< ' } else { '    ' }
    W ("{0}{1}  {2}  {3} bytes  sha256={4}  sig={5}" -f $sus, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'), $_.FullName, $_.Length, (Hash $_.FullName), $sig)
}
$newFiles | Where-Object { $_.Extension -match '^\.(aspx|ashx|asmx|asax|cshtml|php|jsp|asp|config|js|hta|vbs|ps1|bat|cmd)$' } |
    Select-String -Pattern 'Process\.Start|WScript\.Shell|cmd\.exe|FromBase64String|Assembly\.Load|NEMESIIS|mshta' -ErrorAction SilentlyContinue |
    Select-Object -First 30 | ForEach-Object { W ("<<< suspicious string in new file: {0}:{1}" -f $_.Path, $_.LineNumber) }

Sec '3b. IIS configuration'
$ahPath = "$env:windir\System32\inetsrv\config\applicationHost.config"
if (Test-Path $ahPath) {
    $ah = Get-Item $ahPath
    W ("applicationHost.config last write {0} {1}" -f $ah.LastWriteTime, $(if ($ah.LastWriteTime -ge $since) { '<<< CHANGED IN SCOPE (compare with the newest folder in %SystemDrive%\inetpub\history)' } else { '' }))
}
foreach ($r in $roots) { Get-ChildItem $r -Filter web.config -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since } | ForEach-Object { W ("<<< web.config changed in scope: {0} {1}" -f $_.FullName, $_.LastWriteTime) } }
if ($hasIis) {
    try {
        $msPat = 'PublicKeyToken=(31bf3856ad364e35|b77a5c561934e089|b03f5f7f11d50a3a)'
        Get-WebGlobalModule | ForEach-Object {
            $img = [Environment]::ExpandEnvironmentVariables($_.Image)
            if (Test-Path $img) {
                $s = Get-AuthenticodeSignature $img
                if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'Microsoft') { W ("<<< NON-MICROSOFT OR UNSIGNED NATIVE MODULE {0} {1} sig={2}" -f $_.Name, $img, $s.Status) }
            }
            else { W ("<<< MODULE IMAGE MISSING {0} {1}" -f $_.Name, $img) }
        }
        foreach ($site in Get-Website) {
            Get-WebConfiguration -PSPath "IIS:\Sites\$($site.Name)" -Filter 'system.webServer/modules/add' | Where-Object { $_.type -and $_.type -notmatch $msPat -and $_.type -notmatch '^(System|Microsoft)\.' } | ForEach-Object { W ("<<< custom managed module in {0}: {1} {2}" -f $site.Name, $_.name, $_.type) }
            Get-WebConfiguration -PSPath "IIS:\Sites\$($site.Name)" -Filter 'system.webServer/handlers/add' | Where-Object { $_.type -and $_.type -notmatch $msPat -and $_.type -notmatch '^(System|Microsoft)\.' } | ForEach-Object { W ("<<< custom handler in {0}: {1} {2}" -f $site.Name, $_.path, $_.type) }
        }
        W 'Module and handler scan done (only exceptions printed; System.* and Microsoft.* types are skipped).'
    } catch { W "Module scan failed: $_" }
}
else { W 'WebAdministration module not found: IIS module and handler scan skipped (is IIS management installed?).' }

# ------------------------------------------------------------------ 4. mshta / hta artifacts
Sec '4. mshta and HTA artifacts (cache, temp, prefetch, firewall log)'
$dirs = @("$env:windir\Temp", "$env:windir\ServiceProfiles", "$env:windir\System32\config\systemprofile", "$env:SystemDrive\Users", "$env:ProgramData", "$env:SystemDrive\inetpub\temp") | Where-Object { Test-Path $_ }
foreach ($d in $dirs) {
    Get-ChildItem $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\.hta(\.|$)' } | ForEach-Object { W ("<<< HTA file: {0}  {1}  {2} bytes  sha256={3}" -f $_.FullName, $_.LastWriteTime, $_.Length, (Hash $_.FullName)) }
}
W 'Files CREATED inside the scope in INetCache and Temp folders (up to 100; copied old files keep an old write time, so creation time is used):'
$cache = @(); foreach ($d in $dirs) { $cache += Get-ChildItem $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match 'INetCache|\\Temp\\|IECompatCache|Content\.IE5' -and $_.CreationTime -ge $since } }
$cache | Sort-Object CreationTime | Select-Object -First 100 | ForEach-Object { W ("   {0}  {1}  {2} bytes" -f $_.CreationTime.ToString('yyyy-MM-dd HH:mm'), $_.FullName, $_.Length) }
if (Test-Path "$env:windir\Prefetch") {
    $pf = @(Get-ChildItem "$env:windir\Prefetch" -Filter *.pf -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since })
    W ("Prefetch present: {0} entries inside the scope" -f $pf.Count)
    $pf | Sort-Object LastWriteTime | ForEach-Object { $m = if ($_.Name -match '^(MSHTA|WSCRIPT|CSCRIPT|POWERSHELL|CMD|CERTUTIL|BITSADMIN|RUNDLL32|REGSVR32|WHOAMI|CSC|VBC)') { '<<< ' } else { '    ' }; W ("{0}{1}  {2}" -f $m, $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), $_.Name) }
}
else { W 'Prefetch folder absent or disabled (normal on servers): no execution history from it.' }
$fw = "$env:windir\System32\LogFiles\Firewall\pfirewall.log"
if (Test-Path $fw) {
    if ($ExtraIps.Count -gt 0) { Select-String -Path $fw -Pattern (($ExtraIps | ForEach-Object { [regex]::Escape($_) }) -join '|') -ErrorAction SilentlyContinue | Select-Object -First 40 | ForEach-Object { W ("<<< firewall log: " + $_.Line) } }
}
else { W 'Windows Firewall log is not enabled. Ask your network team for perimeter logs of outbound connections from this server during the scope.' }

# ------------------------------------------------------------------ 5. Persistence
Sec '5a. Scheduled tasks (non-Microsoft)'
try {
    Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
        $a = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
        $flag = if ($a -match 'temp|appdata|programdata|powershell|cmd|mshta|wscript|cscript|\.hta|\.vbs|-enc|http') { '<<< ' } else { '    ' }
        W ("{0}{1}{2} state={3} action={4}" -f $flag, $_.TaskPath, $_.TaskName, $_.State, $a)
    }
    $tf = @(Get-ChildItem "$env:windir\System32\Tasks" -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since })
    $tfMs = @($tf | Where-Object { $_.FullName -like "$env:windir\System32\Tasks\Microsoft\*" })
    W ("Task files changed in scope: {0} under \Microsoft (normal after updates or a reboot), {1} elsewhere" -f $tfMs.Count, ($tf.Count - $tfMs.Count))
    $tf | Where-Object { $_.FullName -notlike "$env:windir\System32\Tasks\Microsoft\*" } | ForEach-Object { W ("<<< task file changed in scope: {0} {1}" -f $_.FullName, $_.LastWriteTime) }
} catch { W "Task check failed: $_" }

Sec '5b. Services'
Get-Ev 'System' 7045 100 | ForEach-Object { W ("<<< new service installed {0}: {1}" -f $_.TimeCreated, (Msg1 $_ 240)) }
$susPath = 'temp\\|appdata|programdata|\\users\\|powershell|cmd\.exe|mshta|wscript|cscript|\.hta|\.vbs|\.ps1|-enc '
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.PathName -match $susPath -and $_.PathName -notmatch 'ProgramData\\Microsoft\\Windows Defender' } | ForEach-Object { W ("<<< service with a suspicious path {0}: {1}" -f $_.Name, $_.PathName) }

Sec '5c. Autostart locations'
$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | ForEach-Object { $runKeys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run"; $runKeys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\RunOnce" }
foreach ($k in $runKeys) { if (Test-Path $k) { $props = (Get-ItemProperty $k).PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }; foreach ($pr in $props) { W ("   {0}  {1} = {2}" -f $k, $pr.Name, $pr.Value) } } }
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" -Force -ErrorAction SilentlyContinue | ForEach-Object { W ("   StartUp folder item: {0} {1}" -f $_.FullName, $_.LastWriteTime) }
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
W ("   Winlogon Shell='{0}' Userinit='{1}'  (expected: explorer.exe and C:\Windows\system32\userinit.exe,)" -f $wl.Shell, $wl.Userinit)
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger } | ForEach-Object { W ("<<< IFEO debugger on {0}: {1}" -f $_.PSChildName, (Get-ItemProperty $_.PSPath).Debugger) }
$ai = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue).AppInit_DLLs
if ($ai) { W ("<<< AppInit_DLLs set: {0}" -f $ai) }
try {
    $c = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop)
    $b = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop)
    foreach ($x in $c) { if ($x.CimClass.CimClassName -ne 'NTEventLogEventConsumer' -or $x.Name -ne 'SCM Event Log Consumer') { W ("<<< WMI event consumer: {0} {1}" -f $x.CimClass.CimClassName, $x.Name) } }
    W ("WMI subscriptions: {0} consumer(s), {1} binding(s)  (the default 'SCM Event Log Consumer' is normal)" -f $c.Count, $b.Count)
} catch { W "WMI subscription check failed: $($_.Exception.Message)" }
Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | ForEach-Object { W ("<<< BITS job {0} {1}" -f $_.DisplayName, $_.JobState) }
$pp = netsh interface portproxy show all 2>$null; if ($pp) { W 'portproxy rules:'; $pp | ForEach-Object { W "   $_" } }
$hosts = Get-Item "$env:windir\System32\drivers\etc\hosts"; W ("hosts file last write {0} {1}" -f $hosts.LastWriteTime, $(if ($hosts.LastWriteTime -ge $since) { '<<< CHANGED IN SCOPE' } else { '' }))

Sec '5d. Accounts'
Get-LocalUser -ErrorAction SilentlyContinue | ForEach-Object { W ("   user {0} enabled={1} lastLogon={2} pwdSet={3}" -f $_.Name, $_.Enabled, $_.LastLogon, $_.PasswordLastSet) }
W 'Administrators group (net localgroup):'; net localgroup administrators 2>$null | ForEach-Object { W "   $_" }
Get-Ev 'Security' 4720, 4722, 4724, 4728, 4732, 4756 100 | ForEach-Object { W ("<<< account or group change {0} event {1}" -f $_.TimeCreated, $_.Id) }

# ------------------------------------------------------------------ 6. Event logs
Sec '6a. Process creation (needs Security 4688 auditing or Sysmon)'
$pc = @(Get-Ev 'Security' 4688 5000)
if ($pc.Count -gt 0) {
    $emptyCmd = $false
    foreach ($e in $pc) {
        $d = Get-EvData $e
        if ($d['ParentProcessName'] -match 'w3wp\.exe$' -or $d['NewProcessName'] -match '\\(mshta|wscript|cscript|certutil|bitsadmin|whoami|csc|vbc)\.exe$') {
            if (-not $d['CommandLine']) { $emptyCmd = $true }
            W ("<<< {0} {1} parent={2} cmd={3}" -f $e.TimeCreated, $d['NewProcessName'], $d['ParentProcessName'], $d['CommandLine'])
        }
    }
    W 'Reading this: vbc.exe or csc.exe under w3wp.exe can be a normal ASP.NET compile. mshta, wscript, cscript, cmd, powershell, whoami, certutil or bitsadmin under w3wp.exe is not.'
    if ($emptyCmd) { W '   note: command lines are empty. To record them from now on: reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f'
    }
}
else { W 'No 4688 events: process auditing was off. No process history exists for the scope. Enable "Audit Process Creation" and command-line logging to have it next time.' }
Get-Ev 'Microsoft-Windows-Sysmon/Operational' 1, 3, 11 2000 | Where-Object { $_.Message -match 'w3wp\.exe|mshta' } | Select-Object -First 40 | ForEach-Object { W ("<<< Sysmon {0} id {1}" -f $_.TimeCreated, $_.Id) }

Sec '6b. Defender, PowerShell, tasks, WMI, AppLocker'
try { Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since } | ForEach-Object { W ("<<< Defender detection {0} threat {1} {2}" -f $_.InitialDetectionTime, $_.ThreatID, ($_.Resources -join ';')) } } catch { W "Defender query unavailable: $($_.Exception.Message)" }
Get-Ev 'Microsoft-Windows-Windows Defender/Operational' 1116, 1117, 5001 100 | ForEach-Object { W ("<<< Defender event {0} id {1}: {2}" -f $_.TimeCreated, $_.Id, (Msg1 $_ 200)) }
$cfg = @(Get-Ev 'Microsoft-Windows-Windows Defender/Operational' 5007 500)
$cfgEx = @($cfg | Where-Object { $_.Message -match 'Exclusion' })
W ("Defender configuration changes (5007): {0} in scope, {1} touching exclusions (platform updates and reboots cause the rest)" -f $cfg.Count, $cfgEx.Count)
$cfgEx | ForEach-Object { W ("<<< Defender exclusion change {0}: {1}" -f $_.TimeCreated, (Msg1 $_ 240)) }
Get-Ev 'Microsoft-Windows-PowerShell/Operational' 4104, 4103 500 | Where-Object { $_.TimeCreated -lt $scriptStart -and $_.Message -match 'mshta|DownloadString|DownloadFile|Invoke-WebRequest|\bIEX\b|FromBase64String| -e(nc|ncodedcommand)\s' } | Select-Object -First 20 | ForEach-Object { W ("<<< PowerShell {0} id {1}: {2}" -f $_.TimeCreated, $_.Id, (Msg1 $_ 220)) }
$tsk = @(Get-Ev 'Microsoft-Windows-TaskScheduler/Operational' 106, 140, 141 300 | Where-Object { $_.Message -notmatch '\\Microsoft\\' })
$tsk | ForEach-Object { W ("<<< task registered or changed outside \Microsoft {0} id {1}: {2}" -f $_.TimeCreated, $_.Id, (Msg1 $_ 160)) }
Get-Ev 'Microsoft-Windows-WMI-Activity/Operational' 5861 50 | ForEach-Object { W ("   WMI permanent subscription event {0} (the default SCM consumer is re-registered at every boot)" -f $_.TimeCreated) }
Get-Ev 'Microsoft-Windows-AppLocker/EXE and DLL' 8002, 8003, 8004 50 | ForEach-Object { W ("   AppLocker {0} id {1}: {2}" -f $_.TimeCreated, $_.Id, (Msg1 $_ 160)) }

Sec '6c. ASP.NET and worker-process errors (rejected injection attempts show up here)'
$asp = @(Get-Ev 'Application' 1309, 1310, 1325 2000 | Where-Object { $_.ProviderName -match 'ASP\.NET' })
W ("ASP.NET web events in scope: {0}" -f $asp.Count)
$asp | ForEach-Object { if ($_.Message -match '(?s)Exception message:\s*(.+?)\s*(Request information|Stack trace)') { $Matches[1].Trim() } else { 'unparsed' } } |
    Group-Object | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { $t = $_.Name; if ($t.Length -gt 120) { $t = $t.Substring(0, 120) }; W ("   x{0}  {1}" -f $_.Count, $t) }
W '   (typical: "potentially dangerous Request.Path", "length of the URL exceeds maxUrlLength", "Illegal characters in path" = requests rejected before execution)'
Get-Ev 'Application' 1000, 1026 100 | Where-Object { $_.Message -match 'w3wp' } | ForEach-Object { W ("<<< worker process crash {0} id {1}: {2}" -f $_.TimeCreated, $_.Id, (Msg1 $_ 200)) }

Sec '6d. Logons from the network (types 3 and 10), grouped'
Get-Ev 'Security' 4624 3000 | ForEach-Object {
    $d = Get-EvData $_
    if ($d.LogonType -in '3', '10' -and $d.IpAddress -and $d.IpAddress -notin '-', '::1', '127.0.0.1' -and $d.TargetUserName -notmatch '\$$') { [pscustomobject]@{ Ip = $d.IpAddress; User = $d.TargetUserName; Type = $d.LogonType } }
} | Group-Object Ip, User, Type | ForEach-Object { W ("   {0} x{1}" -f $_.Name, $_.Count) }

# ------------------------------------------------------------------ 7. Network
Sec '7. Network now: known-hostile IPs, outbound connections, listeners'
$conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue)
$conns | Where-Object { $ExtraIps -contains $_.RemoteAddress } | ForEach-Object { W ("<<< connection with a listed IP {0}:{1} state {2} pid {3}" -f $_.RemoteAddress, $_.RemotePort, $_.State, $_.OwningProcess) }
$conns | Where-Object { $_.State -eq 'Established' -and $_.RemoteAddress -notmatch '^(127\.|::1|fe80:|169\.254\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' -and $_.LocalPort -notin 80, 443 } | ForEach-Object {
    $pn = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
    [pscustomobject]@{ Key = ("{0}:{1} from {2}" -f $_.RemoteAddress, $_.RemotePort, $pn) }
} | Group-Object Key | ForEach-Object { W ("   outbound {0} (x{1})" -f $_.Name, $_.Count) }
$conns | Where-Object { $_.State -eq 'Listen' } | Sort-Object LocalPort -Unique | ForEach-Object { $pn = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName; W ("   listening {0}:{1} {2}" -f $_.LocalAddress, $_.LocalPort, $pn) }

# ------------------------------------------------------------------ 8. Exposure inventory
Sec '8. What the app pool could read (names and file paths only, NEVER values): rotate these if exposure is possible'
if ($hasIis) {
    try {
        Get-ChildItem IIS:\AppPools | ForEach-Object { W ("   app pool {0} identity={1} user={2}" -f $_.Name, $_.processModel.identityType, $_.processModel.userName) }
        Get-Website | ForEach-Object { W ("   site {0} pool={1} path={2}" -f $_.Name, $_.applicationPool, $_.PhysicalPath) }
    } catch { W "App pool listing failed: $_" }
}
$cfgs = @(); foreach ($r in $roots) { $cfgs += (Get-ChildItem $r -Include web.config, appsettings*.json, *.exe.config -Recurse -File -ErrorAction SilentlyContinue).FullName }
$pats = [ordered]@{ machineKey = '<machineKey'; connectionStrings = '<connectionStrings'; password = 'password\s*[=:]'; secretOrKey = '(api[_-]?key|secret|token)\s*[=:]' }
foreach ($c in ($cfgs | Select-Object -Unique)) {
    $hit = @(); foreach ($k in $pats.Keys) { if (Select-String -Path $c -Pattern $pats[$k] -Quiet -ErrorAction SilentlyContinue) { $hit += $k } }
    if ($hit) { W ("   {0}: contains {1}" -f $c, ($hit -join ', ')) }
}
foreach ($r in $roots) { if ($report.StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { W '<<< the report is inside a web root: move it out of the web root now.'; break } }

# ------------------------------------------------------------------ 9. Patch level
Sec '9. Patch level'
try {
    W ("IIS version: {0}" -f (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue).VersionString)
    W (".NET Framework 4.x release key: {0}" -f (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release)
    Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 8 | ForEach-Object { W ("   {0}  {1}  {2}" -f $_.HotFixID, $_.InstalledOn, $_.Description) }
    $s = New-Object -ComObject Microsoft.Update.Session
    $s.CreateUpdateSearcher().QueryHistory(0, 12) | ForEach-Object { W ("   history {0} result={1} {2}   (result 2 = succeeded, 4 = FAILED)" -f $_.Date, $_.ResultCode, $_.Title) }
    W ("Reboot pending: CBS={0} WU={1}" -f (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'), (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
    W 'Compare the build number above with the fixed build in the vendor advisory for this vulnerability. A failed cumulative update (result 4) means the server is NOT patched even if installation was attempted.'
} catch { W "Patch check failed: $_" }

W ("`nDone. Lines needing review (marked <<<): {0}" -f $script:flags)
W "Report saved to: $report"
W 'The report contains host names, IP addresses and file paths: handle it as sensitive and do not publish it.'
W 'Clean output lowers risk but does not prove the host is clean: a reboot erases memory, and process history only exists if auditing was on. Treat a confirmed remote code execution as a compromise until perimeter logs and endpoint evidence say otherwise.'
