<#
.SYNOPSIS
    Datto RMM Component - Check a Windows host for NemesIIS (CVE-2026-142748).

.DESCRIPTION
    NemesIIS affects ASP.NET on .NET Framework (System.Web) hosted on IIS,
    including Exchange and SharePoint. ASP.NET Core and .NET 5+ are not affected.
    The fix is the December 2026 .NET Framework security update followed by a
    restart: running w3wp.exe processes keep the old System.Web.dll loaded until
    they are recycled.

    Strategy:
      1. Relaunch in 64-bit PowerShell if Datto started us as 32-bit on a 64-bit
         OS, so System32\inetsrv and HKLM are not redirected to the WOW64 views.
      2. Work out whether the host is in scope: IIS (W3SVC) with at least one app
         pool running managed code (v2.0/v4.0), Exchange or SharePoint.
      3. Find every System.Web.dll in the Framework folders and both GACs, read
         its file version and compare it with the fixed build for its .NET
         family on this OS.
      4. Flag w3wp.exe workers that started before the newest System.Web.dll was
         written (patched on disk, old code still in memory).
      5. Pick one verdict and, if asked, record it in a Datto UDF straight
         away (before the diagnostic block is built, so a later error cannot
         skip it).
      6. Note a System.Web.dll replacement staged in PendingFileRenameOperations
         (update installed, restart outstanding).
      7. Print the Result/Diagnostic blocks in Datto's format.

    This script is read-only. The only write is the optional Datto UDF.
    It cannot tell whether the host was compromised before it was patched.

.PARAMETER DetailedExitCode
    Exit with the detailed verdict code (0/1/2/3/4) instead of Datto's 0/1.
    For standalone use outside Datto.

.NOTES
    Run context : SYSTEM (Datto RMM default)
    PowerShell  : 4.0 and 5.1 (Windows PowerShell); no PS 7-only syntax
    Reboot      : never - a pending restart is reported, not performed
    Exit codes  : 0 = OK | 1 = needs attention (Datto alert)
                  -DetailedExitCode: 0 PATCHED / NOT_AFFECTED_PLATFORM,
                  1 VULNERABLE_UNPATCHED, 2 NO_FIX_AVAILABLE_REVIEW,
                  3 UNKNOWN, 4 PATCHED_PENDING_RESTART
    Author      : Accutek Technologies

    Component variables (optional, all have safe defaults; Datto passes them
    as strings, so surrounding whitespace and quotes are trimmed):
      UDFNumber     String  1-300, blank = skip. Writes
                            "<VERDICT> | <reason> | <yyyy-MM-dd>" (max 255
                            chars) to Custom<N> under HKLM\SOFTWARE\CentraStage
                            in every registry view (64-bit and 32-bit) where
                            that key exists, then reads it back to verify.
      AlertOnNoFix  Boolean default true. When false, Server 2012/2012 R2
                            (no fix published) does not raise a Datto alert.
      FailOnAlert   Boolean default true. When false, the script exits 0
                            for every verdict, UNKNOWN included (same STATUS
                            and verdict), so a quick job that writes a UDF
                            never ends as failed. -DetailedExitCode takes
                            precedence. Never use false on a monitor.
#>
[CmdletBinding()]
param(
    [switch]$DetailedExitCode
)

#region ---------- Helpers: variables and version parsing ----------

function ConvertTo-NemCleanVariable {
    # Datto passes every component variable as a string, sometimes padded or
    # quoted. Trim whitespace and straight or curly quotes from both ends.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $trimChars = [char[]]@([char]32, [char]9, [char]13, [char]10, [char]34, [char]39,
        [char]0x201C, [char]0x201D, [char]0x2018, [char]0x2019)
    return $Value.Trim($trimChars)
}

function ConvertTo-NemBool {
    # Datto passes component variables in as strings - normalise them.
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Value,
        [bool]$Default
    )
    $clean = ConvertTo-NemCleanVariable -Value $Value
    if ($clean -eq '') { return $Default }
    switch -Regex ($clean) {
        '^(?i:true|1|yes|y)$'  { return $true }
        '^(?i:false|0|no|n)$'  { return $false }
        default                { return $Default }
    }
}

function ConvertTo-NemUdfNumber {
    # Returns the UDF slot (1-300) or 0 when blank/invalid (0 = skip).
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $clean = ConvertTo-NemCleanVariable -Value $Value
    # [0-9], not \d: \d also matches non-ASCII digits, which [int] cannot parse.
    if ($clean -notmatch '^[0-9]{1,3}$') { return 0 }
    $parsed = [int]$clean
    if ($parsed -ge 1 -and $parsed -le 300) { return $parsed }
    return 0
}

function ConvertTo-NemVersion {
    # Build a version from the numeric FileVersionInfo parts. The FileVersion
    # string is not used: it can carry suffixes such as "built by: NETFXREL".
    [CmdletBinding()]
    [OutputType([version])]
    param(
        [int]$Major, [int]$Minor, [int]$Build, [int]$Revision
    )
    New-Object -TypeName System.Version -ArgumentList $Major, $Minor, $Build, $Revision
}

function Get-NemWindowsDir {
    # The Windows folder as the OS reports it. Not $env:windir: Datto passes
    # component variables as environment variables, so a variable named
    # "windir" could otherwise redirect the scan or the 64-bit relaunch.
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
}

function ConvertTo-NemSafeLine {
    # Replace control characters (CR, LF, tab, NUL, ...) with spaces so one
    # value can never become several output lines.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($null -eq $Text) { return '' }
    return ($Text -replace '[\x00-\x1F\x7F]', ' ')
}

#endregion

#region ---------- Pure logic: families, fixed builds and DLL state ----------

function Get-NemDllFamily {
    # Map a System.Web.dll file version to its .NET Framework servicing family.
    #   4.8.9xxx+       -> 4.8.1   (4.8.10xxx is the Windows 11 26H2 line)
    #   4.8.<9000       -> 4.8
    #   4.6.x / 4.7.x   -> 4.6.2-4.7.2
    #   4.0.30319.x     -> 4.0-4.5.2 (out of support, no fix)
    #   2.0.50727.x     -> 3.5     (the 2.0/3.0/3.5 CLR 2 stack)
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][version]$Version)

    if ($Version.Major -eq 4 -and $Version.Minor -eq 8) {
        if ($Version.Build -ge 9000) { return '4.8.1' }
        return '4.8'
    }
    if ($Version.Major -eq 4 -and ($Version.Minor -eq 6 -or $Version.Minor -eq 7)) { return '4.6.2-4.7.2' }
    if ($Version.Major -eq 4 -and $Version.Minor -eq 0 -and $Version.Build -eq 30319) { return '4.0-4.5.2' }
    if ($Version.Major -eq 2 -and $Version.Minor -eq 0 -and $Version.Build -eq 50727) { return '3.5' }
    return 'Unknown'
}

function Get-NemFixedBuild {
    # Lowest patched System.Web.dll build for a family on a given OS build.
    # Returns $null when no fix is published for that family.
    [CmdletBinding()]
    [OutputType([version])]
    param(
        [Parameter(Mandatory = $true)][string]$Family,
        [int]$OsBuild,
        [bool]$Is26H2
    )
    switch ($Family) {
        '4.8.1' {
            if ($Is26H2) { return [version]'4.8.10011.0' }
            return [version]'4.8.9366.0'
        }
        '4.8'         { return [version]'4.8.4813.0' }
        '4.6.2-4.7.2' { return [version]'4.7.4152.0' }
        '3.5' {
            # Server 2019 / Win10 1809 and Server 2016 / Win10 1607 ship their own 3.5 builds.
            if ($OsBuild -eq 17763) { return [version]'2.0.50727.9077' }
            if ($OsBuild -eq 14393) { return [version]'2.0.50727.8990' }
            return [version]'2.0.50727.9192'
        }
    }
    return $null
}

function Get-NemDllState {
    # Classify one System.Web.dll: PATCHED, VULNERABLE, NO_FIX or UNKNOWN.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)][version]$Version,
        [int]$OsBuild,
        [bool]$Is26H2
    )
    $family = Get-NemDllFamily -Version $Version

    # A 4.8.10xxx build only exists on the 26H2 servicing line, so hold it to
    # the 26H2 fixed build even if the OS release could not be read.
    $use26H2 = $Is26H2 -or ($family -eq '4.8.1' -and $Version.Build -ge 10000)
    $fixed = Get-NemFixedBuild -Family $family -OsBuild $OsBuild -Is26H2 $use26H2

    if ($family -eq 'Unknown') { $state = 'UNKNOWN' }
    elseif ($null -eq $fixed)  { $state = 'NO_FIX' }
    elseif ($Version -ge $fixed) { $state = 'PATCHED' }
    else { $state = 'VULNERABLE' }

    [pscustomobject]@{
        Family     = $family
        FixedBuild = $fixed
        State      = $state
    }
}

function Test-NemNoFixOsBuild {
    # Server 2012 (9200), 2012 R2 (9600) and anything older: no fix published.
    [CmdletBinding()]
    [OutputType([bool])]
    param([int]$OsBuild)
    return ($OsBuild -gt 0 -and $OsBuild -lt 10240)
}

#endregion

#region ---------- Pure logic: IIS app pool parsing ----------

function Get-NemAppPoolInfo {
    # Parse applicationHost.config text and return one object per app pool.
    # Uses SelectNodes/GetAttribute on purpose: PowerShell's XML property
    # adapter maps the "name" attribute onto .Name, which clashes with the
    # element's own Name property.
    # A pool with no managedRuntimeVersion inherits applicationPoolDefaults,
    # whose own default is v4.0. An empty value means "No Managed Code".
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory = $true)][string]$ConfigXml)

    # Hardened load: refuse any DTD (no entity expansion such as "billion
    # laughs"), never resolve external resources, and cap the document size.
    $settings = New-Object -TypeName System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 50MB

    $doc = New-Object -TypeName System.Xml.XmlDocument
    $doc.XmlResolver = $null
    $stringReader = New-Object -TypeName System.IO.StringReader -ArgumentList $ConfigXml
    $xmlReader = [System.Xml.XmlReader]::Create($stringReader, $settings)
    try {
        $doc.Load($xmlReader)
    }
    finally {
        $xmlReader.Close()
        $stringReader.Dispose()
    }

    $poolsPath = '/configuration/system.applicationHost/applicationPools'
    $defaultRuntime = 'v4.0'
    $defaults = $doc.SelectSingleNode("$poolsPath/applicationPoolDefaults")
    if ($null -ne $defaults -and $defaults.HasAttribute('managedRuntimeVersion')) {
        $defaultRuntime = $defaults.GetAttribute('managedRuntimeVersion')
    }

    foreach ($node in $doc.SelectNodes("$poolsPath/add")) {
        $runtime = $defaultRuntime
        if ($node.HasAttribute('managedRuntimeVersion')) {
            $runtime = $node.GetAttribute('managedRuntimeVersion')
        }
        [pscustomobject]@{
            Name    = $node.GetAttribute('name')
            Runtime = $runtime
            # Anything other than "No Managed Code" loads the CLR: count it.
            Managed = -not [string]::IsNullOrWhiteSpace($runtime)
        }
    }
}

#endregion

#region ---------- Pure logic: restart, verdict, KB and exit code ----------

function Test-NemStaleWorker {
    # True when any w3wp.exe started before the newest System.Web.dll was
    # written. A $null entry means the start time could not be read; treat it
    # as stale so an old worker is never missed.
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$WorkerStartTime,
        [AllowNull()][Nullable[datetime]]$NewestDllWriteTime
    )
    if ($null -eq $WorkerStartTime -or $null -eq $NewestDllWriteTime) { return $false }
    foreach ($start in $WorkerStartTime) {
        if ($null -eq $start) { return $true }
        if ([datetime]$start -lt $NewestDllWriteTime) { return $true }
    }
    return $false
}

function Get-NemVerdict {
    # Apply the verdict precedence:
    #   1 not in scope -> NOT_AFFECTED_PLATFORM (unpatched DLLs still noted)
    #   2 Server 2012/R2 or older -> NO_FIX_AVAILABLE_REVIEW
    #   3 any vulnerable copy -> VULNERABLE_UNPATCHED
    #   4 no DLL found or unrecognised version -> UNKNOWN
    #   5 stale w3wp -> PATCHED_PENDING_RESTART
    #   6 otherwise -> PATCHED
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [bool]$InScope,
        [bool]$NoFixOs,
        [AllowNull()][AllowEmptyCollection()][string[]]$DllState,
        [bool]$StaleWorker
    )
    $codes = @{
        PATCHED                 = 0
        NOT_AFFECTED_PLATFORM   = 0
        VULNERABLE_UNPATCHED    = 1
        NO_FIX_AVAILABLE_REVIEW = 2
        UNKNOWN                 = 3
        PATCHED_PENDING_RESTART = 4
    }

    $states       = @($DllState | Where-Object { -not [string]::IsNullOrEmpty($_) })
    $badCount     = @($states | Where-Object { $_ -eq 'VULNERABLE' -or $_ -eq 'NO_FIX' }).Count
    $unknownCount = @($states | Where-Object { $_ -eq 'UNKNOWN' }).Count

    if (-not $InScope) {
        $verdict = 'NOT_AFFECTED_PLATFORM'
        $reason  = 'No System.Web workload (no IIS managed-code app pool, Exchange or SharePoint)'
        if ($badCount -gt 0) {
            $reason += ('; note: {0} unpatched System.Web.dll on disk' -f $badCount)
        }
    }
    elseif ($NoFixOs) {
        $verdict = 'NO_FIX_AVAILABLE_REVIEW'
        $reason  = 'Server 2012/2012 R2 or older: no fix published; isolate, retire or upgrade'
    }
    elseif ($badCount -gt 0) {
        $verdict = 'VULNERABLE_UNPATCHED'
        $reason  = ('{0} of {1} System.Web.dll below the fixed build' -f $badCount, $states.Count)
    }
    elseif ($states.Count -eq 0) {
        $verdict = 'UNKNOWN'
        $reason  = 'No System.Web.dll found in the Framework folders or GAC'
    }
    elseif ($unknownCount -gt 0) {
        $verdict = 'UNKNOWN'
        $reason  = ('{0} System.Web.dll with an unrecognised version' -f $unknownCount)
    }
    elseif ($StaleWorker) {
        $verdict = 'PATCHED_PENDING_RESTART'
        $reason  = 'Patched on disk but w3wp.exe still has the old System.Web.dll loaded; restart'
    }
    else {
        $verdict = 'PATCHED'
        $reason  = ('All {0} System.Web.dll at or above the fixed build' -f $states.Count)
    }

    [pscustomobject]@{
        Verdict = $verdict
        Code    = $codes[$verdict]
        Reason  = $reason
    }
}

function Get-NemKbAdvice {
    # Which update(s) to install, from the OS build and the families that need
    # fixing. InstalledFamily picks between the Server 2022 KBs.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [int]$OsBuild,
        [bool]$Is26H2,
        [AllowNull()][AllowEmptyCollection()][string[]]$Family,
        [AllowNull()][AllowEmptyCollection()][string[]]$InstalledFamily
    )
    $need = @($Family | Where-Object { $_ })
    $have = @($InstalledFamily | Where-Object { $_ })
    if ($need.Count -eq 0) { return 'None needed' }
    if (Test-NemNoFixOsBuild -OsBuild $OsBuild) {
        return 'No fix published for Server 2012/2012 R2 or older; isolate, retire or upgrade the OS'
    }

    $advice = New-Object -TypeName System.Collections.Generic.List[string]
    if ($need -contains '4.0-4.5.2') {
        $advice.Add('.NET 4.5.2 or older gets no fix: install .NET Framework 4.8/4.8.1')
    }
    $patchable = @($need | Where-Object { $_ -ne '4.0-4.5.2' })
    if ($patchable.Count -gt 0) {
        if ($Is26H2) {
            $advice.Add('Windows 11 26H2: December 2026 .NET Framework update via Windows Update (no KB number listed)')
        }
        else {
            switch ($OsBuild) {
                { $_ -eq 26100 -or $_ -eq 26200 } { $advice.Add('KB5137282') }
                { $_ -eq 19044 -or $_ -eq 19045 } { $advice.Add('KB5137285') }
                20348 {
                    if ($have -contains '4.8.1') { $advice.Add('KB5137284 (3.5 + 4.8.1)') }
                    else { $advice.Add('KB5137287 (3.5 + 4.8)') }
                }
                17763 {
                    if ($need -contains '4.8') { $advice.Add('KB5137289 (4.8)') }
                    if ($need -contains '4.6.2-4.7.2') { $advice.Add('KB5137290 (4.6.2-4.7.2)') }
                    if ($need -contains '3.5') {
                        # The advisory names no separate 3.5 KB for Server 2019:
                        # install the 4.x update, then re-check the 3.5 copies.
                        if ($need -notcontains '4.8' -and $need -notcontains '4.6.2-4.7.2') {
                            if ($have -contains '4.6.2-4.7.2' -and $have -notcontains '4.8') { $advice.Add('KB5137290 (4.6.2-4.7.2)') }
                            else { $advice.Add('KB5137289 (4.8)') }
                        }
                        $advice.Add('if the 3.5 copies stay below 2.0.50727.9077 after restart, check Windows Update for the .NET 3.5 update')
                    }
                }
                14393 {
                    if ($need -contains '4.8') { $advice.Add('KB5137295 (4.8)') }
                    if ($need -contains '3.5' -or $need -contains '4.6.2-4.7.2') { $advice.Add('KB5134786 (3.5 and 4.6.2-4.7.2)') }
                }
                22631 { $advice.Add('Windows 11 23H2: listed by Microsoft but not yet in the Update Catalog') }
                default {
                    $advice.Add(('No KB listed for OS build {0}: install the December 2026 .NET Framework update via Windows Update' -f $OsBuild))
                }
            }
        }
    }
    return ($advice -join '; ')
}

function Get-NemExitCode {
    # Datto: 0 = OK, 1 = alert. -DetailedExitCode passes the verdict code
    # through and takes precedence over FailOnAlert. Otherwise FailOnAlert =
    # false forces 0 for every verdict (including UNKNOWN) so a quick job never
    # ends as failed; the STATUS line still carries the real verdict.
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [string]$Verdict,
        [int]$Code,
        [bool]$Detailed,
        [bool]$AlertOnNoFix,
        [bool]$FailOnAlert = $true
    )
    if ($Detailed) { return $Code }
    if (-not $FailOnAlert) { return 0 }
    if ($Verdict -eq 'NO_FIX_AVAILABLE_REVIEW' -and -not $AlertOnNoFix) { return 0 }
    if ($Code -eq 0) { return 0 }
    return 1
}

function Test-NemStagedSystemWeb {
    # True when any PendingFileRenameOperations entry (source or destination)
    # names System.Web.dll: the update is installed but the file is only
    # swapped in at the next restart.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyCollection()][string[]]$Entry)
    foreach ($item in @($Entry)) {
        if ($item -match 'system\.web\.dll') { return $true }
    }
    return $false
}

function Format-NemUdfValue {
    # "<VERDICT> | <reason> | <yyyy-MM-dd>", capped at Datto's 255 characters.
    # Control characters become spaces: a multi-line exception message must
    # not reach the registry as several lines.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string]$Verdict,
        [string]$Reason,
        [datetime]$Date
    )
    $value = ConvertTo-NemSafeLine -Text ('{0} | {1} | {2}' -f $Verdict, $Reason, $Date.ToString('yyyy-MM-dd'))
    if ($value.Length -gt 255) { $value = $value.Substring(0, 255) }
    return $value
}

#endregion

#region ---------- Host collection (read-only) ----------

function Get-NemOsInfo {
    # OS caption, build, UBR, release (e.g. 26H2) and server/client.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $caption = $null
    try {
        $caption = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).Caption
    }
    catch {
        Write-Verbose "Win32_OperatingSystem unavailable: $($_.Exception.Message)"
    }
    if (-not $caption -and $cv) { $caption = $cv.ProductName }

    $build = 0
    $ubr = $null
    $release = $null
    if ($cv) {
        [void][int]::TryParse([string]$cv.CurrentBuildNumber, [ref]$build)
        $ubr = $cv.UBR
        $release = $cv.DisplayVersion
        if (-not $release) { $release = $cv.ReleaseId }
    }
    [pscustomobject]@{
        Caption   = $caption
        Build     = $build
        Ubr       = $ubr
        Release   = $release
        IsServer  = ($cv -and [string]$cv.InstallationType -like 'Server*')
    }
}

function Get-NemIisInfo {
    # W3SVC presence/state and app pools from applicationHost.config.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    $svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    $info = [pscustomobject]@{
        Present    = ($null -ne $svc)
        Status     = $(if ($svc) { [string]$svc.Status } else { 'Not installed' })
        Pools      = @()
        ConfigRead = $false
        ConfigNote = $null
    }
    if (-not $info.Present) { return $info }

    $configPath = Join-Path -Path (Get-NemWindowsDir) -ChildPath 'System32\inetsrv\config\applicationHost.config'
    try {
        # Refuse an oversized file rather than read it all into memory as SYSTEM.
        $configSize = (Get-Item -LiteralPath $configPath -ErrorAction Stop).Length
        if ($configSize -gt 50MB) {
            throw ('file is {0:N0} MB, over the 50 MB limit' -f ($configSize / 1MB))
        }
        $xml = [System.IO.File]::ReadAllText($configPath)
        $info.Pools = @(Get-NemAppPoolInfo -ConfigXml $xml)
        $info.ConfigRead = $true
    }
    catch {
        $info.ConfigNote = "Could not read applicationHost.config: $($_.Exception.Message)"
    }
    return $info
}

function Get-NemProductInfo {
    # Exchange 2013+ and SharePoint 2016/2019/SE. The WSS subkey is only
    # written by SharePoint Server, not by Office clients that share the
    # Web Server Extensions key.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    $exKey = 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup'
    $spKey = 'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0'
    [pscustomobject]@{
        Exchange   = (Test-Path -LiteralPath $exKey)
        SharePoint = ((Test-Path -LiteralPath $spKey) -and (Test-Path -LiteralPath (Join-Path $spKey 'WSS')))
    }
}

function Find-NemSystemWebDll {
    # Every System.Web.dll in the Framework folders and both GACs.
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param([string]$WindowsDir = (Get-NemWindowsDir))

    $seen = @{}
    $direct = @(
        'Microsoft.NET\Framework\v4.0.30319',
        'Microsoft.NET\Framework64\v4.0.30319',
        'Microsoft.NET\Framework\v2.0.50727',
        'Microsoft.NET\Framework64\v2.0.50727'
    )
    foreach ($rel in $direct) {
        $path = Join-Path -Path (Join-Path -Path $WindowsDir -ChildPath $rel) -ChildPath 'System.Web.dll'
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $file = Get-Item -LiteralPath $path
            if (-not $seen.ContainsKey($file.FullName)) { $seen[$file.FullName] = $true; $file }
        }
    }

    $gacs = @(
        'Microsoft.NET\assembly\GAC_32\System.Web',
        'Microsoft.NET\assembly\GAC_64\System.Web',
        'assembly\GAC_32\System.Web',
        'assembly\GAC_64\System.Web'
    )
    foreach ($rel in $gacs) {
        $root = Join-Path -Path $WindowsDir -ChildPath $rel
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $root -Filter 'System.Web.dll' -Recurse -File -ErrorAction SilentlyContinue) {
            if (-not $seen.ContainsKey($file.FullName)) { $seen[$file.FullName] = $true; $file }
        }
    }
}

function Get-NemWorkerStartTime {
    # Start time of each w3wp.exe; $null where it cannot be read.
    [CmdletBinding()]
    [OutputType([object[]])]
    param()
    foreach ($proc in @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)) {
        try { $proc.StartTime } catch { $null }
    }
}

function Get-NemPendingReboot {
    # Windows pending-reboot markers, reported as information only.
    [CmdletBinding()]
    [OutputType([string])]
    param()
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        'Component Based Servicing'
    }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        'Windows Update'
    }
    if (@(Get-NemPendingFileRename).Count -gt 0) { 'PendingFileRenameOperations' }
}

function Get-NemPendingFileRename {
    # Raw PendingFileRenameOperations entries (source/destination pairs).
    # Returns nothing when the value is absent.
    [CmdletBinding()]
    [OutputType([string])]
    param()
    $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if ($sm -and $sm.PendingFileRenameOperations) {
        foreach ($item in @($sm.PendingFileRenameOperations)) { [string]$item }
    }
}

#endregion

#region ---------- Datto UDF (the only write) ----------

# Registry access goes through these small wrappers so the tests can mock
# them and never touch the real registry. RegistryKey.OpenBaseKey picks the
# view explicitly, so the result does not depend on whether this process is
# 32- or 64-bit or which view the Datto agent reads.

function Open-NemCentraStageKey {
    # HKLM\SOFTWARE\CentraStage in one registry view, or $null if absent.
    [CmdletBinding()]
    [OutputType([Microsoft.Win32.RegistryKey])]
    param(
        [ValidateSet('Registry64', 'Registry32')][string]$View,
        [bool]$Writable
    )
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]$View)
    try {
        return $base.OpenSubKey('SOFTWARE\CentraStage', $Writable)
    }
    finally {
        $base.Close()
    }
}

function Test-NemUdfKey {
    # Does HKLM\SOFTWARE\CentraStage exist in this view?
    [CmdletBinding()]
    [OutputType([bool])]
    param([ValidateSet('Registry64', 'Registry32')][string]$View)
    $key = Open-NemCentraStageKey -View $View -Writable $false
    if ($null -eq $key) { return $false }
    $key.Close()
    return $true
}

function Write-NemUdfValue {
    # Write one REG_SZ value under CentraStage in this view. Throws on failure.
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [ValidateSet('Registry64', 'Registry32')][string]$View,
        [string]$Name,
        [string]$Value
    )
    $key = Open-NemCentraStageKey -View $View -Writable $true
    if ($null -eq $key) { throw 'CentraStage key could not be opened for writing' }
    try {
        $key.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String)
        $key.Flush()
    }
    finally {
        $key.Close()
    }
}

function Read-NemUdfValue {
    # Read one value under CentraStage in this view; $null if it is missing.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [ValidateSet('Registry64', 'Registry32')][string]$View,
        [string]$Name
    )
    $key = Open-NemCentraStageKey -View $View -Writable $false
    if ($null -eq $key) { return $null }
    try {
        $data = $key.GetValue($Name, $null)
        if ($null -eq $data) { return $null }
        return [string]$data
    }
    finally {
        $key.Close()
    }
}

function Write-NemUdf {
    # Write Custom<N> under HKLM\SOFTWARE\CentraStage in every registry view
    # where the key exists, read each one back, and return one line for the
    # diagnostic block. "written+verified" only when the read-back matches.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [int]$Number,
        [string]$Value,
        [string[]]$View = $(if ([Environment]::Is64BitOperatingSystem) { @('Registry64', 'Registry32') } else { @('Registry32') })
    )
    # Never let a silent error preference hide a failed write.
    $ErrorActionPreference = 'Stop'
    $name = 'Custom{0}' -f $Number
    $parts = New-Object -TypeName System.Collections.Generic.List[string]
    $keyFound = $false

    foreach ($v in $View) {
        $label = $(if ($v -eq 'Registry64') { '64-bit' } else { '32-bit' })
        try {
            if (-not (Test-NemUdfKey -View $v -ErrorAction Stop)) {
                $parts.Add(('{0} no CentraStage key' -f $label))
                continue
            }
            $keyFound = $true
            Write-NemUdfValue -View $v -Name $name -Value $Value -ErrorAction Stop
            $readBack = Read-NemUdfValue -View $v -Name $name -ErrorAction Stop
            if ($null -ne $readBack -and $readBack -ceq $Value) {
                $parts.Add(('{0} written+verified' -f $label))
            }
            else {
                $parts.Add(('{0} FAILED: read-back did not match' -f $label))
            }
        }
        catch {
            $keyFound = $true
            $parts.Add(('{0} FAILED: {1}' -f $label, $_.Exception.Message))
        }
    }

    if (-not $keyFound) {
        return 'Datto agent key HKLM\SOFTWARE\CentraStage not found in either registry view; UDF not written'
    }
    return ('UDF {0}: {1}' -f $Number, ($parts -join ', '))
}

#endregion

#region ---------- Main ----------

function Invoke-NemMain {
    # Collect, decide, and return the Datto output lines plus the exit code.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([bool]$Detailed)

    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $diag  = New-Object -TypeName System.Collections.Generic.List[string]
    $notes = New-Object -TypeName System.Collections.Generic.List[string]

    $alertOnNoFix = ConvertTo-NemBool -Value $env:AlertOnNoFix -Default $true
    $failOnAlert  = ConvertTo-NemBool -Value $env:FailOnAlert -Default $true
    $udfNumber    = ConvertTo-NemUdfNumber -Value $env:UDFNumber
    if ((ConvertTo-NemCleanVariable -Value $env:UDFNumber) -ne '' -and $udfNumber -eq 0) {
        # Do not echo the raw value: it is untrusted input going into the job log.
        $notes.Add('UDFNumber is not a whole number from 1 to 300; UDF not written')
    }

    $result = $null
    $status = $null
    $udfReport = $null

    try {
        # ---- Step 1: OS and products ----
        $os = Get-NemOsInfo
        $is26H2 = ($os.Release -eq '26H2')
        $noFixOs = Test-NemNoFixOsBuild -OsBuild $os.Build
        $iis = Get-NemIisInfo
        $products = Get-NemProductInfo

        # ---- Step 2: Scope ----
        $managedPools = @($iis.Pools | Where-Object { $_.Managed })
        $iisInScope = $false
        if ($iis.Present) {
            if (-not $iis.ConfigRead) {
                $iisInScope = $true    # cannot prove "No Managed Code": assume in scope
                $notes.Add($iis.ConfigNote)
            }
            elseif ($managedPools.Count -gt 0) { $iisInScope = $true }
        }
        $inScope = $iisInScope -or $products.Exchange -or $products.SharePoint

        # ---- Step 3: System.Web.dll copies ----
        $dlls = @()
        foreach ($file in Find-NemSystemWebDll) {
            $vi = $file.VersionInfo
            $ver = ConvertTo-NemVersion -Major $vi.FileMajorPart -Minor $vi.FileMinorPart -Build $vi.FileBuildPart -Revision $vi.FilePrivatePart
            $state = Get-NemDllState -Version $ver -OsBuild $os.Build -Is26H2 $is26H2
            $dlls += [pscustomobject]@{
                Path       = $file.FullName
                Version    = $ver
                Family     = $state.Family
                FixedBuild = $state.FixedBuild
                State      = $state.State
                Written    = $file.LastWriteTime
            }
        }

        # ---- Step 4: Pending restart ----
        $workers = @(Get-NemWorkerStartTime)
        $newest = $null
        if ($dlls.Count -gt 0) { $newest = ($dlls | Sort-Object -Property Written -Descending | Select-Object -First 1).Written }
        $stale = Test-NemStaleWorker -WorkerStartTime $workers -NewestDllWriteTime $newest
        $rebootFlags = @(Get-NemPendingReboot)

        # ---- Step 5: Verdict ----
        $result = Get-NemVerdict -InScope $inScope -NoFixOs $noFixOs -DllState @($dlls | ForEach-Object { $_.State }) -StaleWorker $stale

        # A System.Web.dll replacement waiting in PendingFileRenameOperations
        # means the update is installed but not applied. The verdict stands
        # (the old DLL is still on disk and loaded); say so in the reason.
        if (Test-NemStagedSystemWeb -Entry @(Get-NemPendingFileRename)) {
            $notes.Add('Update appears staged: System.Web.dll replacement pending restart')
            $result.Reason += ' (update may be staged - restart first)'
        }
        $status = $result.Reason

        # ---- Step 6: Datto UDF, written as soon as the verdict is known ----
        if ($udfNumber -gt 0) {
            $udfReport = Write-NemUdf -Number $udfNumber -Value (Format-NemUdfValue -Verdict $result.Verdict -Reason $result.Reason -Date (Get-Date))
        }

        # ---- Step 7: KB advice and STATUS text ----
        $needFamily = @($dlls | Where-Object { $_.State -eq 'VULNERABLE' -or $_.State -eq 'NO_FIX' } | ForEach-Object { $_.Family } | Sort-Object -Unique)
        $haveFamily = @($dlls | ForEach-Object { $_.Family } | Sort-Object -Unique)
        $kb = Get-NemKbAdvice -OsBuild $os.Build -Is26H2 $is26H2 -Family $needFamily -InstalledFamily $haveFamily
        if ($result.Verdict -eq 'PATCHED_PENDING_RESTART') { $kb = 'None; restart the server (or recycle all app pools) to load the patched DLL' }
        if ($result.Verdict -eq 'VULNERABLE_UNPATCHED') { $status += "; install and restart: $kb" }

        # ---- Step 8: Diagnostic lines ----
        $diag.Add(('Host          : {0}' -f $env:COMPUTERNAME))
        $diag.Add(('OS            : {0} (build {1}.{2}, release {3}, {4})' -f $os.Caption, $os.Build, $os.Ubr, $os.Release, $(if ($os.IsServer) { 'server' } else { 'client' })))
        $diag.Add(('PowerShell    : {0} ({1}-bit)' -f $PSVersionTable.PSVersion, $(if ([Environment]::Is64BitProcess) { 64 } else { 32 })))
        $diag.Add(('IIS (W3SVC)   : {0}' -f $iis.Status))
        if ($iis.Present -and $iis.ConfigRead) {
            $poolCount = @($iis.Pools).Count
            $diag.Add(('App pools     : {0} total, {1} managed (v2.0/v4.0)' -f $poolCount, $managedPools.Count))
            $shown = 0
            foreach ($pool in $iis.Pools) {
                if ($shown -ge 40) { $diag.Add(('  ... and {0} more' -f ($poolCount - $shown))); break }
                $runtime = $(if ($pool.Managed) { $pool.Runtime } else { 'No Managed Code' })
                $diag.Add(('  - {0} : {1}' -f $pool.Name, $runtime))
                $shown++
            }
        }
        $diag.Add(('Exchange      : {0}' -f $(if ($products.Exchange) { 'detected' } else { 'no' })))
        $diag.Add(('SharePoint    : {0}' -f $(if ($products.SharePoint) { 'detected' } else { 'no' })))
        $diag.Add(('In scope      : {0}' -f $(if ($inScope) { 'yes' } else { 'no' })))
        $diag.Add(('System.Web.dll: {0} found' -f $dlls.Count))
        foreach ($d in $dlls) {
            $fixedText = $(if ($d.FixedBuild) { [string]$d.FixedBuild } else { 'none' })
            $diag.Add(('  [{0}] {1} {2} (family {3}, fixed {4}, written {5:yyyy-MM-dd HH:mm})' -f $d.State, $d.Path, $d.Version, $d.Family, $fixedText, $d.Written))
        }
        $diag.Add(('w3wp.exe      : {0} running{1}' -f $workers.Count, $(if ($stale) { ', at least one started before the newest System.Web.dll' } else { '' })))
        $diag.Add(('Reboot flags  : {0}' -f $(if ($rebootFlags.Count) { $rebootFlags -join ', ' } else { 'none' })))
        $diag.Add(('KB to install : {0}' -f $kb))
        $diag.Add(('Verdict       : {0} (detailed code {1})' -f $result.Verdict, $result.Code))
    }
    catch {
        # A failure before the verdict becomes UNKNOWN so Datto still gets a
        # result. A failure after it keeps the verdict already decided.
        if ($null -eq $result) {
            $result = [pscustomobject]@{ Verdict = 'UNKNOWN'; Code = 3; Reason = "Check failed: $($_.Exception.Message)" }
        }
        if (-not $status) { $status = $result.Reason }
        $diag.Add(('Error         : {0}' -f $_.Exception.Message))
    }

    # ---- Step 9: UDF fallback when the check failed before step 6 ----
    if ($udfNumber -gt 0 -and $null -eq $udfReport) {
        $udfReport = Write-NemUdf -Number $udfNumber -Value (Format-NemUdfValue -Verdict $result.Verdict -Reason $result.Reason -Date (Get-Date))
    }
    if ($udfReport) { $notes.Insert(0, $udfReport) }

    $exitCode = Get-NemExitCode -Verdict $result.Verdict -Code $result.Code -Detailed $Detailed -AlertOnNoFix $alertOnNoFix -FailOnAlert $failOnAlert
    if ($result.Verdict -eq 'NO_FIX_AVAILABLE_REVIEW' -and -not $alertOnNoFix) {
        $notes.Add('AlertOnNoFix is false: no Datto alert for this no-fix OS')
    }
    if (-not $failOnAlert -and -not $Detailed) {
        $notes.Add('FailOnAlert is false: exit code forced to 0; see STATUS for the verdict')
    }
    $notes.Add('This check cannot detect compromise before patching. On internet-facing hosts, hunt IIS and HTTPERR logs.')
    $timer.Stop()
    $notes.Add(('Completed in {0:N1}s, exit code {1}' -f $timer.Elapsed.TotalSeconds, $exitCode))

    # ---- Step 10: Datto output ----
    # Every line that can carry host data goes through ConvertTo-NemSafeLine,
    # so an app pool name or error message cannot inject fake Datto markers.
    $statusLine = ConvertTo-NemSafeLine -Text ('{0} - {1}' -f $result.Verdict, $status)
    $lines = New-Object -TypeName System.Collections.Generic.List[string]
    $lines.Add('<-Start Result->')
    $lines.Add(('STATUS={0}' -f $statusLine))
    $lines.Add('<-End Result->')
    $lines.Add('<-Start Diagnostic->')
    foreach ($line in $diag) { $lines.Add((ConvertTo-NemSafeLine -Text $line)) }
    foreach ($note in $notes) { $lines.Add((ConvertTo-NemSafeLine -Text ('Note          : {0}' -f $note))) }
    $lines.Add('<-End Diagnostic->')

    [pscustomobject]@{
        Lines    = $lines
        ExitCode = $exitCode
    }
}

#endregion

#region ---------- Entry point ----------

# Dot-sourcing (". .\NemesIIS-Check.ps1", as the unit tests do) only loads
# the functions above. Running the script performs the check.
if ($MyInvocation.InvocationName -ne '.') {

    # Relaunch in 64-bit PowerShell when started as 32-bit on a 64-bit OS, and
    # pass the child's exit code straight through to Datto.
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
        $ps64 = Join-Path -Path (Get-NemWindowsDir) -ChildPath 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
        if (Test-Path -LiteralPath $ps64) {
            $relaunchArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
            if ($DetailedExitCode) { $relaunchArgs += '-DetailedExitCode' }
            & $ps64 @relaunchArgs
            exit $LASTEXITCODE
        }
    }

    $run = Invoke-NemMain -Detailed $DetailedExitCode.IsPresent
    foreach ($line in $run.Lines) { Write-Output $line }
    exit $run.ExitCode
}

#endregion
