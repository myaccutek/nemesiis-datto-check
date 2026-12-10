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
         pool running managed code (v2.0/v4.0), Exchange or SharePoint. A shared
         configuration (redirection.config) is followed.
      3. Find every System.Web.dll in the Framework folders and both GACs, read
         its file version and compare it with the fixed build for its .NET
         family on this OS. A folder that cannot be read makes the scan
         incomplete.
      4. Check each w3wp.exe for an old System.Web.dll still in memory: from its
         loaded modules where they can be read, otherwise by comparing its
         start time with the install time of the newest System.Web.dll.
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

function ConvertTo-NemXmlDocument {
    # Hardened load: refuse any DTD (no entity expansion such as "billion
    # laughs"), never resolve external resources, and cap the document size.
    [CmdletBinding()]
    [OutputType([System.Xml.XmlDocument])]
    param([Parameter(Mandatory = $true)][string]$Xml)

    $settings = New-Object -TypeName System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 50MB

    $doc = New-Object -TypeName System.Xml.XmlDocument
    $doc.XmlResolver = $null
    $stringReader = New-Object -TypeName System.IO.StringReader -ArgumentList $Xml
    $xmlReader = [System.Xml.XmlReader]::Create($stringReader, $settings)
    try {
        $doc.Load($xmlReader)
    }
    finally {
        $xmlReader.Close()
        $stringReader.Dispose()
    }
    return $doc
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
    # Lowest patched System.Web.dll build for a family on a given OS build
    # (MSRC December 2026 CVRF). Returns $null when no fix is published.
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

function Test-NemNeedsFix {
    # A copy needs remediation when it is below its fixed build or its family
    # gets no fix at all. The one place this rule lives.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string]$State)
    return ($State -eq 'VULNERABLE' -or $State -eq 'NO_FIX')
}

function Test-NemNoFixOsBuild {
    # Server 2012 (9200), 2012 R2 (9600) and anything older: no fix published.
    [CmdletBinding()]
    [OutputType([bool])]
    param([int]$OsBuild)
    return ($OsBuild -gt 0 -and $OsBuild -lt 10240)
}

#endregion

#region ---------- Pure logic: IIS configuration parsing ----------

function Get-NemAppPoolInfo {
    # Parse applicationHost.config text and return one object per app pool.
    # Uses SelectNodes/GetAttribute on purpose: PowerShell's XML property
    # adapter maps the "name" attribute onto .Name, which clashes with the
    # element's own Name property.
    # A pool with no managedRuntimeVersion inherits applicationPoolDefaults.
    # When that is not set either, the IIS schema default applies: "" (No
    # Managed Code) on IIS 8.0 and later, "v2.0" on IIS 7.x. When the IIS
    # version is unknown the pool is counted as managed so nothing is missed.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)][string]$ConfigXml,
        [int]$IisMajorVersion
    )
    $doc = ConvertTo-NemXmlDocument -Xml $ConfigXml

    if ($IisMajorVersion -ge 8) { $defaultRuntime = '' }
    elseif ($IisMajorVersion -ge 1) { $defaultRuntime = 'v2.0' }
    else { $defaultRuntime = 'unknown' }

    $poolsPath = '/configuration/system.applicationHost/applicationPools'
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

function Get-NemConfigRedirection {
    # Parse redirection.config (IIS shared configuration). Returns the folder
    # that holds the real applicationHost.config when redirection is enabled,
    # otherwise $null. The stored credentials are never read.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][string]$ConfigXml)
    $doc = ConvertTo-NemXmlDocument -Xml $ConfigXml
    $node = $doc.SelectSingleNode('/configuration/configurationRedirection')
    if ($null -eq $node -or $node.GetAttribute('enabled') -ne 'true') { return $null }
    $path = $node.GetAttribute('path')
    if ([string]::IsNullOrWhiteSpace($path)) { return $null }
    return $path
}

#endregion

#region ---------- Pure logic: restart, verdict, KB and exit code ----------

function Get-NemWorkerState {
    # Decide whether one w3wp.exe still runs an old System.Web.dll.
    #   Loaded modules (preferred): look at the System.Web.dll and
    #   System.Web.ni.dll it has loaded. Stale when a loaded copy is below the
    #   fixed build, or when the file at that path was installed after the
    #   worker started (the copy in memory is the one it replaced). A worker
    #   that has not loaded System.Web is not stale.
    #   Start time (fallback, when modules cannot be read): stale when the
    #   worker started before the newest System.Web.dll was installed
    #   (CreationTime). LastWriteTime is not used: it is the build date.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)][object]$Worker,
        [int]$OsBuild,
        [bool]$Is26H2,
        [AllowNull()][Nullable[datetime]]$NewestInstallTime
    )
    $state = [pscustomobject]@{ Id = $Worker.Id; Stale = $false; Method = 'loaded modules'; Detail = '' }

    if ($Worker.ModulesRead) {
        $modules = @($Worker.SystemWebModule)
        if ($modules.Count -eq 0) {
            $state.Detail = 'System.Web not loaded'
            return $state
        }
        foreach ($module in $modules) {
            $leaf = Split-Path -Path $module.Path -Leaf
            if ($null -eq $module.Version -or $null -eq $module.Created) {
                # Both checks below are needed to call a loaded module patched:
                # if either input is missing, never call it patched.
                $state.Stale = $true
                $state.Detail = ('{0} loaded but its version or install time could not be read' -f $leaf)
                if ($module.Note) { $state.Detail += (' ({0})' -f $module.Note) }
                return $state
            }
            $dll = Get-NemDllState -Version $module.Version -OsBuild $OsBuild -Is26H2 $Is26H2
            if (Test-NemNeedsFix -State $dll.State) {
                $state.Stale = $true
                $state.Detail = ('{0} {1} loaded, below the fixed build' -f $leaf, $module.Version)
                return $state
            }
            if ($null -ne $Worker.StartTime -and $module.Created -gt $Worker.StartTime) {
                $state.Stale = $true
                $state.Detail = ('{0} was installed after the worker started' -f $leaf)
                return $state
            }
        }
        $state.Detail = 'System.Web loaded at a patched build'
        return $state
    }

    $state.Method = 'start time vs DLL install time'
    $why = $(if ($Worker.ModuleNote) { ' (modules not readable: {0})' -f $Worker.ModuleNote } else { '' })
    if ($null -eq $NewestInstallTime) {
        $state.Detail = 'no System.Web.dll install time to compare' + $why
    }
    elseif ($null -eq $Worker.StartTime) {
        # Cannot tell: treat as stale so an old worker is never missed.
        $state.Stale = $true
        $state.Detail = 'start time could not be read' + $why
    }
    elseif ($Worker.StartTime -lt $NewestInstallTime) {
        $state.Stale = $true
        $state.Detail = 'started before the newest System.Web.dll was installed' + $why
    }
    else {
        $state.Detail = 'started after the newest System.Web.dll was installed' + $why
    }
    return $state
}

function Get-NemVerdict {
    # Apply the verdict precedence:
    #   1 not in scope -> NOT_AFFECTED_PLATFORM (unpatched DLLs still noted)
    #   2 Server 2012/R2 or older -> NO_FIX_AVAILABLE_REVIEW
    #   3 any copy needing a fix -> VULNERABLE_UNPATCHED
    #   4 scan incomplete, no DLL found or unrecognised version -> UNKNOWN
    #   5 stale w3wp -> PATCHED_PENDING_RESTART
    #   6 otherwise -> PATCHED
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [bool]$InScope,
        [bool]$NoFixOs,
        [int]$DllCount,
        [int]$NeedFixCount,
        [int]$UnknownCount,
        [bool]$ScanIncomplete,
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

    if (-not $InScope) {
        $verdict = 'NOT_AFFECTED_PLATFORM'
        $reason  = 'No System.Web workload (no IIS managed-code app pool, Exchange or SharePoint)'
        if ($NeedFixCount -gt 0) {
            $reason += ('; note: {0} unpatched System.Web.dll on disk' -f $NeedFixCount)
        }
    }
    elseif ($NoFixOs) {
        $verdict = 'NO_FIX_AVAILABLE_REVIEW'
        $reason  = 'Server 2012/2012 R2 or older: no fix published; isolate, retire or upgrade'
    }
    elseif ($NeedFixCount -gt 0) {
        $verdict = 'VULNERABLE_UNPATCHED'
        $reason  = ('{0} of {1} System.Web.dll below the fixed build' -f $NeedFixCount, $DllCount)
    }
    elseif ($ScanIncomplete) {
        $verdict = 'UNKNOWN'
        $reason  = 'System.Web.dll scan incomplete (some folders could not be read); no vulnerable copy in the rest'
    }
    elseif ($DllCount -eq 0) {
        $verdict = 'UNKNOWN'
        $reason  = 'No System.Web.dll found in the Framework folders or GAC'
    }
    elseif ($UnknownCount -gt 0) {
        $verdict = 'UNKNOWN'
        $reason  = ('{0} System.Web.dll with an unrecognised version' -f $UnknownCount)
    }
    elseif ($StaleWorker) {
        $verdict = 'PATCHED_PENDING_RESTART'
        $reason  = 'Patched on disk but w3wp.exe still has the old System.Web.dll loaded; restart'
    }
    else {
        $verdict = 'PATCHED'
        $reason  = ('All {0} System.Web.dll at or above the fixed build' -f $DllCount)
    }

    [pscustomobject]@{
        Verdict = $verdict
        Code    = $codes[$verdict]
        Reason  = $reason
    }
}

function Get-NemKbAdvice {
    # Which update(s) to install, from the OS build, the families that need
    # fixing and the .NET families installed. Source: MSRC December 2026 CVRF.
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
    if ($patchable.Count -eq 0) { return ($advice -join '; ') }

    if ($Is26H2 -or $OsBuild -eq 26300) {
        $advice.Add('KB5137299 (3.5 + 4.8.1)')
        return ($advice -join '; ')
    }
    switch ($OsBuild) {
        { $_ -eq 26100 -or $_ -eq 26200 } { $advice.Add('KB5137282 (3.5 + 4.8.1)') }
        28000 {
            # Windows 11 26H1 services 4.8.1 and 3.5 separately.
            if ($need -contains '4.8.1') { $advice.Add('KB5137297 (4.8.1)') }
            if ($need -contains '3.5') { $advice.Add('KB5138063 (3.5)') }
        }
        22631 { $advice.Add("KB5137286 (listed by MSRC; Microsoft's KB page may not be updated yet)") }
        20348 {
            if ($have -contains '4.8.1') { $advice.Add('KB5137284 (3.5 + 4.8.1)') }
            else { $advice.Add('KB5137287 (3.5 + 4.8)') }
        }
        { $_ -eq 19044 -or $_ -eq 19045 } {
            if ($have -contains '4.8.1') { $advice.Add('KB5137285 (3.5 + 4.8.1)') }
            else { $advice.Add('KB5137288 (3.5 + 4.8)') }
        }
        17763 {
            # Both Server 2019 / Win10 1809 updates carry the 3.5 fix; pick by
            # the installed .NET 4.x family.
            if ($have -contains '4.8') { $advice.Add('KB5137289 (3.5 + 4.8)') }
            elseif ($have -contains '4.6.2-4.7.2') { $advice.Add('KB5137290 (3.5 + 4.6.2-4.7.2)') }
            else { $advice.Add('KB5137289 (3.5 + 4.8) or KB5137290 (3.5 + 4.6.2-4.7.2), matching the installed .NET 4.x') }
        }
        14393 {
            # Server 2016 / Win10 1607: 4.8 and 3.5/4.6.2-4.7.2 ship separately.
            if ($need -contains '4.8') { $advice.Add('KB5137295 (4.8)') }
            if ($need -contains '3.5' -or $need -contains '4.6.2-4.7.2') { $advice.Add('KB5134786 (3.5 + 4.6.2-4.7.2)') }
        }
        default {
            $advice.Add(('No KB listed for OS build {0}: install the December 2026 .NET Framework update via Windows Update' -f $OsBuild))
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

function ConvertTo-NemRenamePair {
    # PendingFileRenameOperations holds source/destination pairs. An empty
    # destination means "delete the source". A leading "!" on the destination
    # means "replace an existing file".
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()][AllowEmptyCollection()][string[]]$Entry)
    $items = @($Entry)
    for ($i = 0; $i -lt $items.Count; $i += 2) {
        $destination = ''
        if ($i + 1 -lt $items.Count -and $null -ne $items[$i + 1]) { $destination = $items[$i + 1].TrimStart('!') }
        [pscustomobject]@{
            Source      = [string]$items[$i]
            Destination = $destination
        }
    }
}

function Test-NemStagedSystemWeb {
    # True when a pending rename puts a file in place as System.Web.dll: the
    # update is installed but the file is only swapped in at the next restart.
    # A delete (empty destination) does not count.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyCollection()][string[]]$Entry)
    foreach ($pair in @(ConvertTo-NemRenamePair -Entry $Entry)) {
        if ($pair.Destination -match '(^|\\)system\.web\.dll$') { return $true }
    }
    return $false
}

function Format-NemUdfValue {
    # "<VERDICT> | <reason> | <yyyy-MM-dd>", at most Datto's 255 characters.
    # Only the reason is shortened, so the verdict and date always fit.
    # Control characters become spaces: a multi-line exception message must
    # not reach the registry as several lines.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [string]$Verdict,
        [string]$Reason,
        [datetime]$Date
    )
    $prefix = ConvertTo-NemSafeLine -Text ('{0} | ' -f $Verdict)
    $suffix = ' | ' + $Date.ToString('yyyy-MM-dd')
    $text = ConvertTo-NemSafeLine -Text $Reason
    $room = [Math]::Max(0, 255 - $prefix.Length - $suffix.Length)
    if ($text.Length -gt $room) { $text = $text.Substring(0, $room) }
    return ($prefix + $text + $suffix)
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

function Read-NemConfigFile {
    # Read an IIS config file as text, refusing an oversized file rather than
    # reading it all into memory as SYSTEM.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)][string]$Path)
    $size = (Get-Item -LiteralPath $Path -ErrorAction Stop).Length
    if ($size -gt 50MB) {
        throw ('file is {0:N0} MB, over the 50 MB limit' -f ($size / 1MB))
    }
    return [System.IO.File]::ReadAllText($Path)
}

function Test-NemLocalDrivePath {
    # True only for a drive-letter path on a drive that is not a network
    # drive. UNC paths, //server/share and anything else count as remote.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Path)
    if ($Path -notmatch '^[A-Za-z]:\\') { return $false }
    try {
        $drive = New-Object -TypeName System.IO.DriveInfo -ArgumentList $Path.Substring(0, 3)
        return ($drive.DriveType -ne [System.IO.DriveType]::Network)
    }
    catch {
        return $false
    }
}

function Test-NemPathMissing {
    # Get-Item reports "not found" for some errors that are not; confirm
    # with the file system before treating a path as absent.
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $null = [System.IO.File]::GetAttributes($Path)
        return $false
    }
    catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] {
        return $true
    }
    catch {
        return $false
    }
}

function Get-NemIisInfo {
    # W3SVC presence/state, IIS version and app pools from applicationHost.config
    # (following shared configuration when redirection.config enables it).
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    $svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    $info = [pscustomobject]@{
        Present      = ($null -ne $svc)
        Status       = $(if ($svc) { [string]$svc.Status } else { 'Not installed' })
        MajorVersion = 0
        Pools        = @()
        ConfigRead   = $false
        ConfigSource = $null
        ConfigNote   = $null
    }
    if (-not $info.Present) { return $info }

    $inetStp = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\InetStp' -Name MajorVersion -ErrorAction SilentlyContinue
    if ($inetStp) { $info.MajorVersion = [int]$inetStp.MajorVersion }

    $configDir = Join-Path -Path (Get-NemWindowsDir) -ChildPath 'System32\inetsrv\config'
    $configPath = Join-Path -Path $configDir -ChildPath 'applicationHost.config'
    $info.ConfigSource = 'local'
    try {
        $redirection = Join-Path -Path $configDir -ChildPath 'redirection.config'
        if (Test-Path -LiteralPath $redirection -PathType Leaf) {
            $sharedDir = Get-NemConfigRedirection -ConfigXml (Read-NemConfigFile -Path $redirection)
            if ($sharedDir) {
                $sharedDir = $sharedDir.Trim().Replace('/', '\')
                # Path.Combine, not Join-Path: Join-Path fails when the drive
                # in the shared path does not exist on this host.
                $configPath = [System.IO.Path]::Combine($sharedDir, 'applicationHost.config')
                $info.ConfigSource = 'shared configuration: {0}' -f $configPath
                if (-not (Test-NemLocalDrivePath -Path $sharedDir)) {
                    # Not read: a network read as SYSTEM can stall the job for the
                    # SMB timeout before the UDF is written. Assume in scope.
                    $info.ConfigNote = 'shared configuration on a network path; not read'
                    return $info
                }
            }
        }
        $xml = Read-NemConfigFile -Path $configPath
        $info.Pools = @(Get-NemAppPoolInfo -ConfigXml $xml -IisMajorVersion $info.MajorVersion)
        $info.ConfigRead = $true
    }
    catch {
        $info.ConfigNote = ('Could not read applicationHost.config ({0}): {1}' -f $info.ConfigSource, $_.Exception.Message)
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
    # Every System.Web.dll in the Framework folders and both GACs, plus the
    # errors hit along the way: a folder that could not be read means a copy
    # may have been missed.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([string]$WindowsDir = (Get-NemWindowsDir))

    $seen = @{}
    $files = New-Object -TypeName System.Collections.Generic.List[object]
    $scanErrors = New-Object -TypeName System.Collections.Generic.List[string]

    $direct = @(
        'Microsoft.NET\Framework\v4.0.30319',
        'Microsoft.NET\Framework64\v4.0.30319',
        'Microsoft.NET\Framework\v2.0.50727',
        'Microsoft.NET\Framework64\v2.0.50727'
    )
    # Get-Item, not Test-Path: Test-Path also returns false on access denied,
    # which would skip an unreadable folder without saying so.
    foreach ($rel in $direct) {
        $path = Join-Path -Path (Join-Path -Path $WindowsDir -ChildPath $rel) -ChildPath 'System.Web.dll'
        try {
            $file = Get-Item -LiteralPath $path -ErrorAction Stop
            if (-not $seen.ContainsKey($file.FullName)) { $seen[$file.FullName] = $true; $files.Add($file) }
        }
        catch [System.Management.Automation.ItemNotFoundException] {
            if (Test-NemPathMissing -Path $path) { continue }    # not installed here
            $scanErrors.Add(('{0}: {1}' -f $path, $_.Exception.Message))
        }
        catch {
            $scanErrors.Add(('{0}: {1}' -f $path, $_.Exception.Message))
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
        try {
            $null = Get-Item -LiteralPath $root -ErrorAction Stop
        }
        catch [System.Management.Automation.ItemNotFoundException] {
            if (Test-NemPathMissing -Path $root) { continue }    # this GAC has no System.Web
            $scanErrors.Add(('{0}: {1}' -f $root, $_.Exception.Message))
            continue
        }
        catch {
            $scanErrors.Add(('{0}: {1}' -f $root, $_.Exception.Message))
            continue
        }
        $gacErrors = $null
        $found = @(Get-ChildItem -LiteralPath $root -Filter 'System.Web.dll' -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable gacErrors)
        foreach ($file in $found) {
            if (-not $seen.ContainsKey($file.FullName)) { $seen[$file.FullName] = $true; $files.Add($file) }
        }
        foreach ($err in @($gacErrors)) {
            if ($err) { $scanErrors.Add(('{0}: {1}' -f $root, $err.Exception.Message)) }
        }
    }

    [pscustomobject]@{
        Files      = $files.ToArray()
        ScanErrors = $scanErrors.ToArray()
    }
}

function Get-NemModuleFileInfo {
    # Version and install time (CreationTime) of a loaded module's file.
    # Version is $null when the file has no usable version resource. Only
    # local files under the Windows folder are read (System.Web always loads
    # from the GAC or its native image cache); anything else, such as a UNC
    # path, is not touched and Note says why.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$WindowsDir = (Get-NemWindowsDir)
    )
    $version = $null
    $created = $null
    $note = $null
    try { $fullPath = [System.IO.Path]::GetFullPath($Path) } catch { $fullPath = $null }
    $root = $WindowsDir.TrimEnd('\') + '\'
    $underWindows = ($null -ne $fullPath) -and -not $fullPath.StartsWith('\\') -and $fullPath.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)
    if (-not $underWindows) {
        return [pscustomobject]@{ Path = $Path; Version = $null; Created = $null; Note = 'outside the Windows folder; not read' }
    }
    # Read the path that was checked, not the one passed in.
    try {
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($fullPath)
        if ($vi.FileMajorPart -gt 0) {
            $version = ConvertTo-NemVersion -Major $vi.FileMajorPart -Minor $vi.FileMinorPart -Build $vi.FileBuildPart -Revision $vi.FilePrivatePart
        }
        $created = (Get-Item -LiteralPath $fullPath -ErrorAction Stop).CreationTime
    }
    catch {
        $note = $_.Exception.Message
    }
    [pscustomobject]@{
        Path    = $Path
        Version = $version
        Created = $created
        Note    = $note
    }
}

function Get-NemWorkerProcess {
    # Each w3wp.exe with its start time and the System.Web modules it has
    # loaded. ModulesRead is false when the module list cannot be trusted:
    # access denied, or a 32-bit worker seen from this 64-bit process (only
    # its WOW64 modules are listed then).
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    foreach ($proc in @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)) {
        $start = $null
        try { $start = $proc.StartTime } catch { $start = $null }

        $modulesRead = $false
        $systemWeb = @()
        $note = $null
        try {
            $modules = @($proc.Modules)
            if ($modules.ModuleName -contains 'wow64.dll') {
                $note = '32-bit worker'
            }
            elseif ($modules.Count -eq 0) {
                $note = 'no modules listed'
            }
            else {
                $modulesRead = $true
                $systemWeb = @(foreach ($module in $modules) {
                    if ($module.ModuleName -eq 'System.Web.dll' -or $module.ModuleName -eq 'System.Web.ni.dll') {
                        Get-NemModuleFileInfo -Path $module.FileName
                    }
                })
            }
        }
        catch {
            $note = $_.Exception.Message
        }

        [pscustomobject]@{
            Id              = $proc.Id
            StartTime       = $start
            ModulesRead     = $modulesRead
            SystemWebModule = $systemWeb
            ModuleNote      = $note
        }
    }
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

function Get-NemPendingReboot {
    # Windows pending-reboot markers, reported as information only. The
    # PendingFileRenameOperations entries are read once by the caller.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyCollection()][string[]]$PendingFileRename)
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        'Component Based Servicing'
    }
    if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        'Windows Update'
    }
    if (@($PendingFileRename | Where-Object { $_ }).Count -gt 0) { 'PendingFileRenameOperations' }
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
        $scan = Find-NemSystemWebDll
        $scanErrors = @($scan.ScanErrors)
        if ($scanErrors.Count -gt 0) {
            $notes.Add(('System.Web.dll scan incomplete: {0} location(s) could not be read; first error: {1}' -f $scanErrors.Count, $scanErrors[0]))
        }
        $dlls = @()
        foreach ($file in @($scan.Files)) {
            $vi = $file.VersionInfo
            $ver = ConvertTo-NemVersion -Major $vi.FileMajorPart -Minor $vi.FileMinorPart -Build $vi.FileBuildPart -Revision $vi.FilePrivatePart
            $state = Get-NemDllState -Version $ver -OsBuild $os.Build -Is26H2 $is26H2
            $dlls += [pscustomobject]@{
                Path       = $file.FullName
                Version    = $ver
                Family     = $state.Family
                FixedBuild = $state.FixedBuild
                State      = $state.State
                Installed  = $file.CreationTime
            }
        }
        # Selected once: drives both the verdict count and the KB families.
        $needFix = @($dlls | Where-Object { Test-NemNeedsFix -State $_.State })
        $unknownCount = @($dlls | Where-Object { $_.State -eq 'UNKNOWN' }).Count

        # ---- Step 4: Pending restart ----
        $newestInstall = $null
        if ($dlls.Count -gt 0) { $newestInstall = ($dlls | Sort-Object -Property Installed -Descending | Select-Object -First 1).Installed }
        $workerStates = @(foreach ($worker in @(Get-NemWorkerProcess)) {
            Get-NemWorkerState -Worker $worker -OsBuild $os.Build -Is26H2 $is26H2 -NewestInstallTime $newestInstall
        })
        $stale = @($workerStates | Where-Object { $_.Stale }).Count -gt 0
        $pendingRename = @(Get-NemPendingFileRename)
        $rebootFlags = @(Get-NemPendingReboot -PendingFileRename $pendingRename)

        # ---- Step 5: Verdict ----
        $result = Get-NemVerdict -InScope $inScope -NoFixOs $noFixOs -DllCount $dlls.Count -NeedFixCount $needFix.Count `
            -UnknownCount $unknownCount -ScanIncomplete ($scanErrors.Count -gt 0) -StaleWorker $stale

        # A System.Web.dll replacement waiting in PendingFileRenameOperations
        # means the update is installed but not applied. The verdict stands
        # (the old DLL is still on disk and loaded); say so in the reason.
        if (Test-NemStagedSystemWeb -Entry $pendingRename) {
            $notes.Add('Update appears staged: System.Web.dll replacement pending restart')
            $result.Reason += ' (update may be staged - restart first)'
        }
        $status = $result.Reason

        # ---- Step 6: Datto UDF, written as soon as the verdict is known ----
        if ($udfNumber -gt 0) {
            $udfReport = Write-NemUdf -Number $udfNumber -Value (Format-NemUdfValue -Verdict $result.Verdict -Reason $result.Reason -Date (Get-Date))
        }

        # ---- Step 7: KB advice and STATUS text ----
        $needFamily = @($needFix | ForEach-Object { $_.Family } | Sort-Object -Unique)
        $haveFamily = @($dlls | ForEach-Object { $_.Family } | Sort-Object -Unique)
        $kb = Get-NemKbAdvice -OsBuild $os.Build -Is26H2 $is26H2 -Family $needFamily -InstalledFamily $haveFamily
        if ($result.Verdict -eq 'PATCHED_PENDING_RESTART') { $kb = 'None; restart the server (or recycle all app pools) to load the patched DLL' }
        if ($result.Verdict -eq 'VULNERABLE_UNPATCHED') { $status += "; install and restart: $kb" }

        # ---- Step 8: Diagnostic lines ----
        $diag.Add(('Host          : {0}' -f $env:COMPUTERNAME))
        $diag.Add(('OS            : {0} (build {1}.{2}, release {3}, {4})' -f $os.Caption, $os.Build, $os.Ubr, $os.Release, $(if ($os.IsServer) { 'server' } else { 'client' })))
        $diag.Add(('PowerShell    : {0} ({1}-bit)' -f $PSVersionTable.PSVersion, $(if ([Environment]::Is64BitProcess) { 64 } else { 32 })))
        $diag.Add(('IIS (W3SVC)   : {0}{1}' -f $iis.Status, $(if ($iis.MajorVersion -gt 0) { ' (IIS {0})' -f $iis.MajorVersion } else { '' })))
        if ($iis.Present) { $diag.Add(('IIS config    : {0}' -f $iis.ConfigSource)) }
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
        $diag.Add(('System.Web.dll: {0} found{1}' -f $dlls.Count, $(if ($scanErrors.Count -gt 0) { ' (scan incomplete)' } else { '' })))
        foreach ($d in $dlls) {
            $fixedText = $(if ($d.FixedBuild) { [string]$d.FixedBuild } else { 'none' })
            $diag.Add(('  [{0}] {1} {2} (family {3}, fixed {4}, installed {5:yyyy-MM-dd HH:mm})' -f $d.State, $d.Path, $d.Version, $d.Family, $fixedText, $d.Installed))
        }
        $methods = @($workerStates | ForEach-Object { $_.Method } | Sort-Object -Unique)
        $diag.Add(('w3wp.exe      : {0} running{1}{2}' -f $workerStates.Count,
                $(if ($stale) { ', at least one still has the old System.Web.dll loaded' } else { '' }),
                $(if ($methods.Count -gt 0) { '; checked by ' + ($methods -join ' and ') } else { '' })))
        foreach ($w in $workerStates) {
            $diag.Add(('  - PID {0}: {1} [{2}]' -f $w.Id, $w.Detail, $w.Method))
        }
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
