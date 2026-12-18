<#
.SYNOPSIS
    Datto RMM Component - Check a Windows host for NemesIIS (CVE-2026-142748)
    and the December 2026 IIS fixes (CVE-2026-105519, iis2bleed).

.DESCRIPTION
    What it checks:
      CVE-2026-142748 (NemesIIS)   ASP.NET on .NET Framework (System.Web) under
          IIS, including Exchange and SharePoint. ASP.NET Core and .NET 5+ are
          not affected. Fixed by the December 8, 2026 .NET Framework update.
          Checked by the file version of every System.Web.dll.
      CVE-2026-105519 (IIS)        Fixed by the December 10, 2026 out-of-band
          Windows update. Checked by the Windows build (CurrentBuild.UBR).
      CVE-2026-145705 (iis2bleed)  Fixed in the December 8, 2026 Windows
          update. No check of its own: the CVE-2026-105519 builds are later,
          so the same build check covers it.
    The .NET update and the Windows update are both required; neither includes
    the other. Both need a full Windows restart, not just an IIS reset. (A
    hotpatch takes effect without one.)

    Strategy:
      1. Relaunch in 64-bit PowerShell if Datto started us as 32-bit on a 64-bit
         OS, so System32\inetsrv and HKLM are not redirected to the WOW64 views.
      2. Load the fix table: built in, or downloaded from NemesIISConfigUrl.
      3. Work out whether the host is in scope: IIS (W3SVC) with at least one app
         pool running managed code (v2.0/v4.0), Exchange or SharePoint. A shared
         configuration (redirection.config) is followed.
      4. Find every System.Web.dll in the Framework folders and both GACs, read
         its file version and compare it with the fixed build for its .NET
         family on this OS. A folder that cannot be read makes the scan
         incomplete.
      5. Compare the Windows build with the minimum for this OS. Server 2025
         and Windows 11 24H2 share build 26100, so InstallationType tells them
         apart. Hotpatched hosts have their own, lower build track: they pass
         on it only when the host is enrolled in hotpatching and the installed
         hotpatch is the running build.
      6. Check each w3wp.exe for an old System.Web.dll still in memory: from its
         loaded modules where they can be read, otherwise by comparing its
         start time with the install time of the newest System.Web.dll.
      7. Look for a fix that is installed but waiting for a restart: the
         Component Based Servicing and Windows Update reboot flags, or a
         System.Web.dll replacement in PendingFileRenameOperations.
      8. Pick one verdict and, if asked, record it in a Datto UDF straight
         away (before the diagnostic block is built, so a later error cannot
         skip it).
      9. Print the Result/Diagnostic blocks in Datto's format.

    This script is read-only. The only write is the optional Datto UDF.
    It cannot tell whether the host was compromised before it was patched.

.PARAMETER DetailedExitCode
    Exit with the detailed verdict code (0-8) instead of Datto's 0/1.
    For standalone use outside Datto.

.NOTES
    Run context : SYSTEM (Datto RMM default)
    PowerShell  : 4.0 and 5.1 (Windows PowerShell); no PS 7-only syntax
    Reboot      : never - a pending restart is reported, not performed
    Exit codes  : 0 = OK | 1 = needs attention (Datto alert)
    Author      : Accutek Technologies

    Status values and detailed codes (-DetailedExitCode exits with the code).
    A Datto filter and past records depend on them: never renumber or reuse
    one. Add new codes after the highest.
      0  PATCHED                   Every System.Web.dll and the Windows build
                                   are at or above the fixed builds.
      0  NOT_AFFECTED_PLATFORM     No System.Web workload on this host. With IIS
                                   installed, the Windows build is also at or
                                   above the fixed build.
      1  VULNERABLE_UNPATCHED      A System.Web.dll or the Windows build is
                                   below the fixed build.
      2  NO_FIX_AVAILABLE_REVIEW   Server 2012/2012 R2 or older with IIS,
                                   Exchange or SharePoint, but no confirmed
                                   ASP.NET app pool.
      3  UNKNOWN                   Incomplete scan, no or unrecognised
                                   System.Web.dll, unreadable Windows build
                                   (also for IIS without ASP.NET), or the
                                   check failed.
      4  PATCHED_PENDING_RESTART   Patched on disk, no Windows reboot pending,
                                   but a w3wp.exe still has the old DLL.
      5  PENDING_REBOOT            A fix is staged but not active. For the
                                   Windows build only the Component Based
                                   Servicing and Windows Update reboot flags
                                   count, not a pending file rename.
      6  UNVERIFIED                .NET is patched (or IIS has no ASP.NET), but
                                   the fix table has no confirmed minimum build
                                   for this Windows version (for example
                                   Windows 11 23H2).
      7  UNPATCHABLE_NO_VENDOR_FIX Server 2012/2012 R2 or older with IIS and
                                   ASP.NET: retire, isolate, or remove IIS.
      8  OS_BUILD_BEHIND_NO_ASPNET IIS without ASP.NET, and the Windows build
                                   is below the fixed build: iis2bleed risk,
                                   lower priority.

    Component variables (optional, all have safe defaults; Datto passes them
    as strings, so surrounding whitespace and quotes are trimmed):
      UDFNumber     String  1-300, blank = skip. Writes
                            "<VERDICT> | <reason> | <yyyy-MM-dd>" (max 255
                            chars) to Custom<N> under HKLM\SOFTWARE\CentraStage
                            in every registry view (64-bit and 32-bit) where
                            that key exists, then reads it back to verify.
      AlertOnNoFix  Boolean default true. When false, Server 2012/2012 R2
                            (codes 2 and 7) does not raise a Datto alert. The
                            UDF is still written.
      FailOnAlert   Boolean default true. When false, the script exits 0
                            for every verdict, UNKNOWN included (same STATUS
                            and verdict), so a quick job that writes a UDF
                            never ends as failed. -DetailedExitCode takes
                            precedence. Never use false on a monitor.
      NemesIISConfigUrl  String  blank = built-in fix table. An https:// URL
                            of a JSON fix table (nemesiis-fixtable.json). It
                            must answer directly: redirects are not followed.
                            15 seconds and 64 KB at most. It can only raise
                            minimums and change texts of the built-in table.
                            If anything is wrong with it, the built-in table
                            is used and the diagnostic says so.
      GITHUB_PAT    Datto variable, optional. Sent as "Authorization: token"
                            to api.github.com and raw.githubusercontent.com
                            only, and never printed. Use a fine-grained,
                            read-only token for one repo; a public repo needs
                            none.

    Updating the fix table (no logic changes needed):
      1. Edit nemesiis-fixtable.json: DotNet (family -> minimum System.Web.dll
         build, with per-OS overrides), OsBuild (OS build -> MinimumUbr and
         KB) or DotNetKb (which .NET KB to name). Set TableVersion to today.
      2. Paste the same JSON into Get-NemBuiltInTableJson below. A unit test
         fails if the two differ.
      3. Publish the JSON for NemesIISConfigUrl, or update the component.
      OsBuild keys: "20348", or "26100-server" / "26100-client" when servers and
      clients share a build number. MinimumUbr null means "not confirmed" and
      reports UNVERIFIED. Hotpatch is a second, lower minimum for hosts enrolled
      in hotpatching, with the KB of each known hotpatch build.
      Adding an OS or key, filling in a null, or lowering a minimum needs a
      component update: a downloaded table cannot do it.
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

#region ---------- Fix table: every fixed version and KB (data only) ----------

function Get-NemBuiltInTableJson {
    # The built-in fix table. Keep it identical to nemesiis-fixtable.json.
    # See "Updating the fix table" in the header.
    #   DotNet    family -> minimum System.Web.dll build. An OS build (or
    #             "26H2") key overrides Default.
    #   OsBuild   OS build -> minimum UBR and KB for CVE-2026-105519.
    #             Every row was checked on Microsoft's KB page (see Source).
    #   DotNetKb  OS build -> .NET updates. An entry applies when Need matches a
    #             family to fix, Have an installed family, and HaveNot none.
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return @'
{
  "TableVersion": "2026-12-17",
  "DotNet": {
    "3.5": { "Default": "2.0.50727.9192", "17763": "2.0.50727.9077", "14393": "2.0.50727.8990" },
    "4.6.2-4.7.2": { "Default": "4.7.4152.0" },
    "4.8": { "Default": "4.8.4813.0" },
    "4.8.1": { "Default": "4.8.9366.0", "26H2": "4.8.10011.0" }
  },
  "OsBuild": {
    "14393": {
      "MinimumUbr": 9784,
      "Kb": "KB5143581",
      "Release": "December 2026",
      "Product": "Windows Server 2016 / Windows 10 1607",
      "Source": "support.microsoft.com/kb/5143581 - verified 2026-12-16",
      "Iis2bleed": "covered by the same build (no separate fixed build listed for this OS)"
    },
    "17763": {
      "MinimumUbr": 9625,
      "Kb": "KB5143582",
      "Release": "December 2026",
      "Product": "Windows Server 2019 / Windows 10 1809",
      "Source": "support.microsoft.com/kb/5143582 - verified 2026-12-16",
      "Iis2bleed": "covered by the same build (fixed in 10.0.17763.9623)"
    },
    "19044": {
      "MinimumUbr": 7943,
      "Kb": "KB5143583",
      "Release": "December 2026",
      "Product": "Windows 10 21H2",
      "Source": "support.microsoft.com/kb/5143583 - verified 2026-12-16",
      "Iis2bleed": "covered by the same build (cumulative, released after the December 8 fix)"
    },
    "19045": {
      "MinimumUbr": 7943,
      "Kb": "KB5143583",
      "Release": "December 2026",
      "Product": "Windows 10 22H2",
      "Source": "support.microsoft.com/kb/5143583 - verified 2026-12-16",
      "Iis2bleed": "covered by the same build (cumulative, released after the December 8 fix)"
    },
    "20348": {
      "MinimumUbr": 6019,
      "Kb": "KB5143584",
      "Release": "December 2026",
      "Product": "Windows Server 2022",
      "Source": "support.microsoft.com/kb/5143584 - verified 2026-12-16",
      "Iis2bleed": "covered by the same build (fixed in 10.0.20348.6016)"
    },
    "26100-server": {
      "MinimumUbr": 34034,
      "Kb": "KB5143580",
      "Hotpatch": { "MinimumUbr": 33922, "Kb": { "33922": "KB5143588", "33923": "KB5143994" } },
      "Release": "December 2026",
      "Product": "Windows Server 2025",
      "Source": "support.microsoft.com/kb/5143580, /5143588 and /5143994 - verified 2026-12-16",
      "Iis2bleed": "covered: fixed in 10.0.26100.34029, or hotpatch 10.0.26100.33917 (KB5134633), which KB5143588 includes; msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705"
    },
    "26100-client": {
      "MinimumUbr": 10251,
      "Kb": "KB5143579",
      "Hotpatch": { "MinimumUbr": 10187, "Kb": { "10187": "KB5143587" } },
      "Release": "December 2026",
      "Product": "Windows 11 24H2",
      "Source": "support.microsoft.com/kb/5143579 and /5143587 - verified 2026-12-16",
      "Iis2bleed": "covered: fixed in 10.0.26100.10248, or hotpatch 10.0.26100.10185 (KB5135659), which KB5143587 includes; msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705"
    },
    "26200": {
      "MinimumUbr": 10251,
      "Kb": "KB5143579",
      "Hotpatch": { "MinimumUbr": 10187, "Kb": { "10187": "KB5143587" } },
      "Release": "December 2026",
      "Product": "Windows 11 25H2",
      "Source": "support.microsoft.com/kb/5143579 and /5143587 - verified 2026-12-16",
      "Iis2bleed": "covered: fixed in 10.0.26200.10248, or hotpatch 10.0.26200.10185 (KB5135659), which KB5143587 includes; msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705"
    },
    "26300": {
      "MinimumUbr": 10251,
      "Kb": "KB5143579",
      "Hotpatch": { "MinimumUbr": 10187, "Kb": { "10187": "KB5143587" } },
      "Release": "December 2026",
      "Product": "Windows 11 26H2",
      "Source": "support.microsoft.com/kb/5143579 and /5143587 - verified 2026-12-16",
      "Iis2bleed": "covered: fixed in 10.0.26300.10248, or hotpatch 10.0.26300.10185 (KB5135659), which KB5143587 includes; msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705"
    },
    "28000": {
      "MinimumUbr": 3782,
      "Kb": "KB5143578",
      "Release": "December 2026",
      "Product": "Windows 11 26H1",
      "Source": "support.microsoft.com/kb/5143578 - verified 2026-12-16",
      "Iis2bleed": "covered by the same build (cumulative, released after the December 8 fix)"
    }
  },
  "DotNetKb": {
    "14393": [
      { "Kb": "KB5137295", "For": "4.8", "Release": "December 2026", "Need": ["4.8"] },
      { "Kb": "KB5134786", "For": "3.5 + 4.6.2-4.7.2", "Release": "December 2026", "Need": ["3.5", "4.6.2-4.7.2"] }
    ],
    "17763": [
      { "Kb": "KB5137289", "For": "3.5 + 4.8", "Release": "December 2026", "Have": ["4.8"] },
      { "Kb": "KB5137290", "For": "3.5 + 4.6.2-4.7.2", "Release": "December 2026", "Have": ["4.6.2-4.7.2"], "HaveNot": ["4.8"] },
      { "Kb": "KB5137289 or KB5137290", "For": "3.5 + 4.8 or 3.5 + 4.6.2-4.7.2, matching the installed .NET 4.x", "Release": "December 2026", "HaveNot": ["4.8", "4.6.2-4.7.2"] }
    ],
    "19044": [
      { "Kb": "KB5137285", "For": "3.5 + 4.8.1", "Release": "December 2026", "Have": ["4.8.1"] },
      { "Kb": "KB5137288", "For": "3.5 + 4.8", "Release": "December 2026", "HaveNot": ["4.8.1"] }
    ],
    "19045": [
      { "Kb": "KB5137285", "For": "3.5 + 4.8.1", "Release": "December 2026", "Have": ["4.8.1"] },
      { "Kb": "KB5137288", "For": "3.5 + 4.8", "Release": "December 2026", "HaveNot": ["4.8.1"] }
    ],
    "20348": [
      { "Kb": "KB5137284", "For": "3.5 + 4.8.1", "Release": "December 2026", "Have": ["4.8.1"] },
      { "Kb": "KB5137287", "For": "3.5 + 4.8", "Release": "December 2026", "HaveNot": ["4.8.1"] }
    ],
    "22631": [
      { "Kb": "KB5137286", "For": "3.5 + 4.8.1", "Release": "December 2026", "Note": "listed by MSRC; Microsoft's KB page may not be updated yet" }
    ],
    "26100": [
      { "Kb": "KB5137282", "For": "3.5 + 4.8.1", "Release": "December 2026" }
    ],
    "26200": [
      { "Kb": "KB5137282", "For": "3.5 + 4.8.1", "Release": "December 2026" }
    ],
    "26300": [
      { "Kb": "KB5137299", "For": "3.5 + 4.8.1", "Release": "December 2026" }
    ],
    "28000": [
      { "Kb": "KB5137297", "For": "4.8.1", "Release": "December 2026", "Need": ["4.8.1"] },
      { "Kb": "KB5138063", "For": "3.5", "Release": "December 2026", "Need": ["3.5"] }
    ]
  }
}
'@
}

function Get-NemBuiltInTable {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    return (ConvertFrom-Json -InputObject (Get-NemBuiltInTableJson))
}

function Get-NemMember {
    # One property by name, or $null. Keys such as "26100" or "4.8.1" are data,
    # so they are looked up rather than written as .Property.
    [CmdletBinding()]
    param(
        [AllowNull()][object]$InputObject,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Test-NemTableText {
    # Text from a fix table: one string (never a list) of 1-200 printable ASCII
    # characters, without Datto's "<-" and "->" markers.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][object]$Value)
    return ($Value -is [string] -and $Value -cmatch '^[\x20-\x7E]{1,200}\z' -and $Value -notmatch '<-|->')
}

function Test-NemTableKey {
    # A property name that is safe to repeat in a message.
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Name)
    return ($Name -cmatch '^[A-Za-z0-9.-]{1,40}\z')
}

function Test-NemTableUbr {
    # A whole JSON number from 1 to 9999999, not a string or a list.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][object]$Value)
    return (($Value -is [int] -or $Value -is [long]) -and $Value -ge 1 -and $Value -le 9999999)
}

function Test-NemTableKb {
    # "KB1234567", or several joined with " or ".
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][object]$Value)
    return ((Test-NemTableText -Value $Value) -and $Value -cmatch '^KB[0-9]{6,8}( or KB[0-9]{6,8})*\z')
}

function Test-NemTableTooLarge {
    # More than Limit keys and list items in total? Walked with a stack, not
    # recursion, and stopped as soon as the limit is passed.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][object]$Table, [int]$Limit = 1000)
    $count = 0
    $stack = New-Object -TypeName System.Collections.Stack
    $stack.Push($Table)
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        if ($node -is [System.Management.Automation.PSCustomObject]) {
            foreach ($property in $node.PSObject.Properties) { $count++; $stack.Push($property.Value) }
        }
        elseif ($node -is [array]) {
            foreach ($item in $node) { $count++; $stack.Push($item) }
        }
        if ($count -gt $Limit) { return $true }
    }
    return $false
}

function Get-NemValueProblem {
    # Why one downloaded value may not replace its built-in value; nothing when
    # it may. Minimums can only go up, and KB numbers can only be added, except
    # hotpatch KBs: Test-NemHotpatch takes those as proof, so they are fixed.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [AllowNull()][object]$BuiltIn,
        [AllowNull()][object]$Value
    )
    if ($null -eq $BuiltIn) {
        if ($null -ne $Value) { return ('{0} is not confirmed in the built-in table' -f $Path) }
        return
    }
    if ($Path -like '*.MinimumUbr') {
        if (-not (Test-NemTableUbr -Value $Value)) { return ('{0} is not a whole number' -f $Path) }
        if ($Value -lt $BuiltIn) { return ('{0} {1} is lower than the built-in {2}' -f $Path, $Value, $BuiltIn) }
        return
    }
    if (-not (Test-NemTableText -Value $Value)) { return ('{0} is not plain text of 1 to 200 characters' -f $Path) }

    if ($Path -eq 'TableVersion') {
        $date = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($Value, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::None, [ref]$date)) {
            return 'TableVersion is not a yyyy-MM-dd date'
        }
        # yyyy-MM-dd dates sort as text.
        if ([string]::CompareOrdinal($Value, $BuiltIn) -lt 0) { return ('TableVersion {0} is older than the built-in {1}' -f $Value, $BuiltIn) }
    }
    elseif ($Path -like 'DotNet.*') {
        # The version must also stay in the .NET family it is listed under.
        $version = $null
        if ($Value -notmatch '^[0-9]+(\.[0-9]+){3}\z' -or -not [version]::TryParse($Value, [ref]$version) -or
            (Get-NemDllFamily -Version $version) -ne (Get-NemDllFamily -Version $BuiltIn)) {
            return ('{0} is not a valid build for this .NET family' -f $Path)
        }
        if ($version -lt [version]$BuiltIn) { return ('{0} {1} is lower than the built-in {2}' -f $Path, $version, $BuiltIn) }
    }
    elseif ($Path -match '\.Kb(\.[0-9]+)?$') {
        if (-not (Test-NemTableKb -Value $Value)) { return ('{0} is not a KB number' -f $Path) }
        if ($Path -like '*.Hotpatch.Kb.*') {
            if ($Value -cne $BuiltIn) { return ('{0} differs from the built-in {1}' -f $Path, $BuiltIn) }
            return
        }
        $missing = @($BuiltIn -split ' or ' | Where-Object { ($Value -split ' or ') -notcontains $_ })
        if ($missing.Count -gt 0) { return ('{0} no longer names the built-in {1}' -f $Path, ($missing -join ', ')) }
    }
}

function Merge-NemFixTable {
    # Walk the built-in table and take each value from the downloaded one. The
    # result has exactly the keys of the built-in table, so a download can
    # never add an entry. Missing or unacceptable values go to Problem (the
    # caller then rejects the whole download), unknown keys to Ignored.
    [CmdletBinding()]
    [OutputType([pscustomobject], [object[]])]
    param(
        [AllowNull()][object]$BuiltIn,
        [AllowNull()][object]$Candidate,
        [AllowEmptyString()][string]$Path = '',
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Problem,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.Generic.List[string]]$Ignored
    )
    $lists = @{ Problem = $Problem; Ignored = $Ignored }

    if ($BuiltIn -is [System.Management.Automation.PSCustomObject]) {
        $prefix = $(if ($Path) { "$Path." } else { '' })
        if ($Candidate -isnot [System.Management.Automation.PSCustomObject]) {
            $Problem.Add(('{0} is not an object' -f $(if ($Path) { $Path } else { 'the table' })))
            return
        }
        foreach ($property in $Candidate.PSObject.Properties) {
            if ($null -eq $BuiltIn.PSObject.Properties[$property.Name]) {
                $Ignored.Add($prefix + $(if (Test-NemTableKey -Name $property.Name) { $property.Name } else { '(unreadable key)' }))
            }
        }
        $merged = [ordered]@{}
        foreach ($property in $BuiltIn.PSObject.Properties) {
            $name = $prefix + $property.Name
            $other = $Candidate.PSObject.Properties[$property.Name]
            if ($null -eq $other) { $Problem.Add(('{0} is missing' -f $name)) }
            else { $merged[$property.Name] = Merge-NemFixTable -BuiltIn $property.Value -Candidate $other.Value -Path $name @lists }
        }
        return [pscustomobject]$merged
    }

    if ($BuiltIn -is [array]) {
        if ($Candidate -isnot [array]) {
            $Problem.Add(('{0} is not a list' -f $Path))
            return
        }
        if ($BuiltIn[0] -is [string]) {
            # Need, Have and HaveNot decide when a KB applies: logic, not text.
            if (@($Candidate | Where-Object { $_ -isnot [string] }).Count -gt 0 -or ($Candidate -join '|') -cne ($BuiltIn -join '|')) {
                $Problem.Add(('{0} differs from the built-in list' -f $Path))
            }
            return , $BuiltIn
        }
        for ($i = $BuiltIn.Count; $i -lt $Candidate.Count; $i++) { $Ignored.Add(('{0}[{1}]' -f $Path, $i)) }
        $items = for ($i = 0; $i -lt $BuiltIn.Count; $i++) {
            if ($i -ge $Candidate.Count) { $Problem.Add(('{0}[{1}] is missing' -f $Path, $i)) }
            else { Merge-NemFixTable -BuiltIn $BuiltIn[$i] -Candidate $Candidate[$i] -Path ('{0}[{1}]' -f $Path, $i) @lists }
        }
        return , @($items)
    }

    $reason = Get-NemValueProblem -Path $Path -BuiltIn $BuiltIn -Value $Candidate
    if ($reason) { $Problem.Add($reason) }
    return $Candidate
}

function Get-NemUrlText {
    # Download one small text file. TimeoutMs bounds the whole transfer by the
    # clock, name lookup and body included: Invoke-RestMethod -TimeoutSec does
    # not cover a server that sends the body a few bytes at a time. Redirects
    # are refused (they could leave https or leave GitHub), and so is a body
    # over 64 KB. Throws on any failure.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)][Uri]$Uri,
        [hashtable]$Header = @{},
        [int]$TimeoutMs = 15000
    )
    Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
    $handler = New-Object -TypeName System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object -TypeName System.Net.Http.HttpClient -ArgumentList $handler
    try {
        $client.MaxResponseContentBufferSize = 64KB
        $null = $client.DefaultRequestHeaders.TryAddWithoutValidation('User-Agent', 'NemesIIS-Check')
        foreach ($name in $Header.Keys) {
            $null = $client.DefaultRequestHeaders.TryAddWithoutValidation($name, [string]$Header[$name])
        }
        $request = $client.GetAsync($Uri)
        try { $finished = $request.Wait($TimeoutMs) }
        catch { throw $_.Exception.GetBaseException().Message }
        if (-not $finished) {
            $client.CancelPendingRequests()
            throw ('no complete answer within {0} seconds' -f ($TimeoutMs / 1000))
        }
        $response = $request.Result
        if (-not $response.IsSuccessStatusCode) {
            $status = [int]$response.StatusCode
            $hint = $(if ($status -ge 300 -and $status -lt 400) { ' (redirects are not followed)' } else { '' })
            throw ('the server answered HTTP {0}{1}' -f $status, $hint)
        }
        # Already buffered by GetAsync, so this does not wait on the network.
        return [System.Text.Encoding]::UTF8.GetString($response.Content.ReadAsByteArrayAsync().Result)
    }
    finally {
        $client.Dispose()
    }
}

function Get-NemFixTable {
    # The table to use, and where it came from. A download can only raise
    # minimums and change texts (see Merge-NemFixTable). Any problem with it
    # falls back to the built-in table: it never fails the check.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Url,
        [AllowNull()][AllowEmptyString()][string]$Token
    )
    $builtIn = Get-NemBuiltInTable
    $result = [pscustomobject]@{ Table = $builtIn; Source = 'built-in'; Note = $null }
    $cleanUrl = ConvertTo-NemCleanVariable -Value $Url
    if ($cleanUrl -eq '') { return $result }
    $cleanToken = ConvertTo-NemCleanVariable -Value $Token

    try {
        $uri = $null
        if (-not [Uri]::TryCreate($cleanUrl, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
            throw 'NemesIISConfigUrl is not a valid https:// URL'
        }
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $headers = @{}
        if ($uri.Host -eq 'api.github.com') { $headers['Accept'] = 'application/vnd.github.v3.raw' }
        # The token only ever goes to GitHub, whatever the URL is set to.
        if ($cleanToken -ne '' -and $uri.Host -in 'api.github.com', 'raw.githubusercontent.com') {
            $headers['Authorization'] = 'token {0}' -f $cleanToken
        }
        $text = Get-NemUrlText -Uri $uri -Header $headers
        if ($text.Length -gt 64KB) { throw 'the file is larger than 64 KB' }
        try { $table = ConvertFrom-Json -InputObject $text.TrimStart([char]0xFEFF) -ErrorAction Stop }
        catch { throw 'the file is not valid JSON' }
        if (Test-NemTableTooLarge -Table $table) { throw 'the file has more than 1000 entries' }
        $problems = New-Object -TypeName System.Collections.Generic.List[string]
        $ignored = New-Object -TypeName System.Collections.Generic.List[string]
        $merged = Merge-NemFixTable -BuiltIn $builtIn -Candidate $table -Problem $problems -Ignored $ignored
        if ($problems.Count -gt 0) { throw ('the file failed validation: {0}' -f $problems[0]) }

        $result.Table = $merged
        if ($ignored.Count -gt 0) {
            $shown = @($ignored | Select-Object -First 10) -join ', '
            $more = $(if ($ignored.Count -gt 10) { ' and {0} more' -f ($ignored.Count - 10) } else { '' })
            $result.Note = 'Downloaded fix table: ignored keys that the built-in table does not have: {0}{1}' -f $shown, $more
        }
        # Host and path only: a query string can carry a secret.
        $result.Source = 'https://{0}{1}' -f $uri.Host, $uri.AbsolutePath
    }
    catch {
        $message = [string]$_.Exception.Message
        foreach ($secret in $cleanToken, $cleanUrl) {
            if ($secret -ne '') { $message = $message.Replace($secret, '[removed]') }
        }
        $result.Note = 'Downloaded fix table not used, built-in table used instead: {0}' -f $message
    }
    return $result
}

function Format-NemKbText {
    # "December 2026 KB1234567 or any later cumulative update for <product>":
    # the named KB is superseded by the next Patch Tuesday.
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$Release, [string]$Kb, [string]$Product)
    return ('{0} {1} or any later cumulative update for {2}' -f $Release, $Kb, $Product).Trim()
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
    # Lowest patched System.Web.dll build for a family on a given OS build,
    # from the fix table. Returns $null when no fix is published.
    [CmdletBinding()]
    [OutputType([version])]
    param(
        [Parameter(Mandatory = $true)][string]$Family,
        [int]$OsBuild,
        [bool]$Is26H2,
        [object]$FixTable = (Get-NemBuiltInTable)
    )
    $builds = Get-NemMember -InputObject $FixTable.DotNet -Name $Family
    $keys = @([string]$OsBuild, 'Default')
    if ($Is26H2) { $keys = @('26H2') + $keys }
    foreach ($key in $keys) {
        $fixed = Get-NemMember -InputObject $builds -Name $key
        if ($fixed) { return [version]$fixed }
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
        [bool]$Is26H2,
        [object]$FixTable = (Get-NemBuiltInTable)
    )
    $family = Get-NemDllFamily -Version $Version

    # A 4.8.10xxx build only exists on the 26H2 servicing line, so hold it to
    # the 26H2 fixed build even if the OS release could not be read.
    $use26H2 = $Is26H2 -or ($family -eq '4.8.1' -and $Version.Build -ge 10000)
    $fixed = Get-NemFixedBuild -Family $family -OsBuild $OsBuild -Is26H2 $use26H2 -FixTable $FixTable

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

function Get-NemOsBuildState {
    # Compare the running Windows build with the CVE-2026-105519 minimum.
    #   PATCHED / VULNERABLE  at or above / below the minimum UBR
    #   UNVERIFIED            no confirmed minimum in the fix table
    #   UNKNOWN               the build or UBR could not be read
    #   NO_FIX                Server 2012 R2 or older
    # FixOnDisk: the kernel file is already at the minimum while the running
    # build is not. Reported as a note; it does not change the verdict.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [int]$OsBuild,
        [AllowNull()][object]$Ubr,
        [AllowNull()][AllowEmptyString()][string]$InstallationType,
        [AllowNull()][version]$KernelVersion,
        [object]$FixTable = (Get-NemBuiltInTable)
    )
    $result = [pscustomobject]@{
        State     = 'UNKNOWN'
        Current   = '10.0.{0}.{1}' -f $OsBuild, $Ubr
        Required  = 'not confirmed'
        Kb        = $null
        Iis2bleed = 'not covered by this check on this OS'
        Detail    = 'the Windows build could not be read'
        Note      = $null
        FixOnDisk = $false
    }
    if (Test-NemNoFixOsBuild -OsBuild $OsBuild) {
        $result.State = 'NO_FIX'
        $result.Current = 'build {0}.{1}' -f $OsBuild, $Ubr
        $result.Required = 'none published'
        $result.Detail = 'no fix published for this OS'
        return $result
    }
    if ($OsBuild -le 0) { return $result }

    # Server 2025 and Windows 11 24H2 are both 26100, with unrelated UBRs. With
    # an unreadable InstallationType neither entry is used (UNVERIFIED).
    $entry = $null
    if ($InstallationType -like 'Server*') { $entry = Get-NemMember -InputObject $FixTable.OsBuild -Name "$OsBuild-server" }
    elseif ($InstallationType -eq 'Client') { $entry = Get-NemMember -InputObject $FixTable.OsBuild -Name "$OsBuild-client" }
    if ($null -eq $entry) { $entry = Get-NemMember -InputObject $FixTable.OsBuild -Name ([string]$OsBuild) }
    if ($null -eq $entry) {
        $result.State = 'UNVERIFIED'
        $result.Detail = 'the fix table has no minimum for this Windows version'
        return $result
    }
    if ($entry.Iis2bleed) { $result.Iis2bleed = $entry.Iis2bleed }
    if ($null -eq $entry.MinimumUbr) {
        $result.State = 'UNVERIFIED'
        $result.Detail = $(if ($entry.Note) { $entry.Note } else { 'the fix table minimum is a placeholder' })
        return $result
    }

    $minimum = [int]$entry.MinimumUbr
    $result.Required = '10.0.{0}.{1}' -f $OsBuild, $minimum
    $result.Kb = Format-NemKbText -Release $entry.Release -Kb $entry.Kb -Product $entry.Product
    $hotpatch = $entry.Hotpatch
    if ($hotpatch) {
        $minimumKb = Get-NemMember -InputObject $hotpatch.Kb -Name ([string]$hotpatch.MinimumUbr)
        $result.Kb += '; or hotpatch 10.0.{0}.{1}{2} or any later hotpatch, if this host is enrolled in hotpatching' -f $OsBuild, $hotpatch.MinimumUbr, $(if ($minimumKb) { " ($minimumKb)" })
    }
    $revision = 0
    if (-not [int]::TryParse([string]$Ubr, [ref]$revision)) { return $result }
    $result.Detail = $null
    if ($revision -ge $minimum) {
        $result.State = 'PATCHED'
        return $result
    }
    # The hotpatch track has lower build numbers, so its minimum only counts
    # for an enrolled host whose running build is an installed hotpatch: an
    # unpatched standard build can be above it.
    if ($hotpatch -and $revision -ge [int]$hotpatch.MinimumUbr) {
        $enrolled = Test-NemHotpatchEnrolled -InstallationType $InstallationType
        $runningKb = Get-NemMember -InputObject $hotpatch.Kb -Name ([string]$revision)
        if ($enrolled -and (Test-NemHotpatch -Kb $runningKb -Ubr $revision)) {
            $result.State = 'PATCHED'
            $result.Required = '10.0.{0}.{1} (hotpatch track)' -f $OsBuild, $hotpatch.MinimumUbr
            return $result
        }
        $result.Note = $(if ($enrolled) { 'Enrolled in hotpatching, but the running build is not an installed hotpatch: standard minimum used' }
            else { 'Hotpatch enrollment not confirmed on this host: standard minimum used. Arc-enrolled Server 2025 Standard/Datacenter can only be confirmed in Azure' })
    }
    $result.State = 'VULNERABLE'
    $result.FixOnDisk = ($null -ne $KernelVersion -and $KernelVersion.Build -eq $OsBuild -and $KernelVersion.Revision -ge $minimum)
    return $result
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
        [AllowNull()][Nullable[datetime]]$NewestInstallTime,
        [object]$FixTable = (Get-NemBuiltInTable)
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
            $dll = Get-NemDllState -Version $module.Version -OsBuild $OsBuild -Is26H2 $Is26H2 -FixTable $FixTable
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
    #   1 not in scope -> NOT_AFFECTED_PLATFORM (unpatched DLLs still noted).
    #     With IIS installed the OS build still has to pass: below its fix ->
    #     OS_BUILD_BEHIND_NO_ASPNET, unreadable -> UNKNOWN, no confirmed
    #     minimum -> UNVERIFIED, no-fix OS -> NO_FIX_AVAILABLE_REVIEW
    #   2 Server 2012/R2 or older -> UNPATCHABLE_NO_VENDOR_FIX when IIS with
    #     ASP.NET is confirmed, otherwise NO_FIX_AVAILABLE_REVIEW
    #   3 a DLL or the OS build below its fix -> PENDING_REBOOT when every
    #     missing fix is staged, otherwise VULNERABLE_UNPATCHED
    #   4 scan incomplete, no DLL found, unrecognised version or unreadable
    #     OS build -> UNKNOWN
    #   5 stale w3wp -> PENDING_REBOOT when Windows has a reboot pending,
    #     otherwise PATCHED_PENDING_RESTART
    #   6 no confirmed OS build minimum -> UNVERIFIED
    #   7 otherwise -> PATCHED
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [bool]$InScope,
        [bool]$IisPresent,
        [bool]$NoFixOs,
        [bool]$AspNetConfirmed,
        [int]$DllCount,
        [int]$NeedFixCount,
        [int]$UnknownCount,
        [bool]$ScanIncomplete,
        [bool]$StaleWorker,
        [string]$OsState = 'UNVERIFIED',
        [string]$OsCurrent,
        [string]$OsRequired,
        [bool]$RebootPending,
        [bool]$DllStaged,
        [bool]$OsStaged
    )
    # Never renumber or reuse a code: a Datto filter and past records use them.
    $codes = @{
        PATCHED                   = 0
        NOT_AFFECTED_PLATFORM     = 0
        VULNERABLE_UNPATCHED      = 1
        NO_FIX_AVAILABLE_REVIEW   = 2
        UNKNOWN                   = 3
        PATCHED_PENDING_RESTART   = 4
        PENDING_REBOOT            = 5
        UNVERIFIED                = 6
        UNPATCHABLE_NO_VENDOR_FIX = 7
        OS_BUILD_BEHIND_NO_ASPNET = 8
    }
    $osVulnerable = ($OsState -eq 'VULNERABLE')

    if (-not $InScope -and $IisPresent -and $OsState -ne 'PATCHED') {
        switch ($OsState) {
            'VULNERABLE' {
                $verdict = 'OS_BUILD_BEHIND_NO_ASPNET'
                $reason  = 'IIS present without ASP.NET; OS below the Dec 10 build. iis2bleed (CVE-2026-145705) memory disclosure risk, lower priority. Install the latest cumulative update and restart.'
            }
            'NO_FIX' {
                $verdict = 'NO_FIX_AVAILABLE_REVIEW'
                $reason  = 'IIS present without ASP.NET on Server 2012/2012 R2 or older: no fix published, lower priority; isolate, retire or upgrade'
            }
            'UNKNOWN' {
                $verdict = 'UNKNOWN'
                $reason  = 'IIS present without ASP.NET, lower priority; the Windows build could not be read'
            }
            default {
                $verdict = 'UNVERIFIED'
                $reason  = 'IIS present without ASP.NET, lower priority; no confirmed CVE-2026-105519 minimum for OS build {0}' -f $OsCurrent
            }
        }
    }
    elseif (-not $InScope) {
        $verdict = 'NOT_AFFECTED_PLATFORM'
        $reason  = 'No System.Web workload (no IIS managed-code app pool, Exchange or SharePoint)'
        if ($NeedFixCount -gt 0) {
            $reason += ('; note: {0} unpatched System.Web.dll on disk' -f $NeedFixCount)
        }
    }
    elseif ($NoFixOs -and $AspNetConfirmed) {
        $verdict = 'UNPATCHABLE_NO_VENDOR_FIX'
        $reason  = 'Server 2012/2012 R2 or older with IIS and ASP.NET: no vendor fix; retire, isolate, or remove IIS'
    }
    elseif ($NoFixOs) {
        $verdict = 'NO_FIX_AVAILABLE_REVIEW'
        $reason  = 'Server 2012/2012 R2 or older: no fix published; isolate, retire or upgrade'
    }
    elseif ($NeedFixCount -gt 0 -or $osVulnerable) {
        $missing = @(
            if ($NeedFixCount -gt 0) { '{0} of {1} System.Web.dll below the fixed build' -f $NeedFixCount, $DllCount }
            if ($osVulnerable) { 'OS build {0} below {1} (CVE-2026-105519)' -f $OsCurrent, $OsRequired }
        ) -join '; '
        $allStaged = ($NeedFixCount -eq 0 -or $DllStaged) -and (-not $osVulnerable -or $OsStaged)
        if ($allStaged) {
            $verdict = 'PENDING_REBOOT'
            $reason  = 'Restart Windows (not just IIS), then run this check again: {0}' -f $missing
        }
        else {
            $verdict = 'VULNERABLE_UNPATCHED'
            $reason  = $missing
        }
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
    elseif ($OsState -eq 'UNKNOWN') {
        $verdict = 'UNKNOWN'
        $reason  = 'The Windows build could not be read, so CVE-2026-105519 could not be checked'
    }
    elseif ($StaleWorker -and $RebootPending) {
        $verdict = 'PENDING_REBOOT'
        $reason  = 'Restart Windows (not just IIS): patched on disk but w3wp.exe still has the old System.Web.dll loaded'
    }
    elseif ($StaleWorker) {
        $verdict = 'PATCHED_PENDING_RESTART'
        $reason  = 'Patched on disk but w3wp.exe still has the old System.Web.dll loaded; restart'
    }
    elseif ($OsState -ne 'PATCHED') {
        $verdict = 'UNVERIFIED'
        $reason  = 'All {0} System.Web.dll patched, but no confirmed CVE-2026-105519 minimum for OS build {1}' -f $DllCount, $OsCurrent
    }
    else {
        $verdict = 'PATCHED'
        $reason  = ('All {0} System.Web.dll at or above the fixed build; OS build {1} meets {2}' -f $DllCount, $OsCurrent, $OsRequired)
    }

    [pscustomobject]@{
        Verdict = $verdict
        Code    = $codes[$verdict]
        Reason  = $reason
    }
}

function Get-NemKbAdvice {
    # Which update(s) to install, from the OS build, the families that need
    # fixing and the .NET families installed. The KBs come from the fix table.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [int]$OsBuild,
        [bool]$Is26H2,
        [AllowNull()][AllowEmptyCollection()][string[]]$Family,
        [AllowNull()][AllowEmptyCollection()][string[]]$InstalledFamily,
        [object]$FixTable = (Get-NemBuiltInTable)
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

    $key = $(if ($Is26H2) { '26300' } else { [string]$OsBuild })
    $entries = @(Get-NemMember -InputObject $FixTable.DotNetKb -Name $key | Where-Object { $_ })
    if ($entries.Count -eq 0) {
        $advice.Add(('No KB listed for OS build {0}: install the December 2026 .NET Framework update, or any later one, via Windows Update' -f $OsBuild))
    }
    foreach ($entry in $entries) {
        if ($entry.Need -and -not ($entry.Need | Where-Object { $need -contains $_ })) { continue }
        if ($entry.Have -and -not ($entry.Have | Where-Object { $have -contains $_ })) { continue }
        if ($entry.HaveNot | Where-Object { $have -contains $_ }) { continue }
        $text = Format-NemKbText -Release $entry.Release -Kb $entry.Kb -Product ('.NET Framework {0}' -f $entry.For)
        if ($entry.Note) { $text += ' ({0})' -f $entry.Note }
        $advice.Add($text)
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
    if ($Verdict -in 'NO_FIX_AVAILABLE_REVIEW', 'UNPATCHABLE_NO_VENDOR_FIX' -and -not $AlertOnNoFix) { return 0 }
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

function Test-NemDllStaged {
    # Is the fix for every System.Web.dll that needs one waiting for a restart?
    # Yes when Windows servicing has a reboot pending, or when a pending rename
    # replaces each of those files. An unrelated PendingFileRenameOperations
    # entry is no evidence of a .NET update, and a family with no fix never is.
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$Dll,
        [AllowNull()][AllowEmptyCollection()][string[]]$RebootFlag,
        [AllowNull()][AllowEmptyCollection()][string[]]$Entry
    )
    if (@($Dll | Where-Object { $_.State -eq 'NO_FIX' }).Count -gt 0) { return $false }
    if ($RebootFlag -contains 'Component Based Servicing' -or $RebootFlag -contains 'Windows Update') { return $true }
    $targets = @(ConvertTo-NemRenamePair -Entry $Entry | ForEach-Object { $_.Destination -replace '^\\\?\?\\', '' })
    return (@($Dll | Where-Object { $targets -notcontains $_.Path }).Count -eq 0)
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
        [void][int]::TryParse([string]$cv.CurrentBuild, [ref]$build)
        $ubr = $cv.UBR
        $release = $cv.DisplayVersion
        if (-not $release) { $release = $cv.ReleaseId }
    }
    [pscustomobject]@{
        Caption          = $caption
        Build            = $build
        Ubr              = $ubr
        Release          = $release
        InstallationType = [string]$cv.InstallationType
        IsServer         = ($cv -and [string]$cv.InstallationType -like 'Server*')
    }
}

function Test-NemHotpatchEnrolled {
    # Is this host enrolled in hotpatching, by a signal Microsoft documents?
    #   Server  Windows Server Datacenter: Azure Edition, where "Hotpatch is
    #           already enabled by default". OperatingSystemSKU 407.
    #           https://learn.microsoft.com/windows-server/get-started/enable-hotpatch-azure-arc-enabled-servers
    #           https://learn.microsoft.com/windows/win32/cimwin32prov/win32-operatingsystem
    #   Client  "If AllowRebootlessUpdates is set to 1, the device is enrolled".
    #           https://learn.microsoft.com/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates
    #           That page reads the value from the event log. Update policies are
    #           stored under PolicyManager\current\device\Update:
    #           https://techcommunity.microsoft.com/blog/intunecustomersuccess/troubleshooting-windows-feature-updates-in-microsoft-intune/4401828
    # Arc-enrolled Server 2025 Standard/Datacenter is not recognised: Microsoft
    # documents its enrollment status only in Azure. Any error means "no".
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string]$InstallationType)
    if ($InstallationType -like 'Server*') {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
        return ($null -ne $os -and $os.OperatingSystemSKU -eq 407)
    }
    if ($InstallationType -eq 'Client') {
        $policy = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update' -Name AllowRebootlessUpdates -ErrorAction SilentlyContinue
        return ($null -ne $policy -and $policy.AllowRebootlessUpdates -eq 1)
    }
    return $false
}

function Test-NemHotpatch {
    # Is the running build an installed hotpatch? Both proofs are tied to the
    # running UBR, so a KB entry left from an earlier hotpatch proves nothing
    # once the host has moved to a standard build.
    #   - The component store has that hotpatch package installed. It is named
    #     by build, not by KB: Package_for_HotpatchFix_33922. (Observed on
    #     Windows 11 26H2; not documented by Microsoft.)
    #   - Get-HotFix lists the KB the fix table gives for exactly this UBR.
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Kb,
        [Parameter(Mandatory = $true)][int]$Ubr
    )
    $packages = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    foreach ($package in @(Get-ChildItem -Path ('{0}\Package_for_HotpatchFix_{1}~*' -f $packages, $Ubr) -ErrorAction SilentlyContinue)) {
        $state = Get-ItemProperty -LiteralPath $package.PSPath -Name CurrentState -ErrorAction SilentlyContinue
        if ($state -and $state.CurrentState -eq 112) { return $true }    # 112 = installed
    }
    if (-not $Kb) { return $false }
    $ids = @($Kb -split ' or ')
    return (@(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.HotFixID }).Count -gt 0)
}

function Get-NemKernelVersion {
    # File version of ntoskrnl.exe on disk, or $null. Newer than the running
    # build means a Windows update is installed but not active yet.
    [CmdletBinding()]
    [OutputType([version])]
    param()
    try {
        $path = Join-Path -Path (Get-NemWindowsDir) -ChildPath 'System32\ntoskrnl.exe'
        $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($path)
        return (ConvertTo-NemVersion -Major $vi.FileMajorPart -Minor $vi.FileMinorPart -Build $vi.FileBuildPart -Revision $vi.FilePrivatePart)
    }
    catch {
        Write-Verbose "ntoskrnl.exe version unavailable: $($_.Exception.Message)"
        return $null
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
    # Windows pending-reboot markers. The PendingFileRenameOperations entries
    # are read once by the caller.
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
        # ---- Step 1: Fix table, OS and products ----
        $fix = Get-NemFixTable -Url $env:NemesIISConfigUrl -Token $env:GITHUB_PAT
        if ($fix.Note) { $notes.Add($fix.Note) }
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
            $state = Get-NemDllState -Version $ver -OsBuild $os.Build -Is26H2 $is26H2 -FixTable $fix.Table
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

        # ---- Step 4: Windows build (CVE-2026-105519) and pending restart ----
        $osCheck = Get-NemOsBuildState -OsBuild $os.Build -Ubr $os.Ubr -InstallationType $os.InstallationType -KernelVersion (Get-NemKernelVersion) -FixTable $fix.Table
        $newestInstall = $null
        if ($dlls.Count -gt 0) { $newestInstall = ($dlls | Sort-Object -Property Installed -Descending | Select-Object -First 1).Installed }
        $workerStates = @(foreach ($worker in @(Get-NemWorkerProcess)) {
            Get-NemWorkerState -Worker $worker -OsBuild $os.Build -Is26H2 $is26H2 -NewestInstallTime $newestInstall -FixTable $fix.Table
        })
        $stale = @($workerStates | Where-Object { $_.Stale }).Count -gt 0
        $pendingRename = @(Get-NemPendingFileRename)
        $rebootFlags = @(Get-NemPendingReboot -PendingFileRename $pendingRename)

        # ---- Step 5: Verdict ----
        $verdictInput = @{
            InScope         = $inScope
            IisPresent      = $iis.Present
            NoFixOs         = $noFixOs
            AspNetConfirmed = ($managedPools.Count -gt 0)
            DllCount        = $dlls.Count
            NeedFixCount    = $needFix.Count
            UnknownCount    = $unknownCount
            ScanIncomplete  = ($scanErrors.Count -gt 0)
            StaleWorker     = $stale
            OsState         = $osCheck.State
            OsCurrent       = $osCheck.Current
            OsRequired      = $osCheck.Required
            RebootPending   = ($rebootFlags.Count -gt 0)
            DllStaged       = (Test-NemDllStaged -Dll $needFix -RebootFlag $rebootFlags -Entry $pendingRename)
            # A pending file rename is no evidence of a Windows update.
            OsStaged        = ($rebootFlags -contains 'Component Based Servicing' -or $rebootFlags -contains 'Windows Update')
        }
        $result = Get-NemVerdict @verdictInput

        # A System.Web.dll replacement waiting in PendingFileRenameOperations
        # means an update is installed but not applied. When it does not cover
        # every old copy the verdict stays VULNERABLE; say so in the reason.
        if (Test-NemStagedSystemWeb -Entry $pendingRename) {
            $notes.Add('Update appears staged: System.Web.dll replacement pending restart')
            if ($result.Verdict -ne 'PENDING_REBOOT') { $result.Reason += ' (update may be staged - restart first)' }
        }
        if ($osCheck.Note) { $notes.Add($osCheck.Note) }
        if ($osCheck.FixOnDisk) { $notes.Add('Windows update appears staged: ntoskrnl.exe on disk is newer than the running build') }
        if (-not $inScope -and -not $iis.Present -and $osCheck.State -eq 'VULNERABLE') {
            $notes.Add('No IIS, so not in scope for the verdict, but this Windows build is missing the December 2026 IIS/HTTP.sys fixes; install the Windows update')
        }
        $status = $result.Reason

        # ---- Step 6: Datto UDF, written as soon as the verdict is known ----
        if ($udfNumber -gt 0) {
            $udfReport = Write-NemUdf -Number $udfNumber -Value (Format-NemUdfValue -Verdict $result.Verdict -Reason $result.Reason -Date (Get-Date))
        }

        # ---- Step 7: KB advice and STATUS text ----
        $needFamily = @($needFix | ForEach-Object { $_.Family } | Sort-Object -Unique)
        $haveFamily = @($dlls | ForEach-Object { $_.Family } | Sort-Object -Unique)
        $kb = Get-NemKbAdvice -OsBuild $os.Build -Is26H2 $is26H2 -Family $needFamily -InstalledFamily $haveFamily -FixTable $fix.Table
        $osKb = $(switch ($osCheck.State) {
                'VULNERABLE' { $osCheck.Kb }
                'PATCHED'    { 'None needed' }
                'NO_FIX'     { 'No fix published for this OS; retire, isolate, or remove IIS' }
                default      { 'Not confirmed ({0}); install the latest Windows cumulative update' -f $osCheck.Detail }
            })
        if ($result.Verdict -eq 'VULNERABLE_UNPATCHED') {
            $install = @(
                if ($needFix.Count -gt 0) { $kb }
                if ($osCheck.State -eq 'VULNERABLE') { $osKb }
            )
            $status += '; install and restart: {0}' -f ($install -join '; ')
        }
        elseif ($result.Verdict -eq 'PENDING_REBOOT') {
            if ($needFix.Count -gt 0) { $kb = 'Restart first; if still below the fixed build after that: {0}' -f $kb }
            if ($osCheck.State -eq 'VULNERABLE') { $osKb = 'Restart first; if still below the required build after that: {0}' -f $osKb }
        }
        elseif ($result.Verdict -eq 'PATCHED_PENDING_RESTART') {
            $kb = 'None; restart the server (a full Windows restart, not just an IIS reset) to load the patched DLL'
        }

        # ---- Step 8: Diagnostic lines ----
        $diag.Add(('Host          : {0}' -f $env:COMPUTERNAME))
        $diag.Add(('OS            : {0} (build {1}.{2}, release {3}, {4})' -f $os.Caption, $os.Build, $os.Ubr, $os.Release, $(if ($os.IsServer) { 'server' } else { 'client' })))
        $diag.Add(('Fix table: {0} {1}' -f $fix.Source, $fix.Table.TableVersion))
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
        if ($iis.Present -and -not $inScope) { $diag.Add('ASP.NET       : not found (no managed-code app pool); only the Windows build is checked, lower priority') }
        $diag.Add(('System.Web.dll: {0} found{1}' -f $dlls.Count, $(if ($scanErrors.Count -gt 0) { ' (scan incomplete)' } else { '' })))
        foreach ($d in $dlls) {
            $fixedText = $(if ($d.FixedBuild) { [string]$d.FixedBuild } else { 'none' })
            $diag.Add(('  [{0}] {1} {2} (family {3}, fixed {4}, installed {5:yyyy-MM-dd HH:mm})' -f $d.State, $d.Path, $d.Version, $d.Family, $fixedText, $d.Installed))
        }
        $diag.Add(('CVE-2026-105519 / OS build: [{0}] current {1}, required {2} or later, {3}' -f $osCheck.State, $osCheck.Current, $osCheck.Required,
                $(if ($osCheck.Kb) { $osCheck.Kb } else { $osCheck.Detail })))
        $diag.Add(('  iis2bleed (CVE-2026-145705): {0}' -f $osCheck.Iis2bleed))
        $methods = @($workerStates | ForEach-Object { $_.Method } | Sort-Object -Unique)
        $diag.Add(('w3wp.exe      : {0} running{1}{2}' -f $workerStates.Count,
                $(if ($stale) { ', at least one still has the old System.Web.dll loaded' } else { '' }),
                $(if ($methods.Count -gt 0) { '; checked by ' + ($methods -join ' and ') } else { '' })))
        foreach ($w in $workerStates) {
            $diag.Add(('  - PID {0}: {1} [{2}]' -f $w.Id, $w.Detail, $w.Method))
        }
        $diag.Add(('Reboot flags  : {0}' -f $(if ($rebootFlags.Count) { $rebootFlags -join ', ' } else { 'none' })))
        $diag.Add(('KB to install : {0}' -f $kb))
        $diag.Add(('OS KB install : {0}' -f $osKb))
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
    if ($result.Verdict -in 'NO_FIX_AVAILABLE_REVIEW', 'UNPATCHABLE_NO_VENDOR_FIX' -and -not $alertOnNoFix) {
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
