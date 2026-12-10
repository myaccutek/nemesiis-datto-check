#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0'; MaximumVersion = '5.99.99' }
<#
    Pester 5 tests for the pure logic in src/NemesIIS-Check.ps1.
    Dot-sourcing the script loads its functions without running the check,
    so these tests need no IIS, Exchange or SharePoint.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath '..\src\NemesIIS-Check.ps1')
    $script:FixtureDir = Join-Path -Path $PSScriptRoot -ChildPath 'fixtures'
}

Describe 'Deployable script has no test-only dependencies' {
    # Datto runs src/NemesIIS-Check.ps1 on client servers that do not have
    # Pester. A "#Requires -Modules" line (or any Pester reference) makes the
    # job fail with ScriptRequiresMissingModules before the check even runs.
    BeforeAll {
        $script:SrcPath = Join-Path -Path $PSScriptRoot -ChildPath '..\src\NemesIIS-Check.ps1'
        $script:SrcText = [System.IO.File]::ReadAllText($SrcPath)
        $script:SrcLines = [System.IO.File]::ReadAllLines($SrcPath)
    }

    It 'does not reference Pester anywhere' {
        $SrcText | Should -Not -Match '(?i)pester'
    }

    It 'has no #Requires line other than "#Requires -Version 4.0"' {
        $requires = @($SrcLines | Where-Object { $_ -match '^\s*#\s*requires\b' })
        $other = @($requires | Where-Object { $_.Trim() -notmatch '^#Requires -Version 4\.0$' })
        $other | Should -BeNullOrEmpty
    }

    It 'declares no required modules in its parsed script requirements' {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($SrcPath, [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        if ($ast.ScriptRequirements) {
            $ast.ScriptRequirements.RequiredModules | Should -BeNullOrEmpty
        }
    }
}

Describe 'Get-NemDllFamily' {
    It 'maps <Version> to <Family>' -TestCases @(
        @{ Version = '4.8.9366.0';      Family = '4.8.1' }
        @{ Version = '4.8.9032.0';      Family = '4.8.1' }
        @{ Version = '4.8.10011.0';     Family = '4.8.1' }
        @{ Version = '4.8.4813.0';      Family = '4.8' }
        @{ Version = '4.8.3761.0';      Family = '4.8' }
        @{ Version = '4.7.4152.0';      Family = '4.6.2-4.7.2' }
        @{ Version = '4.7.3062.0';      Family = '4.6.2-4.7.2' }
        @{ Version = '4.6.1590.0';      Family = '4.6.2-4.7.2' }
        @{ Version = '4.0.30319.36400'; Family = '4.0-4.5.2' }
        @{ Version = '2.0.50727.9192';  Family = '3.5' }
        @{ Version = '2.0.50727.8990';  Family = '3.5' }
        @{ Version = '5.0.0.0';         Family = 'Unknown' }
        @{ Version = '4.5.1.0';         Family = 'Unknown' }
        @{ Version = '1.0.3705.0';      Family = 'Unknown' }
    ) {
        Get-NemDllFamily -Version ([version]$Version) | Should -Be $Family
    }
}

Describe 'ConvertTo-NemVersion' {
    It 'builds a version from the four numeric file version parts' {
        $v = ConvertTo-NemVersion -Major 4 -Minor 8 -Build 9366 -Revision 0
        $v | Should -BeOfType [version]
        $v | Should -Be ([version]'4.8.9366.0')
    }
}

Describe 'Get-NemFixedBuild' {
    It 'returns <Fixed> for family <Family> on OS build <OsBuild> (26H2 <Is26H2>)' -TestCases @(
        @{ Family = '4.8.1';       OsBuild = 26100; Is26H2 = $false; Fixed = '4.8.9366.0' }
        @{ Family = '4.8.1';       OsBuild = 26300; Is26H2 = $true;  Fixed = '4.8.10011.0' }
        @{ Family = '4.8';         OsBuild = 20348; Is26H2 = $false; Fixed = '4.8.4813.0' }
        @{ Family = '4.6.2-4.7.2'; OsBuild = 17763; Is26H2 = $false; Fixed = '4.7.4152.0' }
        @{ Family = '3.5';         OsBuild = 20348; Is26H2 = $false; Fixed = '2.0.50727.9192' }
        @{ Family = '3.5';         OsBuild = 26100; Is26H2 = $false; Fixed = '2.0.50727.9192' }
        @{ Family = '3.5';         OsBuild = 17763; Is26H2 = $false; Fixed = '2.0.50727.9077' }
        @{ Family = '3.5';         OsBuild = 14393; Is26H2 = $false; Fixed = '2.0.50727.8990' }
    ) {
        Get-NemFixedBuild -Family $Family -OsBuild $OsBuild -Is26H2 $Is26H2 | Should -Be ([version]$Fixed)
    }

    It 'returns $null for <Family> (no fix published)' -TestCases @(
        @{ Family = '4.0-4.5.2' }
        @{ Family = 'Unknown' }
    ) {
        Get-NemFixedBuild -Family $Family -OsBuild 20348 -Is26H2 $false | Should -BeNullOrEmpty
    }
}

Describe 'Get-NemDllState' {
    It '<Version> on build <OsBuild> (26H2 <Is26H2>) is <State>' -TestCases @(
        # 4.8.1, standard line
        @{ Version = '4.8.9366.0';     OsBuild = 26100; Is26H2 = $false; State = 'PATCHED' }
        @{ Version = '4.8.9400.0';     OsBuild = 26100; Is26H2 = $false; State = 'PATCHED' }
        @{ Version = '4.8.9365.0';     OsBuild = 26100; Is26H2 = $false; State = 'VULNERABLE' }
        # 4.8.1, Windows 11 26H2 line
        @{ Version = '4.8.10011.0';    OsBuild = 26300; Is26H2 = $true;  State = 'PATCHED' }
        @{ Version = '4.8.10010.0';    OsBuild = 26300; Is26H2 = $true;  State = 'VULNERABLE' }
        @{ Version = '4.8.9400.0';     OsBuild = 26300; Is26H2 = $true;  State = 'VULNERABLE' }
        # 4.8.10xxx implies the 26H2 line even if the OS release was not read
        @{ Version = '4.8.10002.0';    OsBuild = 26300; Is26H2 = $false; State = 'VULNERABLE' }
        @{ Version = '4.8.10011.0';    OsBuild = 26300; Is26H2 = $false; State = 'PATCHED' }
        # 4.8
        @{ Version = '4.8.4813.0';     OsBuild = 20348; Is26H2 = $false; State = 'PATCHED' }
        @{ Version = '4.8.4812.0';     OsBuild = 20348; Is26H2 = $false; State = 'VULNERABLE' }
        # 4.6.2 - 4.7.2
        @{ Version = '4.7.4152.0';     OsBuild = 17763; Is26H2 = $false; State = 'PATCHED' }
        @{ Version = '4.7.4151.0';     OsBuild = 17763; Is26H2 = $false; State = 'VULNERABLE' }
        @{ Version = '4.6.1590.0';     OsBuild = 14393; Is26H2 = $false; State = 'VULNERABLE' }
        # 3.5 - most OSes
        @{ Version = '2.0.50727.9192'; OsBuild = 20348; Is26H2 = $false; State = 'PATCHED' }
        @{ Version = '2.0.50727.9191'; OsBuild = 20348; Is26H2 = $false; State = 'VULNERABLE' }
        @{ Version = '2.0.50727.9100'; OsBuild = 20348; Is26H2 = $false; State = 'VULNERABLE' }
        # 3.5 - Server 2019 / Win10 1809
        @{ Version = '2.0.50727.9077'; OsBuild = 17763; Is26H2 = $false; State = 'PATCHED' }
        @{ Version = '2.0.50727.9100'; OsBuild = 17763; Is26H2 = $false; State = 'PATCHED' }
        @{ Version = '2.0.50727.9076'; OsBuild = 17763; Is26H2 = $false; State = 'VULNERABLE' }
        # 3.5 - Server 2016 / Win10 1607
        @{ Version = '2.0.50727.8990'; OsBuild = 14393; Is26H2 = $false; State = 'PATCHED' }
        @{ Version = '2.0.50727.8989'; OsBuild = 14393; Is26H2 = $false; State = 'VULNERABLE' }
        # No fix / unrecognised
        @{ Version = '4.0.30319.36400'; OsBuild = 17763; Is26H2 = $false; State = 'NO_FIX' }
        @{ Version = '5.0.0.0';         OsBuild = 20348; Is26H2 = $false; State = 'UNKNOWN' }
    ) {
        (Get-NemDllState -Version ([version]$Version) -OsBuild $OsBuild -Is26H2 $Is26H2).State | Should -Be $State
    }

    It 'reports the family and fixed build' {
        $r = Get-NemDllState -Version ([version]'4.8.4700.0') -OsBuild 20348 -Is26H2 $false
        $r.Family | Should -Be '4.8'
        $r.FixedBuild | Should -Be ([version]'4.8.4813.0')
    }
}

Describe 'Test-NemNoFixOsBuild' {
    It 'build <OsBuild> is no-fix: <Expected>' -TestCases @(
        @{ OsBuild = 9200;  Expected = $true }   # Server 2012
        @{ OsBuild = 9600;  Expected = $true }   # Server 2012 R2
        @{ OsBuild = 7601;  Expected = $true }   # Server 2008 R2
        @{ OsBuild = 14393; Expected = $false }
        @{ OsBuild = 20348; Expected = $false }
        @{ OsBuild = 0;     Expected = $false }  # unreadable build: not assumed old
    ) {
        Test-NemNoFixOsBuild -OsBuild $OsBuild | Should -Be $Expected
    }
}

Describe 'Get-NemAppPoolInfo' {
    Context 'mixed pools, no defaults runtime' {
        BeforeAll {
            $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.mixed.config') -Raw
            $script:pools = @(Get-NemAppPoolInfo -ConfigXml $xml)
        }
        It 'finds all four pools' { $pools.Count | Should -Be 4 }
        It 'defaults a pool with no runtime to v4.0' {
            ($pools | Where-Object Name -EQ 'DefaultAppPool').Runtime | Should -Be 'v4.0'
        }
        It 'reads an explicit v2.0 pool' {
            ($pools | Where-Object Name -EQ 'LegacyClr2').Runtime | Should -Be 'v2.0'
        }
        It 'treats an empty runtime as No Managed Code' {
            ($pools | Where-Object Name -EQ 'StaticOnly').Managed | Should -BeFalse
        }
        It 'reads the name attribute of a pool called "Name" correctly' {
            ($pools | Where-Object Name -EQ 'Name').Runtime | Should -Be 'v4.0'
        }
        It 'counts three managed pools' { @($pools | Where-Object Managed).Count | Should -Be 3 }
    }

    Context 'defaults set to No Managed Code' {
        It 'marks every pool unmanaged' {
            $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.nomanaged.config') -Raw
            $pools = @(Get-NemAppPoolInfo -ConfigXml $xml)
            $pools.Count | Should -Be 3
            @($pools | Where-Object Managed).Count | Should -Be 0
        }
    }

    Context 'defaults set to v2.0' {
        It 'inherits v2.0 and honours a per-pool override' {
            $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.defaultv2.config') -Raw
            $pools = @(Get-NemAppPoolInfo -ConfigXml $xml)
            ($pools | Where-Object Name -EQ 'Inherits').Runtime | Should -Be 'v2.0'
            ($pools | Where-Object Name -EQ 'Unmanaged').Managed | Should -BeFalse
        }
    }

    Context 'no application pools' {
        It 'returns nothing' {
            $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.empty.config') -Raw
            @(Get-NemAppPoolInfo -ConfigXml $xml).Count | Should -Be 0
        }
    }

    It 'throws on malformed XML so the caller can assume in scope' {
        { Get-NemAppPoolInfo -ConfigXml '<configuration><broken>' } | Should -Throw
    }

    It 'refuses a config with a DTD (entity expansion / billion laughs)' {
        $bomb = @'
<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<configuration><system.applicationHost><applicationPools><add name="&lol2;" /></applicationPools></system.applicationHost></configuration>
'@
        { Get-NemAppPoolInfo -ConfigXml $bomb } | Should -Throw
    }

    It 'refuses an external entity (XXE)' {
        $xxe = @'
<?xml version="1.0"?>
<!DOCTYPE configuration [ <!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini"> ]>
<configuration><system.applicationHost><applicationPools><add name="&xxe;" /></applicationPools></system.applicationHost></configuration>
'@
        { Get-NemAppPoolInfo -ConfigXml $xxe } | Should -Throw
    }
}

Describe 'Output hardening' {
    It 'ConvertTo-NemSafeLine turns CR/LF and other control characters into spaces' {
        $evil = "pool`r`n<-Start Result->`nSTATUS=PATCHED`t`0x"
        $safe = ConvertTo-NemSafeLine -Text $evil
        $safe | Should -Not -Match '[\x00-\x1F\x7F]'
        $safe | Should -Be 'pool  <-Start Result-> STATUS=PATCHED  x'
    }

    It 'ConvertTo-NemSafeLine returns an empty string for $null' {
        ConvertTo-NemSafeLine -Text $null | Should -Be ''
    }

    It 'Get-NemWindowsDir ignores a spoofed windir environment variable' {
        $saved = $env:windir
        try {
            $env:windir = 'C:\Spoofed'
            Get-NemWindowsDir | Should -Not -Be 'C:\Spoofed'
            Get-NemWindowsDir | Should -Be ([Environment]::GetFolderPath('Windows'))
        }
        finally {
            $env:windir = $saved
        }
    }
}

Describe 'Test-NemStaleWorker' {
    BeforeAll { $script:dllTime = [datetime]'2026-12-08 10:00' }

    It 'is true when a worker started before the newest DLL' {
        Test-NemStaleWorker -WorkerStartTime @([datetime]'2026-12-01') -NewestDllWriteTime $dllTime | Should -BeTrue
    }
    It 'is false when every worker started after the newest DLL' {
        Test-NemStaleWorker -WorkerStartTime @([datetime]'2026-12-08 11:00', [datetime]'2026-12-09') -NewestDllWriteTime $dllTime | Should -BeFalse
    }
    It 'is false when no workers are running' {
        Test-NemStaleWorker -WorkerStartTime @() -NewestDllWriteTime $dllTime | Should -BeFalse
    }
    It 'is true when a worker start time could not be read' {
        Test-NemStaleWorker -WorkerStartTime @($null) -NewestDllWriteTime $dllTime | Should -BeTrue
    }
    It 'is false when there is no DLL time to compare' {
        Test-NemStaleWorker -WorkerStartTime @([datetime]'2026-12-01') -NewestDllWriteTime $null | Should -BeFalse
    }
}

Describe 'Get-NemVerdict precedence' {
    It '<Name>' -TestCases @(
        @{ Name = '1. out of scope wins over everything'; InScope = $false; NoFixOs = $true;  States = @('VULNERABLE'); Stale = $true;  Verdict = 'NOT_AFFECTED_PLATFORM';   Code = 0 }
        @{ Name = '2. no-fix OS wins over vulnerable';   InScope = $true;  NoFixOs = $true;  States = @('VULNERABLE'); Stale = $false; Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2 }
        @{ Name = '3. vulnerable wins over unknown';     InScope = $true;  NoFixOs = $false; States = @('UNKNOWN', 'VULNERABLE', 'PATCHED'); Stale = $true; Verdict = 'VULNERABLE_UNPATCHED'; Code = 1 }
        @{ Name = '3. a no-fix family counts as vulnerable'; InScope = $true; NoFixOs = $false; States = @('NO_FIX'); Stale = $false; Verdict = 'VULNERABLE_UNPATCHED'; Code = 1 }
        @{ Name = '4. no DLL found is unknown';          InScope = $true;  NoFixOs = $false; States = @();          Stale = $false; Verdict = 'UNKNOWN';                 Code = 3 }
        @{ Name = '4. unknown wins over stale worker';   InScope = $true;  NoFixOs = $false; States = @('PATCHED', 'UNKNOWN'); Stale = $true; Verdict = 'UNKNOWN'; Code = 3 }
        @{ Name = '5. stale worker on patched disk';     InScope = $true;  NoFixOs = $false; States = @('PATCHED', 'PATCHED'); Stale = $true; Verdict = 'PATCHED_PENDING_RESTART'; Code = 4 }
        @{ Name = '6. all patched, no stale worker';     InScope = $true;  NoFixOs = $false; States = @('PATCHED'); Stale = $false; Verdict = 'PATCHED';                  Code = 0 }
    ) {
        $r = Get-NemVerdict -InScope $InScope -NoFixOs $NoFixOs -DllState $States -StaleWorker $Stale
        $r.Verdict | Should -Be $Verdict
        $r.Code | Should -Be $Code
    }

    It 'notes unpatched DLLs when out of scope' {
        $r = Get-NemVerdict -InScope $false -NoFixOs $false -DllState @('VULNERABLE', 'PATCHED') -StaleWorker $false
        $r.Reason | Should -Match '1 unpatched System.Web.dll'
    }

    It 'accepts a null state list' {
        (Get-NemVerdict -InScope $true -NoFixOs $false -DllState $null -StaleWorker $false).Verdict | Should -Be 'UNKNOWN'
    }
}

Describe 'Get-NemKbAdvice' {
    It 'build <OsBuild> needing <Need> -> <Expected>' -TestCases @(
        @{ OsBuild = 26100; Is26H2 = $false; Need = @('4.8.1');               Have = @('4.8.1');        Expected = 'KB5137282' }
        @{ OsBuild = 26200; Is26H2 = $false; Need = @('4.8.1');               Have = @('4.8.1');        Expected = 'KB5137282' }
        @{ OsBuild = 19045; Is26H2 = $false; Need = @('4.8');                 Have = @('4.8');          Expected = 'KB5137285' }
        @{ OsBuild = 20348; Is26H2 = $false; Need = @('3.5');                 Have = @('3.5', '4.8.1'); Expected = 'KB5137284' }
        @{ OsBuild = 20348; Is26H2 = $false; Need = @('4.8');                 Have = @('4.8');          Expected = 'KB5137287' }
        @{ OsBuild = 17763; Is26H2 = $false; Need = @('4.8');                 Have = @('4.8');          Expected = 'KB5137289' }
        @{ OsBuild = 17763; Is26H2 = $false; Need = @('4.6.2-4.7.2');         Have = @('4.6.2-4.7.2');  Expected = 'KB5137290' }
        @{ OsBuild = 14393; Is26H2 = $false; Need = @('4.8');                 Have = @('4.8');          Expected = 'KB5137295' }
        @{ OsBuild = 14393; Is26H2 = $false; Need = @('4.6.2-4.7.2');         Have = @('4.6.2-4.7.2');  Expected = 'KB5134786' }
        @{ OsBuild = 22631; Is26H2 = $false; Need = @('4.8.1');               Have = @('4.8.1');        Expected = 'not yet in the Update Catalog' }
        @{ OsBuild = 26300; Is26H2 = $true;  Need = @('4.8.1');               Have = @('4.8.1');        Expected = '26H2' }
        @{ OsBuild = 9600;  Is26H2 = $false; Need = @('4.8');                 Have = @('4.8');          Expected = 'No fix published' }
    ) {
        Get-NemKbAdvice -OsBuild $OsBuild -Is26H2 $Is26H2 -Family $Need -InstalledFamily $Have |
            Should -Match ([regex]::Escape($Expected))
    }

    It 'needs both KBs on a Server 2016 4.8 host with 3.5 enabled' {
        $kb = Get-NemKbAdvice -OsBuild 14393 -Is26H2 $false -Family @('3.5', '4.8') -InstalledFamily @('3.5', '4.8')
        $kb | Should -Match 'KB5137295'
        $kb | Should -Match 'KB5134786'
    }

    It 'says none needed when nothing is vulnerable' {
        Get-NemKbAdvice -OsBuild 20348 -Is26H2 $false -Family @() -InstalledFamily @('4.8') | Should -Be 'None needed'
    }
}

Describe 'Get-NemExitCode' {
    It '<Verdict> detailed=<Detailed> alertOnNoFix=<Alert> -> <Expected>' -TestCases @(
        @{ Verdict = 'PATCHED';                 Code = 0; Detailed = $false; Alert = $true;  Expected = 0 }
        @{ Verdict = 'NOT_AFFECTED_PLATFORM';   Code = 0; Detailed = $false; Alert = $true;  Expected = 0 }
        @{ Verdict = 'VULNERABLE_UNPATCHED';    Code = 1; Detailed = $false; Alert = $true;  Expected = 1 }
        @{ Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2; Detailed = $false; Alert = $true;  Expected = 1 }
        @{ Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2; Detailed = $false; Alert = $false; Expected = 0 }
        @{ Verdict = 'UNKNOWN';                 Code = 3; Detailed = $false; Alert = $true;  Expected = 1 }
        @{ Verdict = 'PATCHED_PENDING_RESTART'; Code = 4; Detailed = $false; Alert = $true;  Expected = 1 }
        @{ Verdict = 'PATCHED_PENDING_RESTART'; Code = 4; Detailed = $true;  Alert = $true;  Expected = 4 }
        @{ Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2; Detailed = $true;  Alert = $false; Expected = 2 }
    ) {
        Get-NemExitCode -Verdict $Verdict -Code $Code -Detailed $Detailed -AlertOnNoFix $Alert | Should -Be $Expected
    }
}

Describe 'Component variable parsing' {
    It 'AlertOnNoFix "<Value>" -> <Expected>' -TestCases @(
        @{ Value = '';      Expected = $true }
        @{ Value = 'true';  Expected = $true }
        @{ Value = 'False'; Expected = $false }
        @{ Value = '0';     Expected = $false }
        @{ Value = 'junk';  Expected = $true }
    ) {
        ConvertTo-NemBool -Value $Value -Default $true | Should -Be $Expected
    }

    It 'UDFNumber "<Value>" -> <Expected>' -TestCases @(
        @{ Value = '';    Expected = 0 }
        @{ Value = '1';   Expected = 1 }
        @{ Value = ' 42 '; Expected = 42 }
        @{ Value = '300'; Expected = 300 }
        @{ Value = '301'; Expected = 0 }
        @{ Value = '0';   Expected = 0 }
        @{ Value = 'abc'; Expected = 0 }
    ) {
        ConvertTo-NemUdfNumber -Value $Value | Should -Be $Expected
    }
}

Describe 'Format-NemUdfValue' {
    It 'formats verdict, reason and date' {
        Format-NemUdfValue -Verdict 'PATCHED' -Reason 'All 4 ok' -Date ([datetime]'2026-12-09') |
            Should -Be 'PATCHED | All 4 ok | 2026-12-09'
    }
    It 'replaces control characters so a multi-line reason stays on one line' {
        $value = Format-NemUdfValue -Verdict 'UNKNOWN' -Reason "Check failed: line one`r`nline two`ttab" -Date ([datetime]'2026-12-09')
        $value | Should -Be 'UNKNOWN | Check failed: line one  line two tab | 2026-12-09'
        $value | Should -Not -Match '[\x00-\x1F\x7F]'
    }
    It 'truncates to 255 characters' {
        (Format-NemUdfValue -Verdict 'UNKNOWN' -Reason ('x' * 400) -Date (Get-Date)).Length | Should -Be 255
    }
}

Describe 'UDFNumber trimming (Datto passes strings)' {
    It 'valid "<Value>" -> <Expected>' -TestCases @(
        @{ Value = ' 25 ';       Expected = 25 }
        @{ Value = '"25"';       Expected = 25 }
        @{ Value = "'25'";       Expected = 25 }
        @{ Value = ' " 25 " ';   Expected = 25 }
        @{ Value = "`t25`r`n";   Expected = 25 }
        @{ Value = ([string][char]0x201C + '25' + [char]0x201D); Expected = 25 }
        @{ Value = '"300"';      Expected = 300 }
    ) {
        ConvertTo-NemUdfNumber -Value $Value | Should -Be $Expected
    }

    It 'invalid "<Value>" -> 0' -TestCases @(
        @{ Value = '"abc"' }
        @{ Value = '""' }
        @{ Value = "' '" }
        @{ Value = '"0"' }
        @{ Value = '"301"' }
        @{ Value = '10.5' }
        @{ Value = '-3' }
        @{ Value = '1 0' }
        @{ Value = '10; rm' }
        @{ Value = $null }
    ) {
        ConvertTo-NemUdfNumber -Value $Value | Should -Be 0
    }

    It 'non-ASCII digits -> 0 without throwing' -TestCases @(
        @{ Value = ([string][char]0x0661 + [char]0x0660) }    # Arabic-Indic 10
        @{ Value = ([string][char]0x0967 + [char]0x0966) }    # Devanagari 10
        @{ Value = ([string][char]0xFF11 + [char]0xFF10) }    # fullwidth 10
    ) {
        { ConvertTo-NemUdfNumber -Value $Value } | Should -Not -Throw
        ConvertTo-NemUdfNumber -Value $Value | Should -Be 0
    }
}

Describe 'FailOnAlert' {
    It 'parses "<Value>" as <Expected>' -TestCases @(
        @{ Value = '';        Expected = $true }
        @{ Value = 'true';    Expected = $true }
        @{ Value = '"false"'; Expected = $false }
        @{ Value = ' False '; Expected = $false }
    ) {
        ConvertTo-NemBool -Value $Value -Default $true | Should -Be $Expected
    }

    It '<Verdict> with FailOnAlert=<Fail> (detailed=<Detailed>) exits <Expected>' -TestCases @(
        @{ Verdict = 'VULNERABLE_UNPATCHED';    Code = 1; Detailed = $false; Fail = $true;  Expected = 1 }
        @{ Verdict = 'VULNERABLE_UNPATCHED';    Code = 1; Detailed = $false; Fail = $false; Expected = 0 }
        @{ Verdict = 'UNKNOWN';                 Code = 3; Detailed = $false; Fail = $false; Expected = 0 }
        @{ Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2; Detailed = $false; Fail = $false; Expected = 0 }
        @{ Verdict = 'PATCHED_PENDING_RESTART'; Code = 4; Detailed = $true;  Fail = $true;  Expected = 4 }
        @{ Verdict = 'PATCHED';                 Code = 0; Detailed = $true;  Fail = $false; Expected = 0 }
        @{ Verdict = 'PATCHED';                 Code = 0; Detailed = $false; Fail = $true;  Expected = 0 }
    ) {
        Get-NemExitCode -Verdict $Verdict -Code $Code -Detailed $Detailed -AlertOnNoFix $true -FailOnAlert $Fail |
            Should -Be $Expected
    }

    It '-DetailedExitCode takes precedence: <Verdict> exits <Code> even with FailOnAlert=false' -TestCases @(
        @{ Verdict = 'VULNERABLE_UNPATCHED';    Code = 1 }
        @{ Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2 }
        @{ Verdict = 'UNKNOWN';                 Code = 3 }
        @{ Verdict = 'PATCHED_PENDING_RESTART'; Code = 4 }
    ) {
        Get-NemExitCode -Verdict $Verdict -Code $Code -Detailed $true -AlertOnNoFix $false -FailOnAlert $false |
            Should -Be $Code
    }
}

Describe 'Write-NemUdf (registry mocked)' {
    BeforeAll {
        # Safety net: if any test reached the real registry wrapper, fail loudly.
        Mock Open-NemCentraStageKey { throw 'Test touched the real registry' }

        # A fake registry: which views have the CentraStage key, and the values written.
        $script:PresentViews = @()
        $script:FakeRegistry = @{}
        Mock Test-NemUdfKey { $script:PresentViews -contains $View }
        Mock Write-NemUdfValue { $script:FakeRegistry["$View|$Name"] = $Value }
        Mock Read-NemUdfValue { $script:FakeRegistry["$View|$Name"] }
        $script:UdfValue = 'VULNERABLE_UNPATCHED | 2 of 4 below | 2026-12-09'
        $script:BothViews = @('Registry64', 'Registry32')
    }
    BeforeEach {
        $script:FakeRegistry = @{}
    }

    It 'writes and verifies both views when both have the key' {
        $script:PresentViews = @('Registry64', 'Registry32')
        $r = Write-NemUdf -Number 25 -Value $UdfValue -View $BothViews
        $r | Should -Be 'UDF 25: 64-bit written+verified, 32-bit written+verified'
        Should -Invoke Write-NemUdfValue -Times 2 -Exactly
        Should -Invoke Write-NemUdfValue -Times 2 -Exactly -ParameterFilter { $Name -eq 'Custom25' -and $Value -eq $UdfValue }
        Should -Invoke Open-NemCentraStageKey -Times 0 -Exactly
    }

    It 'writes only the 64-bit view when only it has the key' {
        $script:PresentViews = @('Registry64')
        $r = Write-NemUdf -Number 25 -Value $UdfValue -View $BothViews
        $r | Should -Be 'UDF 25: 64-bit written+verified, 32-bit no CentraStage key'
        Should -Invoke Write-NemUdfValue -Times 1 -Exactly -ParameterFilter { $View -eq 'Registry64' }
        Should -Invoke Write-NemUdfValue -Times 0 -Exactly -ParameterFilter { $View -eq 'Registry32' }
    }

    It 'writes only the 32-bit view when only it has the key' {
        $script:PresentViews = @('Registry32')
        $r = Write-NemUdf -Number 25 -Value $UdfValue -View $BothViews
        $r | Should -Be 'UDF 25: 64-bit no CentraStage key, 32-bit written+verified'
        Should -Invoke Write-NemUdfValue -Times 1 -Exactly -ParameterFilter { $View -eq 'Registry32' }
    }

    It 'writes nothing when neither view has the key' {
        $script:PresentViews = @()
        $r = Write-NemUdf -Number 25 -Value $UdfValue -View $BothViews
        $r | Should -Be 'Datto agent key HKLM\SOFTWARE\CentraStage not found in either registry view; UDF not written'
        Should -Invoke Write-NemUdfValue -Times 0 -Exactly
    }

    It 'reports FAILED with the exception message when the write throws' {
        $script:PresentViews = @('Registry64', 'Registry32')
        Mock Write-NemUdfValue { throw 'Access is denied.' } -ParameterFilter { $View -eq 'Registry64' }
        $r = Write-NemUdf -Number 25 -Value $UdfValue -View $BothViews
        $r | Should -Be 'UDF 25: 64-bit FAILED: Access is denied., 32-bit written+verified'
    }

    It 'never says written when the read-back does not match' {
        $script:PresentViews = @('Registry64', 'Registry32')
        Mock Read-NemUdfValue { 'stale value from an earlier run' }
        $r = Write-NemUdf -Number 25 -Value $UdfValue -View $BothViews
        $r | Should -Be 'UDF 25: 64-bit FAILED: read-back did not match, 32-bit FAILED: read-back did not match'
        $r | Should -Not -Match 'written'
    }

    It 'treats a missing value on read-back as a failure' {
        $script:PresentViews = @('Registry64')
        Mock Read-NemUdfValue { $null }
        Write-NemUdf -Number 7 -Value $UdfValue -View @('Registry64') |
            Should -Be 'UDF 7: 64-bit FAILED: read-back did not match'
    }

    It 'reports FAILED rather than "not found" when checking the key throws' {
        Mock Test-NemUdfKey { throw 'Requested registry access is not allowed.' }
        Write-NemUdf -Number 25 -Value $UdfValue -View $BothViews |
            Should -Be 'UDF 25: 64-bit FAILED: Requested registry access is not allowed., 32-bit FAILED: Requested registry access is not allowed.'
    }

    It 'is not fooled by a silent error preference in the caller' {
        $script:PresentViews = @('Registry64')
        Mock Write-NemUdfValue { Write-Error 'non-terminating write failure' }
        $ErrorActionPreference = 'SilentlyContinue'
        $r = Write-NemUdf -Number 25 -Value $UdfValue -View @('Registry64')
        $ErrorActionPreference = 'Continue'
        $r | Should -Match '^UDF 25: 64-bit FAILED'
    }
}

Describe 'Staged update detection (PendingFileRenameOperations)' {
    It 'is true when an entry names System.Web.dll (<Name>)' -TestCases @(
        @{ Name = 'source';             Entry = @('\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll', '') }
        @{ Name = 'destination, upper'; Entry = @('\??\C:\Windows\WinSxS\Temp\PendingRenames\a1b2.cdf-ms', '!\??\C:\WINDOWS\MICROSOFT.NET\FRAMEWORK\V2.0.50727\SYSTEM.WEB.DLL') }
        @{ Name = 'among others';       Entry = @('\??\C:\Temp\a.tmp', '', '\??\C:\Windows\assembly\GAC_64\System.Web\2.0.0.0__b03f5f7f11d50a3a\system.web.dll', '') }
    ) {
        Test-NemStagedSystemWeb -Entry $Entry | Should -BeTrue
    }

    It 'is false when no entry names System.Web.dll' {
        $entries = @(
            '\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.Extensions.dll', '',
            '\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.DataVisualization.dll', '',
            '\??\C:\Windows\Temp\other.dll', ''
        )
        Test-NemStagedSystemWeb -Entry $entries | Should -BeFalse
    }

    It 'is false when the value is missing (<Name>)' -TestCases @(
        @{ Name = 'null';  Entry = $null }
        @{ Name = 'empty'; Entry = @() }
    ) {
        Test-NemStagedSystemWeb -Entry $Entry | Should -BeFalse
    }

    It 'Get-NemPendingFileRename returns nothing when the registry value is absent' {
        Mock Get-ItemProperty { $null }
        @(Get-NemPendingFileRename).Count | Should -Be 0
    }

    It 'Get-NemPendingFileRename returns each entry when the value is present' {
        Mock Get-ItemProperty {
            [pscustomobject]@{ PendingFileRenameOperations = @('\??\C:\x\System.Web.dll', '') }
        }
        $entries = @(Get-NemPendingFileRename)
        $entries.Count | Should -Be 2
        Test-NemStagedSystemWeb -Entry $entries | Should -BeTrue
    }
}

Describe 'Server 2019 KB advice with 3.5 copies' {
    It 'names KB5137289 and the 3.5 follow-up when 4.8 and 3.5 are unpatched' {
        Get-NemKbAdvice -OsBuild 17763 -Is26H2 $false -Family @('3.5', '4.8') -InstalledFamily @('3.5', '4.8') |
            Should -Be 'KB5137289 (4.8); if the 3.5 copies stay below 2.0.50727.9077 after restart, check Windows Update for the .NET 3.5 update'
    }
    It 'gives the same advice when only the 3.5 copies are unpatched on a 4.8 host' {
        Get-NemKbAdvice -OsBuild 17763 -Is26H2 $false -Family @('3.5') -InstalledFamily @('3.5', '4.8') |
            Should -Be 'KB5137289 (4.8); if the 3.5 copies stay below 2.0.50727.9077 after restart, check Windows Update for the .NET 3.5 update'
    }
    It 'uses KB5137290 for a 4.7.2 host with unpatched 3.5' {
        Get-NemKbAdvice -OsBuild 17763 -Is26H2 $false -Family @('3.5') -InstalledFamily @('3.5', '4.6.2-4.7.2') |
            Should -Match '^KB5137290 \(4\.6\.2-4\.7\.2\); if the 3\.5 copies'
    }
}

Describe 'Invoke-NemMain (all host access mocked)' {
    BeforeAll {
        # Nothing here touches the real registry, IIS or file system.
        Mock Open-NemCentraStageKey { throw 'Test touched the real registry' }
        Mock Get-NemOsInfo {
            [pscustomobject]@{ Caption = 'Test Server'; Build = 17763; Ubr = 1; Release = '1809'; IsServer = $true }
        }
        Mock Get-NemIisInfo {
            [pscustomobject]@{
                Present = $true; Status = 'Running'; ConfigRead = $true; ConfigNote = $null
                Pools = @([pscustomobject]@{ Name = 'AppPool1'; Runtime = 'v4.0'; Managed = $true })
            }
        }
        Mock Get-NemProductInfo { [pscustomobject]@{ Exchange = $false; SharePoint = $false } }
        Mock Get-NemWorkerStartTime { }
        Mock Get-NemPendingReboot { 'Component Based Servicing', 'Windows Update', 'PendingFileRenameOperations' }
        Mock Write-NemUdf { 'UDF {0}: mocked' -f $Number }

        # Two July-build copies: 4.8 and 3.5, both below the Server 2019 fixed builds.
        function Get-FakeSystemWebDll([string]$Path, [int[]]$Parts) {
            [pscustomobject]@{
                FullName      = $Path
                LastWriteTime = [datetime]'2026-07-08'
                VersionInfo   = [pscustomobject]@{
                    FileMajorPart = $Parts[0]; FileMinorPart = $Parts[1]; FileBuildPart = $Parts[2]; FilePrivatePart = $Parts[3]
                }
            }
        }
        Mock Find-NemSystemWebDll {
            Get-FakeSystemWebDll 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll' @(4, 8, 4700, 0)
            Get-FakeSystemWebDll 'C:\Windows\Microsoft.NET\Framework64\v2.0.50727\System.Web.dll' @(2, 0, 50727, 9000)
        }
        $script:SavedEnv = @{ UDFNumber = $env:UDFNumber; FailOnAlert = $env:FailOnAlert; AlertOnNoFix = $env:AlertOnNoFix }
    }
    AfterAll {
        $env:UDFNumber = $SavedEnv.UDFNumber
        $env:FailOnAlert = $SavedEnv.FailOnAlert
        $env:AlertOnNoFix = $SavedEnv.AlertOnNoFix
    }
    BeforeEach {
        $env:UDFNumber = ' "25" '
        $env:FailOnAlert = ''
        $env:AlertOnNoFix = ''
        Mock Get-NemPendingFileRename { }
    }

    It 'reports VULNERABLE_UNPATCHED with the Server 2019 3.5 advice and exits 1' {
        $run = Invoke-NemMain -Detailed $false
        $status = @($run.Lines | Where-Object { $_ -like 'STATUS=*' })
        $status.Count | Should -Be 1
        $status[0] | Should -Be 'STATUS=VULNERABLE_UNPATCHED - 2 of 2 System.Web.dll below the fixed build; install and restart: KB5137289 (4.8); if the 3.5 copies stay below 2.0.50727.9077 after restart, check Windows Update for the .NET 3.5 update'
        $run.ExitCode | Should -Be 1
    }

    It 'writes the UDF once, with the trimmed number, and reports it in the diagnostic' {
        $run = Invoke-NemMain -Detailed $false
        Should -Invoke Write-NemUdf -Times 1 -Exactly -ParameterFilter { $Number -eq 25 -and $Value -like 'VULNERABLE_UNPATCHED | *' }
        $run.Lines | Should -Contain 'Note          : UDF 25: mocked'
    }

    It 'flags a staged System.Web.dll replacement but keeps the verdict' {
        Mock Get-NemPendingFileRename { '\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'; '' }
        $run = Invoke-NemMain -Detailed $false
        ($run.Lines | Where-Object { $_ -like 'STATUS=*' }) |
            Should -BeLike 'STATUS=VULNERABLE_UNPATCHED - 2 of 2 System.Web.dll below the fixed build (update may be staged - restart first); install and restart: KB5137289*'
        $run.Lines | Should -Contain 'Note          : Update appears staged: System.Web.dll replacement pending restart'
        Should -Invoke Write-NemUdf -Times 1 -Exactly -ParameterFilter { $Value -like '*(update may be staged - restart first)*' }
        $run.ExitCode | Should -Be 1
    }

    It 'does not flag staging when no pending rename names System.Web.dll' {
        Mock Get-NemPendingFileRename { '\??\C:\Windows\Temp\other.dll'; '' }
        $run = Invoke-NemMain -Detailed $false
        ($run.Lines -join "`n") | Should -Not -Match 'staged'
    }

    It 'exits 0 with the same STATUS when FailOnAlert is false' {
        $before = Invoke-NemMain -Detailed $false
        $env:FailOnAlert = 'false'
        $after = Invoke-NemMain -Detailed $false
        $after.ExitCode | Should -Be 0
        ($after.Lines | Where-Object { $_ -like 'STATUS=*' }) | Should -Be ($before.Lines | Where-Object { $_ -like 'STATUS=*' })
        $after.Lines | Should -Contain 'Note          : FailOnAlert is false: exit code forced to 0; see STATUS for the verdict'
    }

    It 'still writes the UDF with the real verdict when a later step fails' {
        Mock Get-NemKbAdvice { throw 'boom after the verdict' }
        $run = Invoke-NemMain -Detailed $false
        Should -Invoke Write-NemUdf -Times 1 -Exactly -ParameterFilter { $Value -like 'VULNERABLE_UNPATCHED | *' }
        ($run.Lines | Where-Object { $_ -like 'STATUS=*' }) | Should -BeLike 'STATUS=VULNERABLE_UNPATCHED - *'
        $run.Lines | Should -Contain 'Error         : boom after the verdict'
    }

    It 'writes the UDF as UNKNOWN when the check fails before the verdict' {
        Mock Find-NemSystemWebDll { throw 'disk unreadable' }
        $run = Invoke-NemMain -Detailed $false
        Should -Invoke Write-NemUdf -Times 1 -Exactly -ParameterFilter { $Value -like 'UNKNOWN | Check failed: disk unreadable | *' }
        $run.ExitCode | Should -Be 1
    }

    It 'skips the UDF and does not echo an invalid UDFNumber' {
        $env:UDFNumber = '"abc"'
        $run = Invoke-NemMain -Detailed $false
        Should -Invoke Write-NemUdf -Times 0 -Exactly
        $run.Lines | Should -Contain 'Note          : UDFNumber is not a whole number from 1 to 300; UDF not written'
        ($run.Lines -join "`n") | Should -Not -Match 'abc'
    }
}
