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
        @{ Family = '4.8.1';       OsBuild = 28000; Is26H2 = $false; Fixed = '4.8.9366.0' }
        @{ Family = '4.8.1';       OsBuild = 26300; Is26H2 = $true;  Fixed = '4.8.10011.0' }
        @{ Family = '4.8';         OsBuild = 20348; Is26H2 = $false; Fixed = '4.8.4813.0' }
        @{ Family = '4.6.2-4.7.2'; OsBuild = 17763; Is26H2 = $false; Fixed = '4.7.4152.0' }
        @{ Family = '3.5';         OsBuild = 20348; Is26H2 = $false; Fixed = '2.0.50727.9192' }
        @{ Family = '3.5';         OsBuild = 28000; Is26H2 = $false; Fixed = '2.0.50727.9192' }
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

Describe 'Test-NemNeedsFix' {
    It '<State> needs a fix: <Expected>' -TestCases @(
        @{ State = 'VULNERABLE'; Expected = $true }
        @{ State = 'NO_FIX';     Expected = $true }
        @{ State = 'PATCHED';    Expected = $false }
        @{ State = 'UNKNOWN';    Expected = $false }
        @{ State = '';           Expected = $false }
    ) {
        Test-NemNeedsFix -State $State | Should -Be $Expected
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
    Context 'explicit runtimes (mixed pools)' {
        BeforeAll {
            $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.mixed.config') -Raw
            $script:pools = @(Get-NemAppPoolInfo -ConfigXml $xml -IisMajorVersion 10)
        }
        It 'finds all four pools' { $pools.Count | Should -Be 4 }
        It 'reads an explicit v4.0 pool' {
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

    Context 'runtime not set anywhere: the IIS schema default applies' {
        BeforeAll {
            $script:implicitXml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.implicit.config') -Raw
        }
        It 'IIS <Iis>: implicit pool runtime "<Runtime>", managed <Managed>' -TestCases @(
            @{ Iis = 10; Runtime = '';        Managed = $false }
            @{ Iis = 8;  Runtime = '';        Managed = $false }
            @{ Iis = 7;  Runtime = 'v2.0';    Managed = $true }
            @{ Iis = 0;  Runtime = 'unknown'; Managed = $true }
        ) {
            $pool = @(Get-NemAppPoolInfo -ConfigXml $implicitXml -IisMajorVersion $Iis) | Where-Object Name -EQ 'ImplicitPool'
            $pool.Runtime | Should -Be $Runtime
            $pool.Managed | Should -Be $Managed
        }
        It 'never changes an explicit runtime (IIS <Iis>)' -TestCases @(@{ Iis = 10 }, @{ Iis = 7 }, @{ Iis = 0 }) {
            $pool = @(Get-NemAppPoolInfo -ConfigXml $implicitXml -IisMajorVersion $Iis) | Where-Object Name -EQ 'ExplicitV4'
            $pool.Runtime | Should -Be 'v4.0'
        }
    }

    Context 'defaults set to No Managed Code' {
        It 'marks every pool unmanaged, whatever the IIS version' {
            $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.nomanaged.config') -Raw
            foreach ($iis in 7, 10) {
                $pools = @(Get-NemAppPoolInfo -ConfigXml $xml -IisMajorVersion $iis)
                $pools.Count | Should -Be 3
                @($pools | Where-Object Managed).Count | Should -Be 0
            }
        }
    }

    Context 'defaults set to v2.0' {
        It 'inherits v2.0 and honours a per-pool override, even on IIS 10' {
            $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.defaultv2.config') -Raw
            $pools = @(Get-NemAppPoolInfo -ConfigXml $xml -IisMajorVersion 10)
            ($pools | Where-Object Name -EQ 'Inherits').Runtime | Should -Be 'v2.0'
            ($pools | Where-Object Name -EQ 'Unmanaged').Managed | Should -BeFalse
        }
    }

    Context 'no application pools' {
        It 'returns nothing' {
            $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.empty.config') -Raw
            @(Get-NemAppPoolInfo -ConfigXml $xml -IisMajorVersion 10).Count | Should -Be 0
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

Describe 'Shared configuration (redirection.config)' {
    It 'returns the shared folder when redirection is enabled' {
        $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'redirection.enabled.config') -Raw
        Get-NemConfigRedirection -ConfigXml $xml | Should -Be '\\fileserver.example\iisconfig'
    }
    It 'returns nothing when redirection is disabled' {
        $xml = Get-Content -LiteralPath (Join-Path $FixtureDir 'redirection.disabled.config') -Raw
        Get-NemConfigRedirection -ConfigXml $xml | Should -BeNullOrEmpty
    }
    It 'returns nothing when there is no configurationRedirection element' {
        Get-NemConfigRedirection -ConfigXml '<configuration><configSections /></configuration>' | Should -BeNullOrEmpty
    }
    It 'refuses a redirection.config with a DTD' {
        $xxe = '<?xml version="1.0"?><!DOCTYPE c [ <!ENTITY x SYSTEM "file:///C:/Windows/win.ini"> ]><configuration><configurationRedirection enabled="true" path="&x;" /></configuration>'
        { Get-NemConfigRedirection -ConfigXml $xxe } | Should -Throw
    }

    Context 'Get-NemIisInfo (host access mocked)' {
        BeforeAll {
            $script:LocalDir = Join-Path ([Environment]::GetFolderPath('Windows')) 'System32\inetsrv\config'
            $script:SharedConfig = '\\fileserver.example\iisconfig\applicationHost.config'
            $script:PoolXml = Get-Content -LiteralPath (Join-Path $FixtureDir 'applicationHost.mixed.config') -Raw
            $script:RedirectXml = Get-Content -LiteralPath (Join-Path $FixtureDir 'redirection.enabled.config') -Raw
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Get-ItemProperty { [pscustomobject]@{ MajorVersion = 10 } } -ParameterFilter { $Path -like '*InetStp' }
        }

        It 'does not read a shared configuration on a network path and keeps IIS in scope' {
            Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*redirection.config' }
            Mock Read-NemConfigFile { $RedirectXml } -ParameterFilter { $Path -like '*redirection.config' }
            Mock Read-NemConfigFile { throw 'must not be read' } -ParameterFilter { $Path -like '*applicationHost.config' }
            $info = Get-NemIisInfo
            $info.ConfigRead | Should -BeFalse
            $info.ConfigSource | Should -Be "shared configuration: $SharedConfig"
            $info.ConfigNote | Should -Be 'shared configuration on a network path; not read'
            Should -Invoke Read-NemConfigFile -Times 0 -Exactly -ParameterFilter { $Path -like '*applicationHost.config' }
        }

        It 'normalises <Name> and does not read it' -TestCases @(
            @{ Name = 'a forward-slash UNC path'; Raw = '//fileserver.example/iisconfig'; Expected = '\\fileserver.example\iisconfig\applicationHost.config' }
            @{ Name = 'a UNC path with spaces';   Raw = '  \\fileserver.example\iisconfig  '; Expected = '\\fileserver.example\iisconfig\applicationHost.config' }
        ) {
            $xml = '<configuration><configurationRedirection enabled="true" path="{0}" /></configuration>' -f $Raw
            Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*redirection.config' }
            Mock Read-NemConfigFile { $xml } -ParameterFilter { $Path -like '*redirection.config' }
            Mock Read-NemConfigFile { throw 'must not be read' } -ParameterFilter { $Path -like '*applicationHost.config' }
            $info = Get-NemIisInfo
            $info.ConfigRead | Should -BeFalse
            $info.ConfigSource | Should -Be "shared configuration: $Expected"
            $info.ConfigNote | Should -Be 'shared configuration on a network path; not read'
        }

        It 'does not read a shared configuration on a mapped network drive' {
            $xml = '<configuration><configurationRedirection enabled="true" path="Z:\IISShared" /></configuration>'
            Mock Test-NemLocalDrivePath { $false }
            Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*redirection.config' }
            Mock Read-NemConfigFile { $xml } -ParameterFilter { $Path -like '*redirection.config' }
            Mock Read-NemConfigFile { throw 'must not be read' } -ParameterFilter { $Path -like '*applicationHost.config' }
            $info = Get-NemIisInfo
            $info.ConfigRead | Should -BeFalse
            $info.ConfigNote | Should -Be 'shared configuration on a network path; not read'
            Should -Invoke Test-NemLocalDrivePath -Times 1 -Exactly -ParameterFilter { $Path -eq 'Z:\IISShared' }
        }

        Context 'shared configuration on a local path' {
            BeforeAll {
                $script:LocalShared = 'D:\IISShared\applicationHost.config'
                $script:LocalRedirectXml = '<configuration><configurationRedirection enabled="true" path="D:\IISShared" /></configuration>'
                Mock Test-NemLocalDrivePath { $true }
            }
            It 'reads applicationHost.config from the shared path, not the local one' {
                Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*redirection.config' }
                Mock Read-NemConfigFile { $LocalRedirectXml } -ParameterFilter { $Path -like '*redirection.config' }
                Mock Read-NemConfigFile { $PoolXml } -ParameterFilter { $Path -eq $LocalShared }
                Mock Read-NemConfigFile { throw 'local file must not be read' } -ParameterFilter { $Path -like "$LocalDir*applicationHost.config" }
                $info = Get-NemIisInfo
                $info.ConfigRead | Should -BeTrue
                $info.ConfigSource | Should -Be "shared configuration: $LocalShared"
                $info.MajorVersion | Should -Be 10
                @($info.Pools).Count | Should -Be 4
            }
            It 'reports ConfigRead false with a note when the shared file cannot be read' {
                Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*redirection.config' }
                Mock Read-NemConfigFile { $LocalRedirectXml } -ParameterFilter { $Path -like '*redirection.config' }
                Mock Read-NemConfigFile { throw 'The device is not ready.' } -ParameterFilter { $Path -eq $LocalShared }
                $info = Get-NemIisInfo
                $info.ConfigRead | Should -BeFalse
                $info.ConfigNote | Should -Be "Could not read applicationHost.config (shared configuration: $LocalShared): The device is not ready."
            }
        }

        It 'reads the local file when there is no redirection.config' {
            Mock Test-Path { $false } -ParameterFilter { $LiteralPath -like '*redirection.config' }
            Mock Read-NemConfigFile { $PoolXml } -ParameterFilter { $Path -like '*applicationHost.config' }
            $info = Get-NemIisInfo
            $info.ConfigRead | Should -BeTrue
            $info.ConfigSource | Should -Be 'local'
        }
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

Describe 'Find-NemSystemWebDll scan errors' {
    BeforeAll {
        $script:WinDir = Join-Path $TestDrive 'Windows'
        $direct = Join-Path $WinDir 'Microsoft.NET\Framework64\v4.0.30319'
        New-Item -ItemType Directory -Path $direct -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $direct 'System.Web.dll') -Value 'x'
        New-Item -ItemType Directory -Path (Join-Path $WinDir 'Microsoft.NET\assembly\GAC_64\System.Web') -Force | Out-Null
    }

    It 'returns the files with no errors when every folder is readable' {
        $scan = Find-NemSystemWebDll -WindowsDir $WinDir
        @($scan.Files).Count | Should -Be 1
        @($scan.ScanErrors).Count | Should -Be 0
    }

    It 'records an error, not a silent skip, when a Framework folder denies access' {
        Mock Get-Item { throw [System.UnauthorizedAccessException]'Access to the path is denied.' } -ParameterFilter { $LiteralPath -like '*Framework\v4.0.30319\System.Web.dll' }
        $scan = Find-NemSystemWebDll -WindowsDir $WinDir
        @($scan.Files).Count | Should -Be 1
        @($scan.ScanErrors).Count | Should -Be 1
        $scan.ScanErrors[0] | Should -Match 'Framework\\v4\.0\.30319\\System\.Web\.dll: Access to the path is denied'
    }

    It 'records an error when a GAC root denies access' {
        Mock Get-Item { throw [System.UnauthorizedAccessException]'Access to the path is denied.' } -ParameterFilter { $LiteralPath -like '*Microsoft.NET\assembly\GAC_32\System.Web' }
        $scan = Find-NemSystemWebDll -WindowsDir $WinDir
        @($scan.ScanErrors).Count | Should -Be 1
        $scan.ScanErrors[0] | Should -Match 'GAC_32\\System\.Web: Access to the path is denied'
    }

    It 'records an error when Get-Item says "not found" for a Framework file that exists' {
        Mock Get-Item { throw [System.Management.Automation.ItemNotFoundException]'Cannot find path' } -ParameterFilter { $LiteralPath -like '*Framework64\v4.0.30319\System.Web.dll' }
        $scan = Find-NemSystemWebDll -WindowsDir $WinDir
        @($scan.Files).Count | Should -Be 0
        @($scan.ScanErrors).Count | Should -Be 1
        $scan.ScanErrors[0] | Should -Match 'Framework64\\v4\.0\.30319\\System\.Web\.dll: Cannot find path'
    }

    It 'records an error when Get-Item says "not found" for a GAC root that exists' {
        Mock Get-Item { throw [System.Management.Automation.ItemNotFoundException]'Cannot find path' } -ParameterFilter { $LiteralPath -like '*Microsoft.NET\assembly\GAC_64\System.Web' }
        $scan = Find-NemSystemWebDll -WindowsDir $WinDir
        @($scan.ScanErrors).Count | Should -Be 1
        $scan.ScanErrors[0] | Should -Match 'GAC_64\\System\.Web: Cannot find path'
    }

    It 'records an error when "not found" cannot be confirmed' {
        Mock Test-NemPathMissing { $false }
        $scan = Find-NemSystemWebDll -WindowsDir $WinDir
        # 3 missing Framework files + 3 missing GAC roots, none confirmed.
        @($scan.ScanErrors).Count | Should -Be 6
    }

    It 'records an error when a GAC folder cannot be enumerated' {
        Mock Get-ChildItem { Write-Error 'Access to the path is denied.' }
        $scan = Find-NemSystemWebDll -WindowsDir $WinDir
        @($scan.Files).Count | Should -Be 1
        @($scan.ScanErrors).Count | Should -Be 1
        $scan.ScanErrors[0] | Should -Match 'Access to the path is denied'
    }
}

Describe 'Test-NemPathMissing' {
    It 'is true for a missing file' {
        Test-NemPathMissing -Path (Join-Path $TestDrive 'no-such-file.dll') | Should -BeTrue
    }
    It 'is true for a file in a missing folder' {
        Test-NemPathMissing -Path (Join-Path $TestDrive 'no-such-dir\System.Web.dll') | Should -BeTrue
    }
    It 'is false for a file or folder that exists' {
        Set-Content -LiteralPath (Join-Path $TestDrive 'present.dll') -Value 'x'
        Test-NemPathMissing -Path (Join-Path $TestDrive 'present.dll') | Should -BeFalse
        Test-NemPathMissing -Path $TestDrive | Should -BeFalse
    }
    It 'is false for a path it cannot check' {
        Test-NemPathMissing -Path 'C:\bad|name' | Should -BeFalse
    }
}

Describe 'Test-NemLocalDrivePath' {
    It 'is false for <Name>' -TestCases @(
        @{ Name = 'a UNC path';               Path = '\\fileserver.example\iisconfig' }
        @{ Name = 'a forward-slash UNC path'; Path = '//fileserver.example/iisconfig' }
        @{ Name = 'a relative path';          Path = 'iisconfig' }
        @{ Name = 'a drive without a slash';  Path = 'C:iisconfig' }
        @{ Name = 'an empty path';            Path = '' }
    ) {
        Test-NemLocalDrivePath -Path $Path | Should -BeFalse
    }
    It 'is true for a folder on the system drive' {
        Test-NemLocalDrivePath -Path ([Environment]::GetFolderPath('Windows')) | Should -BeTrue
    }
}

Describe 'Get-NemWorkerState' {
    BeforeAll {
        $script:Start = [datetime]'2026-12-05 08:00'
        function Get-FakeWorker([bool]$ModulesRead, [object[]]$Module, $StartTime = $script:Start, [string]$Note = $null) {
            [pscustomobject]@{ Id = 1234; StartTime = $StartTime; ModulesRead = $ModulesRead; SystemWebModule = $Module; ModuleNote = $Note }
        }
        function Get-FakeLoadedModule([string]$Leaf, [string]$Version, $Created) {
            [pscustomobject]@{
                Path    = 'C:\Windows\Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\' + $Leaf
                Version = $(if ($Version) { [version]$Version } else { $null })
                Created = $Created
            }
        }
    }

    Context 'loaded modules (primary method)' {
        It 'is not stale when System.Web is not loaded yet' {
            $r = Get-NemWorkerState -Worker (Get-FakeWorker $true @()) -OsBuild 14393 -NewestInstallTime ([datetime]'2026-12-09')
            $r.Stale | Should -BeFalse
            $r.Method | Should -Be 'loaded modules'
            $r.Detail | Should -Be 'System.Web not loaded'
        }
        It 'is stale when the loaded System.Web.dll is below the fixed build' {
            $w = Get-FakeWorker $true @(Get-FakeLoadedModule -Leaf 'System.Web.dll' -Version '4.8.4700.0' -Created ([datetime]'2026-07-08'))
            $r = Get-NemWorkerState -Worker $w -OsBuild 14393
            $r.Stale | Should -BeTrue
            $r.Detail | Should -Match '4\.8\.4700\.0 loaded, below the fixed build'
        }
        It 'is stale when an old System.Web.ni.dll is loaded' {
            $w = Get-FakeWorker $true @(Get-FakeLoadedModule -Leaf 'System.Web.ni.dll' -Version '4.8.4700.0' -Created ([datetime]'2026-07-08'))
            (Get-NemWorkerState -Worker $w -OsBuild 14393).Stale | Should -BeTrue
        }
        It 'is stale when the loaded file was installed after the worker started' {
            # The path now holds the patched file; the copy in memory is the old one.
            $w = Get-FakeWorker $true @(Get-FakeLoadedModule -Leaf 'System.Web.dll' -Version '4.8.4813.0' -Created ([datetime]'2026-12-09'))
            $r = Get-NemWorkerState -Worker $w -OsBuild 14393
            $r.Stale | Should -BeTrue
            $r.Detail | Should -Match 'installed after the worker started'
        }
        It 'is not stale when a patched build installed before the worker started is loaded' {
            $w = Get-FakeWorker $true @(Get-FakeLoadedModule -Leaf 'System.Web.dll' -Version '4.8.4813.0' -Created ([datetime]'2026-12-04'))
            $r = Get-NemWorkerState -Worker $w -OsBuild 14393
            $r.Stale | Should -BeFalse
            $r.Detail | Should -Be 'System.Web loaded at a patched build'
        }
        It 'is stale when a loaded module has no usable version, even if installed before the worker started' {
            $w = Get-FakeWorker $true @(Get-FakeLoadedModule -Leaf 'System.Web.ni.dll' -Version $null -Created ([datetime]'2026-12-01'))
            $r = Get-NemWorkerState -Worker $w -OsBuild 14393
            $r.Stale | Should -BeTrue
            $r.Detail | Should -Be 'System.Web.ni.dll loaded but its version or install time could not be read'
        }
        It 'is stale when a patched module''s install time could not be read' {
            $w = Get-FakeWorker $true @(Get-FakeLoadedModule -Leaf 'System.Web.dll' -Version '4.8.4813.0' -Created $null)
            $r = Get-NemWorkerState -Worker $w -OsBuild 14393
            $r.Stale | Should -BeTrue
            $r.Detail | Should -Be 'System.Web.dll loaded but its version or install time could not be read'
        }
        It 'is stale when a loaded module file could not be read at all' {
            $module = Get-FakeLoadedModule -Leaf 'System.Web.dll' -Version $null -Created $null
            $module | Add-Member -NotePropertyName Note -NotePropertyValue 'Access is denied'
            $r = Get-NemWorkerState -Worker (Get-FakeWorker $true @($module)) -OsBuild 14393
            $r.Stale | Should -BeTrue
            $r.Detail | Should -Be 'System.Web.dll loaded but its version or install time could not be read (Access is denied)'
        }
    }

    Context 'start time vs DLL install time (fallback)' {
        It 'is stale when the worker started before the newest install' {
            $r = Get-NemWorkerState -Worker (Get-FakeWorker $false @() -Note '32-bit worker') -OsBuild 14393 -NewestInstallTime ([datetime]'2026-12-09')
            $r.Stale | Should -BeTrue
            $r.Method | Should -Be 'start time vs DLL install time'
            $r.Detail | Should -Match 'modules not readable: 32-bit worker'
        }
        It 'is not stale when the worker started after the newest install' {
            $r = Get-NemWorkerState -Worker (Get-FakeWorker $false @()) -OsBuild 14393 -NewestInstallTime ([datetime]'2026-12-01')
            $r.Stale | Should -BeFalse
        }
        It 'is stale when the start time could not be read' {
            $r = Get-NemWorkerState -Worker (Get-FakeWorker $false @() -StartTime $null) -OsBuild 14393 -NewestInstallTime ([datetime]'2026-12-01')
            $r.Stale | Should -BeTrue
        }
        It 'is not stale when there is no install time to compare' {
            (Get-NemWorkerState -Worker (Get-FakeWorker $false @()) -OsBuild 14393 -NewestInstallTime $null).Stale | Should -BeFalse
        }
    }
}

Describe 'Get-NemModuleFileInfo' {
    BeforeAll { $script:Win = [Environment]::GetFolderPath('Windows') }

    It 'reads the version and install time of a file under the Windows folder' {
        $info = Get-NemModuleFileInfo -Path (Join-Path $Win 'System32\kernel32.dll')
        $info.Version | Should -Not -BeNullOrEmpty
        $info.Created | Should -Not -BeNullOrEmpty
        $info.Note | Should -BeNullOrEmpty
    }
    It 'does not read <Name>' -TestCases @(
        @{ Name = 'a UNC path';                Path = '\\fileserver.example\share\System.Web.dll' }
        @{ Name = 'a path outside Windows';    Path = 'C:\inetpub\wwwroot\bin\System.Web.dll' }
        @{ Name = 'a path escaping with ..';   Path = '{WIN}\..\inetpub\System.Web.dll' }
        @{ Name = 'a sibling folder name';     Path = '{WIN}Old\System.Web.dll' }
    ) {
        Mock Get-Item { throw 'must not be read' }
        $info = Get-NemModuleFileInfo -Path $Path.Replace('{WIN}', $Win)
        $info.Version | Should -BeNullOrEmpty
        $info.Created | Should -BeNullOrEmpty
        $info.Note | Should -Be 'outside the Windows folder; not read'
        Should -Invoke Get-Item -Times 0 -Exactly
    }
    It 'reads the normalised path that was checked' {
        $info = Get-NemModuleFileInfo -Path (Join-Path $Win 'System32\..\System32\kernel32.dll')
        $info.Version | Should -Not -BeNullOrEmpty
        $info.Created | Should -Not -BeNullOrEmpty
    }
    It 'notes why a missing file could not be read' {
        $info = Get-NemModuleFileInfo -Path (Join-Path $Win 'System32\no-such-file-nemesiis.dll')
        $info.Version | Should -BeNullOrEmpty
        $info.Created | Should -BeNullOrEmpty
        $info.Note | Should -Not -BeNullOrEmpty
    }
}

Describe 'Get-NemWorkerProcess (Get-Process mocked)' {
    BeforeAll {
        Mock Get-NemModuleFileInfo { [pscustomobject]@{ Path = $Path; Version = [version]'4.8.4813.0'; Created = [datetime]'2026-12-04' } }
    }
    It 'collects the System.Web modules of a 64-bit worker' {
        Mock Get-Process {
            [pscustomobject]@{ Id = 11; StartTime = [datetime]'2026-12-05'; Modules = @(
                [pscustomobject]@{ ModuleName = 'w3wp.exe'; FileName = 'C:\Windows\System32\inetsrv\w3wp.exe' }
                [pscustomobject]@{ ModuleName = 'System.Web.dll'; FileName = 'C:\x\System.Web.dll' }
                [pscustomobject]@{ ModuleName = 'System.Web.ni.dll'; FileName = 'C:\y\System.Web.ni.dll' }
                [pscustomobject]@{ ModuleName = 'System.Web.Extensions.dll'; FileName = 'C:\x\System.Web.Extensions.dll' }
            ) }
        }
        $w = @(Get-NemWorkerProcess)
        $w.Count | Should -Be 1
        $w[0].ModulesRead | Should -BeTrue
        @($w[0].SystemWebModule).Count | Should -Be 2
    }
    It 'does not trust the module list of a 32-bit worker' {
        Mock Get-Process {
            [pscustomobject]@{ Id = 12; StartTime = [datetime]'2026-12-05'; Modules = @(
                [pscustomobject]@{ ModuleName = 'w3wp.exe'; FileName = 'C:\Windows\SysWOW64\inetsrv\w3wp.exe' }
                [pscustomobject]@{ ModuleName = 'wow64.dll'; FileName = 'C:\Windows\System32\wow64.dll' }
            ) }
        }
        $w = @(Get-NemWorkerProcess)
        $w[0].ModulesRead | Should -BeFalse
        $w[0].ModuleNote | Should -Be '32-bit worker'
    }
}

Describe 'Get-NemVerdict precedence' {
    It '<Name>' -TestCases @(
        @{ Name = '1. out of scope wins over everything'; InScope = $false; NoFixOs = $true;  Dll = 1; Need = 1; Unknown = 0; Incomplete = $true;  Stale = $true;  Verdict = 'NOT_AFFECTED_PLATFORM';   Code = 0 }
        @{ Name = '2. no-fix OS wins over vulnerable';   InScope = $true;  NoFixOs = $true;  Dll = 1; Need = 1; Unknown = 0; Incomplete = $false; Stale = $false; Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2 }
        @{ Name = '3. vulnerable wins over unknown';     InScope = $true;  NoFixOs = $false; Dll = 3; Need = 1; Unknown = 1; Incomplete = $false; Stale = $true;  Verdict = 'VULNERABLE_UNPATCHED';    Code = 1 }
        @{ Name = '3. vulnerable wins over incomplete scan'; InScope = $true; NoFixOs = $false; Dll = 2; Need = 1; Unknown = 0; Incomplete = $true; Stale = $false; Verdict = 'VULNERABLE_UNPATCHED'; Code = 1 }
        @{ Name = '4. incomplete scan is unknown';       InScope = $true;  NoFixOs = $false; Dll = 2; Need = 0; Unknown = 0; Incomplete = $true;  Stale = $false; Verdict = 'UNKNOWN';                 Code = 3 }
        @{ Name = '4. no DLL found is unknown';          InScope = $true;  NoFixOs = $false; Dll = 0; Need = 0; Unknown = 0; Incomplete = $false; Stale = $false; Verdict = 'UNKNOWN';                 Code = 3 }
        @{ Name = '4. unknown wins over stale worker';   InScope = $true;  NoFixOs = $false; Dll = 2; Need = 0; Unknown = 1; Incomplete = $false; Stale = $true;  Verdict = 'UNKNOWN';                 Code = 3 }
        @{ Name = '5. stale worker on patched disk';     InScope = $true;  NoFixOs = $false; Dll = 2; Need = 0; Unknown = 0; Incomplete = $false; Stale = $true;  Verdict = 'PATCHED_PENDING_RESTART'; Code = 4 }
        @{ Name = '6. all patched, no stale worker';     InScope = $true;  NoFixOs = $false; Dll = 1; Need = 0; Unknown = 0; Incomplete = $false; Stale = $false; Verdict = 'PATCHED';                 Code = 0 }
    ) {
        $r = Get-NemVerdict -InScope $InScope -NoFixOs $NoFixOs -DllCount $Dll -NeedFixCount $Need -UnknownCount $Unknown -ScanIncomplete $Incomplete -StaleWorker $Stale -OsState 'PATCHED'
        $r.Verdict | Should -Be $Verdict
        $r.Code | Should -Be $Code
    }

    It 'notes unpatched DLLs when out of scope' {
        $r = Get-NemVerdict -InScope $false -NoFixOs $false -DllCount 2 -NeedFixCount 1
        $r.Reason | Should -Match '1 unpatched System.Web.dll'
    }

    It 'explains an incomplete scan in the reason' {
        (Get-NemVerdict -InScope $true -DllCount 2 -ScanIncomplete $true).Reason | Should -Match 'scan incomplete'
    }
}

Describe 'Get-NemKbAdvice (from the fix table)' {
    It '<Os>: needing <Need> with <Have> installed -> <Expected>' -TestCases @(
        @{ Os = 'Server 2025 / Win11 24H2'; OsBuild = 26100; Is26H2 = $false; Need = @('4.8.1');  Have = @('3.5', '4.8.1');  Expected = 'December 2026 KB5137282 or any later cumulative update for .NET Framework 3.5 + 4.8.1' }
        @{ Os = 'Win11 25H2';               OsBuild = 26200; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.8.1');  Expected = 'December 2026 KB5137282 or any later cumulative update for .NET Framework 3.5 + 4.8.1' }
        @{ Os = 'Win11 26H2';               OsBuild = 26300; Is26H2 = $true;  Need = @('4.8.1');  Have = @('4.8.1');         Expected = 'December 2026 KB5137299 or any later cumulative update for .NET Framework 3.5 + 4.8.1' }
        @{ Os = 'Win11 26H2 (release unread)'; OsBuild = 26300; Is26H2 = $false; Need = @('3.5'); Have = @('3.5', '4.8.1');  Expected = 'December 2026 KB5137299 or any later cumulative update for .NET Framework 3.5 + 4.8.1' }
        @{ Os = 'Win11 26H1, 4.8.1';        OsBuild = 28000; Is26H2 = $false; Need = @('4.8.1');  Have = @('4.8.1');         Expected = 'December 2026 KB5137297 or any later cumulative update for .NET Framework 4.8.1' }
        @{ Os = 'Win11 26H1, 3.5';          OsBuild = 28000; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.8.1');  Expected = 'December 2026 KB5138063 or any later cumulative update for .NET Framework 3.5' }
        @{ Os = 'Win11 26H1, both';         OsBuild = 28000; Is26H2 = $false; Need = @('3.5', '4.8.1'); Have = @('3.5', '4.8.1'); Expected = 'December 2026 KB5137297 or any later cumulative update for .NET Framework 4.8.1; December 2026 KB5138063 or any later cumulative update for .NET Framework 3.5' }
        @{ Os = 'Win11 23H2';               OsBuild = 22631; Is26H2 = $false; Need = @('4.8.1');  Have = @('4.8.1');         Expected = "December 2026 KB5137286 or any later cumulative update for .NET Framework 3.5 + 4.8.1 (listed by MSRC; Microsoft's KB page may not be updated yet)" }
        @{ Os = 'Server 2022, 4.8.1';       OsBuild = 20348; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.8.1');  Expected = 'December 2026 KB5137284 or any later cumulative update for .NET Framework 3.5 + 4.8.1' }
        @{ Os = 'Server 2022, 4.8';         OsBuild = 20348; Is26H2 = $false; Need = @('4.8');    Have = @('4.8');           Expected = 'December 2026 KB5137287 or any later cumulative update for .NET Framework 3.5 + 4.8' }
        @{ Os = 'Win10 22H2, 4.8';          OsBuild = 19045; Is26H2 = $false; Need = @('4.8');    Have = @('4.8');           Expected = 'December 2026 KB5137288 or any later cumulative update for .NET Framework 3.5 + 4.8' }
        @{ Os = 'Win10 21H2, 4.8';          OsBuild = 19044; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.8');    Expected = 'December 2026 KB5137288 or any later cumulative update for .NET Framework 3.5 + 4.8' }
        @{ Os = 'Win10 22H2, 4.8.1';        OsBuild = 19045; Is26H2 = $false; Need = @('4.8.1');  Have = @('4.8.1');         Expected = 'December 2026 KB5137285 or any later cumulative update for .NET Framework 3.5 + 4.8.1' }
        @{ Os = 'Server 2019, 4.8';         OsBuild = 17763; Is26H2 = $false; Need = @('4.8');    Have = @('4.8');           Expected = 'December 2026 KB5137289 or any later cumulative update for .NET Framework 3.5 + 4.8' }
        @{ Os = 'Server 2019, 4.8 + 3.5';   OsBuild = 17763; Is26H2 = $false; Need = @('3.5', '4.8'); Have = @('3.5', '4.8'); Expected = 'December 2026 KB5137289 or any later cumulative update for .NET Framework 3.5 + 4.8' }
        @{ Os = 'Server 2019, only 3.5 unpatched'; OsBuild = 17763; Is26H2 = $false; Need = @('3.5'); Have = @('3.5', '4.8'); Expected = 'December 2026 KB5137289 or any later cumulative update for .NET Framework 3.5 + 4.8' }
        @{ Os = 'Server 2019, 4.7.2';       OsBuild = 17763; Is26H2 = $false; Need = @('4.6.2-4.7.2'); Have = @('4.6.2-4.7.2'); Expected = 'December 2026 KB5137290 or any later cumulative update for .NET Framework 3.5 + 4.6.2-4.7.2' }
        @{ Os = 'Server 2019, 4.7.2 + 3.5'; OsBuild = 17763; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.6.2-4.7.2'); Expected = 'December 2026 KB5137290 or any later cumulative update for .NET Framework 3.5 + 4.6.2-4.7.2' }
        @{ Os = 'Server 2016, 4.8';         OsBuild = 14393; Is26H2 = $false; Need = @('4.8');    Have = @('4.8');           Expected = 'December 2026 KB5137295 or any later cumulative update for .NET Framework 4.8' }
        @{ Os = 'Server 2016, 4.7.2';       OsBuild = 14393; Is26H2 = $false; Need = @('4.6.2-4.7.2'); Have = @('4.6.2-4.7.2'); Expected = 'December 2026 KB5134786 or any later cumulative update for .NET Framework 3.5 + 4.6.2-4.7.2' }
        @{ Os = 'Server 2016, 4.8 + 3.5';   OsBuild = 14393; Is26H2 = $false; Need = @('3.5', '4.8'); Have = @('3.5', '4.8'); Expected = 'December 2026 KB5137295 or any later cumulative update for .NET Framework 4.8; December 2026 KB5134786 or any later cumulative update for .NET Framework 3.5 + 4.6.2-4.7.2' }
    ) {
        Get-NemKbAdvice -OsBuild $OsBuild -Is26H2 $Is26H2 -Family $Need -InstalledFamily $Have | Should -Be $Expected
    }

    It 'names both Server 2019 KBs when no .NET 4.x family was found' {
        Get-NemKbAdvice -OsBuild 17763 -Is26H2 $false -Family @('3.5') -InstalledFamily @('3.5') |
            Should -Be 'December 2026 KB5137289 or KB5137290 or any later cumulative update for .NET Framework 3.5 + 4.8 or 3.5 + 4.6.2-4.7.2, matching the installed .NET 4.x'
    }
    It 'says no fix for Server 2012 R2' {
        Get-NemKbAdvice -OsBuild 9600 -Is26H2 $false -Family @('4.8') -InstalledFamily @('4.8') | Should -Match 'No fix published'
    }
    It 'points to Windows Update for an OS with no listed KB (Win11 22H2)' {
        Get-NemKbAdvice -OsBuild 22621 -Is26H2 $false -Family @('4.8.1') -InstalledFamily @('4.8.1') | Should -Match 'No KB listed for OS build 22621'
    }
    It 'advises upgrading .NET 4.5.2 or older' {
        Get-NemKbAdvice -OsBuild 20348 -Is26H2 $false -Family @('4.0-4.5.2') -InstalledFamily @('4.0-4.5.2') |
            Should -Be '.NET 4.5.2 or older gets no fix: install .NET Framework 4.8/4.8.1'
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
    It 'shortens only the reason, so the verdict and date always fit in 255 characters' {
        $value = Format-NemUdfValue -Verdict 'PATCHED_PENDING_RESTART' -Reason ('x' * 400) -Date ([datetime]'2026-12-09')
        $value.Length | Should -Be 255
        $value | Should -BeLike 'PATCHED_PENDING_RESTART | xxx*'
        $value | Should -BeLike '*x | 2026-12-09'
    }
    It 'leaves a value of exactly 255 characters alone' {
        $reason = 'y' * (255 - 'PATCHED | '.Length - ' | 2026-12-09'.Length)
        $value = Format-NemUdfValue -Verdict 'PATCHED' -Reason $reason -Date ([datetime]'2026-12-09')
        $value.Length | Should -Be 255
        $value | Should -Be ('PATCHED | ' + $reason + ' | 2026-12-09')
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

Describe 'Staged update detection (PendingFileRenameOperations pairs)' {
    It 'is true when System.Web.dll is the destination of a rename (<Name>)' -TestCases @(
        @{ Name = 'plain';              Entry = @('\??\C:\Windows\WinSxS\Temp\PendingRenames\a1b2.dll', '\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll') }
        @{ Name = 'replace flag, upper'; Entry = @('\??\C:\Windows\WinSxS\Temp\PendingRenames\a1b2.cdf-ms', '!\??\C:\WINDOWS\MICROSOFT.NET\FRAMEWORK\V2.0.50727\SYSTEM.WEB.DLL') }
        @{ Name = 'second pair';        Entry = @('\??\C:\Temp\a.tmp', '', '\??\C:\Windows\Temp\b.tmp', '!\??\C:\Windows\assembly\GAC_64\System.Web\2.0.0.0__b03f5f7f11d50a3a\system.web.dll') }
    ) {
        Test-NemStagedSystemWeb -Entry $Entry | Should -BeTrue
    }

    It 'is false when System.Web.dll is only deleted (<Name>)' -TestCases @(
        @{ Name = 'delete';            Entry = @('\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll', '') }
        @{ Name = 'delete then other'; Entry = @('\??\C:\x\System.Web.dll', '', '\??\C:\Temp\a.tmp', '\??\C:\Temp\b.tmp') }
        @{ Name = 'odd count';         Entry = @('\??\C:\Temp\a.tmp', '\??\C:\Temp\b.tmp', '\??\C:\x\System.Web.dll') }
    ) {
        Test-NemStagedSystemWeb -Entry $Entry | Should -BeFalse
    }

    It 'is false for files that only start with System.Web' {
        $entries = @(
            '\??\C:\t\1', '\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.Extensions.dll',
            '\??\C:\t\2', '\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll.mui'
        )
        Test-NemStagedSystemWeb -Entry $entries | Should -BeFalse
    }

    It 'is false when the value is missing (<Name>)' -TestCases @(
        @{ Name = 'null';  Entry = $null }
        @{ Name = 'empty'; Entry = @() }
    ) {
        Test-NemStagedSystemWeb -Entry $Entry | Should -BeFalse
    }

    It 'ConvertTo-NemRenamePair pairs sources with destinations and strips "!"' {
        $pairs = @(ConvertTo-NemRenamePair -Entry @('\??\a', '!\??\b', '\??\c', ''))
        $pairs.Count | Should -Be 2
        $pairs[0].Destination | Should -Be '\??\b'
        $pairs[1].Source | Should -Be '\??\c'
        $pairs[1].Destination | Should -Be ''
    }

    It 'Get-NemPendingFileRename returns nothing when the registry value is absent' {
        Mock Get-ItemProperty { $null }
        @(Get-NemPendingFileRename).Count | Should -Be 0
    }

    It 'Get-NemPendingFileRename returns each entry when the value is present' {
        Mock Get-ItemProperty {
            [pscustomobject]@{ PendingFileRenameOperations = @('\??\C:\t\new.tmp', '\??\C:\x\System.Web.dll') }
        }
        $entries = @(Get-NemPendingFileRename)
        $entries.Count | Should -Be 2
        Test-NemStagedSystemWeb -Entry $entries | Should -BeTrue
    }

    It 'Get-NemPendingReboot uses the entries it is given instead of reading them again' {
        Mock Get-NemPendingFileRename { throw 'must not be read here' }
        Mock Test-Path { $false }
        @(Get-NemPendingReboot -PendingFileRename @('\??\a', '')) | Should -Be @('PendingFileRenameOperations')
        @(Get-NemPendingReboot -PendingFileRename @()).Count | Should -Be 0
    }
}

Describe 'Invoke-NemMain (all host access mocked)' {
    BeforeAll {
        # Nothing here touches the real registry, IIS or file system.
        Mock Open-NemCentraStageKey { throw 'Test touched the real registry' }
        Mock Get-NemOsInfo {
            [pscustomobject]@{ Caption = 'Test Server'; Build = 17763; Ubr = 9625; Release = '1809'; InstallationType = 'Server'; IsServer = $true }
        }
        Mock Get-NemIisInfo {
            [pscustomobject]@{
                Present = $true; Status = 'Running'; MajorVersion = 10; ConfigRead = $true; ConfigSource = 'local'; ConfigNote = $null
                Pools = @([pscustomobject]@{ Name = 'AppPool1'; Runtime = 'v4.0'; Managed = $true })
            }
        }
        Mock Get-NemProductInfo { [pscustomobject]@{ Exchange = $false; SharePoint = $false } }
        Mock Get-NemPendingReboot { }
        Mock Get-NemKernelVersion { }
        Mock Write-NemUdf { 'UDF {0}: mocked' -f $Number }

        # LastWriteTime is the build date, CreationTime the install date.
        function Get-FakeSystemWebDll([string]$Path, [int[]]$Parts, [datetime]$Built = '2026-07-08', [datetime]$Installed = '2026-07-09') {
            [pscustomobject]@{
                FullName      = $Path
                LastWriteTime = $Built
                CreationTime  = $Installed
                VersionInfo   = [pscustomobject]@{
                    FileMajorPart = $Parts[0]; FileMinorPart = $Parts[1]; FileBuildPart = $Parts[2]; FilePrivatePart = $Parts[3]
                }
            }
        }
        $script:Fx64 = 'C:\Windows\Microsoft.NET\Framework64'
        $script:SavedEnv = @{ UDFNumber = $env:UDFNumber; FailOnAlert = $env:FailOnAlert; AlertOnNoFix = $env:AlertOnNoFix; NemesIISConfigUrl = $env:NemesIISConfigUrl }
    }
    AfterAll {
        $env:UDFNumber = $SavedEnv.UDFNumber
        $env:FailOnAlert = $SavedEnv.FailOnAlert
        $env:AlertOnNoFix = $SavedEnv.AlertOnNoFix
        $env:NemesIISConfigUrl = $SavedEnv.NemesIISConfigUrl
    }
    BeforeEach {
        $env:UDFNumber = ' "25" '
        $env:FailOnAlert = ''
        $env:AlertOnNoFix = ''
        $env:NemesIISConfigUrl = ''
        Mock Get-NemPendingFileRename { }
        Mock Get-NemWorkerProcess { }
        # Two July-build copies: 4.8 and 3.5, both below the Server 2019 fixed builds.
        Mock Find-NemSystemWebDll {
            [pscustomobject]@{
                Files = @(
                    Get-FakeSystemWebDll "$Fx64\v4.0.30319\System.Web.dll" @(4, 8, 4700, 0)
                    Get-FakeSystemWebDll "$Fx64\v2.0.50727\System.Web.dll" @(2, 0, 50727, 9000)
                )
                ScanErrors = @()
            }
        }
    }

    It 'reports VULNERABLE_UNPATCHED with the KB for the installed family and exits 1' {
        $run = Invoke-NemMain -Detailed $false
        $status = @($run.Lines | Where-Object { $_ -like 'STATUS=*' })
        $status.Count | Should -Be 1
        $status[0] | Should -Be 'STATUS=VULNERABLE_UNPATCHED - 2 of 2 System.Web.dll below the fixed build; install and restart: December 2026 KB5137289 or any later cumulative update for .NET Framework 3.5 + 4.8'
        $run.ExitCode | Should -Be 1
    }

    It 'reads PendingFileRenameOperations once and passes it to the reboot check' {
        Mock Get-NemPendingFileRename { '\??\C:\t\a.tmp'; '' }
        $null = Invoke-NemMain -Detailed $false
        Should -Invoke Get-NemPendingFileRename -Times 1 -Exactly
        Should -Invoke Get-NemPendingReboot -Times 1 -Exactly -ParameterFilter { @($PendingFileRename).Count -eq 2 }
    }

    It 'writes the UDF once, with the trimmed number, and reports it in the diagnostic' {
        $run = Invoke-NemMain -Detailed $false
        Should -Invoke Write-NemUdf -Times 1 -Exactly -ParameterFilter { $Number -eq 25 -and $Value -like 'VULNERABLE_UNPATCHED | *' }
        $run.Lines | Should -Contain 'Note          : UDF 25: mocked'
    }

    It 'keeps VULNERABLE when only one of two old copies has a staged replacement' {
        Mock Get-NemPendingFileRename { '\??\C:\Windows\WinSxS\Temp\PendingRenames\x.dll'; "!\??\$Fx64\v4.0.30319\System.Web.dll" }
        $run = Invoke-NemMain -Detailed $false
        ($run.Lines | Where-Object { $_ -like 'STATUS=*' }) |
            Should -BeLike 'STATUS=VULNERABLE_UNPATCHED - 2 of 2 System.Web.dll below the fixed build (update may be staged - restart first); install and restart: December 2026 KB5137289*'
        $run.Lines | Should -Contain 'Note          : Update appears staged: System.Web.dll replacement pending restart'
        Should -Invoke Write-NemUdf -Times 1 -Exactly -ParameterFilter { $Value -like '*(update may be staged - restart first)*' }
        $run.ExitCode | Should -Be 1
    }

    It 'does not flag staging when System.Web.dll is only being deleted' {
        Mock Get-NemPendingFileRename { "\??\$Fx64\v4.0.30319\System.Web.dll"; '' }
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

    Context 'patched host' {
        BeforeEach {
            # Patched copies: built Dec 3-4 (LastWriteTime), installed Dec 9 (CreationTime).
            Mock Find-NemSystemWebDll {
                [pscustomobject]@{
                    Files = @(
                        Get-FakeSystemWebDll "$Fx64\v4.0.30319\System.Web.dll" @(4, 8, 4813, 0) -Built '2026-12-03' -Installed '2026-12-09 03:00'
                        Get-FakeSystemWebDll "$Fx64\v2.0.50727\System.Web.dll" @(2, 0, 50727, 9077) -Built '2026-12-04' -Installed '2026-12-09 03:00'
                    )
                    ScanErrors = @()
                }
            }
        }

        It 'uses the install time, not the build date: a worker started Dec 5 is stale' {
            Mock Get-NemWorkerProcess { [pscustomobject]@{ Id = 1; StartTime = [datetime]'2026-12-05'; ModulesRead = $false; SystemWebModule = @(); ModuleNote = 'Access is denied' } }
            $run = Invoke-NemMain -Detailed $true
            $run.ExitCode | Should -Be 4
            ($run.Lines -join "`n") | Should -Match 'checked by start time vs DLL install time'
            ($run.Lines -join "`n") | Should -Match 'PID 1: started before the newest System.Web.dll was installed'
        }

        It 'is PATCHED when the worker started after the install, even though the build date is older' {
            Mock Get-NemWorkerProcess { [pscustomobject]@{ Id = 2; StartTime = [datetime]'2026-12-09 04:00'; ModulesRead = $false; SystemWebModule = @(); ModuleNote = $null } }
            (Invoke-NemMain -Detailed $true).ExitCode | Should -Be 0
        }

        It 'prefers loaded modules: an old System.Web.dll in memory means PATCHED_PENDING_RESTART' {
            Mock Get-NemWorkerProcess {
                [pscustomobject]@{ Id = 3; StartTime = [datetime]'2026-12-10'; ModulesRead = $true; ModuleNote = $null
                    SystemWebModule = @([pscustomobject]@{ Path = "C:\Windows\assembly\NativeImages_v4.0.30319_64\System.Web\abc\System.Web.ni.dll"; Version = [version]'4.8.4700.0'; Created = [datetime]'2026-07-09' }) }
            }
            $run = Invoke-NemMain -Detailed $true
            $run.ExitCode | Should -Be 4
            ($run.Lines -join "`n") | Should -Match 'checked by loaded modules'
        }

        It 'is PATCHED when a worker has not loaded System.Web, even if it started before the install' {
            Mock Get-NemWorkerProcess { [pscustomobject]@{ Id = 4; StartTime = [datetime]'2026-12-01'; ModulesRead = $true; SystemWebModule = @(); ModuleNote = $null } }
            $run = Invoke-NemMain -Detailed $true
            $run.ExitCode | Should -Be 0
            ($run.Lines -join "`n") | Should -Match 'PID 4: System.Web not loaded'
        }

        It 'is UNKNOWN when the GAC scan was incomplete and nothing vulnerable was found' {
            Mock Find-NemSystemWebDll {
                [pscustomobject]@{
                    Files = @(Get-FakeSystemWebDll "$Fx64\v4.0.30319\System.Web.dll" @(4, 8, 4813, 0) -Installed '2026-12-09')
                    ScanErrors = @('C:\Windows\Microsoft.NET\assembly\GAC_64\System.Web: Access to the path is denied.')
                }
            }
            $run = Invoke-NemMain -Detailed $true
            $run.ExitCode | Should -Be 3
            ($run.Lines | Where-Object { $_ -like 'STATUS=*' }) | Should -BeLike 'STATUS=UNKNOWN - System.Web.dll scan incomplete*'
            ($run.Lines -join "`n") | Should -Match 'Note          : System.Web.dll scan incomplete: 1 location'
        }
    }

    It 'is still VULNERABLE_UNPATCHED when the scan was incomplete but a vulnerable copy was found' {
        Mock Find-NemSystemWebDll {
            [pscustomobject]@{
                Files = @(Get-FakeSystemWebDll "$Fx64\v4.0.30319\System.Web.dll" @(4, 8, 4700, 0))
                ScanErrors = @('GAC_64: Access to the path is denied.')
            }
        }
        (Invoke-NemMain -Detailed $true).ExitCode | Should -Be 1
    }

    It 'treats IIS as in scope with a note when the shared configuration is on a network path' {
        Mock Get-NemIisInfo {
            [pscustomobject]@{
                Present = $true; Status = 'Running'; MajorVersion = 10; ConfigRead = $false; Pools = @()
                ConfigSource = 'shared configuration: \\fileserver.example\iisconfig\applicationHost.config'
                ConfigNote = 'shared configuration on a network path; not read'
            }
        }
        $run = Invoke-NemMain -Detailed $false
        ($run.Lines | Where-Object { $_ -like 'STATUS=*' }) | Should -BeLike 'STATUS=VULNERABLE_UNPATCHED*'
        $run.Lines | Should -Contain 'In scope      : yes'
        $run.Lines | Should -Contain 'IIS config    : shared configuration: \\fileserver.example\iisconfig\applicationHost.config'
        $run.Lines | Should -Contain 'Note          : shared configuration on a network path; not read'
    }
}

Describe 'Status codes are stable' {
    # A Datto filter and past records depend on these numbers.
    It '<Verdict> is code <Code>' -TestCases @(
        @{ Verdict = 'PATCHED';                   Code = 0; In = @{ InScope = $true; DllCount = 1; OsState = 'PATCHED' } }
        @{ Verdict = 'NOT_AFFECTED_PLATFORM';     Code = 0; In = @{ InScope = $false } }
        @{ Verdict = 'VULNERABLE_UNPATCHED';      Code = 1; In = @{ InScope = $true; DllCount = 1; NeedFixCount = 1; OsState = 'PATCHED' } }
        @{ Verdict = 'NO_FIX_AVAILABLE_REVIEW';   Code = 2; In = @{ InScope = $true; NoFixOs = $true } }
        @{ Verdict = 'UNKNOWN';                   Code = 3; In = @{ InScope = $true; DllCount = 0; OsState = 'PATCHED' } }
        @{ Verdict = 'PATCHED_PENDING_RESTART';   Code = 4; In = @{ InScope = $true; DllCount = 1; StaleWorker = $true; OsState = 'PATCHED' } }
        @{ Verdict = 'PENDING_REBOOT';            Code = 5; In = @{ InScope = $true; DllCount = 1; OsState = 'VULNERABLE'; OsStaged = $true } }
        @{ Verdict = 'UNVERIFIED';                Code = 6; In = @{ InScope = $true; DllCount = 1; OsState = 'UNVERIFIED' } }
        @{ Verdict = 'UNPATCHABLE_NO_VENDOR_FIX'; Code = 7; In = @{ InScope = $true; NoFixOs = $true; AspNetConfirmed = $true } }
        @{ Verdict = 'OS_BUILD_BEHIND_NO_ASPNET'; Code = 8; In = @{ InScope = $false; IisPresent = $true; OsState = 'VULNERABLE' } }
    ) {
        $r = Get-NemVerdict @In
        $r.Verdict | Should -Be $Verdict
        $r.Code | Should -Be $Code
    }

    It 'never reports PATCHED when the OS state is missing or not PATCHED ("<State>")' -TestCases @(
        @{ State = '' }, @{ State = 'UNVERIFIED' }, @{ State = 'UNKNOWN' }, @{ State = 'VULNERABLE' }
    ) {
        (Get-NemVerdict -InScope $true -DllCount 1 -OsState $State).Verdict | Should -Not -Be 'PATCHED'
        (Get-NemVerdict -InScope $true -DllCount 1).Verdict | Should -Be 'UNVERIFIED'
    }

    It 'the new codes raise a Datto alert; AlertOnNoFix=false only silences the no-fix ones' {
        foreach ($case in @('PENDING_REBOOT', 5), @('UNVERIFIED', 6), @('UNPATCHABLE_NO_VENDOR_FIX', 7), @('OS_BUILD_BEHIND_NO_ASPNET', 8)) {
            Get-NemExitCode -Verdict $case[0] -Code $case[1] -Detailed $false -AlertOnNoFix $true | Should -Be 1
        }
        Get-NemExitCode -Verdict 'UNPATCHABLE_NO_VENDOR_FIX' -Code 7 -Detailed $false -AlertOnNoFix $false | Should -Be 0
        Get-NemExitCode -Verdict 'PENDING_REBOOT' -Code 5 -Detailed $false -AlertOnNoFix $false | Should -Be 1
    }
}

Describe 'Get-NemOsBuildState' {
    BeforeAll {
        Mock Test-NemHotpatch { $false }
        Mock Test-NemHotpatchEnrolled { $false }
    }

    It 'build <Build>.<Ubr> (<Type>) is <State>' -TestCases @(
        @{ Build = 14393; Ubr = 9783;  Type = 'Server';      State = 'VULNERABLE' }
        @{ Build = 14393; Ubr = 9784;  Type = 'Server';      State = 'PATCHED' }
        @{ Build = 17763; Ubr = 9624;  Type = 'Server';      State = 'VULNERABLE' }
        @{ Build = 17763; Ubr = 9625;  Type = 'Server Core'; State = 'PATCHED' }
        @{ Build = 17763; Ubr = 9625;  Type = 'Client';      State = 'PATCHED' }
        @{ Build = 19044; Ubr = 7942;  Type = 'Client';      State = 'VULNERABLE' }
        @{ Build = 19044; Ubr = 7943;  Type = 'Client';      State = 'PATCHED' }
        @{ Build = 19045; Ubr = 7942;  Type = 'Client';      State = 'VULNERABLE' }
        @{ Build = 19045; Ubr = 7943;  Type = 'Client';      State = 'PATCHED' }
        @{ Build = 20348; Ubr = 6018;  Type = 'Server';      State = 'VULNERABLE' }
        @{ Build = 20348; Ubr = 6019;  Type = 'Server';      State = 'PATCHED' }
        @{ Build = 20348; Ubr = 7000;  Type = 'Server';      State = 'PATCHED' }
        @{ Build = 26100; Ubr = 34034; Type = 'Server';      State = 'PATCHED' }
        @{ Build = 26100; Ubr = 34033; Type = 'Server Core'; State = 'VULNERABLE' }
        @{ Build = 26100; Ubr = 10250; Type = 'Client';      State = 'VULNERABLE' }
        @{ Build = 26100; Ubr = 10251; Type = 'Client';      State = 'PATCHED' }
        @{ Build = 26100; Ubr = 34034; Type = '';            State = 'UNVERIFIED' }
        @{ Build = 26200; Ubr = 10250; Type = 'Client';      State = 'VULNERABLE' }
        @{ Build = 26200; Ubr = 10251; Type = 'Client';      State = 'PATCHED' }
        @{ Build = 26300; Ubr = 10250; Type = 'Client';      State = 'VULNERABLE' }
        @{ Build = 26300; Ubr = 10251; Type = 'Client';      State = 'PATCHED' }
        @{ Build = 28000; Ubr = 3781;  Type = 'Client';      State = 'VULNERABLE' }
        @{ Build = 28000; Ubr = 3782;  Type = 'Client';      State = 'PATCHED' }
        @{ Build = 22631; Ubr = 99999; Type = 'Client';      State = 'UNVERIFIED' }
        @{ Build = 20348; Ubr = $null; Type = 'Server';      State = 'UNKNOWN' }
        @{ Build = 0;     Ubr = $null; Type = 'Server';      State = 'UNKNOWN' }
        @{ Build = 9600;  Ubr = 22000; Type = 'Server';      State = 'NO_FIX' }
    ) {
        (Get-NemOsBuildState -OsBuild $Build -Ubr $Ubr -InstallationType $Type).State | Should -Be $State
    }

    It 'a minimum that is not confirmed (null) is UNVERIFIED' {
        $table = Get-NemBuiltInTable
        $table.OsBuild.'20348'.MinimumUbr = $null
        (Get-NemOsBuildState -OsBuild 20348 -Ubr 99999 -InstallationType 'Server' -FixTable $table).State | Should -Be 'UNVERIFIED'
    }

    It '<Build> <Type> at <Ubr>, enrolled <Enrolled>, installed hotpatch <Proof>: <State>' -TestCases @(
        @{ Build = 26100; Type = 'Server'; Ubr = 33922; Enrolled = $true;  Proof = $true;  State = 'PATCHED' }
        @{ Build = 26100; Type = 'Server'; Ubr = 33923; Enrolled = $true;  Proof = $true;  State = 'PATCHED' }
        @{ Build = 26100; Type = 'Server'; Ubr = 33921; Enrolled = $true;  Proof = $true;  State = 'VULNERABLE' }
        @{ Build = 26100; Type = 'Server'; Ubr = 33922; Enrolled = $true;  Proof = $false; State = 'VULNERABLE' }
        @{ Build = 26100; Type = 'Server'; Ubr = 33922; Enrolled = $false; Proof = $true;  State = 'VULNERABLE' }
        @{ Build = 26100; Type = 'Server'; Ubr = 34029; Enrolled = $false; Proof = $true;  State = 'VULNERABLE' }
        @{ Build = 26100; Type = 'Server'; Ubr = 34034; Enrolled = $false; Proof = $false; State = 'PATCHED' }
        @{ Build = 26100; Type = 'Client'; Ubr = 10187; Enrolled = $true;  Proof = $true;  State = 'PATCHED' }
        @{ Build = 26200; Type = 'Client'; Ubr = 10187; Enrolled = $true;  Proof = $true;  State = 'PATCHED' }
        @{ Build = 26300; Type = 'Client'; Ubr = 10191; Enrolled = $true;  Proof = $true;  State = 'PATCHED' }
        @{ Build = 26300; Type = 'Client'; Ubr = 10191; Enrolled = $false; Proof = $true;  State = 'VULNERABLE' }
        @{ Build = 26300; Type = 'Client'; Ubr = 10186; Enrolled = $true;  Proof = $true;  State = 'VULNERABLE' }
        @{ Build = 28000; Type = 'Client'; Ubr = 3781;  Enrolled = $true;  Proof = $true;  State = 'VULNERABLE' }
    ) {
        Mock Test-NemHotpatch { $Proof }
        Mock Test-NemHotpatchEnrolled { $Enrolled }
        (Get-NemOsBuildState -OsBuild $Build -Ubr $Ubr -InstallationType $Type).State | Should -Be $State
    }

    It 'says why the hotpatch minimum was not used' {
        $r = Get-NemOsBuildState -OsBuild 26100 -Ubr 33922 -InstallationType 'Server'
        $r.Note | Should -Match 'enrollment not confirmed.*standard minimum used'
        $r.Required | Should -Match '34034'
        $r.Kb | Should -Match 'KB5143580.*; or hotpatch 10\.0\.26100\.33922 \(KB5143588\) or any later hotpatch'
        Mock Test-NemHotpatchEnrolled { $true }
        (Get-NemOsBuildState -OsBuild 26100 -Ubr 34029 -InstallationType 'Server').Note | Should -Match 'not an installed hotpatch: standard minimum used'
    }

    It 'names no KB for a raised hotpatch minimum it has no KB for' {
        $table = Get-NemBuiltInTable
        $table.OsBuild.'26300'.Hotpatch.MinimumUbr = 10200
        (Get-NemOsBuildState -OsBuild 26300 -Ubr 10191 -InstallationType 'Client' -FixTable $table).Kb | Should -Match 'hotpatch 10\.0\.26300\.10200 or any later hotpatch'
    }

    It 'kernel file <Kernel> over a running 20348.6016 means fix on disk: <Expected>' -TestCases @(
        @{ Kernel = '10.0.20348.6019'; Expected = $true }
        @{ Kernel = '10.0.20348.6016'; Expected = $false }
        @{ Kernel = '10.0.26100.9999'; Expected = $false }
        @{ Kernel = $null;             Expected = $false }
    ) {
        (Get-NemOsBuildState -OsBuild 20348 -Ubr 6016 -InstallationType 'Server' -KernelVersion $Kernel).FixOnDisk | Should -Be $Expected
    }
}

Describe 'Test-NemHotpatch (component store and Get-HotFix mocked)' {
    BeforeEach {
        $script:PackageState = 112
        Mock Get-HotFix { }
        Mock Get-ChildItem { }
        Mock Get-ItemProperty { [pscustomobject]@{ CurrentState = $script:PackageState } }
    }
    It 'accepts the KB from Get-HotFix' {
        Mock Get-HotFix { [pscustomobject]@{ HotFixID = 'KB5143588' } }
        Test-NemHotpatch -Kb 'KB5143588' -Ubr 33922 | Should -BeTrue
        Test-NemHotpatch -Kb 'KB1234567 or KB5143588' -Ubr 33922 | Should -BeTrue
    }
    It 'does not accept another KB, or no KB' {
        Mock Get-HotFix { [pscustomobject]@{ HotFixID = 'KB5143580' } }
        Test-NemHotpatch -Kb 'KB5143588' -Ubr 33922 | Should -BeFalse
        Test-NemHotpatch -Kb $null -Ubr 33922 | Should -BeFalse
    }
    It 'accepts an installed hotpatch package for the running UBR, but not one in state <State>' -TestCases @(@{ State = 64 }, @{ State = 80 }) {
        Mock Get-ChildItem { [pscustomobject]@{ PSPath = 'HKLM:\x' } } -ParameterFilter { $Path -like '*\Package_for_HotpatchFix_33999~*' }
        Test-NemHotpatch -Kb $null -Ubr 33999 | Should -BeTrue
        Test-NemHotpatch -Kb $null -Ubr 34029 | Should -BeFalse
        $script:PackageState = $State
        Test-NemHotpatch -Kb $null -Ubr 33999 | Should -BeFalse
    }
    It 'a stale KB5143588 entry does not pass 26100.34029, enrolled: <Enrolled>' -TestCases @(@{ Enrolled = $false }, @{ Enrolled = $true }) {
        Mock Get-HotFix { [pscustomobject]@{ HotFixID = 'KB5143588' } }
        Mock Get-ChildItem { [pscustomobject]@{ PSPath = 'HKLM:\x' } } -ParameterFilter { $Path -like '*\Package_for_HotpatchFix_33922~*' }
        Mock Test-NemHotpatchEnrolled { $Enrolled }
        (Get-NemOsBuildState -OsBuild 26100 -Ubr 34029 -InstallationType 'Server').State | Should -Be 'VULNERABLE'
    }
}

Describe 'Test-NemHotpatchEnrolled (WMI and registry mocked)' {
    BeforeEach {
        $script:Sku = 407; $script:Policy = 1
        Mock Get-CimInstance { [pscustomobject]@{ OperatingSystemSKU = [uint32]$script:Sku } }
        Mock Get-ItemProperty { if ($null -ne $script:Policy) { [pscustomobject]@{ AllowRebootlessUpdates = $script:Policy } } } -ParameterFilter { $Path -like '*\PolicyManager\current\device\Update' }
    }
    It 'server edition SKU <Sku> is enrolled: <Expected>' -TestCases @(
        @{ Sku = 407; Expected = $true }     # Datacenter: Azure Edition
        @{ Sku = 7;   Expected = $false }    # Standard
        @{ Sku = 8;   Expected = $false }    # Datacenter
    ) {
        $script:Sku = $Sku
        Test-NemHotpatchEnrolled -InstallationType 'Server' | Should -Be $Expected
        Test-NemHotpatchEnrolled -InstallationType 'Server Core' | Should -Be $Expected
    }
    It 'client policy <Policy> is enrolled: <Expected>' -TestCases @(
        @{ Policy = 1;     Expected = $true }
        @{ Policy = 0;     Expected = $false }
        @{ Policy = $null; Expected = $false }
    ) {
        $script:Policy = $Policy
        Test-NemHotpatchEnrolled -InstallationType 'Client' | Should -Be $Expected
    }
    It 'is not enrolled when WMI gives nothing or the installation type is unknown' {
        Mock Get-CimInstance { }
        Test-NemHotpatchEnrolled -InstallationType 'Server' | Should -BeFalse
        Test-NemHotpatchEnrolled -InstallationType '' | Should -BeFalse
    }
}

Describe 'Get-NemUrlText (local test server)' {
    BeforeAll {
        # A one-request HTTP server on a loopback port, in its own runspace.
        function Get-FakeServer([string]$Head, [string]$Chunk, [int]$Repeat, [int]$DelayMs) {
            $listener = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback), 0
            $listener.Start()
            $shell = [powershell]::Create()
            $null = $shell.AddScript({
                    param($listener, $head, $chunk, $repeat, $delay)
                    $tcp = $listener.AcceptTcpClient()
                    $stream = $tcp.GetStream()
                    $null = $stream.Read((New-Object byte[] 8192), 0, 8192)
                    $bytes = [System.Text.Encoding]::ASCII.GetBytes($head)
                    $stream.Write($bytes, 0, $bytes.Length)
                    $bytes = [System.Text.Encoding]::ASCII.GetBytes($chunk)
                    for ($i = 0; $i -lt $repeat; $i++) { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush(); Start-Sleep -Milliseconds $delay }
                    $tcp.Close()
                }).AddArgument($listener).AddArgument($Head).AddArgument($Chunk).AddArgument($Repeat).AddArgument($DelayMs)
            $null = $shell.BeginInvoke()
            [pscustomobject]@{ Url = 'http://127.0.0.1:{0}/t.json' -f $listener.LocalEndpoint.Port; Listener = $listener }
        }
        $script:Ok = "HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nConnection: close`r`n"
    }
    It 'returns the body' {
        $server = Get-FakeServer -Head ($Ok + "Content-Length: 5`r`n`r`n") -Chunk 'hello' -Repeat 1 -DelayMs 0
        try { Get-NemUrlText -Uri $server.Url -TimeoutMs 10000 | Should -Be 'hello' } finally { $server.Listener.Stop() }
    }
    It 'gives up at the deadline when the server drips the body' {
        # Each byte arrives quickly, so a plain read timeout would never fire.
        $server = Get-FakeServer -Head ($Ok + "Content-Length: 1000`r`n`r`n") -Chunk 'x' -Repeat 100 -DelayMs 100
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        try { { Get-NemUrlText -Uri $server.Url -TimeoutMs 1500 } | Should -Throw '*no complete answer within 1.5 seconds*' } finally { $server.Listener.Stop() }
        $clock.Elapsed.TotalSeconds | Should -BeLessThan 6
    }
    It 'refuses a body over 64 KB' {
        $server = Get-FakeServer -Head ($Ok + "Content-Length: 70000`r`n`r`n") -Chunk ('x' * 70000) -Repeat 1 -DelayMs 0
        try { { Get-NemUrlText -Uri $server.Url -TimeoutMs 10000 } | Should -Throw } finally { $server.Listener.Stop() }
    }
    It 'does not follow a redirect' {
        $server = Get-FakeServer -Head "HTTP/1.1 302 Found`r`nLocation: http://127.0.0.1:1/`r`nContent-Length: 0`r`nConnection: close`r`n`r`n" -Chunk '' -Repeat 0 -DelayMs 0
        try { { Get-NemUrlText -Uri $server.Url -TimeoutMs 10000 } | Should -Throw '*HTTP 302 (redirects are not followed)*' } finally { $server.Listener.Stop() }
    }
}

Describe 'Test-NemDllStaged' {
    BeforeAll {
        $script:A = [pscustomobject]@{ Path = 'C:\Windows\a\System.Web.dll'; State = 'VULNERABLE' }
        $script:B = [pscustomobject]@{ Path = 'C:\Windows\b\System.Web.dll'; State = 'VULNERABLE' }
        $script:RenameA = @('\??\C:\t\1', '!\??\C:\WINDOWS\a\System.Web.dll')
        $script:RenameB = @('\??\C:\t\2', '\??\C:\Windows\b\System.Web.dll')
    }
    It 'needs a rename for every old copy' {
        Test-NemDllStaged -Dll @($A, $B) -Entry $RenameA | Should -BeFalse
        Test-NemDllStaged -Dll @($A, $B) -Entry ($RenameA + $RenameB) | Should -BeTrue
    }
    It 'accepts <Flag> as evidence: <Expected>' -TestCases @(
        @{ Flag = 'Component Based Servicing';   Expected = $true }
        @{ Flag = 'Windows Update';              Expected = $true }
        @{ Flag = 'PendingFileRenameOperations'; Expected = $false }
    ) {
        Test-NemDllStaged -Dll @($A) -RebootFlag @($Flag) -Entry @('\??\C:\t\x.tmp', '') | Should -Be $Expected
    }
    It 'is false when a copy belongs to a family with no fix' {
        $old = [pscustomobject]@{ Path = 'C:\Windows\c\System.Web.dll'; State = 'NO_FIX' }
        Test-NemDllStaged -Dll @($old) -RebootFlag @('Component Based Servicing') | Should -BeFalse
    }
}

Describe 'Fix table' {
    BeforeAll {
        $script:JsonPath = Join-Path -Path $PSScriptRoot -ChildPath '..\src\nemesiis-fixtable.json'
        $script:JsonText = [System.IO.File]::ReadAllText($JsonPath).Replace("`r", '')
        $script:Url = 'https://api.github.com/repos/example/example/contents/nemesiis-fixtable.json'
    }

    It 'nemesiis-fixtable.json is identical to the built-in table' {
        ($JsonText -replace "`r", '').TrimEnd() | Should -BeExactly ((Get-NemBuiltInTableJson) -replace "`r", '').TrimEnd()
    }
    It 'the built-in table is valid' {
        $problems = New-Object -TypeName System.Collections.Generic.List[string]
        $ignored = New-Object -TypeName System.Collections.Generic.List[string]
        $merged = Merge-NemFixTable -BuiltIn (Get-NemBuiltInTable) -Candidate (Get-NemBuiltInTable) -Problem $problems -Ignored $ignored
        $problems | Should -BeNullOrEmpty
        $ignored | Should -BeNullOrEmpty
        ($merged | ConvertTo-Json -Depth 10) | Should -BeExactly (Get-NemBuiltInTable | ConvertTo-Json -Depth 10)
    }
    It 'names a Microsoft source for every OS build' {
        foreach ($os in (Get-NemBuiltInTable).OsBuild.PSObject.Properties) { $os.Value.Source | Should -Match '^support\.microsoft\.com/kb/\d+.* verified \d{4}-\d{2}-\d{2}$' }
    }
    It 'uses the built-in table without any download when no URL is set' {
        Mock Get-NemUrlText { throw 'must not be called' }
        $fix = Get-NemFixTable -Url ' ' -Token 'secret-token'
        $fix.Source | Should -Be 'built-in'
        $fix.Note | Should -BeNullOrEmpty
        Should -Invoke Get-NemUrlText -Times 0 -Exactly
    }
    It 'uses a downloaded table with a higher minimum' {
        $script:Body = $JsonText.Replace('"MinimumUbr": 6019', '"MinimumUbr": 7000')
        Mock Get-NemUrlText { $script:Body }
        $fix = Get-NemFixTable -Url ($Url + '?ref=main') -Token 'secret-token'
        $fix.Note | Should -BeNullOrEmpty
        $fix.Source | Should -Be $Url
        (Get-NemOsBuildState -OsBuild 20348 -Ubr 6019 -InstallationType 'Server' -FixTable $fix.Table).State | Should -Be 'VULNERABLE'
        Should -Invoke Get-NemUrlText -Times 1 -Exactly -ParameterFilter {
            $Header['Authorization'] -eq 'token secret-token' -and $Header['Accept'] -eq 'application/vnd.github.v3.raw'
        }
    }
    It 'does not send the token to a host other than GitHub' {
        Mock Get-NemUrlText { $JsonText }
        $null = Get-NemFixTable -Url 'https://files.example/nemesiis-fixtable.json' -Token 'secret-token'
        Should -Invoke Get-NemUrlText -Times 1 -Exactly -ParameterFilter { -not $Header.ContainsKey('Authorization') }
    }
    It 'refuses a URL that is not https' {
        Mock Get-NemUrlText { throw 'must not be called' }
        (Get-NemFixTable -Url 'http://files.example/t.json').Note | Should -Match 'not a valid https'
        Should -Invoke Get-NemUrlText -Times 0 -Exactly
    }
    It 'never shows the token or the URL query in a failure' {
        Mock Get-NemUrlText { throw "bad header 'token secret-token' for $Uri" }
        $fix = Get-NemFixTable -Url ($Url + '?sig=abc123') -Token 'secret-token'
        $fix.Source | Should -Be 'built-in'
        $fix.Note | Should -Not -Match 'secret-token|abc123'
    }
    It 'falls back when <Name>' -TestCases @(
        @{ Name = 'TableVersion is missing';        Old = '"TableVersion"';            New = '"Version"';                 Match = 'TableVersion' }
        @{ Name = 'a .NET version does not parse';  Old = '"4.8.4813.0"';              New = '"4.8.x"';                   Match = 'DotNet\.4\.8\.Default' }
        @{ Name = 'a version is in the wrong family'; Old = '"4.8.9366.0"';            New = '"4.8.4813.0"';              Match = 'DotNet\.4\.8\.1\.Default' }
        @{ Name = 'an OS build is missing';         Old = '"20348": {';                New = '"20349": {';                Match = 'OsBuild\.20348 is missing' }
        @{ Name = 'a UBR is not a number';          Old = '"MinimumUbr": 6019';        New = '"MinimumUbr": "latest"';    Match = 'OsBuild\.20348\.MinimumUbr' }
        @{ Name = 'a KB is malformed';              Old = '"Kb": "KB5143584"';         New = '"Kb": "5143584"';           Match = 'OsBuild\.20348\.Kb' }
        @{ Name = 'a section is missing';           Old = '"DotNetKb"';                New = '"Other"';                   Match = 'DotNetKb' }
        # Lists instead of plain values
        @{ Name = 'a UBR is a list';                Old = '"MinimumUbr": 6019';        New = '"MinimumUbr": [6019]';      Match = 'OsBuild\.20348\.MinimumUbr' }
        @{ Name = 'a UBR is a string';              Old = '"MinimumUbr": 6019';        New = '"MinimumUbr": "6019"';      Match = 'OsBuild\.20348\.MinimumUbr' }
        @{ Name = 'a .NET version is a list';       Old = '"4.8.4813.0"';              New = '["4.8.4813.0"]';            Match = 'DotNet\.4\.8\.Default' }
        @{ Name = 'a KB is a list';                 Old = '"Kb": "KB5143584"';         New = '"Kb": ["KB5143584"]';       Match = 'OsBuild\.20348\.Kb' }
        @{ Name = 'TableVersion is a list';         Old = '"TableVersion": "2026-12-17"'; New = '"TableVersion": ["2026-12-17"]'; Match = 'TableVersion' }
        @{ Name = 'a hotpatch UBR is a list';       Old = '"MinimumUbr": 33922';       New = '"MinimumUbr": [33922]';     Match = '26100-server\.Hotpatch' }
        # Older or weaker than the built-in table
        @{ Name = 'the table is older';             Old = '"TableVersion": "2026-12-17"'; New = '"TableVersion": "2026-12-16"'; Match = 'older than the built-in' }
        @{ Name = 'an OS minimum is lower';         Old = '"MinimumUbr": 6019';        New = '"MinimumUbr": 6018';        Match = '6018 is lower than the built-in 6019' }
        @{ Name = 'an OS minimum is blanked';       Old = '"MinimumUbr": 6019';        New = '"MinimumUbr": null';        Match = 'OsBuild\.20348\.MinimumUbr is not a whole number' }
        @{ Name = 'the hotpatch minimum is lower';  Old = '"MinimumUbr": 33922';       New = '"MinimumUbr": 33000';       Match = 'Hotpatch\.MinimumUbr 33000 is lower' }
        @{ Name = 'a .NET minimum is lower';        Old = '"4.8.4813.0"';              New = '"4.8.4812.0"';              Match = '4\.8\.4812\.0 is lower than the built-in' }
        # Every built-in key must be there
        @{ Name = 'the 26H2 .NET minimum is missing'; Old = ', "26H2": "4.8.10011.0"';  New = '';                         Match = 'DotNet\.4\.8\.1\.26H2 is missing' }
        @{ Name = 'a .NET override is missing';     Old = ', "14393": "2.0.50727.8990"'; New = '';                       Match = 'DotNet\.3\.5\.14393 is missing' }
        @{ Name = 'a hotpatch KB is missing';       Old = ', "33923": "KB5143994"';    New = '';                          Match = 'Hotpatch\.Kb\.33923 is missing' }
        @{ Name = 'a hotpatch track is missing';    Old = '"Hotpatch": { "MinimumUbr": 33922, "Kb": { "33922": "KB5143588", "33923": "KB5143994" } },'; New = ''; Match = '26100-server\.Hotpatch is missing' }
        @{ Name = 'a .NET KB entry is missing';     Old = ('"Need": ["4.8.1"] },' + "`n" + '      { "Kb": "KB5138063", "For": "3.5", "Release": "December 2026", "Need": ["3.5"] }'); New = '"Need": ["4.8.1"] }'; Match = 'DotNetKb\.28000\[1\] is missing' }
        # A KB can be added, not dropped, and its condition cannot change
        @{ Name = 'a hotpatch KB is added';         Old = '"33922": "KB5143588"';      New = '"33922": "KB5143588 or KB5000001"'; Match = 'Hotpatch\.Kb\.33922 differs from the built-in KB5143588' }
        @{ Name = 'a client hotpatch KB is replaced'; Old = '"26300": {
      "MinimumUbr": 10251,
      "Kb": "KB5143579",
      "Hotpatch": { "MinimumUbr": 10187, "Kb": { "10187": "KB5143587"'; New = '"26300": {
      "MinimumUbr": 10251,
      "Kb": "KB5143579",
      "Hotpatch": { "MinimumUbr": 10187, "Kb": { "10187": "KB5000001"'; Match = '26300\.Hotpatch\.Kb\.10187 differs' }
        @{ Name = 'a built-in KB is dropped';       Old = '"Kb": "KB5143584"';         New = '"Kb": "KB1234567"';         Match = 'OsBuild\.20348\.Kb no longer names the built-in KB5143584' }
        @{ Name = 'a KB condition changes';         Old = '"Need": ["4.8.1"]';         New = '"Need": ["4.8"]';           Match = 'DotNetKb\.28000\[0\]\.Need differs' }
        # Text limits
        @{ Name = 'a text is too long';             Old = '"Windows Server 2022"';     New = ('"' + 'x' * 201 + '"');     Match = 'OsBuild\.20348\.Product' }
        @{ Name = 'a text has a line break';        Old = '"Windows Server 2022"';     New = '"Windows\nServer"';         Match = 'OsBuild\.20348\.Product' }
        @{ Name = 'a text is not ASCII';            Old = '"Windows Server 2022"';     New = '"Windows \u202e"';          Match = 'OsBuild\.20348\.Product' }
        @{ Name = 'a text has a Datto marker';      Old = '"Windows Server 2022"';     New = '"<-End Result->"';          Match = 'OsBuild\.20348\.Product' }
        @{ Name = 'a note has a Datto marker';      Old = '"listed by MSRC;';          New = '"<-End Diagnostic->';       Match = 'DotNetKb\.22631\[0\]\.Note' }
    ) {
        $Old = $Old.Replace("`r", ''); $New = $New.Replace("`r", '')
        $JsonText.Contains($Old) | Should -BeTrue
        $script:Body = $JsonText.Replace($Old, $New)
        Mock Get-NemUrlText { $script:Body }
        $fix = Get-NemFixTable -Url $Url
        $fix.Source | Should -Be 'built-in'
        $fix.Note | Should -Match "^Downloaded fix table not used, built-in table used instead: .*$Match"
        ($fix.Table | ConvertTo-Json -Depth 10) | Should -BeExactly (Get-NemBuiltInTable | ConvertTo-Json -Depth 10)
    }
    It 'ignores and lists <Key>, and changes nothing' -TestCases @(
        @{ Key = 'OsBuild.22631';             Old = '"OsBuild": {';            New = '"OsBuild": { "22631": { "MinimumUbr": 1, "Kb": "KB1234567", "Release": "x", "Product": "x" },' }
        @{ Key = 'OsBuild.26100';             Old = '"OsBuild": {';            New = '"OsBuild": { "26100": { "MinimumUbr": 1, "Kb": "KB1234567", "Release": "x", "Product": "x" },' }
        @{ Key = 'OsBuild.20348-server';      Old = '"OsBuild": {';            New = '"OsBuild": { "20348-server": { "MinimumUbr": 1, "Kb": "KB1234567", "Release": "x", "Product": "x" },' }
        @{ Key = 'OsBuild.20348.Hotpatch';    Old = '"MinimumUbr": 6019,';     New = '"MinimumUbr": 6019, "Hotpatch": { "MinimumUbr": 5000, "Kb": { "5000": "KB1234567" } },' }
        @{ Key = 'OsBuild.26100-server.Hotpatch.Kb.34029'; Old = '"33923": "KB5143994"'; New = '"33923": "KB5143994", "34029": "KB5143588"' }
        @{ Key = 'DotNet.4.0-4.5.2';          Old = '"DotNet": {';             New = '"DotNet": { "4.0-4.5.2": { "Default": "4.0.30319.1" },' }
        @{ Key = 'DotNet.4.8.20348';          Old = '"Default": "4.8.4813.0"'; New = '"Default": "4.8.4813.0", "20348": "4.8.4000.0"' }
        @{ Key = 'DotNetKb.22631[1]';         Old = 'may not be updated yet" }'; New = 'may not be updated yet" }, { "Kb": "KB1234567" }' }
        @{ Key = 'DotNetKb.22631[0].Need';    Old = '"Kb": "KB5137286",';      New = '"Kb": "KB5137286", "Need": ["3.5"],' }
        @{ Key = 'DotNetKb.(unreadable key)'; Old = '"DotNetKb": {';           New = '"DotNetKb": { "<-End Result->": [],' }
        @{ Key = 'Other';                     Old = '"DotNetKb": {';           New = '"Other": 1, "DotNetKb": {' }
    ) {
        $Old = $Old.Replace("`r", ''); $New = $New.Replace("`r", '')
        $JsonText.Contains($Old) | Should -BeTrue
        $script:Body = $JsonText.Replace($Old, $New)
        Mock Get-NemUrlText { $script:Body }
        $fix = Get-NemFixTable -Url $Url
        $fix.Source | Should -Be $Url
        $fix.Note | Should -BeExactly "Downloaded fix table: ignored keys that the built-in table does not have: $Key"
        ($fix.Table | ConvertTo-Json -Depth 10) | Should -BeExactly (Get-NemBuiltInTable | ConvertTo-Json -Depth 10)
    }
    It 'lists at most 10 ignored keys' {
        $extra = (1..13 | ForEach-Object { '"X{0}": 1,' -f $_ }) -join ' '
        $script:Body = $JsonText.Replace('"DotNet": {', $extra + '"DotNet": {')
        Mock Get-NemUrlText { $script:Body }
        (Get-NemFixTable -Url $Url).Note | Should -Match ': X1, X2, .*X10 and 3 more$'
    }
    It 'a KB added to a hotpatch entry is no proof: 26100.33922 stays VULNERABLE' {
        $script:Body = $JsonText.Replace('"33922": "KB5143588"', '"33922": "KB5143588 or KB5000001"')
        Mock Get-NemUrlText { $script:Body }
        Mock Test-NemHotpatchEnrolled { $true }
        Mock Get-ChildItem { }
        Mock Get-HotFix { [pscustomobject]@{ HotFixID = 'KB5000001' } }
        $fix = Get-NemFixTable -Url $Url
        (Get-NemOsBuildState -OsBuild 26100 -Ubr 33922 -InstallationType 'Server' -FixTable $fix.Table).State | Should -Be 'VULNERABLE'
    }
    It 'cites Microsoft for iis2bleed on every hotpatch track' {
        $tracks = @((Get-NemBuiltInTable).OsBuild.PSObject.Properties | Where-Object { $_.Value.PSObject.Properties['Hotpatch'] })
        $tracks.Count | Should -Be 4
        foreach ($os in $tracks) { $os.Value.Iis2bleed | Should -Match 'hotpatch 10\.0\.\d+\.\d+ \(KB\d{7}\), which KB\d{7} includes; msrc\.microsoft\.com/' }
    }
    It 'accepts an added KB and a changed text' {
        $script:Body = $JsonText.Replace('"Kb": "KB5143584"', '"Kb": "KB5143584 or KB1234567"').Replace('"Windows Server 2022"', '"Server 2022"')
        Mock Get-NemUrlText { $script:Body }
        $fix = Get-NemFixTable -Url $Url
        $fix.Note | Should -BeNullOrEmpty
        (Get-NemOsBuildState -OsBuild 20348 -Ubr 1 -InstallationType 'Server' -FixTable $fix.Table).Kb | Should -Be 'December 2026 KB5143584 or KB1234567 or any later cumulative update for Server 2022'
    }
    It 'rejects a file with <Name>' -TestCases @(
        @{ Name = 'more than 1000 keys';       Extra = { '"Other": {' + ((1..1001 | ForEach-Object { '"k{0}": 1' -f $_ }) -join ',') + '},' }; Match = 'more than 1000 entries' }
        @{ Name = 'more than 1000 list items'; Extra = { '"Other": [' + ((1..1001) -join ',') + '],' };                                       Match = 'more than 1000 entries' }
        @{ Name = 'more than 64 KB';           Extra = { '"Other": "' + ('x' * 65536) + '",' };                                               Match = 'larger than 64 KB' }
    ) {
        $script:Body = $JsonText.Replace('"DotNet": {', (& $Extra) + '"DotNet": {')
        Mock Get-NemUrlText { $script:Body }
        $fix = Get-NemFixTable -Url $Url
        $fix.Source | Should -Be 'built-in'
        $fix.Note | Should -Match $Match
    }
}

Describe 'End to end: registry, file versions and w3wp modules mocked' {
    BeforeAll {
        Mock Open-NemCentraStageKey { throw 'Test touched the real registry' }
        Mock Test-NemUdfKey { $View -eq 'Registry64' }
        Mock Write-NemUdfValue { $script:Udf = @{ Name = $Name; Value = $Value } }
        Mock Read-NemUdfValue { $script:Udf.Value }

        # Registry
        Mock Get-ItemProperty {
            [pscustomobject]@{ CurrentBuild = [string]$script:Build; UBR = $script:Ubr; DisplayVersion = ''; InstallationType = $script:Type; ProductName = 'Test Server' }
        } -ParameterFilter { $Path -like '*Windows NT\CurrentVersion' }
        Mock Get-ItemProperty { if ($script:Rename) { [pscustomobject]@{ PendingFileRenameOperations = $script:Rename } } } -ParameterFilter { $Path -like '*Session Manager' }
        Mock Test-Path { $script:Cbs } -ParameterFilter { $LiteralPath -like '*Component Based Servicing\RebootPending' }
        Mock Test-Path { $script:Wu } -ParameterFilter { $LiteralPath -like '*Auto Update\RebootRequired' }
        Mock Get-CimInstance { [pscustomobject]@{ Caption = 'Test Server' } }
        Mock Get-NemProductInfo { [pscustomobject]@{ Exchange = $false; SharePoint = $false } }
        Mock Get-NemIisInfo {
            [pscustomobject]@{
                Present = $script:Iis; Status = 'Running'; MajorVersion = 10; ConfigRead = $script:ConfigRead; ConfigSource = 'local'; ConfigNote = 'not read'
                Pools = @(if ($script:ConfigRead) { [pscustomobject]@{ Name = 'AppPool1'; Runtime = $(if ($script:AspNet) { 'v4.0' } else { '' }); Managed = $script:AspNet } })
            }
        }

        Mock Test-NemHotpatch { $script:Hotpatch }
        Mock Test-NemHotpatchEnrolled { $script:Enrolled }

        # File versions
        $script:DllPath = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
        Mock Get-NemKernelVersion { $script:Kernel }
        Mock Find-NemSystemWebDll {
            $v = [version]$script:Dll
            [pscustomobject]@{
                Files = @([pscustomobject]@{
                        FullName = $script:DllPath; CreationTime = [datetime]'2026-12-09 03:00'
                        VersionInfo = [pscustomobject]@{ FileMajorPart = $v.Major; FileMinorPart = $v.Minor; FileBuildPart = $v.Build; FilePrivatePart = $v.Revision }
                    })
                ScanErrors = @()
            }
        }

        # w3wp.exe and the module it has loaded
        Mock Get-Process {
            [pscustomobject]@{ Id = 42; StartTime = [datetime]'2026-12-11'; Modules = @([pscustomobject]@{ ModuleName = 'System.Web.dll'; FileName = $script:DllPath }) }
        } -ParameterFilter { $Name -eq 'w3wp' }
        Mock Get-NemModuleFileInfo { [pscustomobject]@{ Path = $Path; Version = [version]$script:Loaded; Created = [datetime]'2026-12-09 03:00'; Note = $null } }

        $script:SavedVars = @{}
        foreach ($n in 'UDFNumber', 'FailOnAlert', 'AlertOnNoFix', 'NemesIISConfigUrl', 'GITHUB_PAT') { $SavedVars[$n] = [Environment]::GetEnvironmentVariable($n) }

        function Invoke-Check {
            $run = Invoke-NemMain -Detailed $true
            [pscustomobject]@{ Code = $run.ExitCode; Text = ($run.Lines -join "`n"); Status = @($run.Lines)[1] }
        }
    }
    AfterAll {
        foreach ($n in @($SavedVars.Keys)) { [Environment]::SetEnvironmentVariable($n, $SavedVars[$n]) }
    }
    BeforeEach {
        # Fully patched Server 2022
        $script:Build = 20348; $script:Ubr = 6019; $script:Kernel = [version]'10.0.20348.6019'
        $script:Type = 'Server'; $script:Iis = $true; $script:AspNet = $true; $script:Hotpatch = $false; $script:Enrolled = $false
        $script:Dll = '4.8.4813.0'; $script:Loaded = '4.8.4813.0'
        $script:Cbs = $false; $script:Wu = $false; $script:Rename = $null; $script:ConfigRead = $true; $script:Udf = $null
        $env:UDFNumber = '10'; $env:FailOnAlert = ''; $env:AlertOnNoFix = ''; $env:NemesIISConfigUrl = ''; $env:GITHUB_PAT = ''
        Mock Get-NemUrlText { throw 'must not be called' }
    }

    It 'fully patched 2022 is PATCHED and keeps the Datto output format' {
        $r = Invoke-Check
        $r.Code | Should -Be 0
        $r.Text | Should -Match '^<-Start Result->\nSTATUS=PATCHED - [^\n]+\n<-End Result->\n<-Start Diagnostic->\n[\s\S]+\n<-End Diagnostic->$'
        $r.Text | Should -Match 'CVE-2026-105519 / OS build: \[PATCHED\] current 10\.0\.20348\.6019, required 10\.0\.20348\.6019 or later, December 2026 KB5143584 or any later cumulative update for Windows Server 2022'
        $r.Text | Should -Match 'iis2bleed \(CVE-2026-145705\): covered by the same build'
        $r.Text | Should -Match '\nFix table: built-in \d{4}-\d{2}-\d{2}\n'
        $Udf.Name | Should -Be 'Custom10'
        $Udf.Value | Should -Match '^PATCHED \| .+ \| \d{4}-\d{2}-\d{2}$'
    }

    It '.NET patched but OS below 20348.6019 is VULNERABLE' {
        $script:Ubr = 6016; $script:Kernel = [version]'10.0.20348.6016'
        $r = Invoke-Check
        $r.Code | Should -Be 1
        $r.Status | Should -Be 'STATUS=VULNERABLE_UNPATCHED - OS build 10.0.20348.6016 below 10.0.20348.6019 (CVE-2026-105519); install and restart: December 2026 KB5143584 or any later cumulative update for Windows Server 2022'
        $r.Text | Should -Match 'KB to install : None needed'
    }

    It 'OS patched but .NET not is VULNERABLE' {
        $script:Dll = '4.8.4700.0'; $script:Loaded = '4.8.4700.0'
        $r = Invoke-Check
        $r.Code | Should -Be 1
        $r.Status | Should -Match 'December 2026 KB5137287 or any later cumulative update for \.NET Framework 3\.5 \+ 4\.8$'
    }

    It 'both missing, no reboot pending: VULNERABLE, naming both updates' {
        $script:Ubr = 6000; $script:Kernel = $null; $script:Dll = '4.8.4700.0'; $script:Loaded = '4.8.4700.0'
        $r = Invoke-Check
        $r.Code | Should -Be 1
        $r.Status | Should -Match 'KB5137287.*KB5143584'
    }

    It 'staged with a pending reboot is PENDING_REBOOT: <Name>' -TestCases @(
        @{ Name = 'OS build old, CBS';             Set = { $script:Ubr = 6016; $script:Cbs = $true } }
        @{ Name = 'OS build old, Windows Update';  Set = { $script:Ubr = 6016; $script:Wu = $true } }
        @{ Name = 'old System.Web loaded, CBS';    Set = { $script:Loaded = '4.8.4700.0'; $script:Cbs = $true } }
        @{ Name = 'both updates staged, CBS';      Set = { $script:Ubr = 6016; $script:Dll = '4.8.4700.0'; $script:Loaded = '4.8.4700.0'; $script:Cbs = $true } }
        @{ Name = '.NET staged as a rename';       Set = { $script:Dll = '4.8.4700.0'; $script:Loaded = '4.8.4700.0'; $script:Rename = @('\??\C:\t\a', "!\??\$DllPath") } }
    ) {
        . $Set
        $r = Invoke-Check
        $r.Code | Should -Be 5
        $r.Status | Should -BeLike 'STATUS=PENDING_REBOOT - Restart Windows (not just IIS)*'
        $Udf.Value | Should -BeLike 'PENDING_REBOOT | *'
    }

    It 'a pending file rename alone is no staged OS update: VULNERABLE, flag still listed' {
        $script:Ubr = 6016; $script:Kernel = $null; $script:Rename = @('\??\C:\t\a', '\??\C:\t\b')
        $r = Invoke-Check
        $r.Code | Should -Be 1
        $r.Status | Should -BeLike 'STATUS=VULNERABLE_UNPATCHED*'
        $r.Text | Should -Match 'Reboot flags  : PendingFileRenameOperations'
    }

    It 'a newer kernel file alone is no staged OS update: VULNERABLE, with a note' {
        $script:Ubr = 6016
        $r = Invoke-Check
        $r.Code | Should -Be 1
        $r.Text | Should -Match 'staged'
    }

    It 'an unrelated pending rename does not hide a missing .NET update' {
        $script:Ubr = 6016; $script:Dll = '4.8.4700.0'; $script:Loaded = '4.8.4700.0'; $script:Rename = @('\??\C:\t\a.tmp', '')
        (Invoke-Check).Code | Should -Be 1
    }

    It 'old System.Web loaded with no reboot pending keeps the existing code 4' {
        $script:Loaded = '4.8.4700.0'
        (Invoke-Check).Code | Should -Be 4
    }

    It 'an unrelated pending reboot stays PATCHED and lists the flags' {
        $script:Cbs = $true; $script:Wu = $true; $script:Rename = @('\??\C:\t\a.tmp', '')
        $r = Invoke-Check
        $r.Code | Should -Be 0
        $r.Text | Should -Match 'Reboot flags  : Component Based Servicing, Windows Update, PendingFileRenameOperations'
    }

    It '2012 R2 with IIS and ASP.NET is UNPATCHABLE_NO_VENDOR_FIX, also in the UDF' {
        $script:Build = 9600; $script:Ubr = 22000
        $r = Invoke-Check
        $r.Code | Should -Be 7
        $r.Status | Should -Match 'retire, isolate, or remove IIS'
        $Udf.Value | Should -BeLike 'UNPATCHABLE_NO_VENDOR_FIX | *'
        $env:AlertOnNoFix = 'false'
        $script:Udf = $null
        (Invoke-NemMain -Detailed $false).ExitCode | Should -Be 0
        $Udf.Value | Should -BeLike 'UNPATCHABLE_NO_VENDOR_FIX | *'
    }

    It '2012 R2 whose IIS config cannot be read keeps the existing code 2' {
        $script:Build = 9600; $script:Ubr = 22000; $script:ConfigRead = $false
        (Invoke-Check).Code | Should -Be 2
    }

    It '<Build> <Type> at <Ubr>, enrolled <Enrolled>, hotpatch <Hot>: code <Code>' -TestCases @(
        @{ Build = 26100; Type = 'Server'; Ubr = 34034; Enrolled = $false; Hot = $false; Code = 0 }
        @{ Build = 26100; Type = 'Server'; Ubr = 34029; Enrolled = $false; Hot = $true;  Code = 1 }
        @{ Build = 26100; Type = 'Server'; Ubr = 33922; Enrolled = $true;  Hot = $true;  Code = 0 }
        @{ Build = 26100; Type = 'Server'; Ubr = 33922; Enrolled = $false; Hot = $true;  Code = 1 }
        @{ Build = 26100; Type = 'Client'; Ubr = 10251; Enrolled = $false; Hot = $false; Code = 0 }    # Windows 11 24H2
        @{ Build = 26100; Type = 'Client'; Ubr = 10250; Enrolled = $false; Hot = $false; Code = 1 }
        @{ Build = 26100; Type = '';       Ubr = 34034; Enrolled = $false; Hot = $false; Code = 6 }    # server or client not known
        @{ Build = 26300; Type = 'Client'; Ubr = 10191; Enrolled = $true;  Hot = $true;  Code = 0 }    # Windows 11 26H2
        @{ Build = 26300; Type = 'Client'; Ubr = 10191; Enrolled = $false; Hot = $true;  Code = 1 }
    ) {
        $script:Build = $Build; $script:Kernel = $null
        $script:Dll = $(if ($Build -eq 26300) { '4.8.10011.0' } else { '4.8.9366.0' }); $script:Loaded = $script:Dll
        $script:Type = $Type; $script:Ubr = $Ubr; $script:Hotpatch = $Hot; $script:Enrolled = $Enrolled
        $r = Invoke-Check
        $r.Code | Should -Be $Code
        if ($Type -eq 'Server' -and $Code -eq 1) {
            $r.Text | Should -Match 'OS KB install : .*KB5143580.*KB5143588'
            $r.Text | Should -Match 'Hotpatch enrollment not confirmed on this host'
        }
    }

    It 'a Windows version without a confirmed minimum (Windows 11 23H2) is UNVERIFIED' {
        $script:Build = 22631; $script:Type = 'Client'; $script:Ubr = 99999; $script:Kernel = $null; $script:Dll = '4.8.9366.0'; $script:Loaded = '4.8.9366.0'
        (Invoke-Check).Code | Should -Be 6
    }

    It 'IIS without ASP.NET below the OS build is OS_BUILD_BEHIND_NO_ASPNET, in full in the UDF' {
        $script:AspNet = $false; $script:Ubr = 6016
        $r = Invoke-Check
        $r.Code | Should -Be 8
        $text = 'IIS present without ASP.NET; OS below the Dec 10 build. iis2bleed (CVE-2026-145705) memory disclosure risk, lower priority. Install the latest cumulative update and restart.'
        $r.Status | Should -Be "STATUS=OS_BUILD_BEHIND_NO_ASPNET - $text"
        $Udf.Name | Should -Be 'Custom10'
        $Udf.Value | Should -Match ('^OS_BUILD_BEHIND_NO_ASPNET \| ' + [regex]::Escape($text) + ' \| \d{4}-\d{2}-\d{2}$')
        $r.Text | Should -Match 'OS KB install : December 2026 KB5143584'
        (Invoke-NemMain -Detailed $false).ExitCode | Should -Be 1
    }

    It 'IIS without ASP.NET at or above the OS build (<Ubr>) stays NOT_AFFECTED_PLATFORM' -TestCases @(@{ Ubr = 6019 }, @{ Ubr = 6500 }) {
        $script:AspNet = $false; $script:Ubr = $Ubr
        $r = Invoke-Check
        $r.Code | Should -Be 0
        $r.Status | Should -BeLike 'STATUS=NOT_AFFECTED_PLATFORM*'
    }

    It 'IIS without ASP.NET, <Name>: <Verdict>' -TestCases @(
        @{ Name = 'Windows build unreadable';       Build = 20348; Ubr = $null; Verdict = 'UNKNOWN';                 Code = 3 }
        @{ Name = 'Windows build not in the table'; Build = 22631; Ubr = 99999; Verdict = 'UNVERIFIED';              Code = 6 }
        @{ Name = 'Server 2012 R2';                 Build = 9600;  Ubr = 22000; Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2 }
        @{ Name = 'Server 2012';                    Build = 9200;  Ubr = 25000; Verdict = 'NO_FIX_AVAILABLE_REVIEW'; Code = 2 }
    ) {
        $script:AspNet = $false; $script:Build = $Build; $script:Ubr = $Ubr; $script:Kernel = $null
        $r = Invoke-Check
        $r.Code | Should -Be $Code
        $r.Status | Should -BeLike "STATUS=$Verdict - IIS present without ASP.NET*"
        $r.Text | Should -Match 'ASP\.NET       : not found'
        $Udf.Value | Should -BeLike "$Verdict | *"
        (Invoke-NemMain -Detailed $false).ExitCode | Should -Be 1
    }

    It 'a host without IIS below the OS build stays NOT_AFFECTED_PLATFORM' {
        $script:Iis = $false; $script:AspNet = $false; $script:Ubr = 6016
        (Invoke-Check).Status | Should -BeLike 'STATUS=NOT_AFFECTED_PLATFORM*'
    }

    It 'Server 2025 with .NET unpatched is still VULNERABLE' {
        $script:Build = 26100; $script:Ubr = 34034; $script:Dll = '4.8.9300.0'; $script:Loaded = '4.8.9300.0'
        (Invoke-Check).Code | Should -Be 1
    }

    It 'a later .NET and OS build than the table is PATCHED' {
        $script:Ubr = 6500; $script:Kernel = [version]'10.0.20348.6500'; $script:Dll = '4.8.4900.0'; $script:Loaded = '4.8.4900.0'
        (Invoke-Check).Code | Should -Be 0
    }

    It 'config <Name>: falls back to the built-in table and says so' -TestCases @(
        @{ Name = 'URL unreachable'; Response = { throw 'Unable to connect to the remote server' }; Match = 'Unable to connect' }
        @{ Name = 'JSON malformed';  Response = { '{ "TableVersion": ' }; Match = 'not valid JSON' }
        @{ Name = 'server too slow'; Response = { throw 'no complete answer within 15 seconds' }; Match = 'within 15 seconds' }
        @{ Name = 'value is a list'; Response = { (Get-NemBuiltInTableJson).Replace('"MinimumUbr": 6019', '"MinimumUbr": [6019]') }; Match = 'MinimumUbr' }
        @{ Name = 'minimum too low'; Response = { (Get-NemBuiltInTableJson).Replace('"MinimumUbr": 6019', '"MinimumUbr": 1') }; Match = 'lower than the built-in' }
    ) {
        $env:NemesIISConfigUrl = 'https://raw.githubusercontent.com/example/example/main/t.json'
        $env:GITHUB_PAT = 'secret-token'
        Mock Get-NemUrlText $Response
        $r = Invoke-Check
        $r.Code | Should -Be 0
        $r.Text | Should -Match "Downloaded fix table not used, built-in table used instead: .*$Match"
        $r.Text | Should -Match '\nFix table: built-in '
        $r.Text | Should -Not -Match 'secret-token'
        $Udf.Value | Should -BeLike 'PATCHED | *'
    }

    It 'a downloaded table cannot add an OS, and the diagnostic lists the ignored key' {
        $env:NemesIISConfigUrl = 'https://files.example/t.json'
        $script:Build = 22631; $script:Type = 'Client'; $script:Ubr = 5000; $script:Kernel = $null; $script:Dll = '4.8.9366.0'; $script:Loaded = '4.8.9366.0'
        $script:Body = (Get-NemBuiltInTableJson).Replace('"OsBuild": {', '"OsBuild": { "22631": { "MinimumUbr": 1, "Kb": "KB1234567", "Release": "x", "Product": "x" },')
        Mock Get-NemUrlText { $script:Body }
        $r = Invoke-Check
        $r.Code | Should -Be 6
        $r.Text | Should -Match 'ignored keys that the built-in table does not have: OsBuild\.22631'
    }

    It 'a downloaded table drives both the DLL and the OS verdict' {
        $env:NemesIISConfigUrl = 'https://files.example/t.json'
        $json = Get-NemBuiltInTableJson
        $script:Body = $json.Replace('4.8.4813.0', '4.8.4999.0').Replace('"MinimumUbr": 6019', '"MinimumUbr": 6100')
        Mock Get-NemUrlText { $script:Body }
        $r = Invoke-Check
        $r.Code | Should -Be 1
        $r.Status | Should -Match '1 of 1 System\.Web\.dll below.*below 10\.0\.20348\.6100'
        $r.Text | Should -Match '\nFix table: https://files\.example/t\.json \d{4}'
    }
}
