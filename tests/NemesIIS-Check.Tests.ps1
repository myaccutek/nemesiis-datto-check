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
        $r = Get-NemVerdict -InScope $InScope -NoFixOs $NoFixOs -DllCount $Dll -NeedFixCount $Need -UnknownCount $Unknown -ScanIncomplete $Incomplete -StaleWorker $Stale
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

Describe 'Get-NemKbAdvice (MSRC December 2026 CVRF)' {
    It '<Os>: needing <Need> with <Have> installed -> <Expected>' -TestCases @(
        @{ Os = 'Server 2025 / Win11 24H2'; OsBuild = 26100; Is26H2 = $false; Need = @('4.8.1');  Have = @('3.5', '4.8.1');  Expected = 'KB5137282 (3.5 + 4.8.1)' }
        @{ Os = 'Win11 25H2';               OsBuild = 26200; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.8.1');  Expected = 'KB5137282 (3.5 + 4.8.1)' }
        @{ Os = 'Win11 26H2';               OsBuild = 26300; Is26H2 = $true;  Need = @('4.8.1');  Have = @('4.8.1');         Expected = 'KB5137299 (3.5 + 4.8.1)' }
        @{ Os = 'Win11 26H2 (release unread)'; OsBuild = 26300; Is26H2 = $false; Need = @('3.5'); Have = @('3.5', '4.8.1');  Expected = 'KB5137299 (3.5 + 4.8.1)' }
        @{ Os = 'Win11 26H1, 4.8.1';        OsBuild = 28000; Is26H2 = $false; Need = @('4.8.1');  Have = @('4.8.1');         Expected = 'KB5137297 (4.8.1)' }
        @{ Os = 'Win11 26H1, 3.5';          OsBuild = 28000; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.8.1');  Expected = 'KB5138063 (3.5)' }
        @{ Os = 'Win11 26H1, both';         OsBuild = 28000; Is26H2 = $false; Need = @('3.5', '4.8.1'); Have = @('3.5', '4.8.1'); Expected = 'KB5137297 (4.8.1); KB5138063 (3.5)' }
        @{ Os = 'Win11 23H2';               OsBuild = 22631; Is26H2 = $false; Need = @('4.8.1');  Have = @('4.8.1');         Expected = "KB5137286 (listed by MSRC; Microsoft's KB page may not be updated yet)" }
        @{ Os = 'Server 2022, 4.8.1';       OsBuild = 20348; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.8.1');  Expected = 'KB5137284 (3.5 + 4.8.1)' }
        @{ Os = 'Server 2022, 4.8';         OsBuild = 20348; Is26H2 = $false; Need = @('4.8');    Have = @('4.8');           Expected = 'KB5137287 (3.5 + 4.8)' }
        @{ Os = 'Win10 22H2, 4.8';          OsBuild = 19045; Is26H2 = $false; Need = @('4.8');    Have = @('4.8');           Expected = 'KB5137288 (3.5 + 4.8)' }
        @{ Os = 'Win10 21H2, 4.8';          OsBuild = 19044; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.8');    Expected = 'KB5137288 (3.5 + 4.8)' }
        @{ Os = 'Win10 22H2, 4.8.1';        OsBuild = 19045; Is26H2 = $false; Need = @('4.8.1');  Have = @('4.8.1');         Expected = 'KB5137285 (3.5 + 4.8.1)' }
        @{ Os = 'Server 2019, 4.8';         OsBuild = 17763; Is26H2 = $false; Need = @('4.8');    Have = @('4.8');           Expected = 'KB5137289 (3.5 + 4.8)' }
        @{ Os = 'Server 2019, 4.8 + 3.5';   OsBuild = 17763; Is26H2 = $false; Need = @('3.5', '4.8'); Have = @('3.5', '4.8'); Expected = 'KB5137289 (3.5 + 4.8)' }
        @{ Os = 'Server 2019, only 3.5 unpatched'; OsBuild = 17763; Is26H2 = $false; Need = @('3.5'); Have = @('3.5', '4.8'); Expected = 'KB5137289 (3.5 + 4.8)' }
        @{ Os = 'Server 2019, 4.7.2';       OsBuild = 17763; Is26H2 = $false; Need = @('4.6.2-4.7.2'); Have = @('4.6.2-4.7.2'); Expected = 'KB5137290 (3.5 + 4.6.2-4.7.2)' }
        @{ Os = 'Server 2019, 4.7.2 + 3.5'; OsBuild = 17763; Is26H2 = $false; Need = @('3.5');    Have = @('3.5', '4.6.2-4.7.2'); Expected = 'KB5137290 (3.5 + 4.6.2-4.7.2)' }
        @{ Os = 'Server 2016, 4.8';         OsBuild = 14393; Is26H2 = $false; Need = @('4.8');    Have = @('4.8');           Expected = 'KB5137295 (4.8)' }
        @{ Os = 'Server 2016, 4.7.2';       OsBuild = 14393; Is26H2 = $false; Need = @('4.6.2-4.7.2'); Have = @('4.6.2-4.7.2'); Expected = 'KB5134786 (3.5 + 4.6.2-4.7.2)' }
        @{ Os = 'Server 2016, 4.8 + 3.5';   OsBuild = 14393; Is26H2 = $false; Need = @('3.5', '4.8'); Have = @('3.5', '4.8'); Expected = 'KB5137295 (4.8); KB5134786 (3.5 + 4.6.2-4.7.2)' }
    ) {
        Get-NemKbAdvice -OsBuild $OsBuild -Is26H2 $Is26H2 -Family $Need -InstalledFamily $Have | Should -Be $Expected
    }

    It 'names both Server 2019 KBs when no .NET 4.x family was found' {
        Get-NemKbAdvice -OsBuild 17763 -Is26H2 $false -Family @('3.5') -InstalledFamily @('3.5') |
            Should -Be 'KB5137289 (3.5 + 4.8) or KB5137290 (3.5 + 4.6.2-4.7.2), matching the installed .NET 4.x'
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
            [pscustomobject]@{ Caption = 'Test Server'; Build = 17763; Ubr = 1; Release = '1809'; IsServer = $true }
        }
        Mock Get-NemIisInfo {
            [pscustomobject]@{
                Present = $true; Status = 'Running'; MajorVersion = 10; ConfigRead = $true; ConfigSource = 'local'; ConfigNote = $null
                Pools = @([pscustomobject]@{ Name = 'AppPool1'; Runtime = 'v4.0'; Managed = $true })
            }
        }
        Mock Get-NemProductInfo { [pscustomobject]@{ Exchange = $false; SharePoint = $false } }
        Mock Get-NemPendingReboot { 'Component Based Servicing' }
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
        $status[0] | Should -Be 'STATUS=VULNERABLE_UNPATCHED - 2 of 2 System.Web.dll below the fixed build; install and restart: KB5137289 (3.5 + 4.8)'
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

    It 'flags a System.Web.dll staged as a rename destination but keeps the verdict' {
        Mock Get-NemPendingFileRename { '\??\C:\Windows\WinSxS\Temp\PendingRenames\x.dll'; "!\??\$Fx64\v4.0.30319\System.Web.dll" }
        $run = Invoke-NemMain -Detailed $false
        ($run.Lines | Where-Object { $_ -like 'STATUS=*' }) |
            Should -BeLike 'STATUS=VULNERABLE_UNPATCHED - 2 of 2 System.Web.dll below the fixed build (update may be staged - restart first); install and restart: KB5137289*'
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
