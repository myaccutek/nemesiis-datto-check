@{
    # Report everything, including Information-level rules.
    Severity = @('Error', 'Warning', 'Information')

    Rules    = @{
        # The component must run on Windows PowerShell 4.0 (Server 2012 R2
        # without WMF 5.1) and 5.1. These rules check syntax, commands and
        # .NET types against PSScriptAnalyzer's bundled platform profiles.
        PSUseCompatibleSyntax   = @{
            Enable         = $true
            TargetVersions = @('4.0', '5.1')
        }
        PSUseCompatibleCommands = @{
            Enable         = $true
            TargetProfiles = @(
                'win-8_x64_6.3.9600.0_4.0_x64_4.0.30319.42000_framework',        # Server 2012 R2, PS 4.0
                'win-8_x64_10.0.14393.0_5.1.14393.2791_x64_4.0.30319.42000_framework', # Server 2016, PS 5.1
                'win-8_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'   # Server 2019, PS 5.1
            )
        }
        PSUseCompatibleTypes    = @{
            Enable         = $true
            TargetProfiles = @(
                'win-8_x64_6.3.9600.0_4.0_x64_4.0.30319.42000_framework',
                'win-8_x64_10.0.14393.0_5.1.14393.2791_x64_4.0.30319.42000_framework',
                'win-8_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
            )
            # Part of .NET 4.5+ but not preloaded: the script loads them with Add-Type.
            IgnoreTypes    = @('System.Net.Http.HttpClient', 'System.Net.Http.HttpClientHandler')
        }
    }
}
