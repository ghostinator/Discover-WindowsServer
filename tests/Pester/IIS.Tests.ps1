#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    IIS.Tests.ps1 - fixture-based tests for the IIS collector.

    Seventh collector covered. Picked for a real fix this session with zero prior test
    coverage: the appcmd fallback (used when the WebAdministration module isn't present, e.g.
    non-elevated or a leaner install) used to truncate a site's bindings at the first comma -
    a site with more than one binding (http + https, or two hostheaders on the same protocol)
    only ever produced ONE IisBindings row. Fixed by capturing the whole bindings run
    non-greedily up to ",state:" and then splitting THAT on commas. Regression-tested directly
    with a two-binding site below.

    Get-IisAppCmdPath is native to this module (same gotcha as ConfigDependencyScan's
    Get-ConfigScanRoots - mocking it directly would need InModuleScope). Sidestepped instead by
    mocking Test-Path (a cross-module external cmdlet, no InModuleScope needed) so the REAL
    Get-IisAppCmdPath body runs unmocked and just believes the path exists.
#>

BeforeAll {
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    Import-Module (Join-Path $Root 'modules\Core\Core.psm1') -Force -DisableNameChecking
    Import-Module (Join-Path $Root 'modules\IIS\IIS.psm1')   -Force -DisableNameChecking
    $script:Config = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $Root 'config')

    function New-IisTestContext {
        New-DiscoveryContext -Mode Fast -Config $script:Config
    }

    # Forces the appcmd fallback path: WebAdministration reads as unavailable, and
    # Get-IisAppCmdPath's own Test-Path call believes appcmd.exe exists without touching disk.
    function Set-IisAppcmdFallbackMocks {
        Mock -CommandName Get-ModuleAvailable -ModuleName IIS -MockWith { $false }
        Mock -CommandName Test-Path -ModuleName IIS -ParameterFilter { $Path -like '*appcmd.exe' } -MockWith { $true }
    }
}

Describe 'Test-IisIdentityIsDomainAccount' {
    It 'treats DOMAIN\user as a domain account' {
        Test-IisIdentityIsDomainAccount -acct 'CORP\svc-web' | Should -BeTrue
    }
    It 'treats an IIS APPPOOL identity as built-in, not a domain account' {
        Test-IisIdentityIsDomainAccount -acct 'IIS APPPOOL\DefaultAppPool' | Should -BeFalse
    }
    It 'treats NT AUTHORITY\... as a built-in identity' {
        Test-IisIdentityIsDomainAccount -acct 'NT AUTHORITY\NETWORK SERVICE' | Should -BeFalse
    }
    It 'treats BUILTIN\... as a built-in identity' {
        Test-IisIdentityIsDomainAccount -acct 'BUILTIN\Administrators' | Should -BeFalse
    }
    It 'returns false for blank input' {
        Test-IisIdentityIsDomainAccount -acct '' | Should -BeFalse
    }
    It 'returns false for a string with no backslash' {
        Test-IisIdentityIsDomainAccount -acct 'ApplicationPoolIdentity' | Should -BeFalse
    }
}

Describe 'Test-IisPresent' {
    It 'is true when the W3SVC service exists' {
        Mock -CommandName Get-Service -ModuleName IIS -MockWith { [pscustomobject]@{ Name = 'W3SVC' } }
        Mock -CommandName Test-Path -ModuleName IIS -MockWith { $false }
        Mock -CommandName Get-ModuleAvailable -ModuleName IIS -MockWith { $false }
        Test-IisPresent | Should -BeTrue
    }
    It 'is true when appcmd.exe exists even without the W3SVC service being found' {
        Mock -CommandName Get-Service -ModuleName IIS -MockWith { $null }
        Mock -CommandName Test-Path -ModuleName IIS -ParameterFilter { $Path -like '*appcmd.exe' } -MockWith { $true }
        Mock -CommandName Get-ModuleAvailable -ModuleName IIS -MockWith { $false }
        Test-IisPresent | Should -BeTrue
    }
    It 'is false when none of service, appcmd, or WebAdministration are present' {
        Mock -CommandName Get-Service -ModuleName IIS -MockWith { $null }
        Mock -CommandName Test-Path -ModuleName IIS -MockWith { $false }
        Mock -CommandName Get-ModuleAvailable -ModuleName IIS -MockWith { $false }
        Test-IisPresent | Should -BeFalse
    }
}

Describe 'Invoke-DiscoveryCollection - appcmd fallback' {

    It 'splits a multi-binding site into one IisBindings row per binding, not one truncated at the first comma' {
        $ctx = New-IisTestContext
        Set-IisAppcmdFallbackMocks
        $siteOut = 'SITE "Multi Binding Site" (id:2,bindings:http/*:8080:,http/*:8081:internal.corp.local,state:Started)'
        Mock -CommandName Invoke-CommandLineSafe -ModuleName IIS -MockWith {
            if ($Arguments -contains 'site') { [pscustomobject]@{ Succeeded = $true; StdOut = $siteOut; StdErr = ''; ExitCode = 0; TimedOut = $false } }
            else { [pscustomobject]@{ Succeeded = $true; StdOut = ''; StdErr = ''; ExitCode = 0; TimedOut = $false } }
        }
        $raw = Invoke-DiscoveryCollection -Context $ctx
        $raw.IisSites.Count | Should -Be 1
        $raw.IisSites[0].State | Should -Be 'Started'
        $siteBindings = @($raw.IisBindings | Where-Object Site -eq 'Multi Binding Site')
        $siteBindings.Count | Should -Be 2 -Because 'the site has two distinct bindings, both must survive'
        ($siteBindings | Where-Object BindingInformation -eq '*:8081:internal.corp.local').Protocol | Should -Be 'http'
    }

    It 'parses separate http and https bindings on the same site' {
        $ctx = New-IisTestContext
        Set-IisAppcmdFallbackMocks
        $siteOut = 'SITE "Default Web Site" (id:1,bindings:http/*:80:,https/*:443:,state:Started)'
        Mock -CommandName Invoke-CommandLineSafe -ModuleName IIS -MockWith {
            if ($Arguments -contains 'site') { [pscustomobject]@{ Succeeded = $true; StdOut = $siteOut; StdErr = ''; ExitCode = 0; TimedOut = $false } }
            else { [pscustomobject]@{ Succeeded = $true; StdOut = ''; StdErr = ''; ExitCode = 0; TimedOut = $false } }
        }
        $raw = Invoke-DiscoveryCollection -Context $ctx
        $bindings = @($raw.IisBindings | Where-Object Site -eq 'Default Web Site')
        $bindings.Count | Should -Be 2
        ($bindings.Protocol -contains 'http')  | Should -BeTrue
        ($bindings.Protocol -contains 'https') | Should -BeTrue
    }

    It 'flags an app pool on the legacy .NET runtime (v2.0) and not one on v4.0' {
        $ctx = New-IisTestContext
        Set-IisAppcmdFallbackMocks
        $poolOut = @'
APPPOOL "DefaultAppPool" (MgdVersion:v4.0,MgdMode:Integrated,state:Started)
APPPOOL "LegacyPool" (MgdVersion:v2.0,MgdMode:Classic,state:Stopped)
'@
        Mock -CommandName Invoke-CommandLineSafe -ModuleName IIS -MockWith {
            if ($Arguments -contains 'apppool') { [pscustomobject]@{ Succeeded = $true; StdOut = $poolOut; StdErr = ''; ExitCode = 0; TimedOut = $false } }
            else { [pscustomobject]@{ Succeeded = $true; StdOut = ''; StdErr = ''; ExitCode = 0; TimedOut = $false } }
        }
        $raw = Invoke-DiscoveryCollection -Context $ctx
        $raw.IisAppPools.Count | Should -Be 2
        ($raw.IisAppPools | Where-Object Name -eq 'DefaultAppPool').IsLegacyDotNet | Should -BeFalse
        ($raw.IisAppPools | Where-Object Name -eq 'LegacyPool').IsLegacyDotNet     | Should -BeTrue
        # appcmd does not show the identity: unknown, not "no".
        $raw.IisAppPools[0].UsesCustomIdentity | Should -Be $null
        $raw.IisAppPools[0].IsElevatedIdentity | Should -Be $null
    }

    It 'fails, with a limitation, when no IIS management tooling is available at all' {
        $ctx = New-IisTestContext
        Mock -CommandName Get-ModuleAvailable -ModuleName IIS -MockWith { $false }
        Mock -CommandName Test-Path -ModuleName IIS -MockWith { $false }   # appcmd.exe does not exist either
        # Not an empty site list: IIS is installed, and nobody could look.
        { Invoke-DiscoveryCollection -Context $ctx } | Should -Throw '*sites could not be listed*'
        ($ctx.Limitations | Where-Object { $_.Message -match 'No IIS management tooling available' }) | Should -Not -BeNullOrEmpty
    }
}

Describe 'Test-DiscoveryPrerequisites - IIS absent' {
    It 'reports NotApplicable (a clean skip, not a failure) when IIS is not installed' {
        Mock -CommandName Get-Service -ModuleName IIS -MockWith { $null }
        Mock -CommandName Test-Path -ModuleName IIS -MockWith { $false }
        Mock -CommandName Get-ModuleAvailable -ModuleName IIS -MockWith { $false }
        $p = Test-DiscoveryPrerequisites -Context (New-IisTestContext)
        $p.CanRun | Should -BeFalse
        $p.Status | Should -Be 'NotApplicable'
    }
}

Describe 'Invoke-DiscoveryCollection - site, application and virtual-directory mapping (appcmd)' {
    It 'maps each site to its root physical path and pool, and each application to its own path' {
        $ctx = New-IisTestContext
        Set-IisAppcmdFallbackMocks
        $script:IisOut = @{
            site  = 'SITE "Intranet" (id:2,bindings:http/10.0.0.5:80:intranet.example.test,https/*:443:intranet.example.test,state:Stopped)'
            app   = "APP ""Intranet/"" (applicationPool:IntranetPool)`r`nAPP ""Intranet/api"" (applicationPool:ApiPool)"
            vdir  = "VDIR ""Intranet/"" (physicalPath:%SystemDrive%\inetpub\intranet)`r`nVDIR ""Intranet/api/"" (physicalPath:\\fs01\apps\api)"
        }
        Mock -CommandName Invoke-CommandLineSafe -ModuleName IIS -MockWith {
            $verb = @($Arguments)[1]
            $text = if ($script:IisOut.ContainsKey($verb)) { $script:IisOut[$verb] } else { '' }
            [pscustomobject]@{ Succeeded = $true; StdOut = $text; StdErr = ''; ExitCode = 0; TimedOut = $false }
        }
        $raw = Invoke-DiscoveryCollection -Context $ctx
        $site = $raw.IisSites | Where-Object Name -eq 'Intranet'
        $site.PhysicalPath | Should -Be '%SystemDrive%\inetpub\intranet'
        $site.ApplicationPool | Should -Be 'IntranetPool'
        $site.IsStopped | Should -BeTrue
        $api = $raw.IisApplications | Where-Object Path -eq '/api'
        $api.AppPool | Should -Be 'ApiPool'
        $api.PhysicalPath | Should -Be '\\fs01\apps\api'
        $api.PathIsUnc | Should -BeTrue
        $https = $raw.IisBindings | Where-Object Protocol -eq 'https'
        $https.Port | Should -Be '443'
        $https.HostHeader | Should -Be 'intranet.example.test'
        ($raw.IisBindings | Where-Object Protocol -eq 'http').IsSpecificIp | Should -BeTrue
    }
    It 'keeps a closing bracket inside a path or a pool name' {
        Set-IisAppcmdFallbackMocks
        $script:IisOut = @{
            site = 'SITE "Old" (id:3,bindings:http/*:80:,state:Started)'
            app  = "APP ""Old/"" (applicationPool:Pool (x86))`r`nAPP ""Old/api"" (applicationPool:Plain)"
            vdir = "VDIR ""Old/"" (physicalPath:D:\Web (old)\site (v2))`r`nVDIR ""Old/api/"" (physicalPath:C:\Program Files (x86)\Api)"
        }
        Mock -CommandName Invoke-CommandLineSafe -ModuleName IIS -MockWith { [pscustomobject]@{ Succeeded = $true; StdOut = [string]$script:IisOut[@($Arguments)[1]]; StdErr = ''; ExitCode = 0; TimedOut = $false } }
        $raw = Invoke-DiscoveryCollection -Context (New-IisTestContext)
        $raw.IisSites[0].PhysicalPath | Should -Be 'D:\Web (old)\site (v2)'
        $raw.IisSites[0].ApplicationPool | Should -Be 'Pool (x86)'
        ($raw.IisApplications | Where-Object Path -eq '/api').PhysicalPath | Should -Be 'C:\Program Files (x86)\Api'
        ($raw.IisApplications | Where-Object Path -eq '/api').AppPool | Should -Be 'Plain'
    }
}

Describe 'An IIS list that could not be read is not an empty list' {
    BeforeAll {
        $script:Denied = @{ Succeeded = $false; StdOut = 'ERROR ( hresult:80070005, message:Command execution failed. )'; StdErr = ''; ExitCode = 5; TimedOut = $false }
        $script:Hung = @{ Succeeded = $false; StdOut = ''; StdErr = ''; ExitCode = $null; TimedOut = $true }
        $script:Nothing = @{ Succeeded = $false; StdOut = ''; StdErr = ''; ExitCode = 1; TimedOut = $false }   # what appcmd really returns for an empty list
        # One site, app, vdir and pool. The list named in -Verb gives -Result instead.
        function Invoke-IisWith([object]$Context, [string]$Verb, [hashtable]$Result) {
            Set-IisAppcmdFallbackMocks
            $script:AppCmd = @{
                site = 'SITE "Old" (id:987654,bindings:http/*:80:,state:Started)'; app = 'APP "Old/" (applicationPool:P1)'
                vdir = 'VDIR "Old/" (physicalPath:C:\inetpub\old)'; apppool = 'APPPOOL "P1" (MgdVersion:v4.0,MgdMode:Integrated,state:Started)'
            }
            $script:AppCmd[$Verb] = $Result
            Mock -CommandName Invoke-CommandLineSafe -ModuleName IIS -MockWith {
                $o = $script:AppCmd[@($Arguments)[1]]
                if ($o -is [hashtable]) { [pscustomobject]$o } else { [pscustomobject]@{ Succeeded = $true; StdOut = $o; StdErr = ''; ExitCode = 0; TimedOut = $false } }
            }
            $raw = Invoke-DiscoveryCollection -Context $Context
            ConvertTo-DiscoveryDatasets -Context $Context -RawData $raw
        }
        # The WebAdministration path, on any machine: functions win over the real cmdlets.
        function Set-WebAdministrationStubs([string]$Failing) {
            Mock -CommandName Get-ModuleAvailable -ModuleName IIS -MockWith { $true }
            Mock -CommandName Get-CommandAvailable -ModuleName IIS -MockWith { $true }
            Mock -CommandName Import-Module -ModuleName IIS -MockWith { }
            function global:Get-Website { [CmdletBinding()] param([string]$Name) [pscustomobject]@{ Name = 'Old'; id = 987654; State = 'Started'; physicalPath = 'C:\inetpub\old'; applicationPool = 'P1'; bindings = $null } }
            function global:Get-WebApplication { [CmdletBinding()] param() }
            function global:Get-WebVirtualDirectory { [CmdletBinding()] param() }
            function global:Get-WebConfigurationProperty { [CmdletBinding()] param($PSPath, $Location, $Filter, $Name) }
            Set-Item "Function:\global:$Failing" { [CmdletBinding()] param([string]$Name) Write-Error 'insufficient permissions' }
        }
    }
    AfterAll { Remove-Item Function:\Get-Website, Function:\Get-WebApplication, Function:\Get-WebVirtualDirectory, Function:\Get-WebConfigurationProperty -ErrorAction SilentlyContinue }

    It 'keeps the rest, names <Dataset> as unread and leaves no dataset for it when appcmd <Case>' -ForEach @(
        @{ Case = 'is denied'; Verb = 'apppool'; Dataset = 'IisAppPools';           Result = 'Denied' }
        @{ Case = 'hangs';     Verb = 'app';     Dataset = 'IisApplications';       Result = 'Hung' }
        @{ Case = 'is denied'; Verb = 'vdir';    Dataset = 'IisVirtualDirectories'; Result = 'Denied' }
    ) {
        $ctx = New-IisTestContext
        Invoke-IisWith $ctx $Verb (Get-Variable -Name $Result -ValueOnly)
        $ctx.DataSets['IisSites'].RowCount | Should -Be 1
        $ctx.DataSets.Contains($Dataset) | Should -BeFalse
        # appcmd can never show the authentication modes, so that list is always unread on this path.
        $ctx.DataSets.Contains('IisAuthentication') | Should -BeFalse
        @($ctx.Limitations | Where-Object { $_.Message -like '*could not be read completely*' }).Message |
            Should -Be @("$Dataset could not be read completely; entries may be missing.", 'IisAuthentication could not be read completely; entries may be missing.')
    }
    It 'fails the whole check when the sites cannot be listed (<Result>)' -ForEach @(@{ Result = 'Denied' }, @{ Result = 'Hung' }) {
        { Invoke-IisWith (New-IisTestContext) 'site' (Get-Variable -Name $Result -ValueOnly) } | Should -Throw '*sites could not be listed*'
    }
    It 'takes code 1 without any output as "nothing to list"' {
        $ctx = New-IisTestContext
        Invoke-IisWith $ctx 'site' $script:Nothing
        $ctx.DataSets['IisSites'].RowCount | Should -Be 0; $ctx.DataSets.Contains('IisAuthentication') | Should -BeTrue
        @($ctx.Limitations | Where-Object { $_.Message -like '*could not be read*' }).Count | Should -Be 0
    }
    It 'fails the whole check when Get-Website reports an error and returns no site' {
        Set-WebAdministrationStubs 'Get-Website'
        { Invoke-DiscoveryCollection -Context (New-IisTestContext) } | Should -Throw '*sites could not be listed*insufficient permissions*'
    }
    It 'names the applications as unread when Get-WebApplication reports an error' {
        Set-WebAdministrationStubs 'Get-WebApplication'
        $ctx = New-IisTestContext
        ConvertTo-DiscoveryDatasets -Context $ctx -RawData (Invoke-DiscoveryCollection -Context $ctx)
        $ctx.DataSets['IisSites'].RowCount | Should -Be 1
        $ctx.DataSets.Contains('IisApplications') | Should -BeFalse; $ctx.DataSets.Contains('IisVirtualDirectories') | Should -BeTrue
        @($ctx.Limitations | Where-Object { $_.Message -like 'IisApplications could not be read*' }).Reason | Should -Match 'insufficient permissions'
    }
}

Describe 'ConvertFrom-IisBindingInformation / Get-IisPathAssessment' {
    It 'splits IPv4, wildcard and bracketed IPv6 binding strings' {
        (ConvertFrom-IisBindingInformation -BindingInformation '*:8080:app.example.test').Port | Should -Be '8080'
        (ConvertFrom-IisBindingInformation -BindingInformation '[::1]:443:').IPAddress | Should -Be '[::1]'
        (ConvertFrom-IisBindingInformation -BindingInformation '808:*').Port | Should -Be '808'
    }
    It 'flags paths outside standard web roots and UNC paths' {
        (Get-IisPathAssessment -Path 'D:\Apps\Portal').PathOutsideWebRoot | Should -BeTrue
        (Get-IisPathAssessment -Path '%SystemDrive%\inetpub\wwwroot').PathOutsideWebRoot | Should -BeFalse
        (Get-IisPathAssessment -Path '\\fs01\web').PathIsUnc | Should -BeTrue
    }
}
