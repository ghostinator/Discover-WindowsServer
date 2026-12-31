#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    FileShares.Tests.ps1 - file-server migration readiness: the deep scan is opt-in, the scan
    survives unreadable folders and says so, and the migration flags fire on the right shapes.
    Share enumeration cmdlets are mocked; the deep scan runs against real files in $TestDrive.
#>

BeforeAll {
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    Import-Module (Join-Path $Root 'modules\Core\Core.psm1')                 -Force -DisableNameChecking
    Import-Module (Join-Path $Root 'modules\FileShares\FileShares.psm1')     -Force -DisableNameChecking
    $script:Config = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $Root 'config')

    function Set-ShareMocks {
        param([string]$SharePath)
        $script:SharePath = $SharePath
        Mock -CommandName Get-CommandAvailable -ModuleName FileShares -MockWith { $Name -in @('Get-SmbShare','Get-SmbShareAccess') }
        Mock -CommandName Get-SmbShare -ModuleName FileShares -MockWith {
            ,@([pscustomobject]@{ Name='Data'; Path=$script:SharePath; Description='Dept data'; ShareType='FileSystemDirectory'; FolderEnumerationMode='Unrestricted'; EncryptData=$false }
               [pscustomobject]@{ Name='ADMIN$'; Path='C:\Windows'; Description='Remote Admin'; ShareType='FileSystemDirectory'; FolderEnumerationMode='Unrestricted'; EncryptData=$false })
        }
        Mock -CommandName Get-SmbShareAccess -ModuleName FileShares -MockWith { ,@([pscustomobject]@{ AccountName='Everyone'; AccessRight='Read'; AccessControlType='Allow' }) }
        Mock -CommandName Get-Service -ModuleName FileShares -MockWith { $null }
    }
}

Describe 'Deep file scan is opt-in' {
    It 'does not crawl shares unless -DeepFileShareScan was requested' {
        $dir = Join-Path $TestDrive 'share1'; New-Item -ItemType Directory $dir -Force | Out-Null
        Set-Content (Join-Path $dir 'a.txt') 'x'
        Set-ShareMocks -SharePath $dir
        Mock -CommandName Get-ShareDeepScanStats -ModuleName FileShares -MockWith { throw 'deep scan must not run' }
        $ctx = New-DiscoveryContext -Mode Fast -Config $script:Config -Parameters @{}
        $raw = Invoke-DiscoveryCollection -Context $ctx
        @($raw.NtfsAclSummary).Count | Should -Be 0
        $raw.FileShareSummary[0].DeepScanPerformed | Should -BeFalse
        $raw.SmbShares.Count | Should -Be 2
    }

    It 'the shipped Fast configuration keeps the deep scan off' {
        $script:Config.Fast.parameterDefaults.deepFileShareScan | Should -BeFalse
        $script:Config.Default.defaults.deepFileShareScan | Should -BeFalse
    }

    It 'crawls and reports per-share stats when requested' {
        $dir = Join-Path $TestDrive 'share2'; New-Item -ItemType Directory (Join-Path $dir 'sub') -Force | Out-Null
        Set-Content (Join-Path $dir 'a.txt') 'hello'; Set-Content (Join-Path $dir 'sub\b.txt') 'world'
        Set-ShareMocks -SharePath $dir
        $ctx = New-DiscoveryContext -Mode Deep -Config $script:Config -Parameters @{ DeepFileShareScan = $true; MaxDepth = 3 }
        $raw = Invoke-DiscoveryCollection -Context $ctx
        $row = @($raw.NtfsAclSummary)[0]
        $row.Share | Should -Be 'Data'
        $row.FileCount | Should -Be 2
        $row.ScanStatus | Should -Be 'Complete'
        $row.OldestWriteTime | Should -Not -BeNullOrEmpty
    }
}

Describe 'Get-ShareDeepScanStats' {
    It 'counts unreadable folders, keeps scanning the rest, and marks the scan Incomplete' {
        $dir = Join-Path $TestDrive 'scan'; New-Item -ItemType Directory (Join-Path $dir 'Locked') -Force | Out-Null
        New-Item -ItemType Directory (Join-Path $dir 'Open') -Force | Out-Null
        Set-Content (Join-Path $dir 'Open\f1.txt') 'abc'; Set-Content (Join-Path $dir 'root.txt') 'abc'; Set-Content (Join-Path $dir 'Locked\secret.txt') 'abc'
        $enum = { param($d) if ($d -like '*\Locked') { throw [System.UnauthorizedAccessException]::new('Access is denied') }; ([System.IO.DirectoryInfo]$d).EnumerateFileSystemInfos() }
        $s = Get-ShareDeepScanStats -Path $dir -MaxDepth 3 -ChildEnumerator $enum
        $s.AccessDeniedCount | Should -Be 1
        $s.FileCount | Should -Be 2
        $s.ScanStatus | Should -Be 'Incomplete'
        $s.IncompleteReason | Should -Match 'could not be read'
    }

    It 'reports DepthLimited rather than Complete when folders exist below the depth limit' {
        $dir = Join-Path $TestDrive 'deep'; New-Item -ItemType Directory (Join-Path $dir 'a\b\c') -Force | Out-Null
        Set-Content (Join-Path $dir 'a\b\c\x.txt') 'x'
        $s = Get-ShareDeepScanStats -Path $dir -MaxDepth 1
        $s.ScanStatus | Should -Be 'DepthLimited'
        $s.FileCount | Should -Be 0
    }

    It 'stops at the time budget and says so' {
        $dir = Join-Path $TestDrive 'slow'; New-Item -ItemType Directory $dir -Force | Out-Null
        $s = Get-ShareDeepScanStats -Path $dir -TimeoutSeconds 0
        $s.ScanStatus | Should -Be 'Incomplete'
        $s.IncompleteReason | Should -Match 'time budget'
    }

    It 'excludes the recycle bin from totals but reports it separately' {
        $dir = Join-Path $TestDrive 'rb'; New-Item -ItemType Directory (Join-Path $dir '$RECYCLE.BIN') -Force | Out-Null
        Set-Content (Join-Path $dir '$RECYCLE.BIN\old.txt') 'gone'; Set-Content (Join-Path $dir 'live.txt') 'here'
        $s = Get-ShareDeepScanStats -Path $dir -MaxDepth 3
        $s.FileCount | Should -Be 1
        $s.RecycleBinFilesFound | Should -Be 1
        $s.TopLevelFolders | Should -Be 0
    }
}

Describe 'A share list that could not be read is not an empty list' {
    BeforeAll {
        # Get-CommandAvailable is $false for everything else, so nothing real is read.
        function Set-ListMocks([string]$Service, [int]$Defined, [string]$Rows) {
            $script:Svc = $Service; $script:Defined = $Defined; $script:Rows = $Rows
            Mock Get-CommandAvailable -ModuleName FileShares { $Name -in @('Get-SmbShare','Get-SmbShareAccess') }
            Mock Get-Service -ModuleName FileShares { [pscustomobject]@{ Status=$script:Svc } } -ParameterFilter { $Name -eq 'LanmanServer' }
            Mock Get-Service -ModuleName FileShares { }
            Mock Test-RegistryPathSafe -ModuleName FileShares { $true }
            Mock Get-Item -ModuleName FileShares { [pscustomobject]@{ ValueCount=$script:Defined } } -ParameterFilter { $LiteralPath -like '*LanmanServer\Shares' }
            Mock Get-ShareRootAclSummary -ModuleName FileShares { [pscustomobject]@{ Share=$Share } }
            & (Get-Module FileShares) {
                function script:Get-SmbShare { [CmdletBinding()] param()
                    foreach ($n in ($script:StubRows -split ',' | Where-Object { $_ })) { [pscustomobject]@{ Name=$n; Path='C:\x'; Description=''; ShareType='FileSystemDirectory'; FolderEnumerationMode=''; EncryptData=$false } }
                    if ($script:StubFails) { Write-Error 'cannot list shares' }
                }
                function script:Get-SmbShareAccess { [CmdletBinding()] param($Name) Write-Error 'access denied' }
            }
        }
        function Invoke-Shares([bool]$Fails) {
            & (Get-Module FileShares) { param($r, $f) $script:StubRows = $r; $script:StubFails = $f } $script:Rows $Fails
            $script:Ctx = New-DiscoveryContext -Mode Fast -Config (Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $PSScriptRoot '..\..\config'))
            Invoke-DiscoveryCollection -Context $script:Ctx
        }
    }
    AfterAll { & (Get-Module FileShares) { Remove-Item Function:\Get-SmbShare, Function:\Get-SmbShareAccess -ErrorAction SilentlyContinue } }

    It 'fails when <Text>' -ForEach @(
        @{ Text='the service runs but lists nothing';           Service='Running'; Defined=0; Rows='' }
        @{ Text='the service is stopped but shares are defined'; Service='Stopped'; Defined=2; Rows='' }
        @{ Text='only an administrative share came back';       Service='Running'; Defined=0; Rows='C$' }
    ) {
        Set-ListMocks $Service $Defined $Rows
        { Invoke-Shares $true } | Should -Throw 'The file shares could not be listed*cannot list shares*'
    }
    It 'believes an empty list when the service is stopped and no share is defined' {
        Set-ListMocks 'Stopped' 0 ''
        @((Invoke-Shares $true).SmbShares).Count | Should -Be 0
        @($script:Ctx.Limitations | Where-Object { $_.Message -like 'The Server service is not running*' }).Count | Should -Be 1
    }
    It 'keeps what it could read, says entries may be missing, and never calls unread permissions "not Everyone"' {
        Set-ListMocks 'Running' 1 'Data'
        $raw = Invoke-Shares $true
        $raw.SmbShares[0].Name | Should -Be 'Data'
        $raw.SmbShares[0].EveryoneShareAccess | Should -Be $null
        @($script:Ctx.Limitations | Where-Object { $_.Message -like '*could not be listed completely*' -or $_.Message -like 'Permissions of share*' }).Count | Should -Be 2
    }
}

Describe 'Get-ShareMigrationFlags' {
    It 'recognises profile / home / redirected-folder shares' {
        (Get-ShareMigrationFlags -Name 'Users' -Path 'D:\Users' -Description '').IsProfileOrRedirectedShare | Should -BeTrue
        (Get-ShareMigrationFlags -Name 'Profiles$' -Path 'E:\Profiles' -Description '').IsProfileOrRedirectedShare | Should -BeTrue
        (Get-ShareMigrationFlags -Name 'Accounting' -Path 'D:\Accounting' -Description '').IsProfileOrRedirectedShare | Should -BeFalse
    }
    It 'recognises a likely prior migration copy' {
        (Get-ShareMigrationFlags -Name 'Data_old' -Path 'D:\Data_old' -Description '').PossiblePriorMigrationCopy | Should -BeTrue
        (Get-ShareMigrationFlags -Name 'Data' -Path 'D:\Data-20240115' -Description '').PossiblePriorMigrationCopy | Should -BeTrue
        (Get-ShareMigrationFlags -Name 'Data' -Path 'D:\Data' -Description '').PossiblePriorMigrationCopy | Should -BeFalse
    }
    It 'flags shares on the system drive' {
        (Get-ShareMigrationFlags -Name 'Data' -Path ($env:SystemDrive + '\Data') -Description '').PathOnSystemDrive | Should -BeTrue
    }
}
