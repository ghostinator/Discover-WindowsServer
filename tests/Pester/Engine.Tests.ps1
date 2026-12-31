#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Engine.Tests.ps1 - regression guards for defects found by running the toolkit on a real
    Windows Server: optional-hook probing across a module-name collision, and CriticalPaths
    merging (Pester 5.x).
#>

BeforeAll {
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    Import-Module (Join-Path $script:Root 'modules\Core\Core.psm1')             -Force -DisableNameChecking -Global
    Import-Module (Join-Path $script:Root 'modules\Output\Output.psm1')         -Force -DisableNameChecking -Global
    Import-Module (Join-Path $script:Root 'modules\RiskEngine\RiskEngine.psm1') -Force -DisableNameChecking -Global
    Import-Module (Join-Path $script:Root 'Discover-WindowsServer.psm1')        -Force -DisableNameChecking -Global
    $script:Config = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $script:Root 'config')
}

Describe 'Test-ModuleCommandExists' {
    It 'is false when an OS module of the same name is loaded alongside the collector' {
        # Storage is the real-world case: Get-Volume autoloads the OS 'Storage' module while
        # the toolkit's Storage collector is still loaded. [bool] of the two-element array that
        # member enumeration returned was always $true, so absent optional hooks "existed".
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('dws-collide-' + [guid]::NewGuid().ToString('N').Substring(0,8))
        New-Item -ItemType Directory $tmp | Out-Null
        try {
            $a = New-Module -Name CollideTest -ScriptBlock { function Invoke-DiscoveryCollection { } } | Import-Module -PassThru -Global -Force
            $b = New-Module -Name CollideTest -ScriptBlock { function Get-Other { } } | Import-Module -PassThru -Global -Force
            @(Get-Module -Name CollideTest).Count | Should -Be 2
            (& (Get-Module Discover-WindowsServer) { param($c) Test-ModuleCommandExists -ModuleName CollideTest -Command $c } 'Invoke-DiscoveryCollection')   | Should -BeTrue
            (& (Get-Module Discover-WindowsServer) { param($c) Test-ModuleCommandExists -ModuleName CollideTest -Command $c } 'Invoke-DiscoveryRiskAnalysis') | Should -BeFalse
        } finally {
            Get-Module -Name CollideTest | Remove-Module -Force -ErrorAction SilentlyContinue
            Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Add-DataSet redaction safety net' {
    It 'redacts a secret in a free-text field no collector redacts itself (Hyper-V VM Notes)' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        Add-DataSet -Context $c -Name 'HyperVVMs' -Rows @([pscustomobject]@{ Name='VM1'; Notes='Owner: Finance. sa password = Sup3rS3cret!' }) | Out-Null
        $c.DataSets['HyperVVMs'].Rows[0].Notes | Should -Not -BeLike '*Sup3rS3cret*'
        $c.DataSets['HyperVVMs'].Rows[0].Notes | Should -BeLike 'Owner: Finance*'
    }
    It 'is idempotent and leaves ordinary text alone' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        $once = 'Server=sql01;Database=ERP;Password=[REDACTED];'
        Add-DataSet -Context $c -Name 'X' -Rows @([pscustomobject]@{ A=$once; B='Front Office HP, second floor printer' }) | Out-Null
        $c.DataSets['X'].Rows[0].A | Should -Be $once
        $c.DataSets['X'].Rows[0].B | Should -Be 'Front Office HP, second floor printer'
    }
}

Describe 'Invoke-CollectionWithDeadline' {
    BeforeAll {
        # A throwaway modules root: the real Core/Output plus two synthetic collectors.
        $script:DlRoot = Join-Path ([IO.Path]::GetTempPath()) ('dws-deadline-' + [guid]::NewGuid().ToString('N').Substring(0,8))
        foreach ($m in 'Core','Output') { New-Item -ItemType Directory (Join-Path $script:DlRoot $m) -Force | Out-Null; Copy-Item (Join-Path $script:Root "modules\$m\$m.psm1") (Join-Path $script:DlRoot "$m\$m.psm1") }
        New-Item -ItemType Directory (Join-Path $script:DlRoot 'QuickTest') -Force | Out-Null
        Set-Content (Join-Path $script:DlRoot 'QuickTest\QuickTest.psm1') 'function Invoke-DiscoveryCollection { param($Context) Add-DataSet -Context $Context -Name ''FromChild'' -Rows @([pscustomobject]@{ A=1 }) | Out-Null; return ,@{ Answer=42 } }'
        New-Item -ItemType Directory (Join-Path $script:DlRoot 'HangTest') -Force | Out-Null
        Set-Content (Join-Path $script:DlRoot 'HangTest\HangTest.psm1') 'function Invoke-DiscoveryCollection { param($Context) Start-Sleep -Seconds 60; return ,@{ Late=1 } }'
    }
    AfterAll { Remove-Item $script:DlRoot -Recurse -Force -ErrorAction SilentlyContinue }
    It 'returns the collector result and lets it mutate the shared context' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        $r = & (Get-Module Discover-WindowsServer) { param($ctx,$root) Invoke-CollectionWithDeadline -Context $ctx -Name 'QuickTest' -ModulesRoot $root -TimeoutSeconds 30 } $c $script:DlRoot
        $r.Answer | Should -Be 42
        $c.DataSets.Contains('FromChild') | Should -BeTrue
    }
    It 'abandons a hung collector at the deadline, logs a limitation and returns' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        $t = Measure-Command { $r = & (Get-Module Discover-WindowsServer) { param($ctx,$root) Invoke-CollectionWithDeadline -Context $ctx -Name 'HangTest' -ModulesRoot $root -TimeoutSeconds 3 } $c $script:DlRoot }
        $t.TotalSeconds | Should -BeLessThan 20
        $r | Should -BeNullOrEmpty
        @($c.Limitations | Where-Object { $_.Module -eq 'HangTest' -and $_.Message -match 'did not finish' }).Count | Should -Be 1
    }
    It 'cuts a timed-out collector off: nothing it does later reaches the run' {
        # Thread.Sleep cannot be interrupted, like a call stuck in native code; the finally block
        # then runs even though the collector was told to stop.
        $marker = Join-Path $script:DlRoot 'late-is-over.txt'
        New-Item -ItemType Directory (Join-Path $script:DlRoot 'LateTest') -Force | Out-Null
        Set-Content (Join-Path $script:DlRoot 'LateTest\LateTest.psm1') (@"
function Invoke-DiscoveryCollection { param(`$Context)
    try { [Threading.Thread]::Sleep(6000) } finally {
        foreach (`$late in { Add-DataSet -Context `$Context -Name 'Late' -Rows @([pscustomobject]@{ A=1 }) }, { Add-Limitation -Context `$Context -Module 'LateTest' -Message 'late' }, { Write-Log -Level ERROR -Message 'late' -Context `$Context }, { Set-Content (Join-Path `$Context.OutputPath 'late.txt') 'late' }) { try { & `$late | Out-Null } catch { } }
        Set-Content -LiteralPath '$marker' -Value 'done'
    }
}
"@)
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config -OutputPath $script:DlRoot -Quiet $true
        $timedOut = $false
        & (Get-Module Discover-WindowsServer) { param($ctx,$root,$flag) Invoke-CollectionWithDeadline -Context $ctx -Name 'LateTest' -ModulesRoot $root -TimeoutSeconds 2 -TimedOut $flag } $c $script:DlRoot ([ref]$timedOut)
        $timedOut | Should -BeTrue
        Test-Path -LiteralPath $marker | Should -BeFalse -Because 'the collector must still be running for this test to mean anything'
        for ($i = 0; $i -lt 60 -and -not (Test-Path -LiteralPath $marker); $i++) { Start-Sleep -Milliseconds 500 }
        Test-Path -LiteralPath $marker | Should -BeTrue
        $c.DataSets.Contains('Late') | Should -BeFalse
        @($c.Limitations).Count | Should -Be 1 -Because 'only the timeout itself is a limitation'
        $c.Counters.Errors | Should -Be 0
        Test-Path -LiteralPath (Join-Path $script:DlRoot 'late.txt') | Should -BeFalse
    }
}

Describe 'A collector that did not finish is not "none found"' {
    BeforeAll {
        $script:OcRoot = Join-Path $TestDrive 'modules'
        foreach ($m in 'Core','Output') { New-Item -ItemType Directory (Join-Path $script:OcRoot $m) -Force | Out-Null; Copy-Item (Join-Path $script:Root "modules\$m\$m.psm1") (Join-Path $script:OcRoot "$m\$m.psm1") }
        function Invoke-Outcome([string]$Name, [string]$Body) {
            New-Item -ItemType Directory (Join-Path $script:OcRoot $Name) -Force | Out-Null
            Set-Content (Join-Path $script:OcRoot "$Name\$Name.psm1") "function Invoke-DiscoveryCollection { param(`$Context) $Body }`nfunction ConvertTo-DiscoveryDatasets { param(`$Context, `$RawData) if (-not `$RawData) { `$RawData = @{} }; Add-DataSet -Context `$Context -Name 'BackupDiscovery' -Rows @(`$RawData.Rows | Where-Object { `$_ }) | Out-Null }"
            $cfg = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $script:Root 'config')
            $cfg.Default.defaults.moduleTimeoutSeconds = 2
            $c = New-DiscoveryContext -Mode Deep -Config $cfg -Quiet $true
            Invoke-CollectorModule -Context $c -Name $Name -ModulesRoot $script:OcRoot
            Import-Module (Join-Path $script:Root 'modules\RiskEngine\RiskEngine.psm1') -Force -DisableNameChecking -Global
            Invoke-DiscoveryRiskAnalysis -Context $c
            return $c
        }
    }
    It 'reports a collector that <Case> as <Outcome>, with a limitation, no dataset and no "no backup" finding' -ForEach @(
        @{ Case = 'hangs';  Name = 'OcHang';  Body = 'Start-Sleep -Seconds 60';          Outcome = 'TimedOut'; Says = 'did not finish' }
        @{ Case = 'throws'; Name = 'OcThrow'; Body = "throw 'RPC server unavailable'"; Outcome = 'Failed';   Says = 'Collection failed' }
    ) {
        $c = Invoke-Outcome $Name $Body
        $c.ModuleStatuses[0].Outcome | Should -Be $Outcome
        @($c.Limitations | Where-Object { $_.Message -match $Says }).Count | Should -Be 1
        $c.DataSets.Contains('BackupDiscovery') | Should -BeFalse
        @($c.Findings | Where-Object { $_.Title -like 'No backup software*' }).Count | Should -Be 0
    }
    It 'still reports "no backup" when the collector ran and found none' {
        $c = Invoke-Outcome 'OcNone' 'return ,@{ Rows = @() }'
        $c.ModuleStatuses[0].Outcome | Should -Be 'Completed'
        $c.DataSets['BackupDiscovery'].RowCount | Should -Be 0
        @($c.Findings | Where-Object { $_.Title -like 'No backup software*' }).Count | Should -Be 1
    }
    It 'makes the decommission factors behind it Unknown, and never "ready" or "low"' {
        Import-Module (Join-Path $script:Root 'modules\DecommissionReadiness\DecommissionReadiness.psm1') -Force -DisableNameChecking -Global
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        Add-DataSet -Context $c -Name 'ScheduledTasks' -Rows @([pscustomobject]@{ TaskName = 'T' }) | Out-Null
        Add-ModuleStatus -Context $c -ModuleName 'ExchangeSmtp' -Outcome 'TimedOut' | Out-Null
        Add-ModuleStatus -Context $c -ModuleName 'IIS' -CanRun $false -Status 'NotApplicable' -Outcome 'Skipped' | Out-Null
        $c.ExcludedModules = @('SQL')
        Build-DecommissionReadiness -Context $c | Should -Be 'Manual validation required'
        $f = @{}; foreach ($row in $c.DataSets['DecommissionReadiness'].Rows) { $f[$row.Factor] = $row }
        $f['Exchange Server'].Status | Should -Be 'Unknown'; $f['SMTP relay clients'].Status | Should -Be 'Unknown'
        $f['SQL / database'].Status | Should -Be 'Unknown'
        $f['SQL / database'].Evidence | Should -Match 'did not run'
        $f['IIS / web apps'].Status | Should -Be 'NotDetected' -Because 'IIS is not installed, which is an answer'
        Build-DecommissionStates -Context $c
        $ready = $c.DataSets['DecommissionStates'].Rows | Where-Object { $_.State -eq 'Ready for final dependency review' }
        $ready.Applies | Should -BeFalse
        $ready.Evidence | Should -Match 'did not run or did not finish'
    }
}

Describe 'The client files of a run that is missing something' {
    BeforeAll {
        Import-Module (Join-Path $script:Root 'modules\ReportBuilder\ReportBuilder.psm1') -Force -DisableNameChecking -Global
    }
    It 'say what was checked and never sound cleaner than that: <Case>' -ForEach @(
        @{ Case = 'every check ran, no backup found'; Outcome = 'Completed'; Backup = @();                               BackupSays = 'did not detect backup software';     Incomplete = $false }
        @{ Case = 'every check ran, backup found';    Outcome = 'Completed'; Backup = @([pscustomobject]@{ Product = 'P' }); BackupSays = '';                                Incomplete = $false }
        @{ Case = 'the backup check timed out';       Outcome = 'TimedOut';                                              BackupSays = 'did not check for backup software'; Incomplete = $true }
        @{ Case = 'the backup check was left out';    Outcome = '';          Excluded = 'BackupDR';                      BackupSays = 'did not check for backup software'; Incomplete = $true }
        @{ Case = 'an output is missing';             Outcome = 'Completed'; Backup = @(); Lost = 'Some export failed.'; BackupSays = 'did not detect backup software';     Incomplete = $true }
    ) {
        $c = New-DiscoveryContext -Mode Fast -Config $script:Config -OutputPath (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) -Quiet $true
        foreach ($k in 'Reports', 'ClientSafe') { $c.Paths[$k] = (New-Item -ItemType Directory -Path (Join-Path $c.OutputPath $k) -Force).FullName }
        $c.ExcludedModules = @('ConfigDependencyScan', $Excluded)   # the first one is never part of a Fast scan
        if ($Outcome) { Add-ModuleStatus -Context $c -ModuleName 'BackupDR' -Outcome $Outcome | Out-Null }
        if ($null -ne $Backup) { Add-DataSet -Context $c -Name 'BackupDiscovery' -Rows $Backup -Visibility 'Both' | Out-Null }
        if ($Lost) { Add-OutputFailure -Context $c -Message $Lost }
        Build-ReadinessScore -Context $c
        & (Get-Module Discover-WindowsServer) { param($x) Write-ClientSafeSummary -Context $x } $c
        Invoke-DiscoveryReportBuild -Context $c

        $summary = Get-Content -LiteralPath (Join-Path $c.Paths['ClientSafe'] 'client-safe-summary.md') -Raw
        $summary -match 'Not every check ran and completed' | Should -Be $Incomplete
        foreach ($f in 'client-discovery-report.html', 'client-discovery-report.md') {
            $text = Get-Content -LiteralPath (Join-Path $c.Paths['Reports'] $f) -Raw
            $said = @([regex]::Matches($text, 'did not (detect|check for) backup software') | ForEach-Object { $_.Value })
            $said -join ',' | Should -Be $BackupSays -Because $f
            $text -match 'Not every check ran and completed, so something may be missing' | Should -Be $Incomplete -Because $f
            $text -match 'Nothing significant enough to raise' | Should -Be (-not $Incomplete) -Because $f
            $text -match 'Nothing to raise from the checks that completed' | Should -Be $Incomplete -Because $f
            $text -match 'A - Clean \(incomplete\)' | Should -Be $Incomplete -Because $f
        }
    }
}

Describe 'Missing output makes the run incomplete' {
    BeforeAll {
        function New-RunContext([string]$Name) {
            $c = New-DiscoveryContext -Mode Deep -Config $script:Config -OutputPath (Join-Path $TestDrive $Name) -Quiet $true
            foreach ($k in 'Reports','ReportsSupporting','EvidenceRoot','Csv','Json','Logs','Status','Evidence') { $c.Paths[$k] = (New-Item -ItemType Directory -Path (Join-Path $c.OutputPath $k) -Force).FullName }
            return $c
        }
    }
    It 'records a file that cannot be written, writes the rest, and says so in status.json' {
        $c = New-RunContext 'locked'
        $lock = [IO.File]::Open((Join-Path $c.Paths['ReportsSupporting'] 'wbs-inputs.csv'), 'Create', 'Write', 'None')
        try { Write-DiscoveryOutputs -Context $c } finally { $lock.Dispose() }
        @($c.OutputFailures) | Should -Be @('wbs-inputs.csv could not be written.')
        @($c.Limitations.Message) | Should -Contain 'wbs-inputs.csv could not be written.'
        foreach ($f in 'ReportsSupporting\dependency-graph.csv', 'Reports\internal-engineering-report.html', 'README.txt') { Test-Path -LiteralPath (Join-Path $c.OutputPath $f) | Should -BeTrue }
        Update-StatusFile -Context $c -Phase 'Complete'
        @((Get-Content -LiteralPath (Join-Path $c.Paths['Status'] 'status.json') -Raw | ConvertFrom-Json).OutputFailures) | Should -Be @('wbs-inputs.csv could not be written.')
    }
    It 'records a synthesis module that <Case>' -ForEach @(
        @{ Case = 'throws';              Name = 'SynThrow'; Body = "function Invoke-DiscoverySynthesis { param(`$Context) throw 'boom' }"; Says = 'failed' }
        @{ Case = 'has no entry point';  Name = 'SynEmpty'; Body = 'function Get-Nothing { }';                                            Says = 'failed' }
        @{ Case = 'does not exist';      Name = 'SynGone';  Body = '';                                                                    Says = 'could not be loaded' }
    ) {
        $mods = Join-Path $TestDrive 'syn'
        if ($Body) { New-Item -ItemType Directory (Join-Path $mods $Name) -Force | Out-Null; Set-Content (Join-Path $mods "$Name\$Name.psm1") $Body }
        $c = New-RunContext $Name
        Invoke-SynthesisModule -Context $c -Name $Name -ModulesRoot $mods
        @($c.OutputFailures) | Should -Be @("Synthesis module '$Name' $Says.")
        $c.Counters.Errors | Should -BeGreaterThan 0
    }
    It 'records a client report that cannot be written, and does not announce the reports as generated' {
        Import-Module (Join-Path $script:Root 'modules\ReportBuilder\ReportBuilder.psm1') -Force -DisableNameChecking -Global
        $c = New-RunContext 'client'
        $lock = [IO.File]::Open((Join-Path $c.Paths['Reports'] 'client-discovery-report.html'), 'Create', 'Write', 'None')
        try { Invoke-DiscoveryReportBuild -Context $c } finally { $lock.Dispose() }
        @($c.OutputFailures) | Should -Be @('Client HTML report failed.')
        @($c.Logs | Where-Object { $_.Message -like 'Reports generated*' }).Count | Should -Be 0
        Test-Path -LiteralPath (Join-Path $c.Paths['Reports'] 'client-discovery-report.md') | Should -BeTrue
    }
    It 'records a file the evidence manifest could not hash' {
        Import-Module (Join-Path $script:Root 'modules\EvidenceManifest\EvidenceManifest.psm1') -Force -DisableNameChecking -Global
        $c = New-RunContext 'manifest'
        Set-Content -LiteralPath (Join-Path $c.Paths['Reports'] 'fine.txt') -Value 'x'
        $lock = [IO.File]::Open((Join-Path $c.Paths['Reports'] 'busy.txt'), 'Create', 'Write', 'None')
        try { Invoke-DiscoveryEvidenceManifest -Context $c } finally { $lock.Dispose() }
        @($c.OutputFailures) | Should -Be @('1 file(s) could not be hashed and are missing from the evidence manifest.')
        @($c.DataSets['EvidenceManifest'].Rows.FileName) | Should -Contain 'fine.txt'
    }
    It 'ends the real entry script with exit code 0, or 2 when one dataset could not be exported' {
        # Two real, small runs of a copy of the toolkit (one collector), side by side. In the second
        # copy one export fails.
        $runs = foreach ($case in 'good', 'bad') {
            $kit = Join-Path $TestDrive "kit-$case"
            New-Item -ItemType Directory -Path $kit -Force | Out-Null
            foreach ($i in 'Discover-WindowsServer.ps1', 'Discover-WindowsServer.psm1', 'modules', 'config') { Copy-Item -LiteralPath (Join-Path $script:Root $i) -Destination $kit -Recurse }
            if ($case -eq 'bad') {
                $o = Join-Path $kit 'modules\Output\Output.psm1'; $t = [IO.File]::ReadAllText($o)
                $sabotaged = $t.Replace('$sb = New-Object System.Text.StringBuilder', 'if ($Path -like "*\Limitations.csv") { throw "disk full" }; $sb = New-Object System.Text.StringBuilder')
                $sabotaged | Should -Not -Be $t
                [IO.File]::WriteAllText($o, $sabotaged)
            }
            $p = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $kit 'out.txt') -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$kit\Discover-WindowsServer.ps1`"", '-Mode', 'Custom', '-IncludeModules', 'TimeSync', '-OutputRoot', "`"$kit\out`""
            $null = $p.Handle   # without this, 5.1 loses the exit code
            [pscustomobject]@{ Case = $case; Kit = $kit; Process = $p }
        }
        foreach ($r in $runs) { $r.Process.WaitForExit(240000) | Should -BeTrue }
        $status = @{}; foreach ($r in $runs) { $status[$r.Case] = Get-Content -Path "$($r.Kit)\out\Discover-WindowsServer_*\evidence\status\status.json" -Raw | ConvertFrom-Json }
        $runs[0].Process.ExitCode | Should -Be 0
        $status.good.Phase | Should -Be 'Complete'; @($status.good.OutputFailures | Where-Object { $_ }).Count | Should -Be 0
        $runs[1].Process.ExitCode | Should -Be 2
        $status.bad.Phase | Should -Be 'Complete'; @($status.bad.OutputFailures) | Should -Be @('Dataset export failed.')
        Get-Content -LiteralPath "$($runs[1].Kit)\out.txt" -Raw | Should -Match 'INCOMPLETE'
        Get-Content -Path "$($runs[1].Kit)\out\Discover-WindowsServer_*\evidence\logs\errors.txt" -Raw | Should -Match 'Limitations.csv.*disk full'
        @(Get-ChildItem -Path "$($runs[1].Kit)\out\Discover-WindowsServer_*\archive\*.zip").Count | Should -Be 1
    }
}

Describe 'Storage volumes' {
    It 'never lists a CD-ROM/ISO volume (always 0% free, raised a bogus low-free-space finding)' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        Import-Module (Join-Path $script:Root 'modules\Storage\Storage.psm1') -Force -DisableNameChecking
        $r = Invoke-DiscoveryCollection -Context $c
        @($r.Volumes | Where-Object { $_.DriveType -eq 'CD-ROM' }).Count | Should -Be 0
    }
}

Describe 'RDS prerequisite' {
    BeforeAll { Import-Module (Join-Path $script:Root 'modules\RDS\RDS.psm1') -Force -DisableNameChecking -Global }
    It 'an installed RDS role service enables the module' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        Add-DataSet -Context $c -Name 'RolesFeatures' -Rows @([pscustomobject]@{ Name='RDS-RD-Server'; DisplayName='RD Session Host'; InstallState='Installed' }) | Out-Null
        (Test-DiscoveryPrerequisites -Context $c).CanRun | Should -BeTrue
    }
    It 'an available-but-not-installed RDS role changes nothing (a plain file server was reported as an RDS host)' {
        $none = New-DiscoveryContext -Mode Deep -Config $script:Config
        $avail = New-DiscoveryContext -Mode Deep -Config $script:Config
        Add-DataSet -Context $avail -Name 'RolesFeatures' -Rows @([pscustomobject]@{ Name='RDS-RD-Server'; DisplayName='RD Session Host'; InstallState='Available' }) | Out-Null
        (Test-DiscoveryPrerequisites -Context $avail).CanRun | Should -Be ((Test-DiscoveryPrerequisites -Context $none).CanRun)
    }
}

Describe 'Build-CriticalPaths' {
    It 'merges derived rows into rows already produced by ConfigDependencyScan instead of skipping' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        Add-DataSet -Context $c -Name 'CriticalPaths' -Rows @(
            [pscustomobject]@{ Path='C:\svc\a.exe'; Source='Service'; ReasonItMatters='x'; Exists=$true; SizeIfSafe=''; RelatedServiceOrApp='A'; Confidence='Likely'; PotentialProjectImpact='Cutover Complexity' }
        ) | Out-Null
        Add-DataSet -Context $c -Name 'SqlInstances' -Rows @([pscustomobject]@{ InstanceName='SRV\SQL'; BinaryPath='C:\Sql\Binn' }) | Out-Null
        & (Get-Module RiskEngine) { param($ctx) Build-CriticalPaths -Context $ctx } $c
        $rows = @($c.DataSets['CriticalPaths'].Rows)
        @($rows | Where-Object { $_.Source -eq 'SQL' }).Count     | Should -Be 1
        @($rows | Where-Object { $_.Source -eq 'Service' }).Count | Should -Be 1
    }
    It 'does not duplicate a Path+Source pair already present' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        Add-DataSet -Context $c -Name 'CriticalPaths' -Rows @(
            [pscustomobject]@{ Path='C:\Sql\Binn'; Source='SQL'; ReasonItMatters='x'; Exists=$true; SizeIfSafe=''; RelatedServiceOrApp='A'; Confidence='Likely'; PotentialProjectImpact='Data Migration' }
        ) | Out-Null
        Add-DataSet -Context $c -Name 'SqlInstances' -Rows @([pscustomobject]@{ InstanceName='SRV\SQL'; BinaryPath='C:\Sql\Binn' }) | Out-Null
        & (Get-Module RiskEngine) { param($ctx) Build-CriticalPaths -Context $ctx } $c
        @($c.DataSets['CriticalPaths'].Rows).Count | Should -Be 1
    }
}
