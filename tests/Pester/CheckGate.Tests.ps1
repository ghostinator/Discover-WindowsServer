#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    CheckGate.Tests.ps1 - the checks have to fail closed (Pester 5.x):
      - tests\Invoke-AllChecks.ps1 exits 0 only when every check ran and passed.
      - tests\Invoke-OutputSmokeTest.ps1 fails when a synthesis step or an export failed.

    Everything runs in child processes, side by side, on copies under TestDrive. AllChecks gets
    stub check scripts and a stub Pester module there, so it never starts this suite again.
#>

BeforeDiscovery {
    $passed = "[pscustomobject]@{ Result='Passed'; PassedCount=3; FailedCount=0; SkippedCount=0; FailedContainersCount=0 }"
    $gateCases = @(
        @{ Id = 'ok';       Exit = 0; Case = 'every check ran and passed' }
        @{ Id = 'nopester'; Exit = 2; Case = 'Pester is not installed'; NoPester = $true }
        @{ Id = 'skip';     Exit = 2; Case = 'Pester is skipped by request'; Arguments = '-SkipPester' }
        @{ Id = 'zero';     Exit = 2; Case = 'no test ran'; Pester = $passed.Replace('PassedCount=3', 'PassedCount=0') }
        @{ Id = 'failed';   Exit = 1; Case = 'a test failed'; Pester = $passed.Replace("'Passed'", "'Failed'").Replace('FailedCount=0', 'FailedCount=1') }
        @{ Id = 'unloaded'; Exit = 1; Case = 'a test file could not be loaded'; Pester = $passed.Replace("'Passed'", "'Failed'").Replace('FailedContainersCount=0', 'FailedContainersCount=1') }
        @{ Id = 'nothing';  Exit = 1; Case = 'Pester returns nothing'; Pester = '$null' }
        @{ Id = 'dies';     Exit = 1; Case = 'Pester stops with an error'; Pester = "throw 'no'" }
        @{ Id = 'smoke';    Exit = 1; Case = 'another check failed'; Smoke = 'exit 1' }
        @{ Id = 'parse';    Exit = 1; Case = 'a check does not parse, right after one that passed'; Smoke = 'if (' }
        @{ Id = 'throws';   Exit = 1; Case = 'a check stops with an error'; Smoke = "throw 'no'" }
        @{ Id = 'noexit';   Exit = 1; Case = 'a check ends without an exit code'; Smoke = "'done'" }
    )
    $smokeCases = @(
        @{ Id = 'synthesis'; Case = 'a synthesis step fails'; File = 'modules\RoleUsage\RoleUsage.psm1'; Old = 'try { Build-RoleUsage -Context $Context }'; New = 'try { throw "sabotaged" }'; Says = 'Role usage build failed' }
        @{ Id = 'export';    Case = 'one export fails';       File = 'modules\Output\Output.psm1'; Old = '$json | Out-File'; New = 'if ($Path -like "*\Licensing.json") { throw "sabotaged" }; $json | Out-File'; Says = 'Dataset export failed' }
    )
}

BeforeAll {
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    function Start-Child([string]$Id, [string]$Code) {
        $file = Join-Path $TestDrive "$Id.ps1"
        Set-Content -LiteralPath $file -Value $Code
        $p = Start-Process -FilePath (Get-Process -Id $PID).Path -PassThru -WindowStyle Hidden -RedirectStandardOutput "$file.txt" -RedirectStandardError "$file.err" -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$file`""
        $null = $p.Handle   # without this, 5.1 loses the exit code
        return $p
    }
    function Get-ChildResult([string]$Id, $Process) {
        if (-not $Process.WaitForExit(240000)) { $Process.Kill(); throw "$Id did not finish" }
        [pscustomobject]@{ Exit = $Process.ExitCode; Text = [string](Get-Content -LiteralPath (Join-Path $TestDrive "$Id.ps1.txt") -Raw) }
    }
}

Describe 'Invoke-AllChecks.ps1' -ForEach @(@{ Cases = $gateCases; Passed = $passed }) {
    BeforeAll {
        $script:Gate = @{}
        foreach ($c in $Cases) {
            $dir = Join-Path $TestDrive "gate-$($c.Id)"
            $mod = Join-Path $dir 'modules\Pester\5.9.9'
            New-Item -ItemType Directory -Path $mod -Force | Out-Null
            Copy-Item -LiteralPath (Join-Path $script:Root 'tests\Invoke-AllChecks.ps1') -Destination $dir
            Set-Content (Join-Path $dir 'Invoke-ToolkitSelfCheck.ps1') "param([switch]`$Quiet)`nexit 0"
            Set-Content (Join-Path $dir 'Invoke-OutputSmokeTest.ps1') "param(`$ProjectType)`n$(if ($c.Smoke) { $c.Smoke } else { 'exit 0' })"
            Set-Content (Join-Path $dir 'Invoke-DemoEngagementSmokeTest.ps1') 'exit 0'
            if (-not $c.NoPester) {
                Set-Content (Join-Path $mod 'Pester.psm1') "function New-PesterConfiguration { [pscustomobject]@{ Run=[pscustomobject]@{ Path=''; PassThru=`$false }; Output=[pscustomobject]@{ Verbosity='' } } }`nfunction Invoke-Pester { param(`$Configuration) $(if ($c.Pester) { $c.Pester } else { $Passed }) }"
                Set-Content (Join-Path $mod 'Pester.psd1') "@{ ModuleVersion='5.9.9'; RootModule='Pester.psm1'; GUID='$([guid]::NewGuid())'; FunctionsToExport='New-PesterConfiguration','Invoke-Pester' }"
            }
            $script:Gate[$c.Id] = Start-Child "run-$($c.Id)" "`$env:PSModulePath = '$dir\modules;' + `$PSHOME + '\Modules'`n& '$dir\Invoke-AllChecks.ps1' $($c.Arguments)`nexit `$LASTEXITCODE"
        }
    }
    It 'exits <Exit> when <Case>' -ForEach $gateCases {
        $r = Get-ChildResult "run-$Id" $script:Gate[$Id]
        $r.Exit | Should -Be $Exit -Because $r.Text
        if ($Exit) { $r.Text | Should -Not -Match 'ALL CHECKS PASSED' } else { $r.Text | Should -Match 'ALL CHECKS PASSED' }
    }
}

Describe 'Invoke-OutputSmokeTest.ps1' -ForEach @(@{ Cases = $smokeCases }) {
    BeforeAll {
        $script:Smoke = @{}
        foreach ($c in $Cases) {
            $kit = Join-Path $TestDrive "smoke-$($c.Id)"
            New-Item -ItemType Directory -Path (Join-Path $kit 'tests') -Force | Out-Null
            foreach ($i in 'Discover-WindowsServer.psm1', 'modules', 'config') { Copy-Item -LiteralPath (Join-Path $script:Root $i) -Destination $kit -Recurse }
            Copy-Item -LiteralPath (Join-Path $script:Root 'tests\Invoke-OutputSmokeTest.ps1') -Destination (Join-Path $kit 'tests')
            $f = Join-Path $kit $c.File; $t = [IO.File]::ReadAllText($f)
            if (-not $t.Contains($c.Old)) { throw "nothing to sabotage in $($c.File)" }
            [IO.File]::WriteAllText($f, $t.Replace($c.Old, $c.New))
            $script:Smoke[$c.Id] = Start-Child "sab-$($c.Id)" "& '$kit\tests\Invoke-OutputSmokeTest.ps1'`nexit `$LASTEXITCODE"
        }
    }
    It 'fails when <Case>' -ForEach $smokeCases {
        $r = Get-ChildResult "sab-$Id" $script:Smoke[$Id]
        $r.Exit | Should -Be 1 -Because $r.Text
        $r.Text | Should -Match $Says
        $r.Text | Should -Match 'OUTPUT SMOKE TEST FAILED'
    }
}
