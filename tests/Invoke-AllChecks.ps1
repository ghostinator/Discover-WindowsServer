<#
.SYNOPSIS
    Runs every check for the toolkit and returns a single pass/fail. Run this before sharing
    the toolkit or handing it to an engineer.

.DESCRIPTION
    There is no git repository or CI pipeline behind this project, so there is nowhere to hang
    a pre-commit hook. This script is the substitute: one command, one exit code.

      1. Invoke-ToolkitSelfCheck.ps1  - static contract checks (fast, no side effects)
      2. Invoke-OutputSmokeTest.ps1   - runs the real synthesis + output chain on synthetic data
      3. Invoke-DemoEngagementSmokeTest.ps1 - runs tools\New-DemoEngagement.ps1 end to end
      4. Pester suite                 - unit tests (needs Pester 5 or later)

    Exit code 0 = every check ran and passed. 1 = a check failed. 2 = nothing failed, but a check
    did not run (Pester missing or skipped, or no test ran), which is not a pass.

    All four are read-only with respect to the host: the self-check only parses files, and the
    smoke tests write to a temp folder they remove afterwards. None of them collect anything
    from the machine.

.PARAMETER SkipPester
    Skip the Pester suite. The result is then incomplete, so the exit code is 2 at best.

.PARAMETER ProjectType
    Project type for the smoke test run. Defaults to Decommission, which exercises the
    project-type emphasis path; GeneralDiscovery exercises the no-lens path.

.EXAMPLE
    .\tests\Invoke-AllChecks.ps1
.EXAMPLE
    .\tests\Invoke-AllChecks.ps1 -ProjectType CMMCReadiness
#>
[CmdletBinding()]
param(
    [switch]$SkipPester,
    [ValidateSet('GeneralDiscovery','ServerRefresh','HyperVRefresh','Decommission','AzureMigration','AppMigration','CMMCReadiness')]
    [string]$ProjectType = 'Decommission'
)

$ErrorActionPreference = 'Continue'
$here    = $PSScriptRoot
$results = [System.Collections.Generic.List[object]]::new()

function Write-Banner { param([string]$Text)
    Write-Host ''
    Write-Host ('=' * 74) -ForegroundColor DarkCyan
    Write-Host ("  {0}" -f $Text) -ForegroundColor Cyan
    Write-Host ('=' * 74) -ForegroundColor DarkCyan
}

function Invoke-Check {
    <#
        Runs one check script. Only its own 'exit 0' is a pass. The exit code is cleared first:
        a script that dies or does not parse leaves the previous check's 0 behind.
    #>
    param([string]$Name, [string]$Script, [hashtable]$Arguments = @{})
    Write-Banner $Name
    $global:LASTEXITCODE = $null; $died = ''
    try { & (Join-Path $here $Script) @Arguments | Select-Object -Last 1 | Out-Host } catch { $died = $_.Exception.Message }
    $note = if ($died) { "stopped: $died" } elseif ($null -eq $global:LASTEXITCODE) { 'ended without an exit code' } else { '' }
    $results.Add([pscustomobject]@{ Name=$Name; Ok=(-not $note -and $global:LASTEXITCODE -eq 0); Ran=$true; Note=$note })
}

# ---- 1-3. Static self-check, output smoke test, demo engagement ------------
Invoke-Check -Name 'Self-check'        -Script 'Invoke-ToolkitSelfCheck.ps1' -Arguments @{ Quiet = $true }
Invoke-Check -Name 'Output smoke test' -Script 'Invoke-OutputSmokeTest.ps1'  -Arguments @{ ProjectType = $ProjectType }
Invoke-Check -Name 'Demo engagement'   -Script 'Invoke-DemoEngagementSmokeTest.ps1'

# ---- 4. Pester -------------------------------------------------------------
Write-Banner 'Pester suite'
if ($SkipPester) {
    Write-Host '  Skipped (-SkipPester).' -ForegroundColor Yellow
    $results.Add([pscustomobject]@{ Name='Pester suite'; Ok=$false; Ran=$false; Note='skipped by request' })
} else {
    $pester = @(Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version.Major -ge 5 })
    if ($pester.Count -eq 0) {
        Write-Host '  Pester 5.x is not installed - the unit tests could not run.' -ForegroundColor Yellow
        Write-Host '  Install with: Install-Module Pester -Scope CurrentUser -MinimumVersion 5.0.0' -ForegroundColor Yellow
        Write-Host '  NOTE: the other checks above still ran. This is a gap in coverage, not a pass.' -ForegroundColor Yellow
        $results.Add([pscustomobject]@{ Name='Pester suite'; Ok=$false; Ran=$false; Note='Pester 5.x not installed' })
    } else {
        $r = $null
        try {
            Import-Module Pester -MinimumVersion 5.0.0 -Force -ErrorAction Stop
            $cfg = New-PesterConfiguration
            $cfg.Run.Path = (Join-Path $here 'Pester')
            $cfg.Run.PassThru = $true
            $cfg.Output.Verbosity = 'Normal'
            $r = Invoke-Pester -Configuration $cfg
        } catch { Write-Host ("  Pester stopped: {0}" -f $_.Exception.Message) -ForegroundColor Red }
        $note = if ($r) { "{0} passed, {1} failed, {2} skipped, {3} test file(s) not loaded" -f $r.PassedCount, $r.FailedCount, $r.SkippedCount, $r.FailedContainersCount } else { 'Pester returned no result' }
        # A run counts only when tests really ran, and Result is 'Passed' only when no test, block or
        # file failed. A run that failed outright is reported as a failure, not as one that did not run.
        $ran = [int]$r.PassedCount + [int]$r.FailedCount
        $results.Add([pscustomobject]@{ Name='Pester suite'; Ok=($r.Result -eq 'Passed' -and $ran -gt 0); Ran=($ran -gt 0 -or $r.Result -ne 'Passed'); Note=$note })
    }
}

# ---- Summary ---------------------------------------------------------------
Write-Banner 'Summary'
$failed = 0; $notRun = 0
foreach ($r in $results) {
    # A check that did not run is reported as NOT RUN, never as PASS - otherwise a missing
    # Pester install reads as a green build.
    if (-not $r.Ran)      { $tag = 'NOT RUN'; $col = 'Yellow'; $notRun++ }
    elseif ($r.Ok)        { $tag = 'PASS';    $col = 'Green' }
    else                  { $tag = 'FAIL';    $col = 'Red';    $failed++ }
    Write-Host ("  [{0,-7}] {1,-22} {2}" -f $tag, $r.Name, $r.Note) -ForegroundColor $col
}
Write-Host ''
if ($failed -gt 0) {
    Write-Host ("{0} CHECK(S) FAILED" -f $failed) -ForegroundColor Red
    exit 1
}
if ($notRun -gt 0) {
    Write-Host ("INCOMPLETE - {0} CHECK(S) DID NOT RUN. This is not a pass." -f $notRun) -ForegroundColor Yellow
    exit 2
}
Write-Host 'ALL CHECKS PASSED' -ForegroundColor Green
exit 0
