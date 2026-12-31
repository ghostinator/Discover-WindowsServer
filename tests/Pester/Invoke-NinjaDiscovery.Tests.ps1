#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Invoke-NinjaDiscovery.Tests.ps1 - fixture-based tests for the NinjaRMM wrapper's pure
    logic: base64 parameter decoding, Postal target parsing, and delivery-args construction.

    Dot-sourcing is safe here for the same reason it's safe for Discover-WindowsServer-GUI.ps1
    and tools\Send-DiscoveryOutput.ps1: everything that actually downloads the toolkit, runs a
    scan, or sends anything is gated behind an "only run when invoked directly" guard. These
    tests never touch the network, never download the (private) repo, and never run a real
    discovery scan.
#>

BeforeAll {
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    . (Join-Path $Root 'tools\Invoke-NinjaDiscovery.ps1')
}

Describe 'ConvertFrom-NinjaBase64' {
    It 'decodes a base64 value back to its original string' {
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('ops@msp.com,second@msp.com'))
        ConvertFrom-NinjaBase64 -Value $encoded | Should -Be 'ops@msp.com,second@msp.com'
    }
    It 'returns empty string for empty input, rather than throwing' {
        ConvertFrom-NinjaBase64 -Value '' | Should -Be ''
    }
    It 'throws a clear error for a value that is not valid base64' {
        { ConvertFrom-NinjaBase64 -Value 'not valid base64 !!!' } | Should -Throw '*not valid base64*'
    }
}

Describe 'Errors never echo a parameter value' {
    # Ninja keeps script output in its run history, and these values include API keys.
    It 'names the parameter instead of its value when base64 decoding fails' {
        $e = { ConvertFrom-NinjaBase64 -Value 'CANARY !!!' -Name '-RepoTokenB64' } | Should -Throw -PassThru
        "$e" | Should -Be '-RepoTokenB64 is not valid base64.'
    }
    It 'leaves the decoded target out of the Postal error' {
        $e = { Get-PostalTargetParts -DecodedTarget 'https://CANARY.example.com' } | Should -Throw -PassThru
        "$e" | Should -Not -Match 'CANARY'
    }
    It 'leaves a pre-signed URL out of the delivery error' {
        . (Join-Path $script:Root 'tools\Send-DiscoveryOutput.ps1')
        $e = { Assert-DiscoveryHttpsUrl -Url 'http://storage.example.com/run.zip?sig=CANARY' -Name 'UploadUrl' } | Should -Throw -PassThru
        "$e" | Should -Match 'UploadUrl must be an absolute https://'
        "$e" | Should -Not -Match 'CANARY'
    }
    It 'leaves a rejected value out of the argument error for -<Name>' -ForEach @(@{ Name='Mode' }, @{ Name='ProjectType' }, @{ Name='ComplianceLens' }, @{ Name='DeliveryMethod' }) {
        # Binding fails before the script body runs, so nothing is downloaded or scanned.
        $ErrorActionPreference = 'Continue'   # 5.1 throws on a child's stderr otherwise
        $shell = (Get-Process -Id $PID).Path
        $out = & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $script:Root 'tools\Invoke-NinjaDiscovery.ps1') "-$Name" 'CANARYKEY' 2>&1 | Out-String
        $LASTEXITCODE | Should -Not -Be 0
        $out | Should -Match $Name
        $out | Should -Not -Match 'CANARYKEY'
    }
}

Describe 'Local output is client data' {
    It 'keeps undelivered runs when it clears the previous toolkit download' {
        $work = Join-Path $TestDrive 'ninja'
        New-Item -ItemType Directory -Path (Join-Path $work 'toolkit\modules'), (Join-Path $work 'output\run1') -Force | Out-Null
        'zip' | Set-Content -LiteralPath (Join-Path $work 'toolkit.zip')
        'evidence' | Set-Content -LiteralPath (Join-Path $work 'output\run1\a.txt')
        Clear-NinjaToolkit -WorkRoot $work
        @(Get-ChildItem -LiteralPath $work).Name | Should -Be 'output'
        Get-Content -LiteralPath (Join-Path $work 'output\run1\a.txt') | Should -Be 'evidence'
        { Clear-NinjaToolkit -WorkRoot (Join-Path $TestDrive 'first-run') } | Should -Not -Throw
    }
    It 'reports cleanup only when the folder is really gone' {
        $run = Join-Path $TestDrive 'delivered'
        New-Item -ItemType Directory -Path $run | Out-Null
        'evidence' | Set-Content -LiteralPath (Join-Path $run 'a.txt')
        $lock = [IO.File]::Open((Join-Path $run 'a.txt'), 'Open', 'Read', 'None')
        try { Remove-DeliveredOutput -Path $run 6>$null | Should -BeFalse } finally { $lock.Dispose() }
        Remove-DeliveredOutput -Path $run | Should -BeTrue
        Test-Path -LiteralPath $run | Should -BeFalse
    }
}

Describe 'Get-PostalTargetParts' {
    It 'splits a pipe-delimited server-url/to-address pair into its two parts' {
        $p = Get-PostalTargetParts -DecodedTarget 'https://postal.msp.com|ops@msp.com'
        $p.PostalServerUrl | Should -Be 'https://postal.msp.com'
        $p.ToAddress       | Should -Be 'ops@msp.com'
    }
    It 'throws when there is no pipe separator at all' {
        { Get-PostalTargetParts -DecodedTarget 'https://postal.msp.com' } | Should -Throw
    }
    It 'throws when either side of the pipe is blank' {
        { Get-PostalTargetParts -DecodedTarget 'https://postal.msp.com|' } | Should -Throw
        { Get-PostalTargetParts -DecodedTarget '|ops@msp.com' }            | Should -Throw
    }
}

Describe 'Get-DeliveryInvocationArgs' {
    It 'builds Upload args from the decoded target URL alone, no credential needed' {
        $result = Get-DeliveryInvocationArgs -ZipPath 'C:\out\run.zip' -Method 'Upload' -DecodedTarget 'https://s3.example.com/drop?sig=abc&exp=123' -From 'a@x.com'
        $result.ZipPath   | Should -Be 'C:\out\run.zip'
        $result.UploadUrl | Should -Be 'https://s3.example.com/drop?sig=abc&exp=123'
        $result.Keys      | Should -Not -Contain 'Credential'
    }

    It 'builds Postal args with the server URL, single recipient, and a credential' {
        $result = Get-DeliveryInvocationArgs -ZipPath 'C:\out\run.zip' -Method 'Postal' -DecodedTarget 'https://postal.msp.com|ops@msp.com' -DecodedCredential 'postal-key' -From 'a@x.com'
        $result.PostalServerUrl                              | Should -Be 'https://postal.msp.com'
        $result.To                                           | Should -Be @('ops@msp.com')
        $result.From                                         | Should -Be 'a@x.com'
        $result.Credential.GetNetworkCredential().Password   | Should -Be 'postal-key'
    }

    It 'builds SendGrid/Smtp2Go args from a comma-separated recipient list, trimming whitespace' {
        $result = Get-DeliveryInvocationArgs -ZipPath 'C:\out\run.zip' -Method 'SendGrid' -DecodedTarget 'a@x.com, b@x.com ,c@x.com' -DecodedCredential 'SG.key' -From 'from@x.com'
        $result.To                                         | Should -Be @('a@x.com', 'b@x.com', 'c@x.com')
        $result.Credential.GetNetworkCredential().Password | Should -Be 'SG.key'
    }

    It 'includes a default Subject that names the computer' {
        $result = Get-DeliveryInvocationArgs -ZipPath 'C:\out\run.zip' -Method 'SendGrid' -DecodedTarget 'a@x.com' -DecodedCredential 'k' -From 'from@x.com'
        $result.Subject | Should -Match ([regex]::Escape($env:COMPUTERNAME))
    }
}

Describe 'An incomplete scan fails the job' {
    # Runs the whole wrapper in a child process. The download is replaced by a fake toolkit whose
    # engine only creates a run folder and exits with the given code.
    It 'exits <Job> when the engine exits <Engine>, and the run stays on the endpoint' -ForEach @(@{ Engine = 0; Job = 0; Says = 'Scan complete' }, @{ Engine = 2; Job = 1; Says = 'part of its output is missing' }) {
        $data = Join-Path $TestDrive "pd$Engine"
        New-Item -ItemType Directory -Path $data -Force | Out-Null
        $go = Join-Path $data 'go.ps1'
        Set-Content -LiteralPath $go -Value (@'
$env:ProgramData = 'DATA'
function Invoke-WebRequest { }
function Expand-Archive {
    param($LiteralPath, $DestinationPath, [switch]$Force)
    $kit = New-Item -ItemType Directory -Path (Join-Path $DestinationPath "$RepoName-$RepoBranch") -Force
    Set-Content -LiteralPath (Join-Path $kit.FullName 'Discover-WindowsServer.ps1') -Value 'param($Mode, $ProjectType, $ComplianceLens, $OutputRoot, [switch]$Quiet) (New-Item -ItemType Directory -Path (Join-Path $OutputRoot "Discover-WindowsServer_X") -Force).FullName; exit ENGINE'
}
& 'WRAPPER' -DeliveryMethod None
exit $LASTEXITCODE
'@.Replace('DATA', $data).Replace('ENGINE', $Engine).Replace('WRAPPER', (Resolve-Path (Join-Path $PSScriptRoot '..\..\tools\Invoke-NinjaDiscovery.ps1')).Path))
        $ErrorActionPreference = 'Continue'
        $text = (& (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File $go 2>&1 | Out-String) -replace '\s+', ' '
        $LASTEXITCODE | Should -Be $Job -Because $text
        $text | Should -Match $Says
        Test-Path -LiteralPath (Join-Path $data 'Discover-WindowsServer\ninja\output\Discover-WindowsServer_X') | Should -BeTrue
    }
}
