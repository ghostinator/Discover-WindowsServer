#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Install-LegacyPrerequisites.Tests.ps1 - the script that prepares Server 2012 R2 (Pester 5.x):
    it stops when a restart is pending, and runs only installers signed by Microsoft itself.

    A copy of the script runs with the facts of a 2012 R2 machine written into it. Everything that
    downloads, checks a signature or starts a program is a function here, so nothing is installed.
#>

BeforeAll {
    $script:Source = [IO.File]::ReadAllText((Resolve-Path (Join-Path $PSScriptRoot '..\..\tools\Install-LegacyPrerequisites.ps1')).Path)

    # Lives in memory only; no certificate store is touched.
    function New-TestCertificate([string]$Subject) {
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1).CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
    }

    function Invoke-Prereq {
        param([hashtable]$With = @{ Yes = $true }, [switch]$Pending, [int]$UpdateExit = 0, [string]$Status = 'Valid', [string]$Signer = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US')
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $anchor = 'if (-not (Test-Path $DownloadFolder))'
        if (-not $script:Source.Contains($anchor)) { throw 'The place to write the machine facts into was not found.' }
        $facts = "`$psv = [version]'4.0'; `$build = 9600; `$kernelRev = 99999; `$is64 = `$true; `$hasUcrt = `$false; `$hasPwsh7 = `$false; `$pwsh = '$dir\pwsh.exe'; `$pending = `$$([bool]$Pending)`r`n"
        Set-Content -LiteralPath "$dir\copy.ps1" -Value $script:Source.Replace($anchor, $facts + $anchor)

        $started = [System.Collections.Generic.List[string]]::new(); $said = [System.Collections.Generic.List[string]]::new()
        $testCert = if ($Signer) { New-TestCertificate $Signer }
        function Write-Host { param($Object, $ForegroundColor) $said.Add([string]$Object) }
        function Invoke-WebRequest { param($Uri, $OutFile, [switch]$UseBasicParsing) Set-Content -LiteralPath $OutFile -Value 'x' }
        function Get-AuthenticodeSignature { param($FilePath) [pscustomobject]@{ Status = $Status; SignerCertificate = $testCert } }
        function Start-Process { param($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru) $started.Add($FilePath); [pscustomobject]@{ ExitCode = $(if ($FilePath -eq 'wusa.exe') { $UpdateExit } else { 0 }) } }
        $global:LASTEXITCODE = 0
        & "$dir\copy.ps1" @With -DownloadFolder "$dir\dl"
        [pscustomobject]@{ Exit = $global:LASTEXITCODE; Started = @($started); Said = ($said -join "`n"); Downloaded = @(Get-ChildItem -Path "$dir\dl" -Exclude 'install.log' -ErrorAction SilentlyContinue).Count }
    }
}

Describe 'A pending restart' {
    It 'does not matter when there is none: both items are installed' {
        $r = Invoke-Prereq
        $r.Started | Should -Be @('wusa.exe', 'msiexec.exe') -Because $r.Said
        $r.Exit | Should -Be 0
    }
    It 'stops the script before anything is downloaded or installed, also with -Yes' {
        $r = Invoke-Prereq -Pending
        $r.Started.Count | Should -Be 0; $r.Downloaded | Should -Be 0
        $r.Exit | Should -Be 1
        $r.Said | Should -Match 'STOPPED before Universal C Runtime'
    }
    It 'stops the script after an update that needs a restart, before the next install' {
        $r = Invoke-Prereq -UpdateExit 3010
        $r.Started | Should -Be @('wusa.exe')
        $r.Exit | Should -Be 1
        $r.Said | Should -Match 'STOPPED before PowerShell'
    }
    It 'is passed over only with -IgnorePendingRestart' {
        $r = Invoke-Prereq -With @{ Yes = $true; IgnorePendingRestart = $true } -Pending -UpdateExit 3010
        $r.Started | Should -Be @('wusa.exe', 'msiexec.exe')
        $r.Exit | Should -Be 0
    }
    It 'does not keep -PlanOnly from showing the plan' {
        $r = Invoke-Prereq -With @{ PlanOnly = $true } -Pending
        $r.Started.Count | Should -Be 0; $r.Downloaded | Should -Be 0; $r.Exit | Should -Be 0
        $r.Said | Should -Match 'restart pending'
        $r.Said | Should -Match 'No changes were made'
    }
}

Describe 'The publisher of an installer' {
    It 'is accepted when it is Microsoft Corporation: <Signer>' -ForEach @(
        @{ Signer = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' }
        @{ Signer = 'CN=Microsoft Corporation, OU=MOPR, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' }
    ) {
        $r = Invoke-Prereq -Signer $Signer
        $r.Started | Should -Be @('wusa.exe', 'msiexec.exe') -Because $r.Said
    }
    It 'is refused, and nothing is run: <Status>, <Signer>' -ForEach @(
        @{ Status = 'Valid'; Signer = 'CN=Microsoft Partner Ltd, O=Microsoft Partner Ltd, L=Redmond, S=Washington, C=US' }
        @{ Status = 'Valid'; Signer = 'CN=Contoso, OU=Microsoft Corporation, O=Contoso, C=US' }
        @{ Status = 'Valid'; Signer = 'CN=Microsoft Corporation, O=Contoso, L=Redmond, S=Washington, C=US' }
        @{ Status = 'Valid'; Signer = 'CN="Contoso, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", C=US' }
        @{ Status = 'Valid'; Signer = 'CN=Microsoft Corporation, OU="x, O=Microsoft Corporation", O=Contoso, L=Redmond, S=Washington, C=US' }
        @{ Status = 'HashMismatch'; Signer = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' }
        @{ Status = 'UnknownError'; Signer = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' }
        @{ Status = 'NotSigned'; Signer = '' }
    ) {
        $r = Invoke-Prereq -Status $Status -Signer $Signer
        $r.Started.Count | Should -Be 0 -Because $r.Said
        $r.Exit | Should -Be 1
        $r.Said | Should -Match 'It was not run'
    }
}
