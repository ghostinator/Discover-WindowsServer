BeforeAll { Import-Module (Join-Path $PSScriptRoot '..\..\modules\Certificates\Certificates.psd1') -Force }
Describe 'ConvertTo-CaIssuanceSummary' {
    BeforeAll {
        $now = [datetime]'2026-11-20'
        # Header and disposition text as printed by certutil on Server 2025.
        $script:Head = '"Request Submission Date","Request Disposition","Certificate Template"'
        $script:Line = { param($daysAgo, $disp, $tpl) '"{0}","{1}","{2}"' -f $now.AddDays(-$daysAgo).ToString('s'), $disp, $tpl }
        $lines = @($script:Head, (& $script:Line 5 '20 -- Issued' 'WebServer'), (& $script:Line 60 '21 -- Revoked' 'WebServer'), (& $script:Line 200 '20 -- Issued' ''),
            (& $script:Line 1 '15 -- CA Cert' 'EMPTY'), (& $script:Line 2 '9 -- Under Submission' 'User'), (& $script:Line 3 '31 -- Denied' 'User'), (& $script:Line 4 '30 -- Error' 'User'),
            '', 'CertUtil: -view command completed successfully.')
        $r = ConvertTo-CaIssuanceSummary -Lines $lines -Now $now
    }
    It 'counts by window'      { $r.IssuedInLookback | Should -Be 3; $r.Issued30d | Should -Be 1; $r.Issued90d | Should -Be 2 }
    It 'reports last issued'   { $r.LastIssued | Should -Be '2026-11-15 00:00' }
    It 'ranks templates'       { $r.TopTemplates | Should -Match '^WebServer \(2\); \(none\) \(1\)$' }
    It 'handles empty output'  { (ConvertTo-CaIssuanceSummary -Lines @()).IssuedInLookback | Should -Be 0 }
    It 'counts a revoked certificate as issued, and says how many were revoked' { $r.RevokedInLookback | Should -Be 1 }
    It 'counts pending, denied and failed requests apart, and skips the CA''s own certificate' { $r.UnissuedInLookback | Should -Be 3 }
    It 'counts rows it cannot read instead of dropping them' {
        $bad = ConvertTo-CaIssuanceSummary -Now $now -Lines @($script:Head, '"not a date","20 -- Issued","WebServer"', ('"{0}","Issued","WebServer"' -f $now.ToString('s')))
        $bad.IssuedInLookback | Should -Be 0; $bad.UnreadableRows | Should -Be 2; $bad.HeaderSeen | Should -BeTrue
    }
}

Describe 'Expired is its own state, not "expiring soon"' {
    BeforeAll {
        $root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
        foreach ($m in 'Core', 'Output', 'RiskEngine') { Import-Module (Join-Path $root "modules\$m\$m.psm1") -Force -DisableNameChecking -Global }
        Import-Module (Join-Path $root 'modules\Certificates\Certificates.psd1') -Force
        Mock -ModuleName Certificates Get-RegistryValueSafe { $null }   # no certificate authority here
        Mock -ModuleName Certificates Test-Path { "$LiteralPath" -eq 'Cert:\LocalMachine\My' } -ParameterFilter { "$LiteralPath" -like 'Cert:*' }
        Mock -ModuleName Certificates Get-ChildItem {
            foreach ($d in -400, -1, 1, 89, 91) { [pscustomobject]@{ Subject = "CN=day$d"; Issuer = 'CN=ca'; Thumbprint = "T$d"; FriendlyName = ''; NotBefore = (Get-Date).AddYears(-3); NotAfter = (Get-Date).AddDays($d); EnhancedKeyUsageList = @(); HasPrivateKey = $false } }
        } -ParameterFilter { "$LiteralPath" -like 'Cert:*' }
        $ctx = New-DiscoveryContext -Mode Fast -Config (Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $root 'config'))
        & (Get-Module Certificates) { param($c) ConvertTo-DiscoveryDatasets -Context $c -RawData (Invoke-DiscoveryCollection -Context $c) } $ctx
        Invoke-DiscoveryRiskAnalysis -Context $ctx
        $script:CertRows = @{}; foreach ($row in $ctx.DataSets['Certificates'].Rows) { $script:CertRows[$row.Subject] = $row }
        $script:CertFindings = $ctx.Findings
    }
    It 'a certificate <Days> day(s) from its end date: Expired <Expired>, ExpiringSoon <Soon>' -ForEach @(
        @{ Days = -400; Expired = $true;  Soon = $false }
        @{ Days = -1;   Expired = $true;  Soon = $false }
        @{ Days = 1;    Expired = $false; Soon = $true }
        @{ Days = 89;   Expired = $false; Soon = $true }
        @{ Days = 91;   Expired = $false; Soon = $false }
    ) {
        $script:CertRows["CN=day$Days"].Expired | Should -BeExactly $Expired
        $script:CertRows["CN=day$Days"].ExpiringSoon | Should -BeExactly $Soon
    }
    It 'gives an expired certificate its own finding, once' {
        @($script:CertFindings | Where-Object { $_.Title -eq 'Expired certificate present' } | ForEach-Object { $_.Evidence -replace ' expired .*' }) | Should -Be @("Certificate 'CN=day-400'", "Certificate 'CN=day-1'")
        @($script:CertFindings | Where-Object { $_.Title -eq 'Certificate expiring soon' } | ForEach-Object { $_.Evidence -replace ' expires .*' }) | Should -Be @("Certificate 'CN=day1'", "Certificate 'CN=day89'")
    }
}
