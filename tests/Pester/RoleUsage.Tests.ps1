BeforeAll { Import-Module (Join-Path $PSScriptRoot '..\..\modules\RoleUsage\RoleUsage.psd1') -Force }
Describe 'Get-RoleUsageVerdict' {
    It 'is Unknown without an evidence source' { Get-RoleUsageVerdict $null 14 | Should -Be 'Unknown' }
    It 'is Active when events exist'           { Get-RoleUsageVerdict 3 14 | Should -Be 'Active' }
    It 'is Light/Occasional when recent volume is under the threshold' { Get-RoleUsageVerdict 12 365 1 5 | Should -Be 'Light/Occasional' }
    It 'is Active at or above the threshold'   { Get-RoleUsageVerdict 40 365 5 5 | Should -Be 'Active' }
    It 'keeps the band for old-only activity'  { Get-RoleUsageVerdict 3 365 0 5 | Should -Be 'Light/Occasional' }
    It 'reports no activity only with a window' { Get-RoleUsageVerdict 0 14 | Should -Be 'No activity in window' }
    It 'never claims absence without a window'  { Get-RoleUsageVerdict 0 0 | Should -Be 'Unknown' }
    It 'never claims absence, or light use, from a log shorter than the window' {
        Get-RoleUsageVerdict 0 3 $null 5 14 | Should -Be 'Unknown'
        Get-RoleUsageVerdict 2 3 2 5 14     | Should -Be 'Active'
        Get-RoleUsageVerdict 2 14 2 5 14    | Should -Be 'Light/Occasional'
    }
    It 'survives a DNS counter larger than a 32-bit integer' { Get-RoleUsageVerdict 3000000000 14 3000000000 100 | Should -Be 'Active' }
}
Describe 'Build-RoleUsage: silence counts only when the evidence covers the window' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\Core\Core.psm1')     -Force -DisableNameChecking -Global
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\Output\Output.psm1') -Force -DisableNameChecking -Global
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\RoleUsage\RoleUsage.psd1') -Force
        $script:Config = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $PSScriptRoot '..\..\config')
        function Get-Row {
            param([string]$Role, [hashtable]$Data, [int]$Window = 14)
            $c = New-DiscoveryContext -Mode Deep -Config $script:Config
            $c.Parameters['EventLogDays'] = $Window
            foreach ($k in $Data.Keys) { Add-DataSet -Context $c -Name $k -Rows @($Data[$k] | ForEach-Object { [pscustomobject]$_ }) | Out-Null }
            Build-RoleUsage -Context $c
            return @($c.DataSets['RoleUsage'].Rows | Where-Object { $_.Role -eq $Role })[0]
        }
        $script:Dc    = @{ Status='Queried'; TgtRequests=0; CoverageDays=14.0; AuditSuccess=$true; LastTgt='' }
        $script:Nps   = @{ Status='Queried'; Granted=0; Denied=0; CoverageDays=14.0; AuditSuccess=$true; AuditFailure=$true; LastAuth='' }
        $script:Lease = @{ Status='Queried'; NewLeases=0; Renewals=0; Releases=0; CoverageDays=6.9; LastLeaseEvent='' }
        $script:Print = @{ RolesFeatures=@{ Name='Print-Services'; Installed=$true }; PrintServerSummary=@{ PrintLogStatus='Enabled'; PrintLogCoverageDays=14.0 } }
        $script:Ca    = @{ Status='Queried'; LookbackDays=365; IssuedInLookback=0; Issued30d=0; Issued90d=0; RevokedInLookback=0; UnissuedInLookback=0; TopTemplates=''; LastIssued='' }
        function Merge-Row([hashtable]$Base, [hashtable]$Change) { $r = $Base.Clone(); foreach ($k in $Change.Keys) { $r[$k] = $Change[$k] }; return $r }
    }

    It 'domain controller: <Case>' -ForEach @(
        @{ Case='audited and covered';            Change=@{};                                 Want='No activity in window' }
        @{ Case='auditing off';                   Change=@{ AuditSuccess=$false };            Want='Unknown' }
        @{ Case='audit setting unreadable';       Change=@{ AuditSuccess=$null };             Want='Unknown' }
        @{ Case='log shorter than the window';    Change=@{ CoverageDays=3.0 };               Want='Unknown' }
        @{ Case='requests seen, short log';       Change=@{ TgtRequests=9; CoverageDays=1.0 }; Want='Active' }
    ) { (Get-Row 'Domain Controller' @{ AdUsage=(Merge-Row $script:Dc $Change) }).Verdict | Should -Be $Want }

    It 'NPS: <Case>' -ForEach @(
        @{ Case='both results audited and covered'; Change=@{};                          Want='No activity in window' }
        @{ Case='only failures audited';            Change=@{ AuditSuccess=$false };     Want='Unknown' }
        @{ Case='only successes audited';           Change=@{ AuditFailure=$false };     Want='Unknown' }
        @{ Case='audit setting unreadable';         Change=@{ AuditSuccess=$null; AuditFailure=$null }; Want='Unknown' }
        @{ Case='log shorter than the window';      Change=@{ CoverageDays=2.0 };        Want='Unknown' }
        @{ Case='only denied logons';               Change=@{ Denied=400 };              Want='Unknown' }
        @{ Case='granted logons';                   Change=@{ Granted=60; Denied=5 };    Want='Active' }
    ) { (Get-Row 'NPS / RADIUS' @{ NpsUsage=(Merge-Row $script:Nps $Change) }).Verdict | Should -Be $Want }

    It 'DHCP: <Case>' -ForEach @(
        @{ Case='no active scope, no lease log';                 Data=@{ DhcpServerSummary=@{ HostsActiveDhcp=$false } };                                    Window=14; Want='Unknown' }
        @{ Case='no active scope, one week of log for two';      Data=@{ DhcpServerSummary=@{ HostsActiveDhcp=$false }; DhcpLeaseActivity='lease' };         Window=14; Want='Unknown' }
        @{ Case='no active scope, log covers the window';        Data=@{ DhcpServerSummary=@{ HostsActiveDhcp=$false }; DhcpLeaseActivity='lease' };         Window=5;  Want='No activity in window' }
        @{ Case='scopes unreadable, log covers the window';      Data=@{ DhcpServerSummary=@{ HostsActiveDhcp=$null };  DhcpLeaseActivity='lease' };         Window=5;  Want='Unknown' }
        @{ Case='scope without a lease count, log covers';       Data=@{ DhcpServerSummary=@{ HostsActiveDhcp=$true };  DhcpLeaseActivity='lease'; DhcpScopes=@{ State='Active'; LeasesInUse=$null } }; Window=5; Want='Unknown' }
        @{ Case='leases in use, quiet log';                      Data=@{ DhcpServerSummary=@{ HostsActiveDhcp=$true };  DhcpLeaseActivity='lease'; DhcpScopes=@{ State='Active'; LeasesInUse=12 } };    Window=5; Want='Active' }
    ) {
        $d = $Data.Clone(); if ($d.ContainsKey('DhcpLeaseActivity')) { $d['DhcpLeaseActivity'] = $script:Lease }
        (Get-Row 'DHCP Server' $d $Window).Verdict | Should -Be $Want
    }
    It 'DHCP: says the scopes were unreadable instead of absent' {
        (Get-Row 'DHCP Server' @{ DhcpServerSummary=@{ HostsActiveDhcp=$null } }).Evidence | Should -Match 'could not be read'
    }

    It 'print server: <Case>' -ForEach @(
        @{ Case='log covers the window';   Days=14.0; Want='No activity in window' }
        @{ Case='log shorter than window'; Days=2.5;  Want='Unknown' }
        @{ Case='log enabled but empty';   Days=0;    Want='Unknown' }
        @{ Case='coverage not recorded';   Days=$null; Want='Unknown' }
    ) {
        $d = $script:Print.Clone(); $d['PrintServerSummary'] = @{ PrintLogStatus='Enabled'; PrintLogCoverageDays=$Days }
        (Get-Row 'Print Server' $d).Verdict | Should -Be $Want
    }

    It 'SMTP relay: <Have> of <Asked> days of log gives <Want>' -ForEach @(
        @{ Have=30.0; Asked=30; Want='No activity in window' }, @{ Have=2.4; Asked=30; Want='Unknown' }, @{ Have=0; Asked=7; Want='Unknown' }
    ) {
        $r = Get-Row 'SMTP Relay' @{ SmtpRelayAssessment=@{ Status='No SMTP usage found in available logs'; LookbackDays=$Asked; EvidenceCoverageDays=$Have } }
        $r.Verdict | Should -Be $Want
        $r.WindowDays | Should -Be ([math]::Floor($Have))   # what was covered, not what was asked for
    }

    It 'certification authority: <Case>' -ForEach @(
        @{ Case='no requests at all';              Change=@{};                                                          Want='No activity in window' }
        @{ Case='only pending, denied or failed';  Change=@{ UnissuedInLookback=3 };                                    Want='Unknown' }
        @{ Case='issued then revoked';             Change=@{ IssuedInLookback=9; Issued90d=9; RevokedInLookback=9 };    Want='Active' }
        @{ Case='database not read';               Change=@{ Status='Unavailable'; IssuedInLookback=$null };            Want='Unknown' }
    ) { (Get-Row 'Certification Authority' @{ CertificateAuthorityUsage=(Merge-Row $script:Ca $Change) }).Verdict | Should -Be $Want }

    It 'IIS: one site with short logs keeps the server Unknown' {
        $site = { param($n, $d) @{ Site=$n; Status='Queried'; WindowDays=14; Requests=0; CoverageDays=$d; LastRequest='' } }
        (Get-Row 'Web Server (IIS)' @{ IisUsage=@((& $site 'a' 60.0), (& $site 'b' 60.0)) }).Verdict | Should -Be 'No activity in window'
        (Get-Row 'Web Server (IIS)' @{ IisUsage=@((& $site 'a' 60.0), (& $site 'b' 1.0)) }).Verdict  | Should -Be 'Unknown'
    }
    It 'DNS and RDS: a recent restart or a short log keeps silence Unknown' {
        (Get-Row 'DNS Server' @{ DnsUsage=@{ Status='Queried'; TotalQueries=0; CoverageDays=3.0; QueriesPerDay=0 } }).Verdict | Should -Be 'Unknown'
        (Get-Row 'RDS Session Host' @{ RdsUsage=@{ Status='Queried'; SessionEvents=0; CoverageDays=3.0 } }).Verdict | Should -Be 'Unknown'
    }
}
Describe 'IIS / DNS usage helpers' {
    BeforeAll { Import-Module (Join-Path $PSScriptRoot '..\..\modules\IIS\IIS.psd1') -Force; Import-Module (Join-Path $PSScriptRoot '..\..\modules\DNS\DNS.psd1') -Force }
    It 'summarises W3C log files' {
        $now = [datetime]'2026-11-20'
        $r = ConvertTo-IisLogSummary -Now $now -WindowDays 14 -Files @(
            [pscustomobject]@{ LastWriteTime=$now.AddDays(-2); Requests=40 }, [pscustomobject]@{ LastWriteTime=$now.AddDays(-5); Requests=0 }, [pscustomobject]@{ LastWriteTime=$now.AddDays(-30); Requests=0 })
        $r.LogFiles | Should -Be 2; $r.Requests | Should -Be 40; $r.LastRequest | Should -Be '2026-11-18 00:00'; $r.CoverageDays | Should -Be 30
    }
    It 'computes DNS query rate' { (Get-DnsQueryRate -TotalQueries 200 -StartTime ([datetime]'2026-11-18') -Now ([datetime]'2026-11-20')).QueriesPerDay | Should -Be 100 }
}
Describe 'Get-EventUsageSummary' {
    BeforeAll { Import-Module (Join-Path $PSScriptRoot '..\..\modules\RoleUsageEvidence\RoleUsageEvidence.psd1') -Force }
    It 'counts, finds the last event and caps coverage at the window' {
        $now = [datetime]'2026-11-20'
        $r = Get-EventUsageSummary -Times @($now.AddDays(-1), $now.AddDays(-3)) -OldestAvailable $now.AddDays(-90) -WindowDays 14 -Now $now
        $r.Count | Should -Be 2; $r.Last | Should -Be '2026-11-19 00:00'; $r.CoverageDays | Should -Be 14
    }
    It 'reports short log retention as short coverage' { (Get-EventUsageSummary -Times @() -OldestAvailable ([datetime]'2026-11-18') -WindowDays 14 -Now ([datetime]'2026-11-20')).CoverageDays | Should -Be 2 }
}
Describe 'Build-RoleUsage: a list nobody read is not a count of zero' {
    It 'Hyper-V: <Text>' -ForEach @(
        @{ Text='VMs not listed'; Data=@{ RolesFeatures=@{ Name='Hyper-V'; Installed=$true } }; Evidence='The VMs were not listed; usage unknown.' }
        @{ Text='VMs listed, none running'; Data=@{ RolesFeatures=@{ Name='Hyper-V'; Installed=$true }; HyperVVMs=@{ Name='VM1'; State='Off' } }; Evidence='No VMs running at collection time (1 defined). State, not history.' }
    ) {
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\Core\Core.psm1')     -Force -DisableNameChecking -Global
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\Output\Output.psm1') -Force -DisableNameChecking -Global
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\RoleUsage\RoleUsage.psd1') -Force
        $c = New-DiscoveryContext -Mode Deep -Config (Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $PSScriptRoot '..\..\config'))
        foreach ($k in $Data.Keys) { Add-DataSet -Context $c -Name $k -Rows @([pscustomobject]$Data[$k]) | Out-Null }
        Build-RoleUsage -Context $c
        $row = @($c.DataSets['RoleUsage'].Rows | Where-Object { $_.Role -eq 'Hyper-V Host' })[0]
        $row.Verdict | Should -Be 'Unknown'; $row.Evidence | Should -Be $Evidence
    }
}
Describe 'Collectors record what the logs could have shown' {
    BeforeAll {
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\Core\Core.psm1')     -Force -DisableNameChecking -Global
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\Output\Output.psm1') -Force -DisableNameChecking -Global
        foreach ($m in 'RoleUsageEvidence','NPS_RADIUS','PrintServer','DHCP') { Import-Module (Join-Path $PSScriptRoot "..\..\modules\$m\$m.psd1") -Force -DisableNameChecking }
        $script:Config = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $PSScriptRoot '..\..\config')
        $script:AuditRow = { param($v) [pscustomobject]@{ Succeeded=$true; StdErr=''; TimedOut=$false; StdOut="`r`nMachine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting`r`nHOST,System,X,{0},$v,`r`n" } }
        # What Get-WinEvent throws when a query matches nothing.
        $script:NoEvents = [System.Management.Automation.ErrorRecord]::new([Exception]::new('No events were found.'), 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', 'ObjectNotFound', $null)
    }
    It 'reads the audit setting "<Text>"' -ForEach @(
        @{ Text='Success and Failure'; S=$true;  F=$true }, @{ Text='Success'; S=$true; F=$false }, @{ Text='Failure'; S=$false; F=$true }, @{ Text='No Auditing'; S=$false; F=$false }
        @{ Text='Erfolg und Fehler';   S=$null;  F=$null }   # localized: unknown, never "off"
    ) {
        $script:Reply = & $script:AuditRow $Text
        Mock Invoke-CommandLineSafe -ModuleName Core { $script:Reply }
        $r = Get-AuditSubcategoryState -SubcategoryGuid '{0CCE9242-69AE-11D9-BED3-505054503030}'
        $r.Success | Should -Be $S; $r.Failure | Should -Be $F
    }
    It 'reports an unreadable audit policy as unknown' {
        Mock Invoke-CommandLineSafe -ModuleName Core { [pscustomobject]@{ Succeeded=$false; StdOut=''; StdErr='Access is denied.'; TimedOut=$false } }
        (Get-AuditSubcategoryState -SubcategoryGuid '{x}').Success | Should -Be $null
    }
    It 'refuses to read silence from a disabled log' {
        InModuleScope RoleUsageEvidence {
            Mock Get-WinEvent { [pscustomobject]@{ IsEnabled=$false } }
            { Read-EventUsage -LogName 'X/Operational' -Ids 21 -Days 14 } | Should -Throw '*disabled*'
        }
    }
    It 'domain controller: an empty log with auditing off is recorded as such' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        Add-DataSet -Context $c -Name 'DomainContext' -Rows @([pscustomobject]@{ IsDomainController=$true }) | Out-Null
        Mock Get-Service -ModuleName RoleUsageEvidence { }
        Mock Get-AuditSubcategoryState -ModuleName RoleUsageEvidence { [pscustomobject]@{ Success=$false; Failure=$true } }
        Mock Get-WinEvent -ModuleName RoleUsageEvidence { [pscustomobject]@{ IsEnabled=$true } } -ParameterFilter { $ListLog }
        Mock Get-WinEvent -ModuleName RoleUsageEvidence { [pscustomobject]@{ TimeCreated=(Get-Date).AddDays(-60) } } -ParameterFilter { $Oldest }
        Mock Get-WinEvent -ModuleName RoleUsageEvidence { throw $script:NoEvents } -ParameterFilter { $FilterHashtable }
        $raw = & (Get-Module RoleUsageEvidence) { param($x) Invoke-DiscoveryCollection -Context $x } $c
        $raw.AdUsage[0].Status | Should -Be 'Queried'; $raw.AdUsage[0].TgtRequests | Should -Be 0
        $raw.AdUsage[0].AuditSuccess | Should -BeFalse
        @($c.Limitations | Where-Object { $_.Message -match 'auditing is off' }).Count | Should -Be 1
    }
    It 'NPS: keeps success and failure auditing apart' {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        Mock Invoke-CommandLineSafe -ModuleName NPS_RADIUS { [pscustomobject]@{ Succeeded=$false; StdOut=''; StdErr=''; TimedOut=$false } }
        Mock Get-AuditSubcategoryState -ModuleName NPS_RADIUS { [pscustomobject]@{ Success=$false; Failure=$true } }
        Mock Get-WinEvent -ModuleName NPS_RADIUS { [pscustomobject]@{ TimeCreated=(Get-Date).AddDays(-60) } } -ParameterFilter { $Oldest }
        Mock Get-WinEvent -ModuleName NPS_RADIUS { throw $script:NoEvents } -ParameterFilter { $FilterHashtable }
        $u = (& (Get-Module NPS_RADIUS) { param($x) Invoke-DiscoveryCollection -Context $x } $c).NpsUsage[0]
        $u.AuditSuccess | Should -BeFalse; $u.AuditFailure | Should -BeTrue; $u.AuditEnabled | Should -BeTrue; $u.CoverageDays | Should -Be 14
    }
    It 'print server: an empty printer list is checked against the registry (<Text>)' -ForEach @(
        @{ Text='a shared queue is defined'; Attributes=0x248; Fails=$true }, @{ Text='only a local printer is defined'; Attributes=0x240; Fails=$false }
    ) {
        $c = New-DiscoveryContext -Mode Deep -Config $script:Config
        $script:Queue = [pscustomobject]@{ PSChildName='Q1'; Attributes=$Attributes } | Add-Member -MemberType ScriptMethod -Name GetValue -Value { param($n, $d) $this.$n } -PassThru
        Mock Get-CommandAvailable -ModuleName PrintServer { $false }
        Mock Invoke-CimSafe -ModuleName PrintServer { }
        Mock Get-ChildItem -ModuleName PrintServer { $script:Queue } -ParameterFilter { $LiteralPath -like '*Control\Print\Printers' }
        $run = { & (Get-Module PrintServer) { param($x) Invoke-DiscoveryCollection -Context $x } $c }
        if ($Fails) { $run | Should -Throw '1 shared print queue(s) are defined on this server but could not be listed*' }
        else {
            @((& $run).Printers).Count | Should -Be 0
            @($c.Limitations | Where-Object { $_.Message -like 'No printer could be listed, and none is shared*' }).Count | Should -Be 1
        }
    }
    It 'DHCP: a failed scope query is unknown, not zero scopes' {
        # Stubs in the module's own scope: the real cmdlets exist only where the DHCP tools are installed.
        InModuleScope DHCP -Parameters @{ Cfg=$script:Config } {
            param($Cfg)
            foreach ($n in 'Get-DhcpServerv4Scope','Get-DhcpServerv4OptionValue','Get-DhcpServerv4Failover','Get-DhcpServerInDC','Get-DhcpServerAuditLog') { Set-Item "function:script:$n" { throw 'RPC server unavailable' } }
            Mock Get-Service { [pscustomobject]@{ Status='Running' } }
            Mock Get-ChildItem { }
            $c = New-DiscoveryContext -Mode Deep -Config $Cfg
            $s = (Invoke-DiscoveryCollection -Context $c).DhcpServerSummary[0]
            $s.HostsActiveDhcp | Should -Be $null; $s.ActiveScopeCount | Should -Be $null; $s.ScopeCount | Should -Be $null
            @($c.Limitations | Where-Object { $_.Message -eq 'DHCP scope enumeration failed.' }).Count | Should -Be 1
            Set-Item 'function:script:Get-DhcpServerv4Scope' { }
            (Invoke-DiscoveryCollection -Context $c).DhcpServerSummary[0].HostsActiveDhcp | Should -BeFalse
        }
    }
}
