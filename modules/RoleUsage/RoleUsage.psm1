<#
    RoleUsage.psm1
    Synthesis module. Answers "is this installed role actually in use?" from datasets other
    modules already collected. Produces the RoleUsage dataset (one row per assessed role).
    Doctrine (same as SmtpRelayAssessment): activity evidence can show use, never prove
    absence, so the verdict vocabulary has no "unused": Active | No activity in window | Unknown.
#>
function Get-DiscoveryModuleMetadata {
    [pscustomobject]@{
        ModuleName                = 'RoleUsage'
        DisplayName               = 'Role Usage Evidence'
        Category                  = 'Synthesis'
        Version                   = '1.0.0'
        DefaultInFast             = $true
        DefaultInDeep             = $true
        RequiresAdmin             = $false
        RequiresDomainContext     = $false
        RequiresRole              = $null
        EstimatedImpact           = 'Minimal'
        CanRunAsSystem            = $true
        ProducesDatasets          = @('RoleUsage','RoleUsageSummary')
        ProducesRisks             = $false
        ProducesFollowUpQuestions = $false
        SupportsDeepMode          = $true
        SupportsComplianceLens    = $false
        IsSynthesis               = $true
    }
}
function Test-DiscoveryPrerequisites {
    param([object]$Context)
    [pscustomobject]@{ ModuleName='RoleUsage'; CanRun=$true; Status='Ready'; Reason=''; Limitations=@() }
}
# Pure: $Count = $null means "no usable evidence source" (log off, unreadable, not collected).
# -Recent/-ActiveAt: optional Light/Occasional band. Some activity overall but fewer than ActiveAt
# events in the recent slice is "Light/Occasional" (only roles that pass -Recent get the band).
# -WindowDays is how far back the evidence really reaches, -RequiredDays the window being judged. A log
# that reaches back less can show use. It cannot show that use is light, or that there is none.
# ponytail: one flat threshold per role (CA: 5 per 90 days); tune per role if clients disagree.
function Get-RoleUsageVerdict {
    param($Count, [int]$WindowDays = 0, $Recent = $null, [int]$ActiveAt = 5, [int]$RequiredDays = 1)
    if ($null -eq $Count) { return 'Unknown' }
    $covered = $WindowDays -ge [math]::Max(1, $RequiredDays)
    if ([int64]$Count -gt 0) {
        if ($covered -and $null -ne $Recent -and [int64]$Recent -lt $ActiveAt) { return 'Light/Occasional' }
        return 'Active'
    }
    if ($covered) { return 'No activity in window' }
    return 'Unknown'
}
function New-RoleUsageRow {
    param([string]$Role, [string]$Verdict, [string]$Evidence, [string]$Source, $LastActivity = '', [int]$WindowDays = 0, [string]$Confidence = 'Possible')
    [pscustomobject]@{ Role=$Role; Verdict=$Verdict; Evidence=$Evidence; EvidenceSource=$Source; LastActivity=[string]$LastActivity; WindowDays=$WindowDays; Confidence=$Confidence }
}
function Build-RoleUsage {
    param([object]$Context)
    $rows = [System.Collections.Generic.List[object]]::new()
    $get = { param($n) if ($Context.DataSets.Contains($n)) { @($Context.DataSets[$n].Rows) } else { @() } }
    # The window the event-log collectors used. Silence counts only when a log reaches back this far.
    $window = [int]$Context.Parameters['EventLogDays']; if ($window -le 0) { $window = 14 }
    $conf = { param($v) if ($v -eq 'Unknown') { 'Unknown' } else { 'Likely' } }
    $onOff = { param($b) if ($null -eq $b) { 'unknown' } elseif ($b) { 'on' } else { 'off' } }

    # ---- Print: PrintService event 307 counts (PrintServer module) ----
    if (Test-RoleFeaturePresent -Context $Context -Pattern '(?i)Print-Services|Print-Server') {
        $sum = @(& $get 'PrintServerSummary') | Select-Object -First 1
        $act = @(& $get 'PrintActivity')
        $status = if ($sum) { [string]$sum.PrintLogStatus } else { 'Unavailable' }
        $cov = if ($sum) { [int][math]::Floor([double]$sum.PrintLogCoverageDays) } else { 0 }
        $count = if ($status -eq 'Enabled') { [int](($act | Measure-Object JobsInWindow -Sum).Sum) } else { $null }
        $last = ($act | Where-Object { $_.LastJob } | Sort-Object LastJob -Descending | Select-Object -First 1).LastJob
        $v = Get-RoleUsageVerdict $count $cov $null 5 $window
        $ev = if ($status -eq 'Enabled') { "$count print jobs across $($act.Count) queue(s). The print log reaches back $cov of $window days." } else { "PrintService operational log is $status; usage unknown." }
        $rows.Add((New-RoleUsageRow 'Print Server' $v $ev 'PrintActivity' $last $cov (& $conf $v)))
    }

    # ---- ADCS: issued-certificate counts from the CA database (Certificates module) ----
    $cau = @(& $get 'CertificateAuthorityUsage') | Select-Object -First 1
    if ($cau) {
        $q = ($cau.Status -eq 'Queried'); $win = [int]$cau.LookbackDays
        $count = if ($q) { [int]$cau.IssuedInLookback } else { $null }
        $v = Get-RoleUsageVerdict $count $win $(if ($q) { [int]$cau.Issued90d } else { $null }) 5
        # Nothing issued, but something asked: a client still points at this CA.
        if ($v -eq 'No activity in window' -and [int]$cau.UnissuedInLookback -gt 0) { $v = 'Unknown' }
        $ev = if ($q) { "$($cau.IssuedInLookback) cert(s) issued in $win days ($($cau.Issued30d) in 30d, $($cau.Issued90d) in 90d), $($cau.RevokedInLookback) of them since revoked. $($cau.UnissuedInLookback) request(s) pending, denied or failed. Templates: $($cau.TopTemplates)" } else { "CA database not queried: $($cau.Reason)" }
        $rows.Add((New-RoleUsageRow 'Certification Authority' $v $ev 'CertificateAuthorityUsage' $cau.LastIssued $win (& $conf $v)))
    }

    # ---- IIS: request counts from W3C logs, summed over the sites whose logs were readable ----
    $iis = @(& $get 'IisUsage')
    if ($iis.Count -gt 0) {
        $okSites = @($iis | Where-Object { $_.Status -eq 'Queried' }); $win = [int]$iis[0].WindowDays
        if ($okSites.Count -eq 0) { $rows.Add((New-RoleUsageRow 'Web Server (IIS)' 'Unknown' "W3C logs unreadable for all $($iis.Count) site(s): $($iis[0].Reason)" 'IisUsage' '' $win 'Unknown')) }
        else {
            $req = [int](($okSites | Measure-Object Requests -Sum).Sum); $cov = [int][math]::Floor([math]::Min($win, [double](($okSites | Measure-Object CoverageDays -Maximum).Maximum)))
            $last = ($okSites | Where-Object { $_.LastRequest } | Sort-Object LastRequest -Descending | Select-Object -First 1).LastRequest
            # The site with the shortest logs decides: it could be the busy one.
            $shortest = [int][math]::Floor([double](($okSites | Measure-Object CoverageDays -Minimum).Minimum))
            $v = Get-RoleUsageVerdict $req $shortest $req 100 $win
            if ($v -eq 'No activity in window' -and $okSites.Count -lt $iis.Count) { $v = 'Unknown' }   # unreadable sites could be the busy ones
            $rows.Add((New-RoleUsageRow 'Web Server (IIS)' $v "$req request(s) in $win days across $($okSites.Count) of $($iis.Count) site(s) with readable logs. The shortest log reaches back $shortest day(s)." 'IisUsage' $last $cov (& $conf $v)))
        }
    }

    # ---- DNS: query counters since service start ----
    $dns = @(& $get 'DnsUsage') | Select-Object -First 1
    if ($dns) {
        if ($dns.Status -eq 'Queried') {
            $win = [int][math]::Floor([double]$dns.CoverageDays)
            $v = Get-RoleUsageVerdict $dns.TotalQueries $win $dns.QueriesPerDay 100
            if ($v -eq 'No activity in window' -and $win -lt $window) { $v = 'Unknown' }   # the counters restart with the service
            $rows.Add((New-RoleUsageRow 'DNS Server' $v "$($dns.TotalQueries) queries since DNS service start $($dns.ServerStartTime) (~$($dns.QueriesPerDay)/day)." 'DnsUsage' '' $win (& $conf $v)))
        }
        else { $rows.Add((New-RoleUsageRow 'DNS Server' 'Unknown' "DNS statistics unavailable: $($dns.Reason)" 'DnsUsage' '' 0 'Unknown')) }
    }

    # ---- NPS: RADIUS authentications in the Security log ----
    $nps = @(& $get 'NpsUsage') | Select-Object -First 1
    if ($nps) {
        if ($nps.Status -eq 'Queried') {
            $granted = [int]$nps.Granted; $win = [int][math]::Floor([double]$nps.CoverageDays)
            # A result that is not audited is not in the log, so without both the log covers nothing.
            $cov = if ($nps.AuditSuccess -eq $true -and $nps.AuditFailure -eq $true) { $win } else { 0 }
            # Only a granted logon shows a device really using this server. Denied ones show that something tries.
            $v = if ($granted -eq 0 -and [int]$nps.Denied -gt 0) { 'Unknown' } else { Get-RoleUsageVerdict $granted $cov $granted 5 $window }
            $rows.Add((New-RoleUsageRow 'NPS / RADIUS' $v "$granted granted, $($nps.Denied) denied authentication(s) in the Security log ($($nps.CoverageDays) of $window days of coverage). NPS auditing: granted $(& $onOff $nps.AuditSuccess), denied $(& $onOff $nps.AuditFailure)." 'NpsUsage' $nps.LastAuth $win (& $conf $v)))
        }
        else { $rows.Add((New-RoleUsageRow 'NPS / RADIUS' 'Unknown' "Security log not readable: $($nps.Reason)" 'NpsUsage' '' 0 'Unknown')) }
    }

    # ---- SQL Server: remote clients connected at collection time (point in time only, so never "No activity") ----
    $sqlu = @(& $get 'SqlUsage') | Select-Object -First 1
    if ($sqlu) {
        if ($sqlu.Status -eq 'Queried' -and [int]$sqlu.RemoteClients -gt 0) { $rows.Add((New-RoleUsageRow 'SQL Server' 'Active' "$($sqlu.RemoteClients) remote client(s) connected at collection time ($($sqlu.RunningInstances) running instance(s))." 'SqlUsage' $sqlu.ObservedAt 0 'Likely')) }
        elseif ($sqlu.Status -eq 'Queried') { $rows.Add((New-RoleUsageRow 'SQL Server' 'Unknown' 'No remote clients connected at collection time. Point-in-time only: SQL connection history needs an observation window.' 'SqlUsage' '' 0 'Possible')) }
        else { $rows.Add((New-RoleUsageRow 'SQL Server' 'Unknown' "SQL connections unreadable: $($sqlu.Reason)" 'SqlUsage' '' 0 'Unknown')) }
    }

    # ---- RDS session host: session logon/reconnect events ----
    $rdsu = @(& $get 'RdsUsage') | Select-Object -First 1
    if ($rdsu) {
        if ($rdsu.Status -eq 'Queried') {
            $win = [int][math]::Floor([double]$rdsu.CoverageDays); $n = [int]$rdsu.SessionEvents
            $v = Get-RoleUsageVerdict $n $win $n 5 $window
            $rows.Add((New-RoleUsageRow 'RDS Session Host' $v "$n session logon/reconnect event(s) ($($rdsu.CoverageDays) of $window days of coverage)." 'RdsUsage' $rdsu.LastSession $win (& $conf $v)))
        }
        else { $rows.Add((New-RoleUsageRow 'RDS Session Host' 'Unknown' "Session log unreadable: $($rdsu.Reason)" 'RdsUsage' '' 0 'Unknown')) }
    }

    # ---- Domain controller: Kerberos TGT requests ----
    $adu = @(& $get 'AdUsage') | Select-Object -First 1
    if ($adu) {
        if ($adu.Status -eq 'Queried') {
            $win = [int][math]::Floor([double]$adu.CoverageDays); $n = [int]$adu.TgtRequests
            # Event 4768 is only written while its auditing is on: without that the log covers nothing.
            $v = Get-RoleUsageVerdict $n $(if ($adu.AuditSuccess -eq $true) { $win } else { 0 }) $n 50 $window
            $rows.Add((New-RoleUsageRow 'Domain Controller' $v "$n Kerberos TGT request(s) in the Security log ($($adu.CoverageDays) of $window days of coverage). Auditing of successful requests: $(& $onOff $adu.AuditSuccess). Other DCs also serve clients; this is this DC only." 'AdUsage' $adu.LastTgt $win (& $conf $v)))
        }
        else { $rows.Add((New-RoleUsageRow 'Domain Controller' 'Unknown' "Security log unreadable: $($adu.Reason)" 'AdUsage' '' 0 'Unknown')) }
    }

    # ---- Hyper-V: VMs running at collection time (state, not history) ----
    $vms = @(& $get 'HyperVVMs')
    if (Test-RoleFeaturePresent -Context $Context -Pattern '(?i)^Hyper-V$') {
        $run = @($vms | Where-Object { $_.State -eq 'Running' }).Count
        if ($run -gt 0) { $rows.Add((New-RoleUsageRow 'Hyper-V Host' 'Active' "$run of $($vms.Count) VM(s) running at collection time." 'HyperVVMs' '' 0 'Likely')) }
        elseif (-not $Context.DataSets.Contains('HyperVVMs')) { $rows.Add((New-RoleUsageRow 'Hyper-V Host' 'Unknown' 'The VMs were not listed; usage unknown.' 'HyperVVMs' '' 0 'Unknown')) }
        else { $rows.Add((New-RoleUsageRow 'Hyper-V Host' 'Unknown' "No VMs running at collection time ($($vms.Count) defined). State, not history." 'HyperVVMs' '' 0 'Possible')) }
    }

    # ---- WSUS: requests to the WSUS web site (client check-ins and console), from the IIS W3C logs ----
    if (Test-RoleFeaturePresent -Context $Context -Pattern '(?i)^UpdateServices') {
        $w = @($iis | Where-Object { $_.Site -match '(?i)WSUS' }) | Select-Object -First 1
        if ($w -and $w.Status -eq 'Queried') { $win = [int][math]::Floor([double]$w.CoverageDays); $rows.Add((New-RoleUsageRow 'WSUS' (Get-RoleUsageVerdict ([int]$w.Requests) $win ([int]$w.Requests) 100 $window) "$($w.Requests) request(s) to the WSUS web site in $($w.WindowDays) days (includes console traffic)." 'IisUsage' $w.LastRequest $win 'Possible')) }
        else { $rows.Add((New-RoleUsageRow 'WSUS' 'Unknown' 'WSUS web site logs not readable; client check-ins unknown.' 'IisUsage' '' 0 'Unknown')) }
    }

    # ---- DHCP: lease events from the audit log, plus the scopes and leases at collection time ----
    # The audit log keeps one week, so with the default 14-day window silence stays Unknown.
    $dhcp = @(& $get 'DhcpServerSummary') | Select-Object -First 1
    if ($dhcp) {
        $la = @(& $get 'DhcpLeaseActivity') | Select-Object -First 1
        $logRead = [bool]($la -and $la.Status -eq 'Queried')
        $n = if ($logRead) { [int]$la.NewLeases + [int]$la.Renewals + [int]$la.Releases } else { $null }
        $win = if ($logRead) { [int][math]::Floor([double]$la.CoverageDays) } else { 0 }
        $active = @(& $get 'DhcpScopes' | Where-Object { $_.State -eq 'Active' })
        $leases = [int]($active | Measure-Object LeasesInUse -Sum).Sum
        $uncounted = @($active | Where-Object { $null -eq $_.LeasesInUse }).Count
        $v = Get-RoleUsageVerdict $n $win $n 5 $window
        if ($leases -gt 0 -and $v -in 'Unknown', 'No activity in window') { $v = 'Active' }
        # A scope that could not be read or counted could be the busy one.
        if ($v -eq 'No activity in window' -and ($null -eq $dhcp.HostsActiveDhcp -or $uncounted -gt 0)) { $v = 'Unknown' }
        $now = if ($null -eq $dhcp.HostsActiveDhcp) { 'Scopes could not be read.' }
               elseif (-not $dhcp.HostsActiveDhcp) { 'No active scope at collection time.' }
               else { "$leases lease(s) in use at collection time." + $(if ($uncounted) { " $uncounted active scope(s) gave no lease count." }) }
        $log = if ($logRead) { "$($la.NewLeases) new, $($la.Renewals) renewed, $($la.Releases) released lease(s) in the audit log ($($la.CoverageDays) of $window days of coverage)." } else { 'Audit log not readable.' }
        $rows.Add((New-RoleUsageRow 'DHCP Server' $v "$now $log" 'DhcpScopes; DhcpLeaseActivity' $(if ($logRead) { $la.LastLeaseEvent }) $win $(if ($v -ne 'Unknown' -and -not $logRead) { 'Possible' } else { & $conf $v })))
    }

    # ---- File shares: open files at collection only (point-in-time) ----
    $sh = @(& $get 'ShareActivity')
    if ($sh.Count -gt 0) {
        $open = @($sh | Where-Object { $_.InUseDuringCollection -eq $true }).Count
        $v = if ($open -gt 0) { 'Active' } else { 'Unknown' }
        $rows.Add((New-RoleUsageRow 'File Server' $v "$open of $($sh.Count) user share(s) had open files at collection time. Point-in-time only; no history." 'ShareActivity' '' 0 'Possible'))
    }

    # ---- Exchange SMTP relay: reuse the existing assessment status ----
    $smtp = @(& $get 'SmtpRelayAssessment') | Select-Object -First 1
    if ($smtp) {
        $cov = [int][math]::Floor([double]$smtp.EvidenceCoverageDays)   # days of log that exist, not days asked for
        $v = switch -Wildcard ([string]$smtp.Status) {
            'Confirmed active*' { 'Active' }
            'Possible*'         { 'Unknown' }   # an unidentified client is not confirmed use; the Evidence column keeps the status
            'No SMTP usage*'    { Get-RoleUsageVerdict 0 $cov $null 5 ([int]$smtp.LookbackDays) }
            default             { 'Unknown' }
        }
        $rows.Add((New-RoleUsageRow 'SMTP Relay' $v "$([string]$smtp.Status) ($($smtp.EvidenceCoverageDays) of $($smtp.LookbackDays) days of coverage)." 'SmtpRelayAssessment' '' $cov $(if ($v -eq 'Unknown') { 'Unknown' } elseif ([string]$smtp.Status -like 'Possible*') { 'Possible' } else { 'Likely' })))
    }

    Add-DataSet -Context $Context -Name 'RoleUsage' -Description 'Per-role usage evidence (Active / No activity in window / Unknown). Activity can show use, never prove absence.' -Rows @($rows) -Visibility 'Internal' -SourceModule 'RoleUsage' | Out-Null
    # Client-safe view: role + plain-language reading + window only. No counts, templates, or evidence text.
    $summary = @($rows | ForEach-Object { [pscustomobject]@{ Role=$_.Role; Verdict=$_.Verdict; WindowDays=$_.WindowDays } })
    Add-DataSet -Context $Context -Name 'RoleUsageSummary' -Description 'Client-safe per-role usage reading (role, verdict, window).' -Rows $summary -Visibility 'Both' -SourceModule 'RoleUsage' | Out-Null
}
function Invoke-DiscoverySynthesis {
    param([object]$Context)
    Write-SectionStatus -Title 'Role Usage' -Status 'Analyzing' -Context $Context
    try { Build-RoleUsage -Context $Context } catch { Add-OutputFailure -Message 'Role usage build failed.' -Module 'RoleUsage' -Exception $_ -Context $Context }
}

Export-ModuleMember -Function 'Get-DiscoveryModuleMetadata','Test-DiscoveryPrerequisites','Invoke-DiscoverySynthesis','Build-RoleUsage','Get-RoleUsageVerdict'
