<#
    HyperV.psm1 - Hyper-V host, switches, VMs, disks, replication (read-only).
    Role-gated. NEVER changes VM state or creates checkpoints.
#>

function Get-DiscoveryModuleMetadata {
    [pscustomobject]@{
        ModuleName='HyperV'; DisplayName='Hyper-V'; Category='Virtualization'; Version='1.0.0'
        DefaultInFast=$true; DefaultInDeep=$true; RequiresAdmin=$true; RequiresDomainContext=$false
        RequiresRole='Hyper-V'; EstimatedImpact='Low'; CanRunAsSystem=$true
        ProducesDatasets=@('HyperVHost','HyperVVirtualSwitches','HyperVVMs','HyperVDisks','HyperVReplication','HyperVUnattachedFiles')
        ProducesRisks=$true; ProducesFollowUpQuestions=$true; SupportsDeepMode=$true; SupportsComplianceLens=$false
    }
}

function Test-DiscoveryPrerequisites {
    param([object]$Context)
    # The service, not the cmdlets: those also come with the remote admin tools, on servers that host nothing.
    $present = Get-Service -Name 'vmms' -ErrorAction SilentlyContinue
    if ($present) { return [pscustomobject]@{ ModuleName='HyperV'; CanRun=$true; Status='Ready'; Reason=''; Limitations=@() } }
    [pscustomobject]@{ ModuleName='HyperV'; CanRun=$false; Status='NotApplicable'; Reason='Hyper-V (vmms service) not present.'; Limitations=@() }
}

function Invoke-DiscoveryCollection {
    param([object]$Context)
    # Default cmdlets resolve $env:COMPUTERNAME through DNS on every call (~1 s each; 20-30x slower than 'localhost'), and a resolution failure is swallowed by -ErrorAction SilentlyContinue as an empty result.
    $PSDefaultParameterValues = @{ 'Get-VM*:ComputerName' = 'localhost'; 'Get-VHD:ComputerName' = 'localhost' }
    $host_=[System.Collections.Generic.List[object]]::new(); $sw=[System.Collections.Generic.List[object]]::new()
    $vms=[System.Collections.Generic.List[object]]::new(); $disks=[System.Collections.Generic.List[object]]::new(); $repl=[System.Collections.Generic.List[object]]::new()
    # No list of VMs is not a list of none: fail, so that no report says "no guest VMs".
    if (-not (Get-CommandAvailable -Name 'Get-VM')) { throw 'The VMs could not be listed: the Hyper-V PowerShell module is not available.' }
    $unread = [System.Collections.Generic.List[string]]::new(); $snaps = [System.Collections.Generic.List[object]]::new()
    try { $h = Get-VMHost -ErrorAction SilentlyContinue; if ($h) { $host_.Add([pscustomobject]@{ ComputerName=$h.Name; VirtualHardDiskPath=$h.VirtualHardDiskPath; VirtualMachinePath=$h.VirtualMachinePath; LogicalProcessorCount=$h.LogicalProcessorCount; MemoryGB=(Convert-BytesToGB $h.MemoryCapacity) }) } } catch { }
    try { foreach ($s in (Get-VMSwitch -ErrorAction SilentlyContinue)) { $sw.Add([pscustomobject]@{ Name=$s.Name; SwitchType=[string]$s.SwitchType; NetAdapter=$s.NetAdapterInterfaceDescription }) } } catch { }
    # The host's default VM config version: a VM below it was built on older Hyper-V and
    # needs a version upgrade (one-way) once moved to a newer host.
    $hostDefaultVer = $null
    try { $hostDefaultVer = [version](Get-VMHostSupportedVersion -Default -ErrorAction Stop).Version } catch { }
    try {
        foreach ($v in (Get-VM -ErrorAction SilentlyContinue -ErrorVariable vmErr)) {
            $snapCount = $null
            try { $vmSnaps = @(Get-VMSnapshot -VMName $v.Name -ErrorAction Stop); $snapCount = $vmSnaps.Count; foreach ($s in $vmSnaps) { $snaps.Add($s) } } catch { $unread.Add("checkpoints: $($_.Exception.Message)") }
            $iso = $null
            try { $iso = [bool](@(Get-VMDvdDrive -VMName $v.Name -ErrorAction Stop | Where-Object { $_.Path }).Count -gt 0) } catch { $unread.Add("DVD drives: $($_.Exception.Message)") }
            $switches = ''
            try { $switches = (@(Get-VMNetworkAdapter -VMName $v.Name -ErrorAction SilentlyContinue | ForEach-Object { if ($_.SwitchName) { $_.SwitchName } else { '(not connected)' } }) -join '; ') } catch { }
            # (MemoryMinimum/Maximum are 512 MB / 1 TB placeholders unless dynamic memory is on, so they are only reported then.)
            $behind = $false
            try { if ($hostDefaultVer -and ([version]$v.Version -lt $hostDefaultVer)) { $behind = $true } } catch { }
            $vms.Add([pscustomobject]@{ Name=$v.Name; State=[string]$v.State; Generation=$v.Generation; ProcessorCount=$v.ProcessorCount; MemoryAssignedGB=(Convert-BytesToGB $v.MemoryAssigned); MemoryMinimumGB=$(if ($v.DynamicMemoryEnabled) { Convert-BytesToGB $v.MemoryMinimum } else { $null }); MemoryMaximumGB=$(if ($v.DynamicMemoryEnabled) { Convert-BytesToGB $v.MemoryMaximum } else { $null }); DynamicMemoryEnabled=$v.DynamicMemoryEnabled; Version=$v.Version; VersionBehindHostDefault=$behind; HasCheckpoints=$(if ($null -ne $snapCount) { [bool]($snapCount -gt 0) } else { $null }); CheckpointCount=$snapCount; AutomaticStartAction=[string]$v.AutomaticStartAction; IsoMounted=$iso; SwitchNames=$switches; VMPath=$v.Path; Notes=$v.Notes })
            try {
                foreach ($d in (Get-VMHardDiskDrive -VMName $v.Name -ErrorAction Stop)) {
                    # Size/type/parent come from the VHD itself; a locked or missing file must not lose the row.
                    $vhd = $null; try { if ($d.Path) { $vhd = Get-VHD -Path $d.Path -ErrorAction Stop } } catch { }
                    $parent = if ($vhd) { [string]$vhd.ParentPath } else { '' }
                    $disks.Add([pscustomobject]@{
                        VMName=$v.Name; Path=$d.Path; ControllerType=[string]$d.ControllerType; PassThrough=([bool]($null -ne $d.DiskNumber))
                        VhdType=$(if ($vhd) { [string]$vhd.VhdType } else { '' }); MaxSizeGB=$(if ($vhd) { Convert-BytesToGB $vhd.Size } else { $null }); FileSizeGB=$(if ($vhd) { Convert-BytesToGB $vhd.FileSize } else { $null })
                        ParentPath=$parent; IsDifferencing=([bool]($parent -or ([string]$d.Path -match '(?i)\.avhdx?$')))   # .avhd(x) = checkpoint child even if Get-VHD failed
                    })
                }
            } catch { $unread.Add("disks: $($_.Exception.Message)") }
            try { $r = Get-VMReplication -VMName $v.Name -ErrorAction SilentlyContinue; if ($r) { $repl.Add([pscustomobject]@{ VMName=$v.Name; State=[string]$r.State; Health=[string]$r.Health; Mode=[string]$r.ReplicationMode }) } } catch { }
        }
        if ($vmErr) { $unread.Add("VM list: $($vmErr[0])") }
    } catch { $unread.Add("VM list: $($_.Exception.Message)") }
    if ($unread.Count -and $vms.Count -eq 0) { throw "The VMs could not be listed. $($unread[0])" }
    if ($unread.Count) { Add-Limitation -Context $Context -Module 'HyperV' -Message 'Some VMs, or their checkpoints, DVD drives or disks, could not be read; entries may be missing. Leftover disk files were not looked for.' -Impact 'Partial Hyper-V detail' -Reason (@($unread | Select-Object -Unique) -join '; ') | Out-Null }

    # Disk/ISO files in the host's default VM folders that no registered VM references: leftovers
    # from deleted VMs, or VMs registered elsewhere. Two levels deep, 2000 files max, metadata only.
    # Someone may delete what is listed here, so nothing is listed when a disk in use could be among it.
    $unattached = [System.Collections.Generic.List[object]]::new()
    $folders = @($host_ | ForEach-Object { $_.VirtualHardDiskPath; $_.VirtualMachinePath } | Where-Object { $_ })
    $attached = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $skip = if ($unread.Count) { 'partial read, already reported' }
            elseif (Get-Service -Name 'ClusSvc' -ErrorAction SilentlyContinue) { 'This is a cluster node. VMs on the other nodes are not listed here, and their disks would look unused.' }
            elseif ($folders -like '\\*') { 'The VM folder is a network share. Other hosts may be using the disks in it.' }
    if (-not $skip) {
        try {
            # A disk in use needs every disk it is built on, and so does a checkpoint.
            $inUse = @($disks | Where-Object { -not $_.PassThrough } | ForEach-Object { $_.Path }) + @($snaps | ForEach-Object { Get-VMHardDiskDrive -VMSnapshot $_ -ErrorAction Stop } | ForEach-Object { $_.Path })
            foreach ($p in $inUse) { while ($p -and $attached.Add([string]$p)) { $p = (Get-VHD -Path $p -ErrorAction Stop).ParentPath } }
        } catch { $skip = "The disks in use could not all be read: $($_.Exception.Message)" }
    }
    if ($skip -and -not $unread.Count) { Add-Limitation -Context $Context -Module 'HyperV' -Message 'Leftover disk files were not looked for.' -Impact 'Unused virtual disks are not listed' -Reason $skip | Out-Null }
    try {
        $isoInUse = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        try { foreach ($dv in @(Get-VMDvdDrive -VMName * -ErrorAction SilentlyContinue)) { if ($dv.Path) { [void]$isoInUse.Add([string]$dv.Path) } } } catch { }
        $roots = @($folders | Where-Object { -not $skip -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
        $seen = 0
        foreach ($root in $roots) {
            # Not -Include: Windows PowerShell 5.1 ignores it together with -LiteralPath.
            foreach ($f in @(Get-ChildItem -LiteralPath $root -File -Recurse -Depth 1 -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.vhd','.vhdx','.avhd','.avhdx','.iso' })) {
                if (++$seen -gt 2000) { Add-Limitation -Context $Context -Module 'HyperV' -Message 'Unattached-disk scan stopped at 2000 files.' | Out-Null; break }
                $isIso = ($f.Extension -ieq '.iso')
                if ((-not $isIso -and $attached.Contains($f.FullName)) -or ($isIso -and $isoInUse.Contains($f.FullName))) { continue }
                $unattached.Add([pscustomobject]@{ Path=$f.FullName; FileType=$f.Extension.TrimStart('.').ToUpperInvariant(); SizeGB=(Convert-BytesToGB $f.Length); LastWriteTime=(Normalize-DateTime $f.LastWriteTime); IsIso=$isIso; Reason=$(if ($isIso) { 'ISO not mounted by any VM' } else { 'Disk not attached to any registered VM' }) })
            }
        }
    } catch { }
    return ,@{ HyperVHost=@($host_); HyperVVirtualSwitches=@($sw); HyperVVMs=@($vms); HyperVDisks=@($disks); HyperVReplication=@($repl); HyperVUnattachedFiles=@($unattached); UnattachedNotChecked=[bool]$skip }
}

function ConvertTo-DiscoveryDatasets {
    param([object]$Context, $RawData)
    if (-not $RawData) { $RawData = @{} }
    $get = { param($k) if ($RawData[$k]) { @($RawData[$k]) } else { @() } }
    Add-DataSet -Context $Context -Name 'HyperVHost'            -Description 'Hyper-V host settings.'    -Rows (& $get 'HyperVHost')            -Visibility 'Internal' -SourceModule 'HyperV' | Out-Null
    Add-DataSet -Context $Context -Name 'HyperVVirtualSwitches' -Description 'Virtual switches.'         -Rows (& $get 'HyperVVirtualSwitches') -Visibility 'Internal' -SourceModule 'HyperV' | Out-Null
    Add-DataSet -Context $Context -Name 'HyperVVMs'             -Description 'Virtual machine inventory.'-Rows (& $get 'HyperVVMs')             -Visibility 'Both'     -SourceModule 'HyperV' | Out-Null
    Add-DataSet -Context $Context -Name 'HyperVDisks'           -Description 'VM virtual disks.'         -Rows (& $get 'HyperVDisks')           -Visibility 'Internal' -SourceModule 'HyperV' | Out-Null
    Add-DataSet -Context $Context -Name 'HyperVReplication'     -Description 'VM replication status.'    -Rows (& $get 'HyperVReplication')     -Visibility 'Internal' -SourceModule 'HyperV' | Out-Null
    if (-not $RawData['UnattachedNotChecked']) { Add-DataSet -Context $Context -Name 'HyperVUnattachedFiles' -Description 'VHD/VHDX/ISO files in the host default VM folders not referenced by any registered VM.' -Rows (& $get 'HyperVUnattachedFiles') -Visibility 'Internal' -SourceModule 'HyperV' | Out-Null }
}

function Get-DiscoveryFollowUpQuestions {
    param([object]$Context)
    try { if ($Context.DataSets.Contains('HyperVVMs') -and @($Context.DataSets['HyperVVMs'].Rows).Count -gt 0) { Add-FollowUpQuestion -Context $Context -Category 'Critical systems' -Module 'HyperV' -Audience 'Both' -Question 'Is every VM on this Hyper-V host inventoried, backed up, and accounted for in the migration/refresh plan?' | Out-Null } } catch { }
}

Export-ModuleMember -Function 'Get-DiscoveryModuleMetadata','Test-DiscoveryPrerequisites','Invoke-DiscoveryCollection','ConvertTo-DiscoveryDatasets','Get-DiscoveryFollowUpQuestions'
