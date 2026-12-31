# A VM list that could not be read must never look like "no VMs". Stubs only: no real VM or disk is touched.
BeforeAll {
    $root = Join-Path $PSScriptRoot '..\..'
    Import-Module (Join-Path $root 'modules\Core\Core.psm1')     -Force -DisableNameChecking -Global
    Import-Module (Join-Path $root 'modules\Output\Output.psm1') -Force -DisableNameChecking -Global
    Import-Module (Join-Path $root 'modules\HyperV\HyperV.psm1') -Force -DisableNameChecking
    $script:Config = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $root 'config')
    & (Get-Module HyperV) {
        function script:Get-CommandAvailable { param($Name) $script:HasCmdlets }
        function script:Get-VMHost { [CmdletBinding()] param() [pscustomobject]@{ Name='H'; VirtualHardDiskPath=$script:DiskFolder; VirtualMachinePath=''; LogicalProcessorCount=1; MemoryCapacity=1GB } }
        function script:Get-VMSwitch { [CmdletBinding()] param() }
        function script:Get-VMHostSupportedVersion { [CmdletBinding()] param([switch]$Default) }
        function script:Get-VM { [CmdletBinding()] param([string]$ComputerName) if ($script:Vm) { [pscustomobject]@{ Name=$script:Vm; State='Off' } }; if ($script:Failing -eq 'Get-VM') { Write-Error 'no permission' } }
        foreach ($n in 'Get-VMDvdDrive','Get-VMNetworkAdapter','Get-VMReplication') {
            Set-Item "Function:script:$n" ([scriptblock]::Create("[CmdletBinding()] param(`$VMName, `$ComputerName) if (`$script:Failing -eq '$n') { Write-Error 'no permission' }"))
        }
        function script:Get-VMSnapshot { [CmdletBinding()] param($VMName, $ComputerName) if ($script:Failing -eq 'Get-VMSnapshot') { Write-Error 'no permission' }; if ($script:Checkpoint) { [pscustomobject]@{ Name='before' } } }
        function script:Get-VMHardDiskDrive {
            [CmdletBinding()] param($VMName, $VMSnapshot, $ComputerName)
            if ($script:Failing -eq 'Get-VMHardDiskDrive') { Write-Error 'no permission' }
            $p = if ($VMSnapshot) { $script:Checkpoint } else { $script:Disk }
            if ($p) { [pscustomobject]@{ Path=(Join-Path $script:DiskFolder $p); ControllerType='SCSI'; DiskNumber=$null } }
        }
        # A disk made on a base has it as its parent: 'child.vhdx' -> 'middle.avhdx' -> 'a.vhdx'.
        function script:Get-VHD {
            [CmdletBinding()] param($Path, $ComputerName)
            if ($script:Failing -eq 'Get-VHD') { Write-Error 'no permission'; return }
            $parent = @{ 'child.vhdx'='middle.avhdx'; 'middle.avhdx'='a.vhdx' }[(Split-Path $Path -Leaf)]
            [pscustomobject]@{ Path=$Path; ParentPath=$(if ($parent) { Join-Path $script:DiskFolder $parent } else { '' }); VhdType='Differencing'; Size=1GB; FileSize=1GB }
        }
        function script:Get-Service { [CmdletBinding()] param($Name) if ($Name -eq 'vmms' -or $script:Clustered) { [pscustomobject]@{ Name=$Name } } }
    }
    function Invoke-HyperV([string]$Vm, [string]$Failing, [bool]$HasCmdlets = $true, [string]$Disk, [string]$Checkpoint, [bool]$Clustered, [string]$Folder) {
        $dir = Join-Path $TestDrive 'vhd'; New-Item -ItemType Directory $dir -Force | Out-Null
        foreach ($f in 'a.vhdx', 'middle.avhdx', 'child.vhdx', 'data.vmcx') { Remove-Item (Join-Path $dir $f) -ErrorAction SilentlyContinue }
        foreach ($f in @('a.vhdx', 'data.vmcx'; if ($Disk) { 'middle.avhdx', 'child.vhdx' })) { Set-Content (Join-Path $dir $f) 'x' }
        & (Get-Module HyperV) { param($v, $f, $h, $d, $k, $s, $c) $script:Vm = $v; $script:Failing = $f; $script:HasCmdlets = $h; $script:DiskFolder = $d; $script:Disk = $k; $script:Checkpoint = $s; $script:Clustered = $c } $Vm $Failing $HasCmdlets $(if ($Folder) { $Folder } else { $dir }) $Disk $Checkpoint $Clustered
        $script:Ctx = New-DiscoveryContext -Mode Fast -Config $script:Config
        $raw = & (Get-Module HyperV) { param($c) Invoke-DiscoveryCollection -Context $c } $script:Ctx
        & (Get-Module HyperV) { param($c, $r) ConvertTo-DiscoveryDatasets -Context $c -RawData $r } $script:Ctx $raw
    }
}
AfterAll { Remove-Module HyperV -Force -ErrorAction SilentlyContinue }

Describe 'A Hyper-V list that could not be read is not an empty list' {
    It 'fails when the Hyper-V cmdlets are missing' { { Invoke-HyperV '' '' $false } | Should -Throw 'The VMs could not be listed*' }
    It 'fails when Get-VM reports an error and returns nothing' { { Invoke-HyperV '' 'Get-VM' } | Should -Throw 'The VMs could not be listed*no permission*' }
    It 'believes an empty list that came without an error' {
        Invoke-HyperV '' ''
        $script:Ctx.DataSets['HyperVVMs'].RowCount | Should -Be 0
        $script:Ctx.DataSets['HyperVUnattachedFiles'].RowCount | Should -Be 1
        $script:Ctx.Limitations.Count | Should -Be 0
    }
    It 'after a partial read (<Failing>) keeps the VM, says so, and calls no disk a leftover' -ForEach @(
        @{ Failing='Get-VM' }, @{ Failing='Get-VMSnapshot' }, @{ Failing='Get-VMDvdDrive' }, @{ Failing='Get-VMHardDiskDrive' }
    ) {
        Invoke-HyperV 'VM1' $Failing
        $row = $script:Ctx.DataSets['HyperVVMs'].Rows[0]
        $row.Name | Should -Be 'VM1'
        if ($Failing -eq 'Get-VMSnapshot') { $row.HasCheckpoints | Should -Be $null; $row.CheckpointCount | Should -Be $null } else { $row.HasCheckpoints | Should -BeFalse }
        $script:Ctx.DataSets.Contains('HyperVUnattachedFiles') | Should -BeFalse
        @($script:Ctx.Limitations | Where-Object { $_.Message -like '*could not be read; entries may be missing*' -and $_.Reason -match 'no permission' }).Count | Should -Be 1
    }
    It 'calls only disk files leftovers, not the files Hyper-V keeps beside them' {
        Invoke-HyperV '' ''
        ($script:Ctx.DataSets['HyperVUnattachedFiles'].Rows.Path | Split-Path -Leaf) -join ',' | Should -Be 'a.vhdx'
    }
    It 'counts the disks a VM disk is built on as in use' {
        Invoke-HyperV 'VM1' '' -Disk 'child.vhdx'
        $script:Ctx.DataSets['HyperVUnattachedFiles'].RowCount | Should -Be 0
    }
    It 'counts the disks of a checkpoint as in use, and still finds the real leftover' {
        Invoke-HyperV 'VM1' '' -Disk 'a.vhdx' -Checkpoint 'middle.avhdx'
        ($script:Ctx.DataSets['HyperVUnattachedFiles'].Rows.Path | Split-Path -Leaf) -join ',' | Should -Be 'child.vhdx'
    }
    It 'does not look for leftovers when <Why>, and says so' -ForEach @(
        @{ Why='a parent disk could not be read'; With=@{ Failing='Get-VHD'; Disk='child.vhdx' } }
        @{ Why='the server is a cluster node';    With=@{ Failing=''; Clustered=$true } }
        @{ Why='the VM folder is a share';        With=@{ Failing=''; Folder='\\no-such-server.invalid\vms' } }
    ) {
        Invoke-HyperV -Vm 'VM1' @With
        $script:Ctx.DataSets.Contains('HyperVUnattachedFiles') | Should -BeFalse
        @($script:Ctx.Limitations | Where-Object { $_.Message -like 'Leftover disk files were not looked for*' }).Count | Should -Be 1
    }
    It 'runs only where the Hyper-V service exists, not wherever the admin tools are' {
        & (Get-Module HyperV) { $script:HasCmdlets = $true }
        Mock Get-Service -ModuleName HyperV { }
        (& (Get-Module HyperV) { Test-DiscoveryPrerequisites }).Status | Should -Be 'NotApplicable'
    }
}

Describe 'WorkloadProfile counts' {
    It 'are unknown, not 0, when the collector behind them failed or was left out' {
        Import-Module (Join-Path $PSScriptRoot '..\..\modules\WorkloadProfile\WorkloadProfile.psm1') -Force -DisableNameChecking
        $c = New-DiscoveryContext -Mode Fast -Config $script:Config
        $c.ExcludedModules = @('SQL')
        Add-ModuleStatus -Context $c -ModuleName 'FileShares' -CanRun $true  -Status 'Ready'         -Reason '' -Outcome 'Failed'  -DurationMs 1 | Out-Null
        Add-ModuleStatus -Context $c -ModuleName 'HyperV'     -CanRun $false -Status 'NotApplicable' -Reason '' -Outcome 'Skipped' -DurationMs 1 | Out-Null
        Mock Invoke-CimSafe -ModuleName WorkloadProfile { }
        $row = (& (Get-Module WorkloadProfile) { param($x) Invoke-DiscoveryCollection -Context $x } $c).WorkloadProfile[0]
        $row.UserShareCount | Should -Be $null; $row.SqlInstanceCount | Should -Be $null
        $row.HostedVmCount | Should -Be 0
    }
}
