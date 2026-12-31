#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Invoke-FleetDiscovery.Tests.ps1 - fixture/self-contained tests for the pure and
    network-primitive pieces of the fleet discovery orchestrator.

    Dot-sourcing is safe here for the same reason it's safe for
    Discover-WindowsServer-GUI.Tests.ps1: the actual remote-execution loop only runs when this
    file is executed directly with -TargetComputerNames (see its own "only runs when executed
    directly" guard at the bottom), never on dot-source.

    NOT covered here (deliberately, not an oversight): Get-AdServerCandidate and
    Get-FleetTargetPowerShellInfo. Both are thin wrappers around real ADSI/WinRM I/O with no seam
    Pester's Mock can reach (raw .NET object construction, or a runspace pool dispatching a real
    New-PSSession, not a mockable command) - faking that contract would test an imagined API
    surface, not real behavior. Each was instead verified live against a lab domain.
    Invoke-RemoteDiscoveryRun's own decisions (which port, what is deleted when, what is put back,
    which status) are covered with the transport faked; the transport itself needs a live run.
#>

BeforeAll {
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    . (Join-Path $Root 'tools\Invoke-FleetDiscovery.ps1')
}

Describe 'ConvertTo-CidrHostRange' {

    It 'expands a /30 to exactly its 2 usable host addresses' {
        $hosts = ConvertTo-CidrHostRange -Cidr '10.0.5.0/30'
        $hosts | Should -Be @('10.0.5.1', '10.0.5.2')
    }

    It 'expands a /24 to 254 usable host addresses, first and last correct' {
        # Deliberately NOT wrapped in @() - ConvertTo-CidrHostRange already returns ,@(...), and
        # re-wrapping an already-array result at the call site is the exact "@(Get-Foo) instead
        # of Get-Foo" gotcha documented elsewhere in this repo's own test notes: it nests the
        # real 254-element array as the single element of a new 1-element array, so .Count reads
        # 1 instead of 254. Caught by hand while writing this very test.
        $hosts = ConvertTo-CidrHostRange -Cidr '10.0.5.0/24'
        $hosts.Count | Should -Be 254
        $hosts[0]    | Should -Be '10.0.5.1'
        $hosts[-1]   | Should -Be '10.0.5.254'
    }

    It 'rejects a prefix broader than /22 rather than expanding it' {
        { ConvertTo-CidrHostRange -Cidr '10.0.0.0/8' } | Should -Throw
    }

    It 'rejects malformed input instead of guessing' {
        { ConvertTo-CidrHostRange -Cidr 'not-a-cidr' } | Should -Throw
    }
}

Describe 'Merge-DiscoveryCandidate' {

    It 'tags a host found by both AD and the subnet scan as Both, matching by IP over FQDN string' {
        $ad = @([pscustomobject]@{ Name = 'SRV1'; FQDN = 'srv1.corp.local'; OperatingSystem = 'Windows Server 2019'; Source = 'AD'; IPAddress = '10.0.5.10' })
        # Reverse DNS deliberately disagrees with the AD FQDN here (a real thing seen against a
        # live lab) - IP-based matching should still merge these into one row.
        $scan = @([pscustomobject]@{ Name = 'weird-ptr-name'; FQDN = 'weird-ptr-name.local'; OperatingSystem = ''; Source = 'Scan'; IPAddress = '10.0.5.10' })
        $merged = Merge-DiscoveryCandidate -AdResults $ad -ScanResults $scan
        $merged.Count        | Should -Be 1
        $merged[0].Source    | Should -Be 'Both'
        $merged[0].FQDN      | Should -Be 'srv1.corp.local'
    }

    It 'keeps distinct hosts as separate rows' {
        $ad = @([pscustomobject]@{ Name = 'SRV1'; FQDN = 'srv1.corp.local'; OperatingSystem = ''; Source = 'AD'; IPAddress = '10.0.5.10' })
        $scan = @([pscustomobject]@{ Name = 'SRV2'; FQDN = 'srv2.corp.local'; OperatingSystem = ''; Source = 'Scan'; IPAddress = '10.0.5.11' })
        $merged = Merge-DiscoveryCandidate -AdResults $ad -ScanResults $scan
        $merged.Count | Should -Be 2
        @($merged.Source | Sort-Object) | Should -Be @('AD', 'Scan')
    }

    It 'falls back to FQDN-string matching when IPAddress is absent on both sides' {
        $ad = @([pscustomobject]@{ Name = 'SRV1'; FQDN = 'srv1.corp.local'; OperatingSystem = ''; Source = 'AD' })
        $scan = @([pscustomobject]@{ Name = 'srv1.corp.local'; FQDN = 'srv1.corp.local'; OperatingSystem = ''; Source = 'Scan' })
        $merged = Merge-DiscoveryCandidate -AdResults $ad -ScanResults $scan
        $merged.Count     | Should -Be 1
        $merged[0].Source | Should -Be 'Both'
    }

    It 'skips a candidate with no FQDN rather than throwing' {
        $ad = @([pscustomobject]@{ Name = ''; FQDN = ''; OperatingSystem = ''; Source = 'AD' })
        Merge-DiscoveryCandidate -AdResults $ad -ScanResults @() | Should -BeNullOrEmpty
    }
}

Describe 'Test-WinRmPort and Invoke-SubnetWinRmScan' {
    # Self-contained: opens a real loopback TCP listener on a random free port rather than
    # depending on any external host actually running WinRM, so this is fully deterministic.

    It 'returns true for a port something is actually listening on' {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try {
            $port = $listener.LocalEndpoint.Port
            Test-WinRmPort -ComputerName '127.0.0.1' -Port $port -TimeoutMs 500 | Should -BeTrue
        } finally { $listener.Stop() }
    }

    It 'returns false for a port nothing is listening on' {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $listener.Stop()
        Test-WinRmPort -ComputerName '127.0.0.1' -Port $port -TimeoutMs 300 | Should -BeFalse
    }

    It 'Invoke-SubnetWinRmScan returns only the reachable host out of a mixed list' {
        # Not wrapped in @() at the call site - see the /24 test above for why.
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        try {
            $openPort = $listener.LocalEndpoint.Port
            $closedListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
            $closedListener.Start(); $closedPort = $closedListener.LocalEndpoint.Port; $closedListener.Stop()

            $foundOnOpen = Invoke-SubnetWinRmScan -HostList @('127.0.0.1') -Port $openPort -MaxConcurrency 4 -TimeoutMs 500
            $foundOnClosed = Invoke-SubnetWinRmScan -HostList @('127.0.0.1') -Port $closedPort -MaxConcurrency 4 -TimeoutMs 300

            $foundOnOpen.Count   | Should -Be 1
            $foundOnOpen[0].Source | Should -Be 'Scan'
            $foundOnClosed.Count | Should -Be 0
        } finally { $listener.Stop() }
    }

    It 'finds a host that answers on only one of the ports, and scans HTTP and HTTPS by default' {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $spare = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start(); $spare.Start()
        try {
            $closed = $spare.LocalEndpoint.Port; $spare.Stop()
            @(Invoke-SubnetWinRmScan -HostList '127.0.0.1' -Port $closed, $listener.LocalEndpoint.Port -TimeoutMs 500).Count | Should -Be 1
        } finally { $listener.Stop() }
        $default = (Get-Command Invoke-SubnetWinRmScan).ScriptBlock.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParameterAst] -and $n.Name.VariablePath.UserPath -eq 'Port' }, $true)[0].DefaultValue.Extent.Text
        $default | Should -Match '5985.*5986'
    }

    It 'returns cleanly (no error, zero results) for an empty host list' {
        { $script:emptyScanResult = Invoke-SubnetWinRmScan -HostList @() } | Should -Not -Throw
        $script:emptyScanResult.Count | Should -Be 0
    }
}

Describe 'Get-FleetTargetPowerShellInfo' {
    # Needs a real authenticated WinRM session per host - see this file's own header for why
    # that's not unit-tested here. Only the empty-list short circuit is pure enough to cover.

    It 'returns cleanly (no error, zero results) for an empty host list' {
        $fakeCred = [pscredential]::new('placeholder', (ConvertTo-SecureString 'x' -AsPlainText -Force))
        { $script:emptyPsInfo = Get-FleetTargetPowerShellInfo -HostList @() -Credential $fakeCred } | Should -Not -Throw
        $script:emptyPsInfo.Count | Should -Be 0
    }
}

Describe 'ConvertTo-CredentialFromEncodedLines' {
    # The two lines -CredentialFromStdin actually reads: a plain username and a base64'd UTF8
    # password. Tested here instead of via real stdin/process piping.

    It 'round-trips a username and password back into a matching PSCredential' {
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes('P@ssw0rd!'))
        $cred = ConvertTo-CredentialFromEncodedLines -UserName 'CORP\svc-discover' -PasswordBase64 $b64
        $cred.UserName | Should -Be 'CORP\svc-discover'
        $cred.GetNetworkCredential().Password | Should -Be 'P@ssw0rd!'
    }

    It 'preserves non-ASCII characters through the UTF8/base64 round trip' {
        # Built from char codes rather than literal non-ASCII characters in the source file -
        # this file has no BOM, and Windows PowerShell 5.1 (unlike pwsh) parses a BOM-less
        # script using the system codepage, not UTF-8, corrupting literal accented/symbol
        # characters into mojibake that breaks the string literal itself (confirmed live: this
        # exact test file failed to PARSE under real PS 5.1 before this change).
        $nonAscii = 'p' + [char]0xE4 + 'ssw' + [char]0xF6 + 'rd' + [char]0x20AC
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($nonAscii))
        $cred = ConvertTo-CredentialFromEncodedLines -UserName 'user' -PasswordBase64 $b64
        $cred.GetNetworkCredential().Password | Should -Be $nonAscii
    }
}

Describe 'WinRM bootstrap: only what is missing, and all of it put back' {
    BeforeAll {
        function New-State([hashtable]$Change = @{}) {
            $s = @{ StartMode = 'Auto'; State = 'Running'; Listeners = @('*+HTTP:5985'); FirewallRule = 'True'; PolicyManaged = $false }
            foreach ($k in $Change.Keys) { $s[$k] = $Change[$k] }
            [pscustomobject]$s
        }
    }
    It 'plans only the missing parts: <Want>' -ForEach @(
        @{ Change = @{ FirewallRule = 'False' };                                                               Want = 'FirewallRule' }
        @{ Change = @{ StartMode = 'Disabled'; State = 'Stopped' };                                            Want = 'StartMode,State' }
        @{ Change = @{ State = 'Stopped'; Listeners = @(); FirewallRule = 'False' };                            Want = 'State,Listeners,FirewallRule' }
        @{ Change = @{ StartMode = 'Disabled'; State = 'Stopped'; Listeners = @(); FirewallRule = 'False' };    Want = 'StartMode,State,Listeners,FirewallRule' }
    ) { (@(Get-WinRmChangePlan -State (New-State $Change)) -join ',') | Should -Be $Want }

    It 'refuses to touch a server with its own setup: <Case>' -ForEach @(
        @{ Case = 'an HTTPS listener';               Change = @{ State = 'Stopped'; Listeners = @('*+HTTP:5985', '*+HTTPS:5986') }; Why = '*listeners of its own*HTTPS:5986*' }
        @{ Case = 'a custom port';                   Change = @{ State = 'Stopped'; Listeners = @('*+HTTP:8080') };                 Why = '*listeners of its own*8080*' }
        @{ Case = 'a listener on one address';       Change = @{ FirewallRule = 'False'; Listeners = @('IP:10.0.0.5+HTTP:5985') };  Why = '*listeners of its own*' }
        @{ Case = 'Group Policy';                    Change = @{ State = 'Stopped'; PolicyManaged = $true };                        Why = '*Group Policy*' }
        @{ Case = 'a service between two states';    Change = @{ State = 'Stop Pending' };                                          Why = '*Stop Pending*' }
        @{ Case = 'nothing missing on the server';   Change = @{};                                                                  Why = '*already set up*' }
    ) { { Get-WinRmChangePlan -State (New-State $Change) } | Should -Throw $Why }

    It 'reads the whole setup, and fails when a part of it cannot be read' {
        Mock Get-CimInstance -RemoveParameterType CimSession { [pscustomobject]@{ StartMode = 'Manual'; State = 'Stopped' } }
        Mock Get-NetFirewallRule -RemoveParameterType CimSession { [pscustomobject]@{ Name = 'WINRM-HTTP-In-TCP-PUBLIC'; Enabled = 'True' }, [pscustomobject]@{ Name = 'WINRM-HTTP-In-TCP'; Enabled = 'False' } }
        $script:EnumKeyCode = 0
        Mock Invoke-CimMethod -RemoveParameterType CimSession {
            switch ($MethodName) {
                'EnumKey'       { [pscustomobject]@{ ReturnValue = $script:EnumKeyCode; sNames = @('*+HTTP', '*+HTTPS') } }
                'GetDWORDValue' { [pscustomobject]@{ ReturnValue = 0; uValue = $(if ($Arguments.sSubKeyName -like '*HTTPS') { 5986 } else { 5985 }) } }
                'EnumValues'    { [pscustomobject]@{ ReturnValue = 2; sNames = $null } }
            }
        }
        $s = Get-RemoteWinRmState -CimSession 'cim'
        "$($s.StartMode)|$($s.State)|$($s.Listeners -join ',')|$($s.FirewallRule)|$($s.PolicyManaged)" | Should -Be 'Manual|Stopped|*+HTTP:5985,*+HTTPS:5986|False|False'
        $script:EnumKeyCode = 5
        { Get-RemoteWinRmState -CimSession 'cim' } | Should -Throw '*code 5*'
    }
    It 'makes one change and waits until the target shows it: <Part>, undo <Undo>' -ForEach @(
        @{ Part = 'StartMode'; Undo = $false; Before = 'Disabled'; After = 'Manual';   Sent = 'ChangeStartMode Manual' }
        @{ Part = 'StartMode'; Undo = $true;  Before = 'Manual';   After = 'Disabled'; Sent = 'ChangeStartMode Disabled' }
        @{ Part = 'State';     Undo = $false; Before = 'Stopped';  After = 'Running';  Sent = 'StartService ' }
        @{ Part = 'State';     Undo = $true;  Before = 'Running';  After = 'Stopped';  Sent = 'StopService ' }
        @{ Part = 'Listeners'; Undo = $false; Before = '';         After = '*+HTTP:5985'; Sent = 'Create cmd.exe /c winrm create winrm/config/Listener?Address=*+Transport=HTTP' }
        @{ Part = 'Listeners'; Undo = $true;  Before = '*+HTTP:5985'; After = '';      Sent = 'Create cmd.exe /c winrm delete winrm/config/Listener?Address=*+Transport=HTTP' }
        @{ Part = 'FirewallRule'; Undo = $false; Before = 'False'; After = 'True';     Sent = 'firewall WINRM-HTTP-In-TCP True' }
        @{ Part = 'FirewallRule'; Undo = $true;  Before = 'True';  After = 'False';    Sent = 'firewall WINRM-HTTP-In-TCP False' }
    ) {
        $script:Now = $Before; $script:Then = $After; $script:Log = @(); $script:Field = $Part
        Mock Start-Sleep { $script:Now = $script:Then }   # the target needs a moment
        Mock Get-RemoteWinRmState { [pscustomobject]@{ $script:Field = $script:Now } }
        Mock Invoke-CimMethod -RemoveParameterType CimSession { $script:Log += "$MethodName $($Arguments.Values)"; [pscustomobject]@{ ReturnValue = 0 } }
        Mock Set-NetFirewallRule -RemoveParameterType CimSession { $script:Log += "firewall $Name $Enabled" }
        Set-RemoteWinRmPart -CimSession 'cim' -Part $Part -Undo:$Undo
        $script:Log | Should -Be $Sent
        # Already as wanted: nothing is sent.
        $script:Log = @(); Set-RemoteWinRmPart -CimSession 'cim' -Part $Part -Undo:$Undo
        $script:Log.Count | Should -Be 0
    }
    It 'does not believe a change the target never shows, or one it rejects' {
        Mock Start-Sleep { }
        Mock Get-RemoteWinRmState { [pscustomobject]@{ State = 'Running' } }
        $script:Code = 0; Mock Invoke-CimMethod -RemoveParameterType CimSession { [pscustomobject]@{ ReturnValue = $script:Code } }
        { Set-RemoteWinRmPart -CimSession 'cim' -Part State -Undo -TimeoutSeconds 0 } | Should -Throw "*did not become 'Stopped'*"
        $script:Code = 5
        { Set-RemoteWinRmPart -CimSession 'cim' -Part State -Undo } | Should -Throw '*StopService returned code 5*'
    }
    It 'records each change before trying it, and changes nothing when the setup cannot be read' {
        Mock New-DcomCimSession { 'cim' }; Mock Remove-CimSession -RemoveParameterType CimSession { }
        Mock Get-RemoteWinRmState { New-State @{ State = 'Stopped'; FirewallRule = 'False' } }
        Mock Set-RemoteWinRmPart { if ($Part -eq 'FirewallRule') { throw 'access denied' } }
        $changed = [System.Collections.Generic.List[string]]::new()
        { Enable-RemoteWinRm -ComputerName 'srv1' -Changed $changed } | Should -Throw '*FirewallRule: access denied*'
        $changed -join ',' | Should -Be 'State,FirewallRule'
        Mock Get-RemoteWinRmState { throw 'RPC server unavailable' }
        $changed.Clear()
        { Enable-RemoteWinRm -ComputerName 'srv1' -Changed $changed } | Should -Throw '*RPC*'
        $changed.Count | Should -Be 0
    }
    It 'puts back the recorded parts only, last one first, and names each one that fails' {
        Mock New-DcomCimSession { 'cim' }; Mock Remove-CimSession -RemoveParameterType CimSession { }
        $script:Log = @()
        Mock Set-RemoteWinRmPart { $script:Log += "$Part undo=$Undo"; if ($Part -eq 'State') { throw 'StopService returned code 5' } }
        { Disable-RemoteWinRm -ComputerName 'srv1' -Changed 'StartMode', 'State', 'FirewallRule' } | Should -Throw '*State: StopService returned code 5*'
        $script:Log -join ',' | Should -Be 'FirewallRule undo=True,State undo=True,StartMode undo=True'
    }
}

Describe 'Invoke-RemoteDiscoveryRun' {
    # The "target" is a pair of folders under TestDrive: the script blocks this function sends over
    # WinRM run here against those folders, so every copy and every deletion is real. Faked is only
    # what would touch a machine: the session, the scheduled task and the WinRM changes.
    BeforeAll {
        $script:Toolkit = Join-Path $TestDrive 'toolkit'
        New-Item -ItemType Directory -Path $Toolkit -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $Toolkit 'Discover-WindowsServer.ps1') -Value '# engine'
        $script:RunName = 'Discover-WindowsServer_SRV1_20260101_010101'
        function Invoke-Target([hashtable]$Extra = @{}) {
            $script:Eng = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            $script:Target = "$($script:Eng)-target"
            $with = @{ EnableWinRmIfUnreachable = $true }; foreach ($k in $Extra.Keys) { $with[$k] = $Extra[$k] }
            Invoke-RemoteDiscoveryRun -ComputerName 'srv1.corp.local' -LocalOutputRoot $script:Eng -LocalToolkitRoot $script:Toolkit -RemoteStagingPath "$($script:Target)\staging" -RemoteOutputRoot "$($script:Target)\out" -PollIntervalSeconds 0 @with
        }
        # A function, not a Mock: Pester keeps the type of -ToSession/-FromSession, which only accept a real session.
        function Copy-Item {
            [CmdletBinding()] param($Path, $LiteralPath, $Destination, $ToSession, $FromSession, [switch]$Recurse, [switch]$Force)
            if ($LiteralPath) { return }   # branding: not under test
            if ($FromSession -and $script:PullBack -eq 'throws') { New-Item -ItemType Directory -Path "$Destination\$($script:RunName)" -Force | Out-Null; throw 'The network connection was lost.' }
            Microsoft.PowerShell.Management\Copy-Item -Path $Path -Destination $Destination -Recurse -Force
            if ($FromSession -and $script:PullBack -eq 'loses a file') { Remove-Item -LiteralPath "$Destination\$($script:RunName)\evidence\data.json" }
        }
        function Get-TargetFile([string]$Under) { @(Get-ChildItem -LiteralPath "$($script:Target)\$Under" -Recurse -File -ErrorAction SilentlyContinue).Name | Sort-Object }
    }
    BeforeEach {
        $script:OpenPorts = @(5985); $script:TaskState = 'Ready'; $script:PullBack = 'complete'; $script:CleanupFails = $false; $script:Produces = $true; $script:OwnStatus = '{"Phase":"Complete","OutputFailures":[]}'
        Mock Test-WinRmPort { $(if ($Port) { $Port } else { 5985 }) -in $script:OpenPorts }
        Mock Enable-RemoteWinRm { $Changed.Add('State'); $Changed.Add('FirewallRule') }
        Mock Disable-RemoteWinRm { }
        Mock Wait-ForWinRmPort { $true }
        Mock New-PSSession { [pscustomobject]@{ Name = 'fake' } }
        Mock Remove-PSSession -RemoveParameterType Session { }
        Mock Stop-ScheduledTask { }; Mock Unregister-ScheduledTask { }
        Mock Invoke-Command -RemoveParameterType Session {
            $text = $ScriptBlock.ToString()
            if ($text -match 'New-ScheduledTaskAction') {
                # Never run for real: it registers a SYSTEM task. Leave behind what the engine would.
                Set-Content -LiteralPath "$($ArgumentList[2])\fleet-task-log.txt" -Value 'log'
                if ($script:Produces) {
                    $run = "$($ArgumentList[2])\$($script:RunName)"; New-Item -ItemType Directory -Path "$run\evidence\status" -Force | Out-Null
                    Set-Content -LiteralPath "$run\evidence\status\status.json" -Value $script:OwnStatus
                    Set-Content -LiteralPath "$run\evidence\data.json" -Value 'collected'; Set-Content -LiteralPath "$run\report.html" -Value 'report'
                }
                return 'Running'
            }
            if ($text -match 'Get-ScheduledTask ') { return $script:TaskState }
            if ($text -match 'Unregister-ScheduledTask' -and $script:CleanupFails) { throw 'the session was closed' }
            & $ScriptBlock @ArgumentList
        }

    }

    It 'removes everything from the target once the results are confirmed here' {
        $r = Invoke-Target
        $r.Status | Should -Be 'Succeeded'; $r.ErrorMessage | Should -Be ''
        Get-Content -LiteralPath "$($r.LocalResultPath)\evidence\data.json" | Should -Be 'collected'
        Get-TargetFile '' | Should -BeNullOrEmpty
        Should -Invoke Enable-RemoteWinRm -Times 0 -Exactly; Should -Invoke Disable-RemoteWinRm -Times 0 -Exactly
        Should -Invoke New-PSSession -Times 0 -Exactly -ParameterFilter { $UseSSL }
    }
    It 'uses an existing HTTPS listener and changes nothing about WinRM' {
        $script:OpenPorts = @(5986)
        $r = Invoke-Target
        $r.Status | Should -Be 'Succeeded'; $r.WinRmEnabledByThisTool | Should -BeFalse
        Should -Invoke New-PSSession -Times 1 -Exactly -ParameterFilter { $UseSSL }
        Should -Invoke Enable-RemoteWinRm -Times 0 -Exactly; Should -Invoke Disable-RemoteWinRm -Times 0 -Exactly
    }
    It 'reports a target that answers on neither port, and changes nothing without the switch' {
        $script:OpenPorts = @()
        $r = Invoke-Target @{ EnableWinRmIfUnreachable = $false }
        $r.Status | Should -Be 'Unreachable'; $r.ErrorMessage | Should -Match '5985.*5986'; $r.EndTime | Should -Not -BeNullOrEmpty
        Should -Invoke Enable-RemoteWinRm -Times 0 -Exactly
    }

    It 'keeps the output on the target when the copy back <Fault>' -ForEach @(@{ Fault = 'throws' }, @{ Fault = 'loses a file' }) {
        $script:PullBack = $Fault
        $r = Invoke-Target
        $r.Status | Should -Be 'Failed'; $r.LocalResultPath | Should -BeNullOrEmpty
        $r.ErrorMessage | Should -Match 'Copying the results back failed'
        $r.ErrorMessage | Should -Match ('kept on the target, in ' + [regex]::Escape("$($script:Target)\out"))
        Get-TargetFile 'out' | Should -Contain 'data.json'
        Get-TargetFile 'staging' | Should -BeNullOrEmpty
        # Half a run must not look like a whole one to the rollup.
        @(Get-ChildItem -LiteralPath $script:Eng -Directory -Filter 'Discover-WindowsServer_*').Count | Should -Be 0
    }
    It 'keeps what a timed-out run had collected' {
        $script:TaskState = 'Running'
        $r = Invoke-Target @{ TimeoutMinutes = 0 }
        $r.Status | Should -Be 'TimedOut'; $r.ErrorMessage | Should -Match 'kept on the target'
        Get-TargetFile 'out' | Should -Contain 'data.json'
    }
    It 'removes the output folder when the run collected nothing' {
        $script:Produces = $false
        $r = Invoke-Target
        $r.Status | Should -Be 'Failed'; $r.ErrorMessage | Should -Not -Match 'kept on the target'
        Get-TargetFile '' | Should -BeNullOrEmpty
    }
    It 'is Partial, not Succeeded, when the scan itself <Case>' -ForEach @(
        @{ Case = 'stopped half-way';                     Own = '{"Phase":"Collecting","OutputFailures":[]}';                        Says = 'stopped before it finished' }
        @{ Case = 'left no readable status';              Own = '';                                                                  Says = 'stopped before it finished' }
        @{ Case = 'could not write part of its output';   Own = '{"Phase":"Complete","OutputFailures":["Dataset export failed."]}';  Says = 'Dataset export failed' }
    ) {
        $script:OwnStatus = $Own
        $r = Invoke-Target
        $r.Status | Should -Be 'Partial'; $r.ErrorMessage | Should -Match $Says
        Test-Path -LiteralPath "$($r.LocalResultPath)\report.html" | Should -BeTrue
        Get-TargetFile '' | Should -BeNullOrEmpty -Because 'everything the target had was copied back'
    }
    It 'is Partial, not Succeeded, when cleanup on the target cannot be confirmed' {
        $script:CleanupFails = $true
        $r = Invoke-Target
        $r.Status | Should -Be 'Partial'; $r.ErrorMessage | Should -Match 'could not be confirmed.*session was closed'
        Test-Path -LiteralPath "$($r.LocalResultPath)\report.html" | Should -BeTrue
    }

    It 'puts back exactly what it changed' {
        $script:OpenPorts = @()
        $r = Invoke-Target
        $r.Status | Should -Be 'Succeeded'; $r.WinRmEnabledByThisTool | Should -BeTrue; $r.WinRmChanges | Should -Be 'State, FirewallRule'
        Should -Invoke Disable-RemoteWinRm -Times 1 -Exactly -ParameterFilter { ($Changed -join ',') -eq 'State,FirewallRule' }
    }
    It 'is Partial, not Succeeded, when WinRM could not be put back' {
        $script:OpenPorts = @()
        Mock Disable-RemoteWinRm { throw 'State: StopService returned code 5' }
        $r = Invoke-Target
        $r.Status | Should -Be 'Partial'
        $r.ErrorMessage | Should -Match 'WinRM revert failed.*StopService returned code 5'
        Test-Path -LiteralPath "$($r.LocalResultPath)\report.html" | Should -BeTrue
    }
    It 'puts back a half-made change when enabling fails, and says so when that fails too' {
        $script:OpenPorts = @()
        Mock Enable-RemoteWinRm { $Changed.Add('StartMode'); throw 'changing StartMode: access denied' }
        Mock Disable-RemoteWinRm { throw 'StartMode: access denied' }
        $r = Invoke-Target
        $r.Status | Should -Be 'Unreachable'
        $r.ErrorMessage | Should -Match 'enabling it remotely failed: changing StartMode.*WinRM revert failed'
        Should -Invoke Disable-RemoteWinRm -Times 1 -Exactly -ParameterFilter { ($Changed -join ',') -eq 'StartMode' }
        Should -Invoke New-PSSession -Times 0 -Exactly
    }
    It 'puts WinRM back when it never becomes reachable, and leaves a refused server alone' {
        $script:OpenPorts = @()
        Mock Wait-ForWinRmPort { $false }
        (Invoke-Target).Status | Should -Be 'Unreachable'
        Should -Invoke Disable-RemoteWinRm -Times 1 -Exactly
        Mock Enable-RemoteWinRm { throw 'this server has WinRM listeners of its own (*+HTTPS:5986), which were left as they are' }
        $r = Invoke-Target
        $r.Status | Should -Be 'Unreachable'; $r.ErrorMessage | Should -Match 'left as they are'; $r.WinRmEnabledByThisTool | Should -BeFalse
        Should -Invoke Disable-RemoteWinRm -Times 1 -Exactly   # still only the call from the first run
    }
}

Describe 'Invoke-FleetRunsInParallel' {
    # Every runspace loads its functions from a script file, which mocks cannot reach, so these
    # point the pool at a small fixture script that
    # defines a FAKE Invoke-RemoteDiscoveryRun with the same contract (sleeps briefly, returns a
    # canned result) instead - that's enough to test the pool/polling/aggregation logic in
    # Invoke-FleetRunsInParallel itself, which is real orchestration code independent of what the
    # function it's fanning out actually does.

    BeforeAll {
        $script:FixtureScript = Join-Path $TestDrive 'fake-fleet-functions.ps1'
        @'
function Invoke-RemoteDiscoveryRun {
    param($ComputerName, $Credential, $LocalOutputRoot, $LocalToolkitRoot, $Mode, $ProjectType, $ComplianceLens, $TimeoutMinutes, [switch]$EnableWinRmIfUnreachable)
    Start-Sleep -Milliseconds 300
    [pscustomobject]@{
        ComputerName = $ComputerName; Status = 'Succeeded'; LocalResultPath = "C:\fake\$ComputerName"
        ErrorMessage = ''; StartTime = (Get-Date); EndTime = (Get-Date); WinRmEnabledByThisTool = $false
    }
}
'@ | Out-File -LiteralPath $FixtureScript -Encoding utf8
    }

    It 'returns one result per target, all succeeded' {
        $results = Invoke-FleetRunsInParallel -TargetComputerNames @('SRV1','SRV2','SRV3') `
            -LocalOutputRoot (Join-Path $TestDrive 'out') -LocalToolkitRoot $TestDrive -MaxConcurrency 2 -ScriptPath $FixtureScript
        @($results).Count | Should -Be 3
        (@($results | Where-Object { $_.Status -eq 'Succeeded' })).Count | Should -Be 3
        (@($results.ComputerName) | Sort-Object) | Should -Be @('SRV1','SRV2','SRV3')
    }

    It 'passes the chosen settings on, although loading the script resets its own parameters' {
        # The real script's own param block in front of a fake function: that block is what overwrote them.
        $real = (Resolve-Path (Join-Path $PSScriptRoot '..\..\tools\Invoke-FleetDiscovery.ps1')).Path
        $paramBlock = [System.Management.Automation.Language.Parser]::ParseFile($real, [ref]$null, [ref]$null).ParamBlock.Extent.Text
        $fake = 'function Invoke-RemoteDiscoveryRun {
            param($ComputerName, $Credential, $LocalOutputRoot, $LocalToolkitRoot, $Mode, $ProjectType, $ComplianceLens, $TimeoutMinutes, [switch]$EnableWinRmIfUnreachable, $FleetStatusDir)
            [pscustomobject]@{ ComputerName = $ComputerName; Status = "Succeeded"; Got = "$LocalToolkitRoot|$Mode|$ProjectType|$ComplianceLens|$TimeoutMinutes|$EnableWinRmIfUnreachable" }
        }'
        $fixture = Join-Path $TestDrive 'fake-fleet-with-params.ps1'
        Set-Content -LiteralPath $fixture -Encoding utf8 -Value "$paramBlock`r`n$fake"
        $results = Invoke-FleetRunsInParallel -TargetComputerNames 'SRV1' -LocalOutputRoot (Join-Path $TestDrive 'out-settings') -LocalToolkitRoot 'C:\Toolkit' `
            -Mode Deep -ProjectType Decommission -ComplianceLens CMMC -TimeoutMinutes 7 -EnableWinRmIfUnreachable -ScriptPath $fixture
        @($results)[0].Got | Should -Be 'C:\Toolkit|Deep|Decommission|CMMC|7|True'
    }

    It 'actually runs targets concurrently, not one at a time' {
        # Compare MaxConcurrency 1 vs 6 for the SAME 6*300ms workload, on the same machine in the
        # same test run, rather than asserting against a fixed wall-clock cutoff - runspace-pool
        # startup overhead varies enough by machine that a fixed threshold is a flaky hair-trigger
        # (confirmed: an absolute 1.2s cutoff failed once already at 1.25s). Relative comparison
        # is what actually proves concurrency without depending on how fast the whole pool
        # machinery spins up.
        $targets = 1..6 | ForEach-Object { "SRV$_" }
        $swSeq = [System.Diagnostics.Stopwatch]::StartNew()
        $seqResults = Invoke-FleetRunsInParallel -TargetComputerNames $targets `
            -LocalOutputRoot (Join-Path $TestDrive 'out2seq') -LocalToolkitRoot $TestDrive -MaxConcurrency 1 -ScriptPath $FixtureScript
        $swSeq.Stop()

        $swPar = [System.Diagnostics.Stopwatch]::StartNew()
        $parResults = Invoke-FleetRunsInParallel -TargetComputerNames $targets `
            -LocalOutputRoot (Join-Path $TestDrive 'out2par') -LocalToolkitRoot $TestDrive -MaxConcurrency 6 -ScriptPath $FixtureScript
        $swPar.Stop()

        @($seqResults).Count | Should -Be 6
        @($parResults).Count | Should -Be 6
        $swPar.Elapsed.TotalMilliseconds | Should -BeLessThan ($swSeq.Elapsed.TotalMilliseconds * 0.7)
    }

    It 'writes progress to the status file as targets complete' {
        $statusPath = Join-Path $TestDrive 'status3\progress.json'
        Invoke-FleetRunsInParallel -TargetComputerNames @('SRV1','SRV2') `
            -LocalOutputRoot (Join-Path $TestDrive 'out3') -LocalToolkitRoot $TestDrive -MaxConcurrency 2 `
            -ScriptPath $FixtureScript -FleetStatusPath $statusPath | Out-Null
        Test-Path -LiteralPath $statusPath | Should -BeTrue
        $final = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
        $final.CompletedTargets | Should -Be 2
        $final.TotalTargets | Should -Be 2
    }

    It "relays a target's own live phase into progress.json while it is still running" {
        # Real Invoke-RemoteDiscoveryRun drops a per-target phase file in -FleetStatusDir (read
        # from that target's own remote evidence\status\status.json) while it polls; this fixture
        # stands in for that by writing one directly, for SRV1 only, then sleeping long enough
        # that the orchestrator's periodic (every-few-seconds) progress.json refresh - not just
        # the on-completion one - has a chance to pick it up while SRV1 is still "running".
        $fixture2 = Join-Path $TestDrive 'fake-fleet-functions-phased.ps1'
        @'
function Invoke-RemoteDiscoveryRun {
    param($ComputerName, $Credential, $LocalOutputRoot, $LocalToolkitRoot, $Mode, $ProjectType, $ComplianceLens, $TimeoutMinutes, [switch]$EnableWinRmIfUnreachable, $FleetStatusDir)
    if ($ComputerName -eq 'SRV1' -and $FleetStatusDir) {
        if (-not (Test-Path -LiteralPath $FleetStatusDir)) { New-Item -ItemType Directory -Path $FleetStatusDir -Force | Out-Null }
        [pscustomobject]@{ ComputerName = $ComputerName; Phase = 'Synthesizing'; CurrentModule = 'RiskEngine'; PercentComplete = 62 } |
            ConvertTo-Json | Out-File -LiteralPath (Join-Path $FleetStatusDir "$ComputerName.json") -Encoding utf8 -Force
        Start-Sleep -Seconds 4
    } else {
        Start-Sleep -Milliseconds 300
    }
    [pscustomobject]@{
        ComputerName = $ComputerName; Status = 'Succeeded'; LocalResultPath = "C:\fake\$ComputerName"
        ErrorMessage = ''; StartTime = (Get-Date); EndTime = (Get-Date); WinRmEnabledByThisTool = $false
    }
}
'@ | Out-File -LiteralPath $fixture2 -Encoding utf8

        $statusPath = Join-Path $TestDrive 'status4\progress.json'
        $statusDir = Split-Path -Parent $statusPath
        # Runs Invoke-FleetRunsInParallel in a SEPARATE process (Start-Job), not inline, so this
        # test's own thread is free to poll progress.json WHILE the fleet job is still running -
        # an inline call only returns after everything finishes, by which point CurrentTargets/
        # TargetPhases are empty again and the mid-run relay this is testing would be invisible.
        $job = Start-Job -ScriptBlock {
            param($RootPath, $Fixture, $StatusPath, $StatusDir, $OutRoot)
            . (Join-Path $RootPath 'tools\Invoke-FleetDiscovery.ps1')
            Invoke-FleetRunsInParallel -TargetComputerNames @('SRV1', 'SRV2') -LocalOutputRoot $OutRoot -LocalToolkitRoot $RootPath `
                -MaxConcurrency 2 -ScriptPath $Fixture -FleetStatusPath $StatusPath -FleetStatusDir $StatusDir
        } -ArgumentList $Root, $fixture2, $statusPath, $statusDir, (Join-Path $TestDrive 'out4')

        try {
            $seenPhase = $false
            $deadline = (Get-Date).AddSeconds(15)
            while ((Get-Date) -lt $deadline -and -not $seenPhase) {
                if (Test-Path -LiteralPath $statusPath) {
                    try {
                        $snap = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
                        if (@($snap.TargetPhases) | Where-Object { $_.ComputerName -eq 'SRV1' -and $_.CurrentModule -eq 'RiskEngine' -and $_.PercentComplete -eq 62 }) { $seenPhase = $true }
                    } catch { }
                }
                if (-not $seenPhase) { Start-Sleep -Milliseconds 300 }
            }
            $seenPhase | Should -BeTrue
        } finally {
            Wait-Job $job -Timeout 30 | Out-Null
            Remove-Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Invoke-FleetDiscovery.ps1 run directly' {
    It 'exits with 1 when a target did not succeed, so a script calling it can tell' {
        $script = (Resolve-Path (Join-Path $PSScriptRoot '..\..\tools\Invoke-FleetDiscovery.ps1')).Path
        $exe = (Get-Process -Id $PID).Path
        $null = & $exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script -TargetComputerNames 'no-such-server.invalid' -EngagementFolder (Join-Path $TestDrive 'fleet') 2>&1
        $LASTEXITCODE | Should -Be 1
        Get-Content -LiteralPath (Join-Path $TestDrive 'fleet\fleet-run-results.json') -Raw | Should -Match 'no-such-server\.invalid'
    }
}
