#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    ClientPrivacy.Tests.ps1 - the client boundary. Plants identifiers in the collected rows and
    proves none of them reaches a client-facing file, and that a question gets there only when its
    rule says so and its text is exactly what the author wrote (Pester 5.x).
#>

BeforeAll {
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    Import-Module (Join-Path $script:Root 'modules\Core\Core.psm1')             -Force -DisableNameChecking -Global
    Import-Module (Join-Path $script:Root 'modules\Output\Output.psm1')         -Force -DisableNameChecking -Global
    Import-Module (Join-Path $script:Root 'modules\RiskEngine\RiskEngine.psm1') -Force -DisableNameChecking -Global
    Import-Module (Join-Path $script:Root 'Discover-WindowsServer.psm1')        -Force -DisableNameChecking -Global
    $script:ModulesRoot = Join-Path $script:Root 'modules'
}

Describe 'Client files built from rows full of identifiers' {
    BeforeAll {
        $script:Leak = '(?i)canary|203\.0\.113'
        $canary = 'CANARYHOST01 203.0.113.77 CN=canary.example.test \\CANARYHOST01\canary$ CanaryS3cret'
        $script:OutDir = Join-Path ([IO.Path]::GetTempPath()) ('Discover-WindowsServer_CANARYHOST01_' + [guid]::NewGuid().ToString('N').Substring(0,8))
        $cfg = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $script:Root 'config')

        # Every shipped rule fires: this is about the text a rule emits, not about its condition.
        $fields = @{}
        foreach ($r in $cfg.RiskRules.rules) {
            $ds = $r.condition.dataset
            $r.condition = [pscustomobject]@{ type = 'datasetNotEmpty'; dataset = $ds }
            if (-not $fields.ContainsKey($ds)) { $fields[$ds] = @{} }
            foreach ($m in [regex]::Matches("$($r.evidenceTemplate) $($r.suggestedValidationQuestion)", '\{(\w+)\}')) { $fields[$ds][$m.Groups[1].Value] = $canary }
            if ($r.evidenceField)   { $fields[$ds][$r.evidenceField] = $canary }
            if ($r.confidenceField) { $fields[$ds][$r.confidenceField] = 'Likely' }
        }
        $script:RuleCount = @($cfg.RiskRules.rules).Count

        # Columns the client tables show. Product and role names come from this toolkit's own
        # catalogues; share and printer names are typed by people, so those stay hostile.
        $shown = @{
            SmbShares               = @{ Name='Scans on canaryhost01.corp.example'; Description=$canary; IsUserShare=$true }
            Printers                = @{ Name='\\CANARYHOST01\Front HP (203.0.113.9)'; Shared=$true }
            VendorAgents            = @{ AgentName='Datto RMM'; Category='RMM' }
            BackupDiscovery         = @{ Product='Veeam' }
            ApplicationFingerprints = @{ ApplicationName='Acme ERP'; Vendor='Acme'; LikelyDependencyType='Database'; Confidence='Likely'; EvidenceSource='Services; ListeningPorts' }
            AppStackSummary         = @{ Stack='Sage 300'; HostRole='Server' }
            HybridIdentity          = @{ Component='Entra Connect'; Role='Sync'; WhyItMatters='Fixed text' }
            OperatingSystem         = @{ Caption='Microsoft Windows Server 2012 R2 Standard'; Edition='Standard'; BuildNumber='9600' }
            UpdatePosture           = @{ PatchingLooksStale=$true; DaysSinceNewestHotfix=400 }
            RoleUsageSummary        = @{ Role='DNS'; Verdict='Unknown'; WindowDays=14; Reason=$canary; Evidence=$canary }
        }
        foreach ($ds in $shown.Keys) {
            if (-not $fields.ContainsKey($ds)) { $fields[$ds] = @{} }
            foreach ($k in $shown[$ds].Keys) { $fields[$ds][$k] = $shown[$ds][$k] }
        }

        $script:Ctx = New-DiscoveryContext -Mode Deep -ProjectType 'Decommission' -OutputPath $script:OutDir -IsAdmin $true -Config $cfg
        $script:Ctx.ComputerName = 'CANARYHOST01'
        $script:Ctx.Paths = [ordered]@{}
        foreach ($p in @{ Reports='reports'; ReportsSupporting='reports\supporting'; Html='reports'; Markdown='reports\supporting'; ClientSafe='reports\supporting\client-safe'; Internal='reports\supporting\internal'; EvidenceRoot='evidence'; Csv='evidence\data\csv'; Json='evidence\data\json'; Logs='evidence\logs'; Archive='archive' }.GetEnumerator()) {
            $full = Join-Path $script:OutDir $p.Value
            New-Item -ItemType Directory -Path $full -Force | Out-Null
            $script:Ctx.Paths[$p.Key] = $full
        }
        # 'Both' on everything: a mislabelled dataset must not be enough to leak a row.
        foreach ($ds in $fields.Keys) { Add-DataSet -Context $script:Ctx -Name $ds -Rows @([pscustomobject]$fields[$ds]) -Visibility 'Both' -SourceModule 'Test' | Out-Null }
        Add-Limitation -Context $script:Ctx -Module 'Test' -Message $canary -Impact $canary -Reason $canary | Out-Null
        Add-Limitation -Context $script:Ctx -Module 'Applications' -Message 'Process enumeration failed.' -Reason $canary | Out-Null
        Add-Unknown -Context $script:Ctx -Unknown $canary -Evidence $canary -RecommendedValidationQuestion $canary | Out-Null
        Add-FollowUpQuestion -Context $script:Ctx -Question $canary -Category 'Default audience' | Out-Null

        foreach ($m in 'RiskEngine','DecommissionReadiness','ScopeLanguage','ClientInterviewPack') { Invoke-SynthesisModule -Context $script:Ctx -Name $m -ModulesRoot $script:ModulesRoot }
        # Each real module's own questions, run against the same hostile rows.
        foreach ($m in 'ApplicationStacks','RolesFeatures','SystemInventory','VendorAgents') {
            Import-Module (Join-Path $script:ModulesRoot "$m\$m.psm1") -Force -DisableNameChecking
            & (Get-Module $m) { param($c) Get-DiscoveryFollowUpQuestions -Context $c } $script:Ctx
            Remove-Module $m -Force
        }
        Build-ContextListDatasets -Context $script:Ctx
        Write-DiscoveryOutputs -Context $script:Ctx
        Invoke-SynthesisModule -Context $script:Ctx -Name 'ReportBuilder' -ModulesRoot $script:ModulesRoot -EntryCommand 'Invoke-DiscoveryReportBuild'
        $script:VerifierReport = Join-Path $script:OutDir 'verification.txt'
        & (Join-Path $script:Root 'tools\Verify-DiscoveryRun.ps1') -Path $script:OutDir -ReportPath $script:VerifierReport *> $null
        $script:ClientFiles = 'reports\client-discovery-report.html','reports\client-discovery-report.md','reports\supporting\client-interview-questions.md','reports\supporting\client-safe\client-safe-summary.md'
    }
    AfterAll { Remove-Item -LiteralPath $script:OutDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'fires every shipped rule and carries the planted values into the internal report' {
        # Without this the leak checks below could pass because nothing was planted.
        @($script:Ctx.Findings | Select-Object -ExpandProperty Title -Unique).Count | Should -BeGreaterThan 150
        $script:Ctx.Findings.Count | Should -BeGreaterOrEqual $script:RuleCount
        Get-Content -LiteralPath (Join-Path $script:OutDir 'reports\internal-engineering-report.html') -Raw | Should -Match $script:Leak
    }
    It 'leaks nothing into any client file' {
        foreach ($rel in $script:ClientFiles) {
            $text = Get-Content -LiteralPath (Join-Path $script:OutDir $rel) -Raw
            $text.Length | Should -BeGreaterThan 500 -Because $rel
            $text | Should -Not -Match $script:Leak -Because $rel
        }
    }
    It 'still puts the reviewed questions to the client' {
        $asked = @($script:Ctx.FollowUpQuestions | Where-Object { $_.Audience -in 'ClientSafe','Both' })
        $asked.Count | Should -BeGreaterThan 70
        $asked.Question | Should -Contain 'What endpoint protection is deployed on this server, since none was detected automatically?'
    }
    It 'leaks nothing into the shareable verification report, and still shows a fixed-text limitation' {
        $text = Get-Content -LiteralPath $script:VerifierReport -Raw
        $text | Should -Not -Match $script:Leak
        $text | Should -Match 'run        : run 1'
        $text | Should -Match '\[Applications\] Process enumeration failed\.'
        $text | Should -Match '\d+ more hold details from the server and are not shown'
    }
    It 'labels a dataset for clients only when every question in it is for clients' {
        $script:Ctx.DataSets['FollowUpQuestions'].Visibility | Should -Be 'Internal'
        $script:Ctx.DataSets['UnknownsThatMatter'].Visibility | Should -Be 'Internal'
        @($script:Ctx.DataSets['ClientInterviewQuestions'].Rows | Where-Object { $_.Audience -eq 'Internal' }).Count | Should -Be 0
    }
}

Describe 'A rule question is default-deny' {
    BeforeAll {
        function Get-QuestionFlag {
            param([hashtable]$Rule)
            $cfg = Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $script:Root 'config')
            $base = @{ id='T'; category='Security'; severity='High'; confidence='Likely'; title='T'; condition=@{ type='datasetNotEmpty'; dataset='D' }; whyItMattersForScoping='w'; sourceModule='M'; sourceDataset='D' }
            foreach ($k in $Rule.Keys) { $base[$k] = $Rule[$k] }
            $cfg.RiskRules = [pscustomobject]@{ rules = @($base | ConvertTo-Json -Depth 5 | ConvertFrom-Json) }
            $c = New-DiscoveryContext -Mode Deep -Config $cfg
            Add-DataSet -Context $c -Name 'D' -Rows @([pscustomobject]@{ Name='SRV01' }) | Out-Null
            Invoke-SynthesisModule -Context $c -Name 'RiskEngine' -ModulesRoot $script:ModulesRoot
            return @($c.Findings)[0].QuestionClientSafe
        }
    }
    It 'passes fixed text on a rule marked clientSafe, per row or not' {
        Get-QuestionFlag @{ clientSafe=$true; suggestedValidationQuestion='Who owns it?' } | Should -BeTrue
        Get-QuestionFlag @{ clientSafe=$true; suggestedValidationQuestion='Who owns it?'; emitPerRow=$true } | Should -BeTrue
    }
    It 'refuses fixed text on an unmarked rule' {
        Get-QuestionFlag @{ suggestedValidationQuestion='Who owns it?' } | Should -BeFalse
    }
    It 'refuses a question with a token even on a marked rule' {
        Get-QuestionFlag @{ clientSafe=$true; suggestedValidationQuestion='Who owns {Name}?'; emitPerRow=$true } | Should -BeFalse
        Get-QuestionFlag @{ clientSafe=$true; suggestedValidationQuestion='Who owns {Name}?' } | Should -BeFalse
    }
    It 'refuses a mark that is text rather than true' {
        Get-QuestionFlag @{ clientSafe='false'; suggestedValidationQuestion='Who owns it?' } | Should -BeFalse
        Get-QuestionFlag @{ clientSafe='true'; suggestedValidationQuestion='Who owns it?' } | Should -BeFalse
    }
    It 'keeps a finding that lacks the property, and a call that names no audience, internal' {
        $c = New-DiscoveryContext -Mode Deep -Config (Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $script:Root 'config'))
        $c.Findings.Add([pscustomobject]@{ FindingId='F1'; Category='Licensing'; SuggestedValidationQuestion='Is SRV01 licensed?'; ClientSafe=$true })
        (Add-FollowUpQuestion -Context $c -Question 'q').Audience | Should -Be 'Internal'
        Invoke-SynthesisModule -Context $c -Name 'ClientInterviewPack' -ModulesRoot $script:ModulesRoot
        ($c.FollowUpQuestions | Where-Object { $_.Question -eq 'Is SRV01 licensed?' }).Audience | Should -Be 'Internal'
        # An internal question must not count as covering the category, or the client loses the generic one.
        @($c.FollowUpQuestions | Where-Object { $_.Category -eq 'Licensing' -and $_.Audience -eq 'ClientSafe' }).Count | Should -Be 1
    }
}

Describe 'Authored client questions' {
    It 'no rule marked clientSafe has a token in its question' {
        $rules = (Get-DiscoveryConfigBundle -ConfigDirectory (Join-Path $script:Root 'config')).RiskRules.rules
        $marked = @($rules | Where-Object { $_.clientSafe -eq $true })
        $marked.Count | Should -BeGreaterThan 0
        @($marked | Where-Object { $_.suggestedValidationQuestion -match '[{}]' }).id | Should -BeNullOrEmpty
    }
    It 'every client-facing question a module asks is a constant string' {
        # Applications passes application-fingerprints.json text (checked below). ClientInterviewPack
        # passes its own fixed table and the questions the tests above gate.
        $bad = foreach ($file in Get-ChildItem -Path $script:ModulesRoot -Recurse -Filter *.psm1 | Where-Object { $_.BaseName -notin 'Core','Applications','ClientInterviewPack' }) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($call in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-FollowUpQuestion' }, $true)) {
                $bound = [System.Management.Automation.Language.StaticParameterBinder]::BindCommand($call).BoundParameters
                if (-not $bound.ContainsKey('Audience') -or $bound['Audience'].ConstantValue -eq 'Internal') { continue }
                if ($bound['Question'].ConstantValue -isnot [string]) { '{0}:{1}' -f $file.Name, $call.Extent.StartLineNumber }
            }
        }
        $bad | Should -BeNullOrEmpty
    }
    It 'no application fingerprint question has a token' {
        $raw = Get-Content -LiteralPath (Join-Path $script:Root 'config\application-fingerprints.json') -Raw
        [regex]::Matches($raw, '"suggestedValidationQuestion"\s*:\s*"[^"]*[{}]').Count | Should -Be 0
    }
}
