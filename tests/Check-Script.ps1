#requires -Version 5.1
# Offline structural checks. No AD or RSAT required. Run on Windows PowerShell 5.1.
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $repoRoot 'ADHealth.ps1'
if (-not (Test-Path -LiteralPath $scriptPath)) { throw "Script missing: $scriptPath" }

$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $scriptPath, [ref]$tokens, [ref]$parseErrors)
if (@($parseErrors).Count -gt 0) {
    $text = ($parseErrors | ForEach-Object { "Line $($_.Extent.StartLineNumber): $($_.Message)" }) -join "`n"
    throw "ADHealth.ps1 failed parsing:`n$text"
}
if ($null -eq $ast -or $null -eq $ast.ParamBlock) {
    throw 'ADHealth.ps1 must have a top-level param block.'
}

$names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
foreach ($required in @('Domain','Mode','TargetDC','RetiredDC','AcknowledgeReplicationRisk','SourceDC','PartitionDN','SkipDcdiag','SkipWinRM')) {
    if ($names -notcontains $required) { throw "Missing required parameter: $required" }
}

$source = [System.IO.File]::ReadAllText($scriptPath)
foreach ($rule in @(
    @{ Description='CmdletBinding ShouldProcess'; Pattern='\[CmdletBinding\(SupportsShouldProcess\s*=\s*\$true' },
    @{ Description='Explicit domain requirement for repairs'; Pattern='For repairs, explicitly specify -Domain' },
    @{ Description='Confirmation for repair'; Pattern='\$PSCmdlet\.ShouldProcess\(' },
    @{ Description='Replication risk acknowledgment'; Pattern='\$AcknowledgeReplicationRisk' },
    @{ Description='Tombstone safety check'; Pattern='tombstoneLifetime' },
    @{ Description='Retired DC opt-in'; Pattern='Test-RetiredDC' },
    @{ Description='HTML encoded report values'; Pattern='HtmlEncode' },
    @{ Description='Separate diagnostic reports'; Pattern='ADHealth-findings\.json' }
)) {
    if ($source -notmatch $rule.Pattern) { throw "Missing required safeguard: $($rule.Description)" }
}

# Check parameter collisions: PowerShell is case-insensitive. Prior versions
# accidentally shadowed the SourceDC string parameter with a foreach variable.
$typedParamNames = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
$loopNodes = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.ForEachStatementAst] }, $true))
foreach ($loop in $loopNodes) {
    if ($typedParamNames -contains $loop.Variable.VariablePath.UserPath) {
        throw "Loop variable '$($loop.Variable.VariablePath.UserPath)' shadows a script parameter."
    }
}

# Offline unit tests for the retired-DC classifier and partner parsing. Only
# extract named function definitions from the AST, so the script's live AD
# discovery and report generation never execute during CI.
foreach ($functionName in @('Get-PartnerDCName','Test-RetiredDC')) {
    $definitions = @($ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq $functionName
    }, $true))
    if ($definitions.Count -ne 1) {
        throw "Expected exactly one function definition for $functionName."
    }
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}
if ((Get-PartnerDCName 'CN=NTDS Settings,CN=OLD-DC01,CN=Servers,CN=Default-First-Site-Name') -ne 'OLD-DC01') {
    throw 'Get-PartnerDCName did not extract retired DC identity from a replication DN.'
}
if ((Get-PartnerDCName 'LIVE-DC02.example.local') -ne 'LIVE-DC02') {
    throw 'Get-PartnerDCName did not handle a host FQDN.'
}
$script:RetiredNames = @{ 'OLD-DC01' = $true; 'OLD-DC01.example.local' = $true }
if (-not (Test-RetiredDC 'old-dc01') -or -not (Test-RetiredDC 'old-dc01.example.local')) {
    throw 'Retired DC matching must be case-insensitive for short names and FQDNs.'
}
if (Test-RetiredDC $null) { throw 'A null/blank DC must not be identified as retired.' }
if (Test-RetiredDC 'LIVE-DC02') { throw 'Unlisted live DC incorrectly identified as retired.' }

# No real .local domain FQDNs or RFC1918 addresses should be baked into the
# public script. The generic documentation placeholder example.local is allowed.
$withoutExamples = $source -replace '(?i)example\.local', ''
if ($withoutExamples -match '(?i)\b[a-z0-9_-]+\.(?:local|lan)\b') {
    throw 'Potential environment-specific local domain suffix found in source.'
}
if ($source -match '(?<!\d)(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.(?:\d{1,3}\.)\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.(?:\d{1,3}\.)\d{1,3})(?!\d)') {
    throw 'Private infrastructure IP address found in source.'
}
if ($source -match '(?i)repadmin(?:\.exe)?\s+/syncall\s+/force') {
    throw 'Dangerous forced forest-wide replication command found.'
}
Write-Host 'PASS: Windows PowerShell parser, required parameters, guardrails and repository data checks.' -ForegroundColor Green
