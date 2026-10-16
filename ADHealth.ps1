#requires -Version 5.1
<#
.SYNOPSIS
    Portable Active Directory health audit and guarded repair tool (Windows PowerShell 5.1).
    Version 2.4.0-preview: portable checks, guided repairs and confirmed-retired DC classification.
.DESCRIPTION
    Discovers domain controllers in the current domain or -Domain, runs AD replication,
    AD-integrated DNS, GUID CNAME, LDAP SRV, SYSVOL/NETLOGON and service/event checks.
    Audit is read-only. Repair actions require a target DC, explicit domain, and confirmation.
    Creates HTML, CSV, JSON and native-command diagnostic reports in a local folder.
.EXAMPLE
    .\ADHealth.ps1
.EXAMPLE
    .\ADHealth.ps1 -Domain example.local -Mode Audit
.EXAMPLE
    .\ADHealth.ps1 -Domain example.local -Mode Audit -SkipDcdiag
.EXAMPLE
    .\ADHealth.ps1 -Domain example.local -Mode EnableSecureMsdcs -TargetDC DC02 -WhatIf
.EXAMPLE
    .\ADHealth.ps1 -Domain example.local -Mode RegisterDns -TargetDC DC02
.EXAMPLE
    .\ADHealth.ps1 -Domain example.local -Mode RebuildKcc -TargetDC DC01
.EXAMPLE
    .\ADHealth.ps1 -Domain example.local -Mode ReplicatePartition -TargetDC DC02 `
      -SourceDC DC01 -PartitionDN 'DC=ForestDnsZones,DC=example,DC=local' `
      -AcknowledgeReplicationRisk -WhatIf
.NOTES
    Run with suitable permissions, preferably on an admin workstation or DC with RSAT.
    PowerShell 5.1, ActiveDirectory and DnsServer modules are required for full function.
    Commands that need WinRM and administrative credentials report a visibility warning
    when unavailable; they do not automatically change WinRM or firewall settings.
    Prototype: validate in a lab before executing repairs on production infrastructure.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('Audit','EnableSecureMsdcs','RegisterDns','ReloadMsdcs','RebuildKcc','ReplicatePartition')]
    [string]$Mode = 'Audit',
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9.-]*$')]
    [string]$Domain,
    [string]$TargetDC,
    [string]$SourceDC,
    [string[]]$RetiredDC = @(),
    [string]$PartitionDN,
    [switch]$AcknowledgeReplicationRisk,
    [string]$OutputDirectory = (Join-Path $env:USERPROFILE 'ADHealthReports'),
    [ValidateRange(1,720)][int]$StaleReplicationHours = 24,
    [ValidateRange(1,720)][int]$RecentEventHours = 24,
    [switch]$SkipDcdiag,
    [switch]$SkipWinRM
)

$ErrorActionPreference = 'Stop'
$script:Version = '2.4.0-preview'
$script:Findings = New-Object 'System.Collections.Generic.List[object]'
$script:StartTime = Get-Date
$script:ReportDir = $null
$script:Inventory = @()
$script:DiscoveryWarnings = New-Object 'System.Collections.Generic.List[string]'
$script:TombstoneDays = $null
$script:RetiredNames = @{}
$script:RetiredHosts = @()

function Add-Finding {
    param(
        [string]$Area, [string]$DC, [string]$Test,
        [ValidateSet('PASS','WARN','FAIL','INFO','SKIP')][string]$Status,
        [string]$Detail, [string]$Recommendation = ''
    )
    $script:Findings.Add([pscustomobject][ordered]@{
        Area = $Area; DC = $DC; Test = $Test; Status = $Status
        Detail = $Detail; Recommendation = $Recommendation
    })
}
function Invoke-Tool {
    param([string]$Name, [string[]]$Arguments, [string]$FileName)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Required executable '$Name' is unavailable. Install RSAT or run on a DC."
    }
    $raw = @(& $Name @Arguments 2>&1)
    $code = $LASTEXITCODE
    $content = (($raw | ForEach-Object { [string]$_ }) -join [Environment]::NewLine)
    if ($FileName) {
        $content | Out-File (Join-Path $script:ReportDir $FileName) -Encoding UTF8
    }
    [pscustomobject]@{ ExitCode = $code; Text = $content }
}
function Resolve-TargetDC {
    param([string]$Requested)
    $hits = @($script:Inventory | Where-Object {
        $_.HostName -ieq $Requested -or $_.Name -ieq $Requested
    })
    if ($hits.Count -ne 1) {
        throw "DC '$Requested' does not match exactly one DC in $($script:ADDomain.DNSRoot). Known: $(($script:Inventory.HostName) -join ', ')"
    }
    return $hits[0].HostName
}
function Test-RetiredDC {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $nameKey = $Name.Trim().TrimEnd('.')
    return $script:RetiredNames.ContainsKey($nameKey)
}
function Get-PartnerDCName {
    param([string]$Partner)
    if ($Partner -match '(?i)CN=NTDS Settings,CN=([^,]+),CN=Servers,') {
        return $Matches[1]
    }
    return ([string]$Partner).Split('.')[0]
}
function Save-Reports {
    $items = @($script:Findings.ToArray())
    $counts = @{}
    foreach ($status in @('FAIL','WARN','PASS','INFO','SKIP')) {
        $counts[$status] = @($items | Where-Object Status -eq $status).Count
    }
    $csv = Join-Path $script:ReportDir 'ADHealth-findings.csv'
    $json = Join-Path $script:ReportDir 'ADHealth-findings.json'
    $html = Join-Path $script:ReportDir 'ADHealth-report.html'
    $items | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    # Wrap findings so even an empty result generates valid JSON.
    [pscustomobject]@{
        Domain = $script:ADDomain.DNSRoot
        Forest = $script:ADForest.Name
        ToolVersion = $script:Version
        Mode = $Mode
        Generated = (Get-Date).ToString('o')
        DomainControllers = @($script:Inventory | ForEach-Object { $_.HostName })
        OperatorDeclaredRetiredDCs = @($script:RetiredHosts)
        Counts = $counts
        Findings = $items
    } | ConvertTo-Json -Depth 8 | Out-File $json -Encoding UTF8

    $htmlEncode = { param($text) [System.Net.WebUtility]::HtmlEncode([string]$text) }
    $rows = New-Object System.Text.StringBuilder
    foreach ($f in @($items | Sort-Object @{Expression={switch ($_.Status) {'FAIL' {0} 'WARN' {1} 'PASS' {2} 'INFO' {3} default {4}}}},Area,DC,Test)) {
        [void]$rows.AppendLine('<tr class="' + $f.Status.ToLowerInvariant() + '"><td>' + (& $htmlEncode $f.Status) + '</td><td>' + (& $htmlEncode $f.Area) + '</td><td>' + (& $htmlEncode $f.DC) + '</td><td>' + (& $htmlEncode $f.Test) + '</td><td>' + (& $htmlEncode $f.Detail) + '</td><td>' + (& $htmlEncode $f.Recommendation) + '</td></tr>')
    }
    $page = @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AD Health - $(& $htmlEncode $script:ADDomain.DNSRoot)</title>
<style>
body{font:14px Segoe UI,Arial,sans-serif;background:#f7f9fb;color:#172235;margin:32px}
h1{margin:0 0 7px}p{color:#526174}table{border-collapse:collapse;width:100%;background:white;margin-top:22px}
th{text-align:left;background:#1c334f;color:white}td,th{padding:10px;border-bottom:1px solid #e6eaf0;vertical-align:top}
td{overflow-wrap:anywhere}tr.fail td:first-child{color:#ba2525;font-weight:bold}
tr.warn td:first-child{color:#ad6400;font-weight:bold}tr.pass td:first-child{color:#176a43;font-weight:bold}
.summary{background:white;padding:16px;border-radius:9px;border:1px solid #e6eaf0}
</style></head><body>
<h1>Active Directory Health</h1>
<p>ADHealth $(& $htmlEncode $script:Version)</p>
<div class="summary"><strong>Domain:</strong> $(& $htmlEncode $script:ADDomain.DNSRoot) &nbsp; <strong>Forest:</strong> $(& $htmlEncode $script:ADForest.Name)
<p>Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') &nbsp; Mode: $Mode</p>
<p>Operator-declared retired DCs: $(& $htmlEncode ($script:RetiredHosts -join ', '))</p>
<strong>Fail:</strong> $($counts['FAIL']) &nbsp; <strong>Warn:</strong> $($counts['WARN']) &nbsp; <strong>Pass:</strong> $($counts['PASS']) &nbsp; <strong>Info:</strong> $($counts['INFO']) &nbsp; <strong>Skipped:</strong> $($counts['SKIP'])</div>
<table><thead><tr><th>Status</th><th>Area</th><th>DC</th><th>Test</th><th>Detail</th><th>Suggested next step</th></tr></thead>
<tbody>$($rows.ToString())</tbody></table>
<p>Failures from prior hours can remain in event logs after recovery. This report does not verify backup/restore readiness or the absence of lingering objects.</p>
</body></html>
"@
    $page | Out-File $html -Encoding UTF8
    Write-Host "`nADHealth $($script:Version) | Domain: $($script:ADDomain.DNSRoot) | DCs: $($script:Inventory.Count)" -ForegroundColor Cyan
    Write-Host "FAIL $($counts.FAIL) | WARN $($counts.WARN) | PASS $($counts.PASS) | INFO $($counts.INFO) | SKIP $($counts.SKIP)"
    Write-Host "HTML: $html"
    Write-Host "CSV:  $csv"
    Write-Host "JSON: $json"
    if ($counts.FAIL -gt 0 -or $counts.WARN -gt 0) {
        Write-Host "`nAttention needed:" -ForegroundColor Yellow
        $items | Where-Object { $_.Status -in @('WARN','FAIL') } |
            Select-Object -First 16 Status,DC,Area,Test,Detail | Format-Table -AutoSize -Wrap
    }
}

# Read domain inventory via the explicit domain, otherwise local logon domain.
try {
    Import-Module ActiveDirectory -ErrorAction Stop
    $domainArgs = @{}
    if ($Domain) { $domainArgs['Server'] = $Domain }
    $script:ADDomain = Get-ADDomain @domainArgs -ErrorAction Stop
    $script:ADForest = Get-ADForest @domainArgs -ErrorAction Stop
    # Some AD environments expose DC objects without a HostName property. Normalize
    # the inventory before using hostnames as DNS targets or hashtable keys.
    $rawDCs = @(Get-ADDomainController -Server $script:ADDomain.DNSRoot -Filter * -ErrorAction Stop)
    $normalized = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in $rawDCs) {
        if ($null -eq $entry) { continue }
        $dcName = ([string]$entry.Name).Trim()
        $dcHost = ([string]$entry.HostName).Trim().TrimEnd('.')
        if ([string]::IsNullOrWhiteSpace($dcHost)) {
            if ([string]::IsNullOrWhiteSpace($dcName)) {
                $script:DiscoveryWarnings.Add('Skipped a DC inventory entry with neither Name nor HostName.')
                continue
            }
            $dcHost = if ($dcName.Contains('.')) { $dcName } else { "$dcName.$($script:ADDomain.DNSRoot)" }
            $script:DiscoveryWarnings.Add("DC '$dcName' has no HostName in AD discovery. Using '$dcHost' as a fallback. Check its dNSHostName attribute and DNS records.")
        } elseif (-not $dcHost.Contains('.')) {
            $dcHost = "$dcHost.$($script:ADDomain.DNSRoot)"
            $script:DiscoveryWarnings.Add("DC '$dcName' returned a short HostName. Using '$dcHost' and verifying its DNS resolution in the audit.")
        }
        if ([string]::IsNullOrWhiteSpace($dcName)) {
            $dcName = ($dcHost -split '\.')[0]
            $script:DiscoveryWarnings.Add("DC '$dcHost' has no Name in AD discovery. Derived short name '$dcName'.")
        }
        $normalized.Add([pscustomobject]@{
            Name = $dcName
            HostName = $dcHost
            IPv4Address = [string]$entry.IPv4Address
            NTDSSettingsObjectDN = [string]$entry.NTDSSettingsObjectDN
        })
    }
    $script:Inventory = @($normalized.ToArray() | Sort-Object HostName -Unique)
    if ($script:Inventory.Count -eq 0) { throw 'No usable DCs discovered (check AD discovery and DC dNSHostName attributes).' }
} catch {
    throw "Cannot identify AD domain/DCs. Run from a joined computer with RSAT and working AD authentication. Details: $($_.Exception.Message)"
}

$script:MsdcsZone = '_msdcs.' + $script:ADForest.RootDomain
$script:ReportDir = Join-Path $OutputDirectory ("{0}-{1}" -f $script:ADDomain.DNSRoot,$script:StartTime.ToString('yyyyMMdd-HHmmss'))
New-Item -Path $script:ReportDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
Add-Finding 'Inventory' 'DOMAIN' 'Environment' 'INFO' ("Domain={0}; Forest={1}; DCs={2}; PDC={3}" -f $script:ADDomain.DNSRoot,$script:ADForest.Name,($script:Inventory.HostName -join ', '),$script:ADDomain.PDCEmulator)
foreach ($notice in $script:DiscoveryWarnings) {
    Add-Finding 'Inventory' 'DOMAIN' 'DC hostname discovery' 'WARN' $notice 'Check the source DC object and A records. DNS checks will validate the fallback hostname.'
}

# A DC's AD object continuing to exist does not mean the server is running.
# Only the operator may declare a DC retired. Never infer retirement from a failed probe:
# transient WAN/firewall/auth failures can look identical.
foreach ($requestedRetired in @($RetiredDC)) {
    if ([string]::IsNullOrWhiteSpace($requestedRetired)) { continue }
    $matches = @($script:Inventory | Where-Object {
        $_.Name -ieq $requestedRetired -or $_.HostName -ieq $requestedRetired
    })
    if ($matches.Count -ne 1) {
        throw "-RetiredDC '$requestedRetired' must identify exactly one discovered DC in $($script:ADDomain.DNSRoot). No changes made."
    }
    $matched = $matches[0]
    if (-not (Test-RetiredDC $matched.HostName)) {
        $script:RetiredNames[$matched.HostName] = $true
        $script:RetiredNames[$matched.Name] = $true
        $script:RetiredHosts += $matched.HostName
        Add-Finding 'Retired DC' $matched.HostName 'Stale DC metadata (operator confirmed)' 'FAIL' 'DC was explicitly marked retired by the operator, but AD still advertises it as a domain controller.' 'Confirm backups, DC identity, permanent retirement and FSMO owners; follow Microsoft ADUC/Sites and Services metadata cleanup. No automated removal is performed.'
    }
}
# A stale server holding a FSMO role is not a routine cleanup; stop and investigate.
if ($script:RetiredHosts.Count -gt 0) {
    $owners = @(
        $script:ADDomain.PDCEmulator, $script:ADDomain.RIDMaster, $script:ADDomain.InfrastructureMaster,
        $script:ADForest.SchemaMaster, $script:ADForest.DomainNamingMaster
    )
    foreach ($retiredHost in $script:RetiredHosts) {
        if (@($owners | Where-Object { $_ -ieq $retiredHost -or $_ -ieq $retiredHost.Split('.')[0] }).Count -gt 0) {
            Add-Finding 'FSMO' $retiredHost 'Retired DC still holds FSMO role' 'FAIL' 'A declared retired DC is currently identified as an FSMO role owner.' 'Do not remove metadata until FSMO role ownership is investigated and resolved using Microsoft guidance.'
        }
    }
}

if ($Mode -ne 'Audit') {
    try {
        # Require a deliberate domain choice when making changes in portable/multi-client use.
        if (-not $PSBoundParameters.ContainsKey('Domain')) {
            throw 'For repairs, explicitly specify -Domain <fqdn> so you know which environment you are changing.'
        }
        if ([string]::IsNullOrWhiteSpace($TargetDC)) {
            throw 'All repairs require -TargetDC.'
        }
        $target = Resolve-TargetDC $TargetDC
        if (Test-RetiredDC $target) { throw 'Refusing repair against an operator-declared retired DC. Use supported manual metadata cleanup instead.' }
        switch ($Mode) {
            'EnableSecureMsdcs' {
                Import-Module DnsServer -ErrorAction Stop
                $zone = Get-DnsServerZone -ComputerName $target -Name $script:MsdcsZone -ErrorAction Stop
                if (-not $zone.IsDsIntegrated -or $zone.ZoneType.ToString() -ne 'Primary') {
                    throw "Refusing: $($script:MsdcsZone) on $target is not an AD-integrated primary zone."
                }
                if ($zone.DynamicUpdate.ToString() -eq 'Secure') {
                    Add-Finding 'Repair' $target 'Secure _msdcs DNS updates' 'PASS' 'Already set to Secure.'
                } elseif ($PSCmdlet.ShouldProcess("$target / $($script:MsdcsZone)", 'Set secure-only dynamic DNS updates')) {
                    Set-DnsServerPrimaryZone -ComputerName $target -Name $script:MsdcsZone -DynamicUpdate Secure -ErrorAction Stop
                    Add-Finding 'Repair' $target 'Secure _msdcs DNS updates' 'PASS' "Changed from $($zone.DynamicUpdate) to Secure. Verify on other DNS/DCs."
                }
            }
            'RegisterDns' {
                if ($PSCmdlet.ShouldProcess($target,'Request Netlogon DNS registration via nltest /dsregdns')) {
                    $result = Invoke-Command -ComputerName $target -ErrorAction Stop -ScriptBlock {
                        $output = @(& nltest.exe /dsregdns 2>&1 | ForEach-Object { [string]$_ })
                        [pscustomobject]@{ Output=($output -join ' '); ExitCode=$LASTEXITCODE }
                    }
                    # nltest may exit 0 despite reporting Connection Status = 1311!
                    $code = [regex]::Match([string]$result.Output, 'Connection Status\s*=\s*(\d+)')
                    $healthy = $result.ExitCode -eq 0 -and $code.Success -and $code.Groups[1].Value -eq '0'
                    $status = if ($healthy) { 'PASS' } else { 'WARN' }
                    Add-Finding 'Repair' $target 'Netlogon DNS registration' $status $result.Output 'For 1311 or 5773, check DC discovery, secure channel and dynamic DNS updates.'
                }
            }
            'ReloadMsdcs' {
                if ($PSCmdlet.ShouldProcess("$target / $($script:MsdcsZone)",'Reload DNS zone from local AD database')) {
                    # Invoke on target using WinRM: avoids assuming dnscmd is installed on the launch machine.
                    $result = Invoke-Command -ComputerName $target -ErrorAction Stop -ArgumentList $script:MsdcsZone -ScriptBlock {
                        param($Zone)
                        $text = @(& dnscmd.exe localhost /zoneupdatefromds $Zone 2>&1 | ForEach-Object { [string]$_ })
                        [pscustomobject]@{ Output=($text -join ' '); ExitCode=$LASTEXITCODE }
                    }
                    $status = if ($result.ExitCode -eq 0) { 'PASS' } else { 'WARN' }
                    Add-Finding 'Repair' $target 'Reload _msdcs' $status $result.Output 'Refresh only loads the DNS zone from the target DC local directory data.'
                }
            }
            'RebuildKcc' {
                if ($PSCmdlet.ShouldProcess($target,'Recompute AD replication connection topology (repadmin /kcc)')) {
                    $result = Invoke-Tool 'repadmin.exe' @('/kcc',$target) 'repair-kcc.txt'
                    Add-Finding 'Repair' $target 'Recompute KCC' $(if ($result.ExitCode -eq 0) {'PASS'} else {'WARN'}) $result.Text
                }
            }
            'ReplicatePartition' {
                if (-not $AcknowledgeReplicationRisk) {
                    throw 'Targeted replication requires -AcknowledgeReplicationRisk after reviewing replication history and tombstone lifetime.'
                }
                if (-not $SourceDC -or -not $PartitionDN) {
                    throw 'Targeted replication requires -SourceDC and -PartitionDN.'
                }
                $source = Resolve-TargetDC $SourceDC
                if (Test-RetiredDC $source) { throw 'Refusing replication from an operator-declared retired DC.' }
                if ($source -ieq $target) { throw 'Source and destination cannot be the same DC.' }
                $root = Get-ADRootDSE -Server $target -ErrorAction Stop
                $known = @($root.defaultNamingContext,$root.configurationNamingContext,$root.schemaNamingContext)
                $known += @('DC=DomainDnsZones,'+$root.defaultNamingContext,'DC=ForestDnsZones,'+$root.rootDomainNamingContext)
                # Only explicitly recognized naming contexts; never arbitrary LDAP paths.
                if ($known -inotcontains $PartitionDN) {
                    throw "PartitionDN is not one of the usual naming contexts for this domain. Verify target DC hosts it and perform this specialist operation manually."
                }
                # Avoid the most dangerous case: an isolated DC resuming replication
                # past its forest tombstone lifetime. If we cannot verify safety,
                # refuse scripted replication rather than guessing.
                $dsDN = 'CN=Directory Service,CN=Windows NT,CN=Services,' + $root.configurationNamingContext
                $ttl = (Get-ADObject -Server $target -Identity $dsDN -Properties tombstoneLifetime -ErrorAction Stop).tombstoneLifetime
                if ($null -eq $ttl -or [int]$ttl -lt 1) {
                    throw 'Cannot verify a positive forest tombstoneLifetime; refusing automated replication. Use specialist review.'
                }
                $neighbors = @(Get-ADReplicationPartnerMetadata -Target $target -Scope Server -Partition $PartitionDN -PartnerType Inbound -ErrorAction Stop)
                $sourceShort = ($source -split '\.')[0]
                $matching = @($neighbors | Where-Object {
                    $partnerName = [string]$_.Partner
                    ($partnerName -ieq $source) -or ($partnerName -ieq $sourceShort) -or ($partnerName.IndexOf(('CN=' + $sourceShort + ','), [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
                })
                if ($matching.Count -eq 0) {
                    throw 'Could not verify an existing inbound replication partnership for this source and partition. Refusing scripted replication.'
                }
                foreach ($p in $matching) {
                    if ($null -eq $p.LastReplicationSuccess -or ([datetime]$p.LastReplicationSuccess).Year -lt 1901) {
                        throw 'Inbound partner has no known last-success timestamp. Refusing scripted replication.'
                    }
                    if (((Get-Date) - [datetime]$p.LastReplicationSuccess).TotalDays -ge [int]$ttl) {
                        throw "Last success for this partner exceeds the tombstone lifetime ($ttl days). Do NOT force replication; investigate removal/rebuild."
                    }
                }
                if ($PSCmdlet.ShouldProcess("$target <- $source [$PartitionDN]",'Request normal incremental partition replication (no /force)')) {
                    $result = Invoke-Tool 'repadmin.exe' @('/replicate',$target,$source,$PartitionDN) 'repair-replication.txt'
                    Add-Finding 'Repair' $target 'Targeted partition replication' $(if ($result.ExitCode -eq 0) {'PASS'} else {'FAIL'}) $result.Text 'After replication, verify object visibility, showrepl and DNS records.'
                }
            }
        }
    } catch {
        Add-Finding 'Repair' $(if ($TargetDC) {$TargetDC} else {'TARGET'}) $Mode 'FAIL' $_.Exception.Message
    }
    if ($WhatIfPreference) {
        Add-Finding 'Repair' $(if ($TargetDC) {$TargetDC} else {'TARGET'}) 'WhatIf preview' 'INFO' 'WhatIf was enabled: script-managed repair changes were not applied.'
    }
    Save-Reports
    return
}

# ---------- READ-ONLY AUDIT ----------
try {
    $root = Get-ADRootDSE -Server $script:ADDomain.DNSRoot
    $directoryService = 'CN=Directory Service,CN=Windows NT,CN=Services,' + $root.configurationNamingContext
    $tsl = (Get-ADObject -Server $script:ADDomain.DNSRoot -Identity $directoryService -Properties tombstoneLifetime).tombstoneLifetime
    if ($null -ne $tsl -and [int]$tsl -gt 0) { $script:TombstoneDays = [int]$tsl }
    $display = if ($null -eq $tsl) {'Not explicitly configured: check historical forest defaults'} else {"$tsl days"}
    Add-Finding 'AD' 'FOREST' 'Tombstone lifetime' 'INFO' $display
} catch { Add-Finding 'AD' 'FOREST' 'Tombstone lifetime' 'WARN' $_.Exception.Message }

# Structured replication metadata across all inbound partners / naming contexts.
foreach ($dc in $script:Inventory) {
    if (Test-RetiredDC $dc.HostName) {
        Add-Finding 'Replication' $dc.HostName 'Remote replication probes' 'SKIP' 'Operator-confirmed retired DC; do not contact or attempt to replicate it.'
        continue
    }
    $retiredPartnerFailures = @{}
    try {
        $partners = @(Get-ADReplicationPartnerMetadata -Target $dc.HostName -Scope Server -Partition '*' -PartnerType Inbound -ErrorAction Stop)
        if ($partners.Count -eq 0) {
            Add-Finding 'Replication' $dc.HostName 'Inbound neighbors' $(if ($script:Inventory.Count -eq 1) {'INFO'} else {'WARN'}) 'No inbound partner metadata returned.'
        }
        foreach ($p in $partners) {
            $age = 'Unknown'
            $last = $p.LastReplicationSuccess
            $delta = $null
            if ($last -and ([datetime]$last).Year -gt 1900) {
                $delta = ($script:StartTime - [datetime]$last).TotalHours
                $age = ('{0:N1}h' -f $delta)
            }
            $detail = "From=$($p.Partner); Partition=$($p.Partition); Failures=$($p.ConsecutiveReplicationFailures); Last result=$($p.LastReplicationResult); Last success=$last; Age=$age"
            $partnerShort = Get-PartnerDCName ([string]$p.Partner)
            if (Test-RetiredDC $partnerShort) {
                if (-not $retiredPartnerFailures.ContainsKey($partnerShort)) {
                    $retiredPartnerFailures[$partnerShort] = [pscustomobject]@{ Count=0; MaxFailures=0; OldestSuccess=''; ErrorCodes=@() }
                }
                $summary = $retiredPartnerFailures[$partnerShort]
                $summary.Count += 1
                if ([int]$p.ConsecutiveReplicationFailures -gt $summary.MaxFailures) { $summary.MaxFailures = [int]$p.ConsecutiveReplicationFailures }
                if (-not $summary.OldestSuccess) { $summary.OldestSuccess = [string]$last }
                $summary.ErrorCodes += [string]$p.LastReplicationResult
                continue
            }
            if ($null -ne $delta -and $null -ne $script:TombstoneDays -and $delta -gt ($script:TombstoneDays * 24)) {
                Add-Finding 'Replication' $dc.HostName 'Inbound partner beyond tombstone lifetime' 'FAIL' $detail "Last success exceeds the forest tombstone lifetime ($($script:TombstoneDays) days). Do NOT force replication. Determine whether the source DC is retired; investigate metadata cleanup or DC rebuild with AD specialists."
            } elseif ([int]$p.ConsecutiveReplicationFailures -gt 0 -or [int]$p.LastReplicationResult -ne 0) {
                Add-Finding 'Replication' $dc.HostName 'Inbound partner' 'FAIL' $detail 'Inspect repadmin /showrepl, name resolution and DC connectivity. Do not force replication if the source has been disconnected beyond tombstone lifetime.'
            } elseif ($null -eq $delta) {
                Add-Finding 'Replication' $dc.HostName 'Inbound partner' 'WARN' $detail 'No known last-success time.'
            } elseif ($delta -lt -0.25) {
                Add-Finding 'Replication' $dc.HostName 'Inbound partner clock skew' 'WARN' $detail 'Reported replication timestamp is in the future; check time synchronization on the DCs.'
            } elseif ($delta -gt $StaleReplicationHours) {
                Add-Finding 'Replication' $dc.HostName 'Inbound partner' 'WARN' $detail "Last replication older than $StaleReplicationHours hours."
            } else {
                Add-Finding 'Replication' $dc.HostName 'Inbound partner' 'PASS' $detail
            }
        }
        foreach ($partner in $retiredPartnerFailures.Keys) {
            $summary = $retiredPartnerFailures[$partner]
            Add-Finding 'Retired DC' $dc.HostName 'Stale inbound replication partner' 'FAIL' ("Retired source={0}; Failed/retained partitions={1}; Largest consecutive-failure count={2}; First listed last success={3}; Result codes={4}" -f $partner,$summary.Count,$summary.MaxFailures,$summary.OldestSuccess,(($summary.ErrorCodes | Select-Object -Unique) -join ',')) 'Expected until metadata cleanup. Confirm DC is permanently gone, verify FSMO roles and backup, then use supported metadata cleanup. Never force replication from this server.'
        }
    } catch { Add-Finding 'Replication' $dc.HostName 'Inbound partners' 'WARN' $_.Exception.Message 'Review raw repadmin output.' }
    try {
        $repl = Invoke-Tool 'repadmin.exe' @('/showrepl',$dc.HostName) ("repadmin-showrepl-$($dc.Name).txt")
        if ($repl.ExitCode -ne 0) { Add-Finding 'Replication' $dc.HostName 'repadmin showrepl' 'WARN' "Exit code: $($repl.ExitCode). Inspect raw output." }
    } catch { Add-Finding 'Replication' $dc.HostName 'repadmin availability' 'SKIP' $_.Exception.Message }
}
try {
    $replSummary = Invoke-Tool 'repadmin.exe' @('/replsummary') 'repadmin-replsummary.txt'
    if ($replSummary.ExitCode -ne 0) { Add-Finding 'Replication' 'ALL' 'repadmin summary' 'WARN' 'See repadmin-replsummary.txt.' }
} catch { Add-Finding 'Replication' 'ALL' 'repadmin summary' 'SKIP' $_.Exception.Message }

# Derive each source DC's DSA *object* GUID from its NTDS Settings object, never its invocation ID.
$ntdsGuids = @{}
foreach ($dc in $script:Inventory) {
    if (Test-RetiredDC $dc.HostName) { continue }
    try {
        if ([string]::IsNullOrWhiteSpace([string]$dc.HostName)) {
            throw 'Cannot retrieve the NTDS object GUID: DC hostname is empty.'
        }
        if ([string]::IsNullOrWhiteSpace([string]$dc.NTDSSettingsObjectDN)) {
            throw 'Cannot retrieve the NTDS object GUID: NTDSSettingsObjectDN is missing from DC discovery.'
        }
        # Read the NTDS object from an available DC's copy of AD; the DC being
        # checked may itself be offline or missing Active Directory Web Services.
        # This is deliberately *not* a proof that the source DC is alive.
        $metadataServer = [string]$script:ADDomain.PDCEmulator
        if ([string]::IsNullOrWhiteSpace($metadataServer)) { $metadataServer = [string]$script:ADDomain.DNSRoot }
        $ntds = Get-ADObject -Server $metadataServer -Identity $dc.NTDSSettingsObjectDN -ErrorAction Stop
        if ($null -eq $ntds -or $null -eq $ntds.ObjectGUID) {
            throw 'NTDS Settings object returned no object GUID.'
        }
        $ntdsGuids[[string]$dc.HostName] = $ntds.ObjectGUID.ToString()
    } catch { Add-Finding 'DNS' $dc.HostName 'NTDS Settings object GUID' 'WARN' $_.Exception.Message 'GUID CNAME checks will be skipped for this source DC.' }
}

$dnsCmdletsAvailable = $null -ne (Get-Module -ListAvailable -Name DnsServer)
if ($dnsCmdletsAvailable) { Import-Module DnsServer -ErrorAction SilentlyContinue }
foreach ($dnsDc in $script:Inventory) {
    $server = $dnsDc.HostName
    if (Test-RetiredDC $server) {
        Add-Finding 'DNS' $server 'DNS server probes' 'SKIP' 'Retired DC: skipping DNS queries to a server confirmed permanently offline.'
        continue
    }
    if (-not $dnsCmdletsAvailable) {
        Add-Finding 'DNS' $server 'Zone configuration' 'SKIP' 'DnsServer module is unavailable; install RSAT DNS.'
    } else {
        foreach ($zoneName in @($script:MsdcsZone,$script:ADDomain.DNSRoot) | Select-Object -Unique) {
            try {
                $z = Get-DnsServerZone -ComputerName $server -Name $zoneName -ErrorAction Stop
                $desc = "Zone=$zoneName; Type=$($z.ZoneType); AD-integrated=$($z.IsDsIntegrated); Updates=$($z.DynamicUpdate); Replication=$($z.ReplicationScope)"
                if ($z.IsDsIntegrated -and $z.ZoneType.ToString() -eq 'Primary' -and $z.DynamicUpdate.ToString() -eq 'Secure') {
                    Add-Finding 'DNS' $server 'Zone updates' 'PASS' $desc
                } else {
                    Add-Finding 'DNS' $server 'Zone updates' 'WARN' $desc 'Review before changing. Secure updates apply to AD-integrated primary zones.'
                }
            } catch {
                Add-Finding 'DNS' $server 'Zone configuration' 'WARN' "Zone=$zoneName. $($_.Exception.Message)" 'May be a non-DNS DC or RPC/permission limitation.'
            }
        }
    }
    foreach ($recordDc in $script:Inventory) {
        if (Test-RetiredDC $recordDc.HostName) { continue }
        # IMPORTANT: do not call this loop variable $sourceDc. PowerShell variables
        # are case-insensitive, so it would alias the typed [string]$SourceDC
        # parameter and coerce the entire DC object to a string.
        # Normalize names again at the point of use to avoid invalid DNS queries.
        $sourceHost = ([string]$recordDc.HostName).Trim().TrimEnd('.')
        if ([string]::IsNullOrWhiteSpace($sourceHost)) {
            $sourceName = ([string]$recordDc.Name).Trim()
            if (-not [string]::IsNullOrWhiteSpace($sourceName)) {
                if ($sourceName.Contains('.')) { $sourceHost = $sourceName }
                else { $sourceHost = $sourceName + '.' + $script:ADDomain.DNSRoot }
            }
        }
        if ([string]::IsNullOrWhiteSpace($sourceHost)) {
            Add-Finding 'DNS' $server 'DC host A record' 'SKIP' 'Unable to determine a non-empty hostname for this DC inventory entry.' 'Inspect dNSHostName in Active Directory. This is not a DNS-resolution failure.'
            Add-Finding 'DNS' $server 'DSA GUID CNAME' 'SKIP' 'Unable to determine a non-empty hostname for this DC inventory entry.'
            continue
        }
        if ([string]::IsNullOrWhiteSpace([string]$server)) {
            Add-Finding 'DNS' 'UNKNOWN' 'DC host A record' 'SKIP' ("DNS target server hostname unavailable; source=" + $sourceHost)
            Add-Finding 'DNS' 'UNKNOWN' 'DSA GUID CNAME' 'SKIP' ("DNS target server hostname unavailable; source=" + $sourceHost)
            continue
        }
        try {
            $answers = @(Resolve-DnsName -Name $sourceHost -Type A -DnsOnly -Server $server -ErrorAction Stop |
                Where-Object { $_.Type -eq 'A' -and -not [string]::IsNullOrWhiteSpace([string]$_.IPAddress) } |
                ForEach-Object { [string]$_.IPAddress })
            if ($answers.Count -eq 0) { throw 'No A record was returned.' }
            $desc = "$sourceHost => $($answers -join ', ')"
            if ($recordDc.IPv4Address -and $answers -notcontains $recordDc.IPv4Address) {
                Add-Finding 'DNS' $server 'DC host A record' 'FAIL' $desc "Expected inventory address $($recordDc.IPv4Address)."
            } elseif ($answers.Count -gt 1) {
                Add-Finding 'DNS' $server 'DC host A record' 'WARN' $desc 'Multiple addresses: verify all are reachable by clients (multihomed DC).'
            } else {
                Add-Finding 'DNS' $server 'DC host A record' 'PASS' $desc
            }
        } catch {
            $message = $_.Exception.Message
            if ($message -match '(?i)parameter .Name.|cannot validate argument.*Name|key cannot be null') {
                Add-Finding 'DNS' $server 'DC host A record' 'SKIP' ("Invalid DNS lookup input for ${sourceHost}: " + $message) 'Script/input issue, not a verified DNS failure.'
            } elseif ($message -match '(?i)timeout|timed out|server failure|server unavailable|connection refused|access is denied|rpc server|unreachable') {
                Add-Finding 'DNS' $server 'DC host A record' 'WARN' ("${sourceHost}: " + $message) 'DNS query failed due to connectivity, service, or permissions. This does not prove the record is absent.'
            } else {
                Add-Finding 'DNS' $server 'DC host A record' 'FAIL' ("${sourceHost}: " + $message) 'Confirm this server is authoritative and verify the record; do not treat an unreachable server as proof of a bad record.'
            }
        }
        if ($ntdsGuids.ContainsKey($sourceHost)) {
            $fqdn = "$($ntdsGuids[$sourceHost]).$($script:MsdcsZone)"
            try {
                $cn = @(Resolve-DnsName -Name $fqdn -Type CNAME -DnsOnly -Server $server -ErrorAction Stop |
                    Where-Object { $_.Type -eq 'CNAME' })
                if (@($cn | Where-Object { ([string]$_.NameHost).TrimEnd('.') -ieq $sourceHost }).Count -gt 0) {
                    Add-Finding 'DNS' $server 'DSA GUID CNAME' 'PASS' "$fqdn -> $sourceHost"
                } else {
                    Add-Finding 'DNS' $server 'DSA GUID CNAME' 'FAIL' "$fqdn missing or points to wrong target." 'Check secure updates, ForestDnsZones replication and Netlogon events; if DC was retired, investigate stale metadata.'
                }
            } catch {
                Add-Finding 'DNS' $server 'DSA GUID CNAME' 'FAIL' "$fqdn; $($_.Exception.Message)" 'Check secure _msdcs updates and replication; if DC was retired, investigate stale metadata.'
            }
        } else {
            Add-Finding 'DNS' $server 'DSA GUID CNAME' 'SKIP' "Cannot check GUID CNAME for ${sourceHost}: NTDS object GUID was unavailable." 'Review the earlier NTDS Settings object GUID warning.'
        }
    }
    try {
        $query = '_ldap._tcp.dc._msdcs.' + $script:ADDomain.DNSRoot
        $srv = @(Resolve-DnsName -Name $query -Type SRV -Server $server -DnsOnly -ErrorAction Stop |
            Where-Object { $_.Type -eq 'SRV' })
        $names = @($srv | ForEach-Object { $_.NameTarget.TrimEnd('.').ToLowerInvariant() } | Select-Object -Unique)
        $staleRegistrations = @($script:RetiredHosts | Where-Object { $names -contains $_.ToLowerInvariant() })
        if ($staleRegistrations.Count -gt 0) {
            Add-Finding 'DNS' $server 'Retired DC still advertised in LDAP SRV' 'WARN' ($staleRegistrations -join ', ') 'After metadata cleanup, inspect authoritative DNS records and remove only verified obsolete entries.'
        }
        $missing = @($script:Inventory | Where-Object {
            if (Test-RetiredDC $_.HostName) { $false } else {
            $candidate = ([string]$_.HostName).Trim()
            -not [string]::IsNullOrWhiteSpace($candidate) -and $names -notcontains $candidate.ToLowerInvariant()
            }
        } | ForEach-Object { $_.HostName })
        if ($missing.Count -gt 0) {
            Add-Finding 'DNS' $server 'LDAP SRV DC locator' 'WARN' "Missing advertised DCs: $($missing -join ', ')" 'Check DNS registration and zone replication.'
        } else { Add-Finding 'DNS' $server 'LDAP SRV DC locator' 'PASS' ($names -join ', ') }
    } catch { Add-Finding 'DNS' $server 'LDAP SRV DC locator' 'FAIL' $_.Exception.Message }
}

# Health checks not requiring WinRM: test share existence from launching computer.
foreach ($dc in $script:Inventory) {
    if (Test-RetiredDC $dc.HostName) { continue }
    foreach ($share in @('SYSVOL','NETLOGON')) {
        try {
            if (Test-Path -LiteralPath "\\$($dc.HostName)\$share" -ErrorAction Stop) {
                Add-Finding 'SYSVOL' $dc.HostName "$share SMB path" 'PASS' 'UNC path available.'
            } else { Add-Finding 'SYSVOL' $dc.HostName "$share SMB path" 'WARN' 'UNC not accessible (share, SMB, permission, or routing).'}
        } catch { Add-Finding 'SYSVOL' $dc.HostName "$share SMB path" 'WARN' $_.Exception.Message }
    }
}

# Query services/events *on the remote host* via WinRM. Remote Get-WinEvent -ComputerName
# would require a different RPC firewall path and may fail independently of WinRM.
foreach ($dc in $script:Inventory) {
    if (Test-RetiredDC $dc.HostName) { continue }
    if ($SkipWinRM) {
        Add-Finding 'Remote' $dc.HostName 'Service/event checks' 'SKIP' '-SkipWinRM used.'
        continue
    }
    try {
        $remote = Invoke-Command -ComputerName $dc.HostName -ErrorAction Stop -ArgumentList $RecentEventHours -ScriptBlock {
            param($Hours)
            $svc = @(Get-Service -Name NTDS,Netlogon,KDC,DFSR,W32Time,DNS -ErrorAction SilentlyContinue |
                Select-Object Name,Status)
            $smb = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -in @('SYSVOL','NETLOGON') } |
                Select-Object Name,Path)
            $logEvents = @()
            foreach ($spec in @(
                @{ Name='System'; Ids=@(5719,5773,4013) },
                @{ Name='Directory Service'; Ids=@(1388,1988,2042,1864,1084) }
            )) {
                $logEvents += @(Get-WinEvent -FilterHashtable @{LogName=$spec.Name;Id=$spec.Ids;StartTime=(Get-Date).AddHours(-$Hours)} -ErrorAction SilentlyContinue |
                    Select-Object -First 15 TimeCreated,Id,Message)
            }
            [pscustomobject]@{ Services=$svc; Shares=$smb; Events=$logEvents }
        }
        foreach ($sn in @('NTDS','Netlogon','KDC','DFSR','W32Time','DNS')) {
            $matches = @($remote.Services | Where-Object { $_.Name -eq $sn })
            if ($matches.Count -eq 0) {
                Add-Finding 'Services' $dc.HostName $sn 'INFO' 'Service not installed or not visible (DNS/DFSR can depend on DC configuration).'
            } elseif ($matches[0].Status.ToString() -eq 'Running') {
                Add-Finding 'Services' $dc.HostName $sn 'PASS' 'Running.'
            } else {
                Add-Finding 'Services' $dc.HostName $sn 'FAIL' "Service status: $($matches[0].Status)."
            }
        }
        foreach ($share in @('SYSVOL','NETLOGON')) {
            if (@($remote.Shares | Where-Object { $_.Name -eq $share }).Count -gt 0) {
                Add-Finding 'SYSVOL' $dc.HostName "$share local share" 'PASS' 'Share exists on DC.'
            } else { Add-Finding 'SYSVOL' $dc.HostName "$share local share" 'FAIL' 'Share is missing on DC.' }
        }
        if (@($remote.Events).Count -gt 0) {
            $eventLines = @($remote.Events | ForEach-Object { "ID $($_.Id) at $($_.TimeCreated): $(([string]$_.Message -split "`n")[0])" })
            Add-Finding 'Events' $dc.HostName 'Recent AD/Netlogon events' 'WARN' ($eventLines -join ' | ') 'Historical events can predate successful repair; examine context and timing.'
        } else { Add-Finding 'Events' $dc.HostName 'Recent AD/Netlogon events' 'PASS' "No selected events returned for the last $RecentEventHours hours." }
    } catch {
        Add-Finding 'Remote' $dc.HostName 'WinRM service/event checks' 'WARN' $_.Exception.Message 'This is a visibility warning, not proof DC services failed.'
    }
}

if (-not $SkipDcdiag) {
    foreach ($dc in $script:Inventory) {
        if (Test-RetiredDC $dc.HostName) { continue }
        try {
            $result = Invoke-Tool 'dcdiag.exe' @('/s:'+$dc.HostName,'/test:advertising','/test:sysvolcheck','/test:netlogons','/q') "dcdiag-$($dc.Name)-core.txt"
            $ok = $result.ExitCode -eq 0 -and $result.Text -notmatch '(?i)failed test|error:'
            Add-Finding 'DCDIAG' $dc.HostName 'Advertising/SYSVOL/NETLOGON' $(if ($ok) {'PASS'} else {'WARN'}) $(if ($ok) {'No errors reported.'} else {'See raw dcdiag output; RPC/auth errors may affect results.'})
        } catch { Add-Finding 'DCDIAG' $dc.HostName 'Core DC tests' 'SKIP' $_.Exception.Message }
        try {
            $result = Invoke-Tool 'dcdiag.exe' @('/s:'+$dc.HostName,'/test:dns','/q') "dcdiag-$($dc.Name)-dns.txt"
            $ok = $result.ExitCode -eq 0 -and $result.Text -notmatch '(?i)failed test DNS|error:'
            Add-Finding 'DCDIAG' $dc.HostName 'DNS diagnostic' $(if ($ok) {'PASS'} else {'WARN'}) $(if ($ok) {'No errors reported.'} else {'See raw dcdiag DNS report; Auth/SCM/RPC and registration diagnostics must be evaluated separately.'})
        } catch { Add-Finding 'DCDIAG' $dc.HostName 'DNS diagnostic' 'SKIP' $_.Exception.Message }
    }
}
Save-Reports
