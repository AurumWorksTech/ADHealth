# ADHealth

**Portable Active Directory diagnostics with operator-approved repair actions.**

ADHealth is a Windows PowerShell 5.1 script for auditing an on-premises Active Directory domain. Run it on a domain controller or a domain-joined management workstation with RSAT. It discovers the domain controllers automatically, checks directory replication, DNS registration and SYSVOL availability, and produces local HTML/CSV/JSON reports.

> **Status: public preview (2.4.0-preview).** Used during real troubleshooting, but not validated across different Windows Server versions, forest topologies, permissions models or RODCs. Audit first; review results before any repair. This is not a one-click AD repair product.

## Highlights

- **Domain-neutral**: auto-discover your current AD domain or pass `-Domain example.local`. No customer names, IPs or credentials are baked in.
- **Replication**: inbound neighbors, last success, error codes, stale partners and tombstone-lifetime warnings.
- **DNS**: per-DC A records, NTDS Settings object-GUID CNAMEs, LDAP SRV locator records, `_msdcs` and domain zone configuration.
- **SYSVOL and NETLOGON**: test network shares and local share publication.
- **DC health**: core services, selected Directory Service/Netlogon events and optional `dcdiag`/`repadmin` raw output.
- **Retired DCs**: mark a *confirmed* decommissioned DC for audit classification without ever connecting to or trying to repair it.
- **Guided repairs**: guarded DNS re-registration, secure `_msdcs` updates, zone reload, KCC recalculation and advanced one-partition replication. No automatic fixes.

## Requirements

- **Windows PowerShell 5.1** (run in an elevated console for full coverage).
- RSAT **ActiveDirectory** module (required).
- RSAT **DnsServer** module (recommended; necessary for DNS-zone changes).
- `repadmin.exe` and `dcdiag.exe` (recommended); `dnscmd.exe` on the target DNS server for zone reload.
- Appropriate Active Directory, DNS, SMB and remote management permissions. WinRM access to each DC improves service/event checks; the script **does not** open firewall ports or enable WinRM.
- Credentials and network connectivity to the target AD domain. `-Domain` does **not** bypass authentication or establish a cross-forest trust.

Run on a domain controller or a domain-joined admin workstation in the target environment. **Start with a read-only audit.**

## Quick start

Download `ADHealth.ps1` from this repository and run:

```powershell
# Auto-detect the signed-in domain
.\ADHealth.ps1

# Audit a specific domain you can authenticate to
.\ADHealth.ps1 -Domain example.local

# Confirmed retired DC: group stale metadata errors together
.\ADHealth.ps1 -Domain example.local -RetiredDC OLD-DC01

# For faster checks, omit dcdiag and WinRM-dependent probes
.\ADHealth.ps1 -Domain example.local -SkipDcdiag -SkipWinRM
```

A timestamped report directory is created beneath `%USERPROFILE%\ADHealthReports`. It includes:

| File | Purpose |
|---|---|
| `ADHealth-report.html` | Severity-sorted dashboard |
| `ADHealth-findings.csv` | Filterable findings |
| `ADHealth-findings.json` | Machine-readable summary and findings |
| `repadmin-*.txt` / `dcdiag-*.txt` | Unaltered native diagnostic output when available |

**Do not commit reports to GitHub.** They contain potentially sensitive domain topology, hostnames and error details. See [Security](SECURITY.md).

## Interpreting results

- **FAIL** — a negative functional check or a real, recorded replication failure.
- **WARN** — investigation warranted; may include incomplete visibility because of RPC/WinRM/firewall/permissions.
- **PASS** — that *specific check* succeeded; it is not proof the domain is entirely healthy.
- **SKIP** — a check could not or should not run.
- **INFO** — contextual data.

A successful `repadmin /replsummary` does **not** establish that all DNS objects or historic changes have converged. In particular, after a prolonged outage compare the up-to-dateness vector with originating object USNs before concluding a new DNS record has replicated. Review any missing or retired replication partners. The script does not automatically remove lingering objects or stale DC metadata.

## Repair options

**All repair modes require an explicitly selected domain and destination DC.** Use `-WhatIf` first. Actual repairs use PowerShell `ShouldProcess` with high confirmation impact (an operator can explicitly override confirmation through standard PowerShell parameters). There is no `AutoFix` mode.

```powershell
# Preview fixing AD-integrated _msdcs secure dynamic updates
.\ADHealth.ps1 -Domain example.local -Mode EnableSecureMsdcs -TargetDC DC02 -WhatIf

# Request Netlogon DNS registration on DC02 (WinRM needed)
.\ADHealth.ps1 -Domain example.local -Mode RegisterDns -TargetDC DC02

# Reload DNS _msdcs zone from DC02's AD database
.\ADHealth.ps1 -Domain example.local -Mode ReloadMsdcs -TargetDC DC02 -WhatIf

# Recompute DC01 replication topology
.\ADHealth.ps1 -Domain example.local -Mode RebuildKcc -TargetDC DC01 -WhatIf

# Advanced: ONLY after independently verifying tombstone/lingering-object safety
.\ADHealth.ps1 -Domain example.local -Mode ReplicatePartition -TargetDC DC02 `
  -SourceDC DC01 -PartitionDN 'DC=ForestDnsZones,DC=example,DC=local' `
  -AcknowledgeReplicationRisk -WhatIf
```

`-Mode ReplicatePartition` deliberately refuses changes if it cannot verify a positive configured tombstone lifetime, the inbound partner, and a recent enough successful replication. This **reduces** risk but is not a substitute for a specialist review of lingering objects and backups.

There is **no** automated DC demotion, metadata deletion, tombstone adjustment, forced forest-wide synchronization, secure-channel reset or blanket DNS cleanup. See [Repair safety](docs/REPAIR-SAFETY.md).

## Publishing your own repository

This source tree is ready to commit; no generated AD reports or customer inventory are included. From the extracted `ADHealth` folder:

```powershell
git init -b main
git add .
git commit -m "Initial public preview of ADHealth"
```

Create an **empty** repository named `ADHealth` on GitHub (without adding a README, license or `.gitignore`), then run:

```powershell
git remote add origin https://github.com/YOUR-USERNAME/ADHealth.git
git push -u origin main
```

If you have the GitHub CLI installed and authenticated, an alternative is `gh repo create ADHealth --public --source . --remote origin --push` after the initial commit. Review all staged files using `git diff --cached --name-only` **before pushing**. Do not commit any report, real customer log, or credentials.

## Contributing and testing

The whole audit remains in **one copyable script**. A CI workflow checks parsing in **Windows PowerShell 5.1** and runs offline structural/security and helper-function checks; it does **not** contact any domain. Run the checks locally with:

```powershell
powershell.exe -NoProfile -File .\tests\Check-Script.ps1
```

Live domain auditing is still required before declaring a release reliable. Report reproducible bugs with *sanitized* logs and your Windows/PowerShell version. See [Contributing](CONTRIBUTING.md), [Development notes](docs/DEVELOPMENT.md) and [Changelog](CHANGELOG.md).

## Scope and limitations

- Audits one AD **domain** at a time (not an entire multi-domain forest).
- Some DCs may not run Microsoft DNS. DNS-service access failures should not automatically be treated as DNS record failures.
- DCs can be inaccessible over remote WMI, WinRM or Event Log RPC while still serving authentication. Review raw diagnostics.
- Historical events can remain after repairs. A recent successful replication attempt does not prove all old objects have converged.
- This tool does not test backup recoverability, DFSR replicated content equality, security configuration baselines or all AD-integrated applications.

### Official references

- [Microsoft: AD DS metadata cleanup](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/ad-ds-metadata-cleanup)
- [Microsoft: Repadmin](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/repadmin)
- [Microsoft: Get-ADReplicationPartnerMetadata](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adreplicationpartnermetadata)
- [Microsoft: Set-DnsServerPrimaryZone](https://learn.microsoft.com/en-us/powershell/module/dnsserver/set-dnsserverprimaryzone)

## License

[MIT](LICENSE).
