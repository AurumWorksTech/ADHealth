# Repair safety and incident triage

ADHealth is designed to **diagnose first**. Even apparently safe AD changes can have broad impact when replication has been disconnected for a long period.

## Levels of operations

| Operation | Default behavior | Operational impact |
|---|---|---|
| `Audit` | Read-only | Network queries; reports written locally |
| `EnableSecureMsdcs` | Confirmation required | Changes a DNS zone's dynamic-update policy |
| `RegisterDns` | Confirmation required | Requests Netlogon DNS registration on one DC |
| `ReloadMsdcs` | Confirmation required | Reloads one DNS zone from that DC's local AD database |
| `RebuildKcc` | Confirmation required | Recomputes replication connections for one DC |
| `ReplicatePartition` | Confirmation + acknowledgment | Requests an incremental replication of one partition; can expose latent replication/lingering-object issues |

### When a GUID CNAME is missing

1. Record the replication partner's **DSA object GUID** (`repadmin /showrepl DC /verbose`); do not substitute its invocation ID.
2. Query `<guid>._msdcs.<forest-root>` against each authoritative DNS server.
3. Check whether `_msdcs` is AD-integrated and allows secure dynamic updates; review Netlogon events 5773 and 5719.
4. After a record appears, check replication state and freshness using `repadmin /showutdvec`, `repadmin /showobjmeta`, and `repadmin /showrepl` as appropriate.
5. Never assume a successful replication attempt proves the record exists on all DCs.

### When an old DC appears in the topology

A DC that has been disconnected for years may be **retired metadata**, not a DC to fix. First establish its actual retirement status, inspect FSMO role ownership, confirm healthy DC system-state backups, and verify the old DC will **never** come back online in its stale state.

Run a read-only audit with `-RetiredDC OLD-DC01` to consolidate its failures. The script intentionally **does not** remove the DC. Follow [Microsoft's supported metadata cleanup](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/ad-ds-metadata-cleanup) separately, then audit again.

### Important protections

- Do not use `repadmin /syncall /force` as a generic fix.
- Do not change tombstone lifetime or delete DNS zones to clear errors.
- Do not programmatically delete stale DC metadata based solely on ping, DNS, WinRM, or replication errors.
- Avoid logging into production DCs with overly privileged accounts for audits if more limited delegated credentials suffice.
- Compare changes in reports and validate SYSVOL/NETLOGON and client Group Policy separately after repairs.
