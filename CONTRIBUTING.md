# Contributing to ADHealth

Thank you for helping improve Windows Active Directory diagnostics.

1. Open an issue describing the expected behavior, actual behavior and Windows Server/Windows PowerShell version; **sanitize domain and DC information** first.
2. Keep `ADHealth.ps1` portable on Windows PowerShell **5.1** and free of third-party module dependencies. Avoid PowerShell 7-only syntax.
3. Keep the default audit read-only. Any repair must have `-Domain`, `-TargetDC`, `ShouldProcess` confirmation and documented failure conditions.
4. No automatic DC metadata cleanup, demotion, tombstone adjustment or forced replication. Those require operator-run Microsoft procedures.
5. Add or update offline tests where feasible, and show the output of `tests/Check-Script.ps1`. Parser checks are not a replacement for live domain testing.
6. Do not submit customer-specific hostnames, IP addresses, reports or screenshots. See [SECURITY.md](SECURITY.md).

## Pull requests

- Include **why** the check or fix is needed and the versions/topologies tested.
- Separate detection changes from mutations whenever practical.
- If the change adds a repair, explain exactly what is changed, how to preview and how to recover from failure.
