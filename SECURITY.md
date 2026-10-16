# Security policy

ADHealth can perform administrative operations on Active Directory. Treat its outputs and repair features as security-sensitive.

## Before running

- Run from a trusted, patched Windows management host or DC with the least rights needed for the selected checks.
- Do not run an unreviewed branch or download from an untrusted fork with elevated privileges.
- Keep backups and a recovery plan for any intended repair. Test new versions in a lab first.
- The default audit does not intentionally change AD. Repair modes require an explicit domain/target and interactive confirmation.
- **Never** attempt to replicate with a domain controller that has been isolated longer than tombstone lifetime or has been permanently retired. The script's checks are safeguards, not a complete safety assessment.

## Data handling

Reports can include domain and forest names, controllers, DNS records, replication metadata, infrastructure paths and event-log messages. Those can be confidential. The repository's `.gitignore` excludes common report names, but it is **not** a data-loss-prevention control.

- Store reports in a protected local directory (the script defaults outside this repository).
- Do not upload raw reports, domain controller screenshots, private IPs, usernames, SPNs, or logs to public GitHub issues.
- When reporting a bug, replace customer names, hostnames and addresses with `example.local`, `DC01`, and documentation IP ranges; also remove tokens, SIDs and personal data.
- Do not put passwords, LDAP connection secrets or certificates into issues or commits.

## Vulnerability reports

If you discover a vulnerability with security impact, report it privately through the GitHub repository's **Security → Report a vulnerability** feature if enabled. Otherwise contact the repository maintainer privately; do not post exploit details in public issues before a fix is coordinated.
