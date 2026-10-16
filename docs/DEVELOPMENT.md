# Development and test strategy

## Why a single `.ps1`?

ADHealth is intended for field administrators who might only have temporary access to a customer domain. They can copy one file to a trusted DC/RSAT machine instead of installing a module from the Internet. Repo documentation and offline checks stay separate.

## Architecture

1. Script parameter parsing and environment discovery (`ActiveDirectory` module).
2. Normalize controller names and apply optional operator-confirmed retired-DC declarations.
3. `Audit`: collect independent check findings; distinguish a negative result from a lack of access where possible.
4. Repair modes: require explicit target/domain, `ShouldProcess`, and protective preconditions.
5. Export HTML/CSV/JSON findings and raw native tool output to a local report directory.

## Testing

This repository's CI runs on a **Windows** GitHub-hosted runner using **Windows PowerShell 5.1**:

- Parse `ADHealth.ps1` using `System.Management.Automation.Language.Parser` (prevents the previous interpolation/syntax regressions).
- Run `tests/Check-Script.ps1` for expected parameters, no hard-coded client names and the presence of repair guardrails.

**No live AD integration tests are run in CI.** A green CI run does not prove a production domain is healthy or a repair is safe.

For live validation, use an isolated lab with one DC, two healthy replicating DCs, one DNS-only visibility failure, a missing `_msdcs` CNAME, and a retired DC left as metadata. Make sure reports distinguish failed checks, skips and connection/permission errors. Never fabricate destructive failures in a production domain.

## Known issues and future work

- Consider separating collectors into testable helper functions/modules while keeping a one-file release artifact.
- Improve DNS-server role discovery so domain controllers not hosting Microsoft DNS are not treated as authoritative DNS servers.
- Expand structured replication convergence checks and live integration-test coverage.
- Add anonymized fixtures for `repadmin` and `dcdiag` output rather than distributing real customer logs.
- Provide stable process exit codes for unattended monitoring, after documenting WARN vs FAIL semantics.
