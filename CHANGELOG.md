# Changelog

This project follows version names informally during the early public-preview phase. Versions below are script releases, not Windows Server compatibility certifications.

## 2.4.0-preview — 2026-10-16

- Prepared a portable, customer-neutral public repository with a Windows PowerShell 5.1 parser CI workflow, offline checks, security policy and contribution guidance.
- Added report version metadata and a clearer `-WhatIf` preview finding.
- Distinguished common DNS query transport/visibility failures from verified absent A records.
- Added a warning for significantly future-dated replication-success timestamps (possible clock skew).
- Kept the single-script model, explicit repair confirmation and operator-declared retired-DC workflow.

## 2.3.0 — 2026-10-16

- Added `-RetiredDC` classification for DCs confirmed permanently offline by the operator.
- Condensed their stale inbound-replication failures and suppressed live probes against confirmed retired hosts.
- Added a warning if an explicitly retired DC still appears to hold FSMO roles.

## 2.2.0 — 2026-10-16

- Fixed the case-insensitive `$SourceDC` / `$sourceDc` variable collision, which had caused empty hostname DNS lookups.
- Added more robust hostname normalization, DSA object-GUID checks and tombstone safety gates for scripted replication.

## 2.1.1 — 2026-10-16

- Fixed an interpolated variable immediately followed by `:` that prevented PowerShell parsing.

## 2.1.0 — 2026-10-16

- Improved missing DC hostname handling.
