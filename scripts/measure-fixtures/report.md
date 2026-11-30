# Sigillr cluster measurements

Figures from 2026-12-01T09:00:00Z to 2026-12-01T09:55:00Z. Passed 2, failed 2, recorded 7.

| Id | Value | Threshold | Verdict | Measured on | Date | Commit | Note |
|---|---|---|---|---|---|---|---|
| C-1 | - | - | record | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | skipped: no --through <balancer address> |
| C-2 | 1 enforced | - | record | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | NetworkPolicy enforced: database_tls off is allowed with database_pod_labels |
| C-3 | - | - | record | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | skipped: no --audit-bucket <url> |
| C-4 | 1 arm64 | - | record | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | arm64, allocatable 3815m CPU, 13Gi |
| C-5 | - | - | record | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | allocatable 3815m CPU, 13Gi; placed: cpu 1650m (43%);memory 2Gi (15%); |
| C-6 | 1 ok | - | record | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | no LimitRange CPU limit |
| F-01 | 3.2 ms | <=25 | pass | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | paced 200/s, 0 errors |
| F-04 | 655 /s | >=600 | pass | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | unpaced, 32 connections |
| F-05 | 0.810 ms | <=1 | record | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | PostgreSQL CPU per lookup during F-04; within budget |
| F-08 | 131.0 ms | <=100 | fail | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | p50 42.0 ms; share syncing 0.61 |
| F-15 | - | - | fail | arm64 VM.Standard.A1.Flex oci-bv pg17-in-namespace | 2026-12-01 | abc1234 | not run |
