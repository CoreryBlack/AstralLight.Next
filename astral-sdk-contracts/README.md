# astral-sdk-contracts

This crate defines the signed application request, protected read, transactional write, denial and recovery contracts used by the [distributed SDK](../Docs/SDK接入V1.md).

| Wire request | Required result |
| --- | --- |
| `SignedUnifiedSdkBusinessReadRequest` | `SignedUnifiedSdkBusinessReadResponse` with the exact request digest, bounded output, expiry and matching audit ID |
| `UnifiedSdkWriteExecution` | `SignedUnifiedSdkBusinessObservation` bound to the execution path and request bytes |
| `UnifiedSdkBusinessRecoveryRequest` | A new signed observation bound to the lookup path, original fingerprints and a fresh query nonce |

Read and write use separate execution paths. A bare signed application request cannot authorize a business operation. Both paths verify signed denials against the exact bytes and audit ID. A malformed or absent result leaves the outcome unresolved.

Use `ApplicationManifest::permits_unified_request` for the complete declaration check, including app, revision, digest, action, resource, operation and resolver target. Verify the registered key, session, trusted tenant mapping, actual owner facts, nonce and policy separately. A route lookup alone confers no authority.
