# Task 01 ↔ Task 04 Integration

Task 04 consumes Task 01 `EnforcementResult` or `to_dict()` output.
The fields `finding_id`, `enforcement_id`, `action`, `outcome`, `target`, and
`details` form the integration contract.

## Flow
1. Task 01 returns `EnforcementEngine.handle(finding)`.
2. Pass that result to `EnforcementVerifier.verify(result)`.
3. Persist the `VerificationResult` using `Task04Logger`.
4. A trusted operator/workflow decides whether a false positive occurred.
5. Only after explicit approval, call `RecoveryManager.recover(result, authorized=True)`.
6. Persist the `RecoveryResult`.

## Improvements needed in Task 01 for broader recovery
- Record stable file identity (device/inode) alongside original file metadata.
- Record nftables rule handles or unique rule IDs; do not delete rules by broad text matching.
- Record whether the immutable flag was already set before `protect_file`.
- Process termination remains intentionally non-reversible; automatic restart is unsupported.

Verification is read-only. Recovery is allowlisted, requires authorization, checks
the recorded current mode, and refuses protected system paths.
