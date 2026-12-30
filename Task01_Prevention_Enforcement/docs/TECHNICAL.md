# Technical documentation - Task 01 Prevention & Enforcement Engine

## Architecture
Finding (JSON) -> `EnforcementEngine.handle()` -> policy decision -> adapter -> `EnforcementResult` -> JSONL log.

1. Validate the finding (required fields, known category/status, confidence 0..1).
2. `suspicious` findings are never enforced (outcome `skipped_suspicious`, logged for investigation).
3. Look up the policy rule for the category; require `confidence >= min_confidence`.
4. `dry_run` policy -> the adapter runs its safety checks and changes nothing: `dry_run` if it would act, otherwise `rejected` (or `already_applied` / `failed`).
5. The adapter re-validates the concrete target (protected/allowlisted, PID reuse, special IPs) and applies the action.
6. Every decision, including rejections, is written to the log.

## Input interface: Finding
```json
{"finding_id":"F-1001","module":"network","category":"malicious_ip","status":"confirmed",
 "confidence":0.97,"timestamp":"ISO-8601 (optional)","target":{"ip":"203.0.113.50"},"evidence":[]}
```
| category | action | target fields |
|---|---|---|
| malicious_process | terminate_process | `pid` (+ optional `exe`, `start_time` for PID-reuse protection) |
| unauthorized_execution | block_execution | `path` |
| malicious_ip | block_ip | `ip` |
| malicious_domain | block_domain | `domain` |
| protected_resource_modification | protect_file | `path` |

## Output interface: EnforcementResult / log line
`finding_id, action, timestamp, result, message, enforcement_id, policy_version, target, details`.
`result` is one of `executed, failed, rejected, skipped_suspicious, dry_run, already_applied`.
`details` holds the state Task 04 needs (e.g. `original_mode`, blocked IP rules, pid/exe/start_time).
Task 04 should consume this structure as the agreed enforcement interface.

## Policy (JSON)
Keys: `version, dry_run, default_min_confidence, terminate_grace_seconds, rules[], protected{}, allowlist{}`.
`protected` = never act on it (process_names, paths, ips, domains). `allowlist` = known-good (process_paths, ips, domains, paths).
Invalid policies (unknown keys, action not valid for category, duplicate rules) are refused at load time.

## Mechanisms
- **Process:** SIGTERM, then SIGKILL after the grace period. Refuses PID <= 1, ADIS itself, kernel threads, protected names, and a process whose exe/start time differs from the finding.
- **Network:** nftables table `inet adis` (output + input drop rules); iptables/ip6tables fallback. Idempotent. Refuses loopback, multicast, link-local, protected/allowlisted ranges.
- **Execution blocking:** removes execute bits (`chmod`), original mode stored for recovery.
- **File protection:** `chattr +i`.
- Never touched regardless of policy: `/proc /sys /dev /boot`, core system dirs (`/bin /sbin /usr/bin /usr/sbin /lib*`), shells, `/etc/passwd|shadow|sudoers`. Checked on resolved paths so symlinks cannot bypass it.

## Limitations
- Needs root for real enforcement; failures are reported as `failed`, not raised.
- Domain blocking resolves the domain once and blocks those IPs; CDNs/rotating IPs can bypass it. Blocking a domain that shares an IP with legitimate sites blocks them too.
- Execution blocking is a permission change, not kernel-level (no fanotify/LSM); root or a copied binary can bypass it.
- A killed process can be restarted by a supervisor or malware persistence (Task 02/04 territory).
- `chattr +i` needs a supporting filesystem (ext4, xfs, btrfs).
- Rules are not persisted across reboot (nftables rules are in memory unless saved).
- Not tested against a real ADIS finding stream; field names follow this spec and may need an adapter to match the existing modules.

## Tests
`python3 -m pytest -v` (67 tests): successful blocking, rejected actions, legitimate activity, logging, policy validation. Network and chattr tests use a fake command runner; process tests use throw-away `sleep` processes; a safety fixture forbids chmod outside the pytest temp dir.
