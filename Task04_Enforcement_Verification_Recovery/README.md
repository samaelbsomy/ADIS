# ADIS Task 04 — Enforcement Verification & Recovery

Consumes Task 01 `EnforcementResult` objects or dictionaries. Required contract:
`finding_id`, `enforcement_id`, `action`, `outcome`, `target`, `details`.

## Verification
- `terminate_process`: checks PID liveness and `/proc` start time when available.
- `block_ip` / `block_domain`: checks recorded nftables or iptables rules.
- `block_execution`: checks execute bits are absent.
- `protect_file`: checks immutable attribute with `lsattr`.

## Recovery limitations
- `block_execution`: restores `original_mode` only with explicit authorization, for a regular non-system file, and only if current mode still equals recorded `new_mode`.
- `terminate_process`: rejected; termination cannot safely be undone.
- Network block: rejected; Task 01 does not record stable nftables rule handles.
- `protect_file`: rejected; Task 01 does not record the original immutable state.
- No automatic process restart or broad firewall flush is performed.

## Install and test
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pytest
pip install -e .
pytest -q
```

## Integration example
```python
from adis_task04 import EnforcementVerifier, RecoveryManager, Task04Logger

verification = EnforcementVerifier().verify(enforcement_result)
logger = Task04Logger("logs/task04.jsonl")
logger.write(verification)

# Only after explicit approval by a trusted operator:
recovery = RecoveryManager().recover(enforcement_result, authorized=True)
logger.write(recovery)
```

Never expose `authorized=True` to untrusted input.

## ADIS runner integration

The central runner automatically verifies Task 01 results and accepts extra
enforcement-result JSONL records through `--enforcement-results`. It writes
read-only verification results to
`data/reports/adis_enforcement_verifications.jsonl`. To request recovery for
one exact enforcement ID, pass `--recover-enforcement-id <id>` and
`--authorize-recovery`. Recovery still runs the module's safety allowlist and
state checks. The central runner generates Task 01 results in dry-run mode by
default.
