# ADIS Task 01 - Prevention & Enforcement Engine

Turns **confirmed** findings from ADIS detection modules into Linux preventive actions
(kill process, block IP/domain, block execution, protect file) according to a JSON policy,
and logs every decision. Python 3.9+, standard library only.

## Run it step by step (on your Linux machine)

When run through the central `python adis.py` pipeline, Task 01 receives
findings from all six detectors and runs in dry-run mode by default. Add
`--enforce` to the central command only when real Linux enforcement actions
are intended. The generated result JSONL is passed to Task 04 automatically.

1. **Check Python** (3.9 or newer):
   `python3 --version`
2. **Unpack and enter the project:**
   `unzip adis_enforcement.zip && cd adis_enforcement`
3. **(Optional) virtual environment + test tool:**
   `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`
4. **Run the automated tests** (safe: no real firewall changes, only throw-away `sleep` processes):
   `python3 -m pytest -v`
   Expect: `67 passed`.
5. **Dry run on the sample findings** (evaluates only, changes nothing):
   `PYTHONPATH=src python3 -m adis_enforcement.cli examples/findings.json --policy policies/default_policy.json --log /tmp/enforcement.jsonl --dry-run`
6. **Read the log:** `cat /tmp/enforcement.jsonl`
   Each line has `finding_id`, `action`, `timestamp`, `result`.
7. **Real enforcement (use a VM first!)**: needs root and `nftables`
   (`sudo apt install nftables` on Debian/Ubuntu/Kali). Remove `--dry-run`:
   `sudo env PYTHONPATH=src python3 -m adis_enforcement.cli examples/findings.json --policy policies/default_policy.json --log /tmp/enforcement.jsonl`
   Check the block: `sudo nft list table inet adis`
   Undo manually: `sudo nft delete table inet adis`
8. **Use from Python / another ADIS module:**
   ```python
   from adis_enforcement import EnforcementEngine, EnforcementLog, Policy
   engine = EnforcementEngine(Policy.load("policies/default_policy.json"), EnforcementLog("enforcement.jsonl"))
   result = engine.handle(finding_dict)      # returns EnforcementResult
   ```

## Layout
- `src/adis_enforcement/` engine, policy, models, logging, CLI
- `src/adis_enforcement/adapters/` process (signals), network (nftables/iptables), filesystem (chmod, chattr)
- `policies/default_policy.json` editable policy
- `tests/` automated tests, `docs/TECHNICAL.md` design, interface and limitations
