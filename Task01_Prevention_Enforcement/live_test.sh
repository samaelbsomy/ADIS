#!/usr/bin/env bash
# Live tests on a VM only: block execution, protect a file, block a domain.
cd "$(dirname "$0")" && sudo -v || exit 1
D=$(mktemp -d "$HOME/adis_live.XXXXXX")
run() {  # id module category target_json
  printf '{"finding_id":"%s","module":"%s","category":"%s","status":"confirmed","confidence":0.97,"target":%s}' "$@" > "$D/f.json"
  sudo env PYTHONPATH=src python3 -m adis_enforcement.cli "$D/f.json" --policy policies/default_policy.json --log "$D/log.jsonl"
}
cleanup() {
  sudo chattr -i "$D/config.txt" 2>/dev/null
  sudo nft delete table inet adis 2>/dev/null
  rm -rf "$D"
}
trap cleanup EXIT

echo "=== BLOCK EXECUTION ==="
printf '#!/bin/sh\necho I ran\n' > "$D/bad.sh"; chmod 755 "$D/bad.sh"
run L-1 process unauthorized_execution "{\"path\":\"$D/bad.sh\"}"
"$D/bad.sh" && echo "FAIL: it still runs" || echo "PASS: cannot run"

echo "=== PROTECT FILE ==="
echo original > "$D/config.txt"
run L-2 persistence protected_resource_modification "{\"path\":\"$D/config.txt\"}"
if sh -c "echo changed >> '$D/config.txt'" 2>/dev/null; then echo "FAIL: file was modified"; else echo "PASS: cannot modify"; fi

echo "=== BLOCK DOMAIN ==="
run L-3 network malicious_domain '{"domain":"example.com"}'
sudo nft list table inet adis
curl --version >/dev/null 2>&1 || sudo apt install -y curl >/dev/null
if curl -s -m 5 -o /dev/null https://example.com; then echo "FAIL: still reachable"; else echo "PASS: not reachable"; fi
