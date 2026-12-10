#!/bin/sh
# Round 3 (2026-12-10) regression: every earlier tool on the current checkout, one after another.
# Results go to $OUT/<name>.log and a summary line per tool to $OUT/summary.
cd "$(dirname "$0")/.." || exit 1
OUT=${OUT:-/tmp/osb-hunt/regress}; mkdir -p "$OUT"; : > "$OUT/summary"
PY=hunt/.venv/bin/python; SPY=server/.venv/bin/python
run() { name=$1; shift; start=$(date +%s)
  "$@" > "$OUT/$name.log" 2>&1; rc=$?
  echo "$name rc=$rc $(( $(date +%s) - start ))s" | tee -a "$OUT/summary"; }
run smoke $PY -m hunt.smoke
for op in create create_pvc delete pause resume renew snapshot restore snapshot_delete; do
  run fault_$op $SPY -m hunt.fault_sweep --op $op
done
for p in p03_snapshot_reports_paused p04_restart_persistence p08_paused_proxy_hangs p09_expiry_leaks_sidecar \
         p10_snapshot_delete_conflict_strands p15_execd_cache_container_leak; do
  run $p $PY -m hunt.probes.$p
done
HUNT_EXAMPLES=${HUNT_EXAMPLES:-8} HUNT_STEPS=${HUNT_STEPS:-12} run lifecycle_sm $PY -m pytest -x -q hunt/test_lifecycle_sm.py
run expiry_race $PY -m hunt.expiry_race
(cd server && run_dir=1 ../$SPY ../hunt/contract_diff.py > "$OUT/contract_diff.log" 2>&1; echo "contract_diff rc=$?" >> "$OUT/summary")
