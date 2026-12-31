#!/usr/bin/env bash
# usage: lab/run_lab.sh scenarios/min_s2a.json     (run from Git Bash or WSL on Windows)
set -euo pipefail
cd "$(dirname "$0")/.."
SCN="$1"; export SCENARIO_FILE="$(basename "$SCN")"
export START_TS=$(( $(date -u +%s) + 60 ))          # clients start in 60 s
RUN_ID=$(python3 -c "import json;print(json.load(open('$SCN'))['run_id'])")
export RUN_DIR="$PWD/runs/${RUN_ID}_lab_$START_TS"; mkdir -p "$RUN_DIR/zeek"
python3 lab/make_config.py "$SCN" "$START_TS"
printf '{"run_id": "%s", "start_ts": %s, "scenario": "%s"}\n' "$RUN_ID" "$START_TS" "$SCN" > "$RUN_DIR/run_meta.json"
docker compose -f lab/docker-compose.yml up --build --abort-on-container-exit ecobee senseu pc01 nas01 zeek capture
