#!/usr/bin/env bash
# usage: lab/run_lab.sh scenarios/min_s2a.json     (run from Git Bash or WSL on Windows)
# The containers run in the background. The lab ends when EVERY device container has finished;
# only then are zeek, capture, resolver and upstream stopped. Closing this script does not stop the containers.
set -euo pipefail
cd "$(dirname "$0")/.."
SCN="$1"; export SCENARIO_FILE="$(basename "$SCN")"
DEVICES="ecobee senseu pc01 nas01"; INFRA="upstream resolver zeek capture"
PY=$(command -v python3 || command -v python)
dc() { docker compose -f lab/docker-compose.yml "$@"; }

export START_TS=0 RUN_DIR="$PWD/runs"               # placeholders, compose needs them for ps and build
if [ -n "$(dc ps --status running -q)" ]; then
  echo "Lab containers are already running, not starting a second run." >&2; exit 1
fi
dc build                                            # before START_TS is set: a slow build must not delay the clients
export START_TS=$(( $(date -u +%s) + 60 ))          # clients start in 60 s
RUN_ID=$("$PY" -c "import json,sys;print(json.load(open(sys.argv[1]))['run_id'])" "$SCN" | tr -d '\r')
export RUN_DIR="$PWD/runs/${RUN_ID}_lab_$START_TS"; mkdir -p "$RUN_DIR/zeek"
"$PY" lab/make_config.py "$SCN" "$START_TS"
"$PY" -c "import json,sys;s=json.load(open(sys.argv[1]));json.dump(dict(run_id=s['run_id'],kind='lab',start_ts=int(sys.argv[2]),scenario=s),open(sys.argv[3],'w'),indent=2)" \
  "$SCN" "$START_TS" "$RUN_DIR/run_meta.json"
dc up -d --force-recreate $INFRA $DEVICES           # recreate, so that the CoreDNS containers read the new config
echo "started, output in $RUN_DIR"

fail=0
while sleep 15; do
  up=$(dc ps --status running --services 2>/dev/null | tr -d '\r') || continue    # Docker did not answer: try again
  left=0; for s in $DEVICES; do grep -qx "$s" <<<"$up" && left=$((left + 1)); done
  [ "$left" -eq 0 ] && break
  for s in $INFRA; do
    grep -qx "$s" <<<"$up" || { echo "ERROR: $s stopped while $left device(s) were still running" >&2; fail=1; }
  done
  [ "$fail" -eq 0 ] || break
done
sleep 5                                             # let Zeek write the last answers
dc stop $DEVICES zeek capture resolver upstream
for s in $DEVICES $INFRA; do
  dc logs --no-color "$s" > "$RUN_DIR/container_$s.log" 2>&1 || true
  code=$(docker inspect -f '{{.State.ExitCode}}' "$(dc ps -a -q "$s")" | tr -d '\r')
  echo "$s exit code $code"
  case " $DEVICES " in *" $s "*) [ "$code" = 0 ] || fail=1;; esac
done
[ "$fail" -eq 0 ] && echo "run finished: $RUN_DIR" || echo "run finished WITH ERRORS: $RUN_DIR" >&2
exit $fail
