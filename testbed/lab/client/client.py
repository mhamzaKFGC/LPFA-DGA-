#!/usr/bin/env python3
"""One device container. Replays the shared device model in real time and writes ground truth.
Env: DEVICE, SCENARIO (path), START_TS, RESOLVER (default from scenario), OUT (dir), APP (default /app)."""
import json, os, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
APP = os.environ.get("APP", "/app")
sys.path.insert(0, APP)
from core import model
import dnswire

dev_id, t0 = os.environ["DEVICE"], float(os.environ["START_TS"])
scn = model.load_json(os.environ["SCENARIO"])
resolver = os.environ.get("RESOLVER", scn["resolver_ip"]); out = os.environ.get("OUT", "/out")
plan = model.plan(scn, APP, t0)
mine = [e for e in plan["events"] if e["device_id"] == dev_id]
lock = threading.Lock(); tf = open(f"{out}/truth_lookups_{dev_id}.jsonl", "a", buffering=1)


def send(e):
    ts = time.time()
    tid, port, rc = dnswire.query(resolver, e["qname"], e["qtype"])
    with lock:
        tf.write(json.dumps(dict(run_id=scn["run_id"], scenario=scn["run_id"], **{**e, "ts": ts, "planned_ts": e["ts"]},
                                 src_port=port, trans_id=tid, observed_rcode=rc)) + "\n")


print(f"{dev_id}: {len(mine)} queries planned from {t0}", flush=True)
with ThreadPoolExecutor(64) as pool:
    for e in mine:
        d = e["ts"] - time.time()
        if d > 0:
            time.sleep(d)
        pool.submit(send, e)
print(f"{dev_id}: done", flush=True)
