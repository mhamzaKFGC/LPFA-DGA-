#!/usr/bin/env python3
"""Baseline 1 from docs/detection_design.md section 7: distinct-NXDOMAIN-domains rule, per-device alarm.
  detect_baseline.py <run dir> [--window 600] [--close 3600] [--n N]
Needs events_labelled.csv (tools/pipeline.py join) and truth_infections.csv in the run dir.
Day 6 (clean) sets N = (largest count seen on any device on day 6) + 1, unless --n is given.
Day 7 gives false alarms per device per day; the last day gives detection and time to first alarm.
A negative time from the first DGA lookup means the alarm fired on the earlier Necurs phases
(lab check, fixed list), which are NXDOMAIN too.
This is a baseline, not LPFA-DGA: the autoencoder is not implemented yet."""
import argparse, collections, csv, json, os

def reg_domain(q):
    p = q.split(".")
    return q if q.endswith("in-addr.arpa") and False else (("in-addr.arpa" if q.endswith("in-addr.arpa") else ".".join(p[-2:])))

def alarms_for(events, N, window, close):
    """events: list of (ts, regdomain) of NXDOMAIN events of ONE device, sorted. Returns (alarm times, max count)."""
    dq, out, last_susp, mx = collections.deque(), [], None, 0
    for ts, d in events:
        dq.append((ts, d))
        while dq and dq[0][0] < ts - window:
            dq.popleft()
        c = len({x[1] for x in dq}); mx = max(mx, c)
        if c >= N:
            if last_susp is None or ts - last_susp > close:
                out.append(ts)
            last_susp = ts
    return out, mx

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("run")
    ap.add_argument("--window", type=float, default=600); ap.add_argument("--close", type=float, default=3600)
    ap.add_argument("--n", type=int)
    a = ap.parse_args()
    meta = json.load(open(os.path.join(a.run, "run_meta.json"))); t0 = meta["t0"]; days = meta["scenario"]["days"]
    nx = collections.defaultdict(list); groups = {}
    with open(os.path.join(a.run, "events_labelled.csv")) as f:
        for r in csv.DictReader(f):
            if r["device_id"]:
                groups.setdefault(r["device_id"], None)
            if "NXDOMAIN" in r["rcodes"] and r["device_id"]:
                nx[r["device_id"]].append((float(r["ts"]), reg_domain(r["qname"])))
    for d in nx: nx[d].sort()
    day = lambda ts: int((ts - t0) // 86400) + 1
    devices = sorted(groups)
    cal = {d: alarms_for([e for e in nx[d] if day(e[0]) == days - 2], 10 ** 9, a.window, a.close)[1] for d in devices}
    N = a.n or max(cal.values()) + 1
    inf = []
    p = os.path.join(a.run, "truth_infections.csv")
    if os.path.exists(p): inf = list(csv.DictReader(open(p)))
    rep = dict(N=N, window_s=a.window, close_s=a.close, calibration_day=days - 2, max_count_on_calibration_day=cal, devices={})
    infected = {i["device_id"] for i in inf}
    for d in devices:
        al, _ = alarms_for(nx[d], N, a.window, a.close)
        fa_clean = [t for t in al if day(t) == days - 1]
        last = [t for t in al if day(t) == days]
        e = dict(false_alarms_clean_day=len(fa_clean), alarms_last_day=len(last))
        if d in infected:
            for i in inf:
                if i["device_id"] == d:
                    f0 = float(i["first_dga_lookup"]) if i["first_dga_lookup"] else None
                    hit = [t for t in al if f0 is not None and t >= float(i["infection_start"])]
                    e.update(infected=True, detected=bool(hit),
                             time_from_first_dga_lookup_s=round(hit[0] - f0, 1) if hit else None,
                             time_from_infection_start_s=round(hit[0] - float(i["infection_start"]), 1) if hit else None,
                             false_alarms_before_infection_last_day=len([t for t in last if t < float(i["infection_start"])]))
        else:
            e["false_alarms_last_day"] = len(last)
        rep["devices"][d] = e
    json.dump(rep, open(os.path.join(a.run, "baseline_nxdomain.json"), "w"), indent=2); print(json.dumps(rep, indent=1))

if __name__ == "__main__":
    main()
