"""Device behaviour model shared by the live lab and the fast simulator.

Everything is deterministic for a given (scenario, seed, t0).
Event = one DNS query (dict). Fields match truth_lookups.jsonl in docs/scenarios.md.
"""
import datetime as dt
import itertools
import json
import math
import os
import random
import string

from .dga import necurs

INF = float("inf")
KNOWN_EXTRA = {"facebook.com": "10.20.255.1", "microsoft.com": "10.20.255.2"}


def load_json(path):
    with open(path) as f:
        return json.load(f)


def utc_ts(s):
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()


def _utcdt(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).replace(tzinfo=None)


def _factor(dev, t):
    ah = dev.get("active_hours")
    if not ah:
        return 1.0
    h = (t % 86400) / 3600.0
    return 1.0 if ah[0] <= h < ah[1] else float(dev.get("night_factor", 4))


def _ev(dev, eid, t, name, q, label, family, phase, rcode):
    return dict(ts=t, device_id=dev["device_id"], device_group=dev["group"], src_ip=dev["ip"],
                event_id=eid, qname=name.lower().rstrip("."), qtype=q, label=label,
                family=family, phase=phase, expected_rcode=rcode)


def _lookup(out, dev, ctr, rng, t, name, qtypes, label="clean", family="", phase="timer", rcode="NOERROR"):
    eid = f"{dev['device_id']}-{next(ctr):06d}"
    lo, hi = dev.get("a_aaaa_gap_ms", [1, 10])
    tt = t
    for q in qtypes:
        out.append(_ev(dev, eid, tt, name, q, label, family, phase, rcode))
        tt += rng.uniform(lo, hi) / 1000.0


def _reboots(dev, t0, t1, rng):
    rb = [t0]
    h = dev.get("daily_boot_hour_utc")
    if h is not None:
        d = math.floor(t0 / 86400) * 86400
        while d < t1:
            t = d + h * 3600 + rng.uniform(-600, 600)
            if t0 < t < t1:
                rb.append(t)
            d += 86400
    r = dev.get("reboots_per_day", 0)
    if r > 0:
        t = t0 + rng.expovariate(r / 86400.0)
        while t < t1:
            rb.append(t)
            t += rng.expovariate(r / 86400.0)
    return sorted(rb)


def clean_events(dev, t0, t1, seed, ctr=None):
    rng = random.Random(f"{seed}:{dev['device_id']}:clean")
    ctr = ctr or itertools.count(1)
    out = []
    rbs = _reboots(dev, t0, t1, rng) + [t1]
    pol = dev.get("cache_policy", "honour_ttl")
    for i in range(len(rbs) - 1):
        a, b = rbs[i], rbs[i + 1]
        for n in dev.get("names", []):
            expiry = 0.0
            qtypes = n.get("qtypes", ["A"])
            bt = None

            def need(t):
                nonlocal expiry
                if pol == "no_cache" or t >= expiry:
                    _lookup(out, dev, ctr, rng, t, n["name"], qtypes, phase="boot" if t == bt else "timer")
                    expiry = INF if pol == "until_reboot" else t + n["ttl"]

            if n.get("boot_delay_s") is not None:
                bt = a + n["boot_delay_s"]
                if bt < b:
                    need(bt)
            per = n.get("timer_s")
            if per:
                t = a + rng.uniform(0, per)
                while t < b:
                    need(t)
                    t += per * (1 + rng.uniform(-n.get("jitter", 0.1), n.get("jitter", 0.1))) * _factor(dev, t)
        for nx in dev.get("nx_template", []):
            rate = nx["per_hour"] / 3600.0
            t = a + rng.expovariate(rate)
            while t < b:
                f = _factor(dev, t)
                if f == 1.0 or rng.random() < 1.0 / f:
                    _lookup(out, dev, ctr, rng, t, _fill(nx["pattern"], rng), [nx.get("qtype", "A")],
                            phase="nx_template", rcode="NXDOMAIN")
                t += rng.expovariate(rate)
    return [e for e in out if t0 <= e["ts"] < t1]


def _fill(pattern, rng):
    r = lambda n: "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))
    return pattern.format(rand=r(8), a=rng.randint(0, 255), b=rng.randint(0, 255),
                          c=rng.randint(0, 255), d=rng.randint(1, 254))


def necurs_infection(inf, dev, start, t1, seed):
    """Name-generation behaviour only (docs/scenarios.md, 4.1). Returns (events, record)."""
    rng = random.Random(f"{seed}:{dev['device_id']}:infection")
    ctr = itertools.count(1)
    ctr_id = lambda: f"{dev['device_id']}-inf{next(ctr):06d}"
    variant, retry = inf.get("variant", "a"), inf.get("retry_s", 14400)
    out, rec = [], dict(device_id=dev["device_id"], family="necurs", variant=variant, seed=seed,
                        dga_code="core/dga/necurs_original.py (Bader 2015)", infection_start=start,
                        first_dga_lookup=None, infection_end=t1, registered_name="")

    def put(t, name, label, phase, rcode):
        out.append(_ev(dev, ctr_id(), t, name, "A", label, "necurs" if label != "clean" else "", phase, rcode))

    t, stop = start, False
    while t < t1 and not stop:
        date = inf.get("dga_date")
        date = dt.datetime.strptime(date, "%Y-%m-%d") if date else _utcdt(t)
        names = necurs.domains_for(date)
        put(t, "facebook.com", "malware_other", "connectivity", "NOERROR")
        tc = t + rng.uniform(0.2, 1.0)
        for _ in range(4):
            nm = "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(10, 15))) + ".com"
            put(tc, nm, "malware_other", "lab_check", "NXDOMAIN")
        tc += rng.uniform(0.2, 1.0)
        for _ in range(16):   # sample analysed by Bader: one hard-coded name, tried 16 times
            put(tc, "necurs-fixed-c2.bit", "malware_other", "fixed_list", "NXDOMAIN")
            tc += rng.uniform(1, 20)
        order = list(range(necurs.N_DOMAINS)); rng.shuffle(order)
        reg_idx = order[rng.randrange(necurs.N_DOMAINS)] if variant == "b" else None
        per = necurs.N_DOMAINS // necurs.THREADS
        found, tend, cyc = None, tc, []
        for k in range(necurs.THREADS):
            tt = tc + rng.uniform(0, 0.05)
            for idx in order[k * per:(k + 1) * per]:
                hit = idx == reg_idx
                cyc.append((tt, names[idx], "NOERROR" if hit else "NXDOMAIN"))
                tt += rng.uniform(0.02, 0.15)
                if hit:
                    found = min(found, tt) if found else tt
                    break
            tend = max(tend, tt)
        for (tt, nm, rc) in cyc:
            if found is None or tt <= found:
                put(tt, nm, "dga", "dga", rc)
        if found:
            rec["registered_name"], rec["infection_end"], stop = names[reg_idx], found, True
        t = tend + retry
    out = [e for e in out if e["ts"] < t1]
    d = [e["ts"] for e in out if e["label"] == "dga"]
    rec["first_dga_lookup"] = min(d) if d else None
    return sorted(out, key=lambda e: e["ts"]), rec


def plan(scn, root, t0=None):
    """Build the full timeline for a scenario. Returns dict with events, infections, known names."""
    prof = {d: load_json(os.path.join(root, "profiles", d + ".json")) for d in scn["devices"]}
    t0 = t0 if t0 is not None else utc_ts(scn["start_utc"])
    t1 = t0 + scn["days"] * 86400
    seed = scn["seed"]
    events, infections = [], []
    for d, dev in prof.items():
        events += clean_events(dev, t0, t1, seed)
    for inf in scn.get("infections", []):
        dev = prof[inf["device"]]
        h, m = map(int, inf["start_time_utc"].split(":"))
        start = t0 + (inf["start_day"] - 1) * 86400 + h * 3600 + m * 60
        assert inf["family"] == "necurs", "only Necurs is implemented"
        ev, rec = necurs_infection(inf, dev, start, t1, seed)
        events += ev
        infections.append(rec)
    events.sort(key=lambda e: e["ts"])
    return dict(profiles=prof, events=events, infections=infections, t0=t0, t1=t1,
                registered=[r["registered_name"] for r in infections if r["registered_name"]])
