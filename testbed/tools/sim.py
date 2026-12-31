#!/usr/bin/env python3
"""Fast simulator: same device model as the lab, no Docker, no real time.
Writes truth files plus an EMULATED resolver log (Zeek-like fields). This is not Zeek output."""
import argparse, csv, json, os, random, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from core import model


def emulate_resolver(plan, scn, seed):
    rng = random.Random(f"{seed}:resolver")
    ttl = {}
    for dev in plan["profiles"].values():
        for n in dev.get("names", []):
            ttl[n["name"]] = n["ttl"]
    for k in model.KNOWN_EXTRA:
        ttl[k] = 300
    for r in plan["registered"]:
        ttl[r] = 300
    cache, out = {}, []
    for e in plan["events"]:
        key = (e["qname"], e["qtype"]); t = e["ts"]
        known = e["qname"] in ttl
        hit = key in cache and cache[key][0] > t
        if hit:
            exp, rc, _ = cache[key]; rtt = rng.uniform(0.0002, 0.0008); ttl_left = max(1, int(exp - t))
        else:
            rtt = rng.uniform(0.02, 0.12); rc = "NOERROR" if known else "NXDOMAIN"
            ttl_left = ttl.get(e["qname"], 60); cache[key] = (t + ttl_left, rc, 0)
        out.append({"ts": t, "uid": f"S{len(out):08d}", "id.orig_h": e["src_ip"], "id.orig_p": rng.randint(32768, 60999),
                    "id.resp_h": scn["resolver_ip"], "id.resp_p": 53, "proto": "udp",
                    "trans_id": rng.randint(0, 65535), "rtt": rtt, "query": e["qname"], "qtype_name": e["qtype"],
                    "rcode_name": rc, "answers": ["10.20.0.1"] if rc == "NOERROR" and e["qtype"] == "A" else [],
                    "TTLs": [float(ttl_left)] if rc == "NOERROR" else [], "cache_hit_emulated": hit})
        e["trans_id"], e["src_port"] = out[-1]["trans_id"], out[-1]["id.orig_p"]
    return out


def write_run(plan, scn, outdir, kind):
    os.makedirs(outdir, exist_ok=True)
    dns = emulate_resolver(plan, scn, scn["seed"]) if kind == "sim" else None
    with open(f"{outdir}/truth_lookups.jsonl", "w") as f:
        for e in plan["events"]:
            f.write(json.dumps(dict(run_id=scn["run_id"], scenario=scn["run_id"], **e)) + "\n")
    with open(f"{outdir}/truth_infections.csv", "w", newline="") as f:
        cols = ["run_id", "device_id", "family", "variant", "seed", "dga_code", "infection_start",
                "first_dga_lookup", "infection_end", "registered_name"]
        w = csv.DictWriter(f, cols); w.writeheader()
        for r in plan["infections"]:
            w.writerow(dict(run_id=scn["run_id"], **{k: r[k] for k in cols[1:]}))
    if dns is not None:
        with open(f"{outdir}/dns_sim.jsonl", "w") as f:
            for d in dns:
                f.write(json.dumps(d) + "\n")
    json.dump(dict(run_id=scn["run_id"], kind=kind, seed=scn["seed"], t0=plan["t0"], t1=plan["t1"],
                   scenario=scn, n_queries=len(plan["events"]),
                   note="dns_sim.jsonl is an emulation, not Zeek output" if dns else ""),
              open(f"{outdir}/run_meta.json", "w"), indent=2)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario"); ap.add_argument("--out", default="runs"); ap.add_argument("--seed", type=int)
    a = ap.parse_args()
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    scn = model.load_json(a.scenario)
    if a.seed is not None:
        scn["seed"] = a.seed; scn["run_id"] += f"_seed{a.seed}"
    plan = model.plan(scn, root)
    write_run(plan, scn, os.path.join(a.out, scn["run_id"] + "_sim"), "sim")
    print(scn["run_id"], "queries:", len(plan["events"]), "infections:", len(plan["infections"]))
