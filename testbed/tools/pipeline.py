#!/usr/bin/env python3
"""Group DNS log lines into lookup events and join them with ground truth.
  pipeline.py events <dns.log(json lines)> <out events.csv> [--resolver-ip IP]
  pipeline.py join   <run dir> [--dns FILE] [--resolver-ip IP] -> <run dir>/events_labelled.csv + join_report.json
Input fields are Zeek dns.log fields (id.orig_h, trans_id, query, qtype_name, rcode_name, ts)."""
import argparse, csv, json, os
from collections import defaultdict

PAIR_S, RETX_S, JOIN_S = 0.100, 10.0, 5.0     # data_pipeline.md section 4, scenarios.md 7.3
RESOLVER_IP = "10.10.0.2"                       # lab/docker-compose.yml


def read_dns(path, resolver_ip=None):
    rows = []
    for l in open(path):
        r = json.loads(l)
        if resolver_ip and r.get("id.resp_h") != resolver_ip:
            continue
        if r.get("query") is None:
            continue
        rows.append(r)
    return sorted(rows, key=lambda r: r["ts"])


def group(rows):
    """One lookup event = A/AAAA for the same name within 100 ms, or same type + trans_id within 10 s."""
    ev, open_ev = [], {}
    for r in rows:
        key = (r["id.orig_h"], r["query"].lower().rstrip("."))
        e = open_ev.get(key)
        if e:
            same_retx = r["qtype_name"] in e["_t"] and e["_tid"].get(r["qtype_name"]) == r["trans_id"] and r["ts"] - e["ts_last"] <= RETX_S
            pair = r["qtype_name"] not in e["_t"] and {r["qtype_name"], *e["_t"]} <= {"A", "AAAA"} and r["ts"] - e["ts"] <= PAIR_S
            if same_retx or pair:
                e["n_queries"] += 1; e["ts_last"] = r["ts"]
                if r["qtype_name"] not in e["_t"]:
                    e["_t"].append(r["qtype_name"]); e["_tid"][r["qtype_name"]] = r["trans_id"]
                e["rcodes"].add(r["rcode_name"]); e["rows"].append(r)
                continue
        e = dict(ts=r["ts"], ts_last=r["ts"], src_ip=r["id.orig_h"], qname=key[1], _t=[r["qtype_name"]],
                 _tid={r["qtype_name"]: r["trans_id"]}, n_queries=1, rcodes={r["rcode_name"]}, rows=[r])
        ev.append(e); open_ev[key] = e
    return ev


def cmd_events(a):
    ev = group(read_dns(a.dns, a.resolver_ip))
    with open(a.out, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["ts", "src_ip", "qname", "qtypes", "n_queries", "rcodes"])
        for e in ev:
            w.writerow([f"{e['ts']:.6f}", e["src_ip"], e["qname"], "+".join(sorted(e["_t"])), e["n_queries"], "+".join(sorted(e["rcodes"]))])
    print(len(ev), "events from", sum(e["n_queries"] for e in ev), "queries")


def run_resolver_ip(d):
    """Resolver IP from the scenario in run_meta.json; older lab runs do not have it, so fall back to the lab's address."""
    p = os.path.join(d, "run_meta.json")
    scn = json.load(open(p)).get("scenario") if os.path.exists(p) else None
    return scn.get("resolver_ip", RESOLVER_IP) if isinstance(scn, dict) else RESOLVER_IP


def cmd_join(a):
    d = a.run
    zeek = os.path.join(d, "zeek", "dns.log")
    dns = a.dns or (zeek if os.path.exists(zeek) else os.path.join(d, "dns_sim.jsonl"))
    truth = []
    for fn in os.listdir(d):
        if fn.startswith("truth_lookups") and fn.endswith(".jsonl"):
            truth += [json.loads(l) for l in open(os.path.join(d, fn))]
    idx = defaultdict(list)
    for t in truth:
        idx[(t["src_ip"], t.get("trans_id"), t["qname"], t["qtype"])].append(t)
    # Zeek also sees the resolver's own queries to the upstream; only device-to-resolver lines have ground truth.
    resolver_ip = a.resolver_ip or run_resolver_ip(d)
    rows, miss = read_dns(dns, resolver_ip), 0
    for r in rows:
        r["_truth"] = None
        c = idx.get((r["id.orig_h"], r["trans_id"], r["query"].lower().rstrip("."), r["qtype_name"]), [])
        c = [t for t in c if abs(t["ts"] - r["ts"]) <= JOIN_S and not t.get("_used")]
        if c:
            t = min(c, key=lambda t: abs(t["ts"] - r["ts"])); t["_used"] = True; r["_truth"] = t
        else:
            miss += 1
    unmatched_truth = sum(1 for t in truth if not t.get("_used"))
    ev = group(rows)
    for e in ev:
        labs = {r["_truth"]["label"] for r in e["rows"] if r["_truth"]}
        e["label"] = "dga" if "dga" in labs else ("malware_other" if "malware_other" in labs else ("clean" if labs else "unlabelled"))
        e["device_id"] = next((r["_truth"]["device_id"] for r in e["rows"] if r["_truth"]), "")
    out = os.path.join(d, "events_labelled.csv")
    with open(out, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["ts", "device_id", "src_ip", "qname", "qtypes", "n_queries", "rcodes", "label"])
        for e in ev:
            w.writerow([f"{e['ts']:.6f}", e["device_id"], e["src_ip"], e["qname"], "+".join(sorted(e["_t"])), e["n_queries"], "+".join(sorted(e["rcodes"])), e["label"]])
    rep = dict(resolver_ip=resolver_ip, dns_lines=len(rows), dns_without_truth=miss, truth_lines=len(truth), truth_without_dns=unmatched_truth,
               events=len(ev), match_rate=round(1 - unmatched_truth / max(1, len(truth)), 5))
    json.dump(rep, open(os.path.join(d, "join_report.json"), "w"), indent=2); print(rep)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); sp = ap.add_subparsers(dest="cmd", required=True)
    e = sp.add_parser("events"); e.add_argument("dns"); e.add_argument("out"); e.add_argument("--resolver-ip")
    j = sp.add_parser("join"); j.add_argument("run"); j.add_argument("--dns"); j.add_argument("--resolver-ip")
    a = ap.parse_args(); (cmd_events if a.cmd == "events" else cmd_join)(a)
