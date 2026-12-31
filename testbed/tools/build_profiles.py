#!/usr/bin/env python3
"""Build device profiles from the real CICIoMT2024 DNS tables.  (first part of the single table script)
  build_profiles.py --tables <IoMT>/results/tables --out profiles
Reads: dns_records.csv, files.csv, mac_map.csv, device_summary.csv, dns_responses_per_domain.csv
Writes: profiles/<id>.json, profiles/build_report.json, profiles/parameters.csv
Every value is tagged DATA (from the tables) or SYN (synthetic); see docs/data_pipeline.md.
NOTE: builds from ALL states together. Before the validation in paper_framing.md section 4,
change it to build from Power + Idle only."""
import argparse, csv, json, os
import numpy as np
import pandas as pd

PAIR_S, RETX_S = 0.100, 10.0
PC_MAC, PC_RESP_MAC = "00:27:10:cb:17:60", "a8:6b:ad:1f:9b:e5"   # lab Ubuntu PC: query MAC / MAC seen on its replies
DEVICES = {  # table name -> (id, group, ip, reboots_per_day [SYN])
    "Ecobee_Camera": ("ecobee", "iomt", "10.10.0.11", 1 / 7), "SenseUBaby": ("senseu", "iomt", "10.10.0.12", 1 / 7),
    "Owltron_Camera": ("owltron", "iomt", "10.10.0.13", 1 / 7), "Multifunctional_Pager": ("pager", "iomt", "10.10.0.14", 1 / 7),
    "Singcall": ("singcall", "iomt", "10.10.0.15", 1 / 7), "M1T_Camera": ("m1t", "iomt", "10.10.0.16", 1 / 7),
    "Blink_Camera": ("blink", "iomt", "10.10.0.17", 1 / 7)}


def group_events(q):
    """q: queries of one source, sorted by ts. Returns list of dicts(name, ts, t, gap)."""
    ev, open_ev = [], {}
    for r in q.itertuples():
        e = open_ev.get(r.qname)
        if e and ((r.qtype in e["t"] and e["tid"].get(r.qtype) == r.tid and r.ts - e["last"] <= RETX_S) or
                  (r.qtype not in e["t"] and {r.qtype, *e["t"]} <= {"A", "AAAA"} and r.ts - e["ts"] <= PAIR_S)):
            if r.qtype not in e["t"]:
                e["t"].append(r.qtype); e["tid"][r.qtype] = r.tid; e["gap"] = (r.ts - e["ts"]) * 1000
            e["last"] = r.ts
            continue
        e = dict(name=r.qname, ts=r.ts, last=r.ts, t=[r.qtype], tid={r.qtype: r.tid}, gap=None)
        ev.append(e); open_ev[r.qname] = e
    return ev


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--tables", required=True); ap.add_argument("--out", required=True)
    a = ap.parse_args(); T = lambda f: os.path.join(a.tables, f)
    rec = pd.read_csv(T("dns_records.csv")); files = pd.read_csv(T("files.csv"))
    macs = pd.read_csv(T("mac_map.csv")).set_index("device").mac.to_dict()
    summ = pd.read_csv(T("device_summary.csv")).set_index("device"); dom = pd.read_csv(T("dns_responses_per_domain.csv"))
    rec = rec[rec.proto != "mdns"]
    qs = rec[~rec.is_response].sort_values(["ts", "tid", "qtype"], kind="stable")  # deterministic order for equal timestamps
    os.makedirs(a.out, exist_ok=True); report, params = {}, []
    jobs = [(t, *v, macs[t], summ.loc[t, "capture_hours"]) for t, v in DEVICES.items()]
    jobs.append(("lab_ubuntu_pc", "pc01", "pc", "10.10.0.21", 1 / 14, PC_MAC, summ.loc["unknown_" + PC_MAC, "capture_hours"]))
    for tname, did, grp, ip, rb, mac, hours in jobs:
        q = qs[qs.src_mac == mac]; ev = group_events(q)
        artifact = [e for e in ev if e["name"].endswith(".mshome.net")]
        ev = [e for e in ev if not e["name"].endswith(".mshome.net")]
        secs = hours * 3600; names, no_cache_w, tot_w = [], 0, 0
        pw = files[(files.device == tname) & (files.state == "Power") & files.duplicate_of.isna()]
        pstart = float(pw.start.iloc[0]) if len(pw) else None
        pend = float(pw.end.iloc[0]) if len(pw) else None
        for nm in sorted({e["name"] for e in ev}, key=lambda n: (-sum(e["name"] == n for e in ev), n)):
            es = [e for e in ev if e["name"] == nm]; ts = np.array([e["ts"] for e in es]); n = len(es)
            if nm.endswith("in-addr.arpa") and tname == "Owltron_Camera":
                qt = ["PTR"]
            else:
                qt = sorted({t for e in es for t in e["t"]} & {"A", "AAAA"}) or sorted({t for e in es for t in e["t"]})
            ttl = dom[(dom.device == tname) & (dom.qname == nm)].median_ttl_s
            ttl, ttl_src = (float(ttl.iloc[0]), "DATA") if len(ttl) and pd.notna(ttl.iloc[0]) else (300.0, "SYN")
            gaps = np.diff(ts); entry = dict(name=nm, ttl=ttl, qtypes=qt, ttl_source=ttl_src, events=n)
            if n >= 3:
                entry["timer_s"] = round(secs / n, 2)
            if n >= 30:
                p25, p50, p75 = np.percentile(gaps, [25, 50, 75]); entry["median_gap_s"] = round(float(p50), 2)
                entry["jitter"] = 0.02 if (p75 - p25) < 0.05 * p50 else 0.5
                no_cache_w += n * (np.mean(gaps < 0.8 * ttl) > 0.5); tot_w += n
            else:
                entry["jitter"] = 0.5
            if pstart is not None:
                pe = [e["ts"] for e in ev if e["name"] == nm and pstart <= e["ts"] <= pend]
                if pe:
                    entry["boot_delay_s"] = round(min(pe) - pstart, 1)
            names.append(entry)
        gap = [e["gap"] for e in ev if e["gap"] is not None]
        prof = dict(device_id=did, group=grp, ip=ip, mac=mac, observability="full", table_name=tname,
                    cache_policy="no_cache" if tot_w and no_cache_w / tot_w > 0.5 else "honour_ttl",
                    a_aaaa_gap_ms=[round(float(np.percentile(gap, 5)), 1), round(float(np.percentile(gap, 95)), 1)] if gap else [1, 10],
                    observed_hours=float(hours), reboots_per_day=rb, names=names, nx_template=[],
                    sources=dict(names="DATA dns_records.csv", timers="DATA (observed hours / events)",
                                 ttl="DATA dns_responses_per_domain.csv, SYN where marked",
                                 cache_policy="DATA (gap vs TTL rule, data_pipeline.md 4.1)",
                                 boot_delay_s="DATA Power capture", reboots_per_day="SYN"))
        if grp == "pc":   # benign NXDOMAIN template from the 753 NXDOMAIN responses (Vincenzo, 13 Dec)
            nx = rec[rec.is_response & (rec.rcode == 3) & (rec.dst_mac == PC_RESP_MAC)]
            prof["nx_template"] = [dict(pattern=n, qtype=str(nx[nx.qname == n].qtype.iloc[0]), per_hour=round(c / hours, 3), count=int(c))
                                   for n, c in sorted(nx.qname.value_counts().items(), key=lambda kv: (-kv[1], kv[0]))]
            nxn = set(nx.qname); prof["names"] = [n for n in prof["names"] if n["name"] not in nxn]
            prof["note"] = "Built from the lab Ubuntu PC trace (Linux workstation, not Windows). NXDOMAIN template: %d responses, %d names." % (len(nx), nx.qname.nunique())
            report["pc_nxdomain_responses"] = int(len(nx))
        if tname == "Ecobee_Camera":
            ne = rec[rec.is_response & (rec.rcode == 3) & (rec.dst_mac == mac)]
            report["ecobee_nxdomain_responses"] = int(len(ne)); report["ecobee_all_mshome"] = bool(ne.qname.str.endswith(".mshome.net").all())
        if tname == "Owltron_Camera":
            prof["observability"] = "partial"
            prof["note"] = "Resolves cloud names over HTTPS (h2.iot-dns.com): only the gateway PTR is visible in plain DNS."
        report[did] = dict(events=len(ev), queries=int(len(q)), artifact_events=len(artifact), hours=float(hours), cache_policy=prof["cache_policy"])
        json.dump(prof, open(os.path.join(a.out, did + ".json"), "w"), indent=2)
        for k, v in prof["sources"].items():
            params.append((did, k, v.split()[0], v))
    json.dump(report, open(os.path.join(a.out, "build_report.json"), "w"), indent=2)
    with open(os.path.join(a.out, "parameters.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["device", "parameter", "source_type", "source_detail"]); w.writerows(params)
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
