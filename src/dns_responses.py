#!/usr/bin/env python3
"""
DNS responses per IoMT device (CICIoMT2024).

Uses the tables written by src/iomt_scan.py (data/processed/scan/) and writes:

  results/tables/dns_responses_per_device.csv
      one row per device and state (Power, Idle, Active, Interaction) plus an "All" row per device:
      queries, responses, answer rate, response codes, answer record types, resolved IPs,
      TTL and response time.
  results/tables/dns_responses_per_domain.csv
      one row per device and queried name: responses, response codes, resolved IPs / CNAMEs, TTL.

Only responses sent to the 7 IoMT devices are counted (matched to the device's own query).
Names ending in .mshome.net (Windows hotspot search suffix, a lab artifact) and mDNS are excluded.

Usage:
    python src/dns_responses.py --scan data/processed/scan --out results/tables
"""
import argparse
import os

import pandas as pd

DEVICES = {
    "44:61:32:e8:88:2f": "Ecobee_Camera",
    "34:94:54:f0:db:f0": "SenseUBaby",
    "fc:67:1f:f7:cb:07": "Owltron_Camera",
    "fc:67:1f:e1:9e:58": "Multifunctional_Pager",
    "1c:90:ff:e6:e2:4b": "Singcall",
    "f4:b1:9c:c9:79:ff": "M1T_Camera",
    "90:11:95:16:40:3b": "Blink_Camera",
}
STATES = ["Power", "Idle", "Active", "Interaction"]
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def load(scan):
    files = pd.read_csv(os.path.join(scan, "files.csv"))
    dns = pd.read_csv(os.path.join(scan, "dns.csv"), low_memory=False)
    if "dst_mac" not in dns.columns:
        raise SystemExit("dns.csv has no answer columns: rerun  python src/iomt_scan.py  first")
    # one copy of each identical file, MQTT test-bed (no DNS) left out
    files = files.assign(_dup=files.file.str.contains(r"\(1\)") | files.file.str.startswith("Blink_Camera/"))
    files = files.sort_values("_dup").drop_duplicates("md5")
    files = files[~files.file.str.startswith("ActiveBroker/")]
    files["state"] = files.state.replace({"Active (MQTT broker)": "Active"})
    d = dns.merge(files[["file", "state"]], on="file")
    d = d[(d.proto != "mdns") & ~d.qname.str.endswith(".mshome.net")]
    q = d[~d.is_response & d.src_mac.isin(DEVICES)].assign(device=lambda x: x.src_mac.map(DEVICES))
    # A response is given to the device whose query it answers (same file, transaction id, name and
    # device IP). The MAC address of responses is not reliable in the mixed captures (the hotspot
    # sometimes writes another device's MAC), so it is not used here.
    r = d[d.is_response].reset_index(drop=True).reset_index().rename(columns={"index": "rid"})
    m = q[["file", "tid", "qname", "src", "ts", "device"]].rename(columns={"src": "dst", "ts": "ts_q"})
    r = r.merge(m, on=["file", "tid", "qname", "dst"], how="left")
    dt = r.ts - r.ts_q
    r["ok"] = (dt >= 0) & (dt < 10)
    r = r.sort_values(["ok", "ts_q"]).drop_duplicates("rid", keep="last")   # best matching query
    r.loc[~r.ok, "ts_q"] = None
    # responses whose query was not captured: use the device that used this IP in the same file
    ip2dev = q.drop_duplicates(["file", "src"]).set_index(["file", "src"]).device
    miss = r.device.isna()
    r.loc[miss, "device"] = [ip2dev.get((f, ip)) for f, ip in zip(r.loc[miss, "file"], r.loc[miss, "dst"])]
    r = r.dropna(subset=["device"])
    r = r.assign(rcode_name=r.rcode.map(RCODES).fillna("OTHER"), answers=r.answers.fillna(""))
    r["latency_ms"] = (r.ts - r.ts_q) * 1000
    return q, r


def records(series):
    """Split 'A:1.2.3.4|CNAME:x' strings into (type, value) rows."""
    rec = series[series != ""].str.split("|").explode()
    return rec.str.split(":", n=1, expand=True).rename(columns={0: "type", 1: "value"}) if len(rec) else \
        pd.DataFrame(columns=["type", "value"])


def summarize(q, r):
    rec = records(r.answers)
    ips = rec[rec.type.isin(["A", "AAAA"])].value
    out = {
        "queries": len(q),
        "responses": len(r),
        "answered_pct": round(100 * len(r) / len(q), 1) if len(q) else None,
    }
    for code in ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"]:
        out[code] = int((r.rcode_name == code).sum())
    out["other_rcode"] = int((~r.rcode_name.isin(["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED"])).sum())
    out["nxdomain_pct"] = round(100 * out["NXDOMAIN"] / len(r), 2) if len(r) else None
    out["empty_noerror"] = int(((r.rcode == 0) & (r.ancount == 0)).sum())
    for t in ["A", "AAAA", "CNAME", "PTR"]:
        out[f"{t}_records"] = int((rec.type == t).sum())
    out["unique_names_answered"] = r.qname.nunique()
    out["unique_resolved_ips"] = ips.nunique()
    out["median_ttl_s"] = r.min_ttl.median() if r.min_ttl.notna().any() else None
    out["median_latency_ms"] = round(r.latency_ms.median(), 1) if r.latency_ms.notna().any() else None
    out["p90_latency_ms"] = round(r.latency_ms.quantile(0.9), 1) if r.latency_ms.notna().any() else None
    out["top_names"] = "; ".join(f"{k} ({v})" for k, v in r.qname.value_counts().head(5).items())
    out["resolved_ips"] = "; ".join(sorted(ips.unique()))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", default="data/processed/scan")
    ap.add_argument("--out", default="results/tables")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    q, r = load(a.scan)

    rows = []
    for dev in DEVICES.values():
        for st in STATES + ["All"]:
            qs = q[q.device == dev] if st == "All" else q[(q.device == dev) & (q.state == st)]
            rs = r[r.device == dev] if st == "All" else r[(r.device == dev) & (r.state == st)]
            if len(qs) == 0 and len(rs) == 0 and st != "All":
                continue
            rows.append({"device": dev, "state": st, **summarize(qs, rs)})
    per_dev = pd.DataFrame(rows)
    per_dev.to_csv(os.path.join(a.out, "dns_responses_per_device.csv"), index=False)

    rows = []
    for (dev, name), rs in r.groupby(["device", "qname"]):
        rec = records(rs.answers)
        rows.append({
            "device": dev, "qname": name,
            "queries": int(((q.device == dev) & (q.qname == name)).sum()),
            "responses": len(rs),
            "states": "; ".join(s for s in STATES if (rs.state == s).any()),
            "NOERROR": int((rs.rcode == 0).sum()), "NXDOMAIN": int((rs.rcode == 3).sum()),
            "other_rcode": int((~rs.rcode.isin([0, 3])).sum()),
            "empty_noerror": int(((rs.rcode == 0) & (rs.ancount == 0)).sum()),
            "qtypes": "; ".join(f"{k}:{v}" for k, v in rs.qtype.value_counts().items()),
            "median_ttl_s": rs.min_ttl.median(),
            "median_latency_ms": round(rs.latency_ms.median(), 1) if rs.latency_ms.notna().any() else None,
            "cnames": "; ".join(sorted(rec[rec.type == "CNAME"].value.unique())),
            "resolved_ips": "; ".join(sorted(rec[rec.type.isin(["A", "AAAA"])].value.unique())),
            "ptr_names": "; ".join(sorted(rec[rec.type == "PTR"].value.unique())),
        })
    per_dom = pd.DataFrame(rows).sort_values(["device", "responses"], ascending=[True, False])
    per_dom.to_csv(os.path.join(a.out, "dns_responses_per_domain.csv"), index=False)

    show = per_dev[per_dev.state == "All"].drop(columns=["top_names", "resolved_ips"])
    print(show.to_string(index=False))


if __name__ == "__main__":
    main()
