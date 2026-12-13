#!/usr/bin/env python3
"""
LPFA-DGA: complete per-device DNS analysis of the CICIoMT2024 profiling PCAPs (one file).

What it does
  1. Finds every classic .pcap under --data, skips exact duplicates (same MD5, e.g. "x (1).pcap"
     or the same file in two folders), and reads each packet once (pure Python, no scapy/tshark).
  2. Identifies devices by MAC address, not IP (IPs change with DHCP in the long Idle/Active
     captures). The MAC -> device map is learned automatically from the single-device captures
     (Power / Interaction files), and can be overridden with --mac-map mac_map.csv (columns: mac,device).
  3. For every device and capture state (Power, Interaction, Idle, Active, ActiveBroker) computes:
     DNS queries, unique domains/SLDs, NXDOMAIN (lab artifact *.mshome.net removed), query rate,
     share of empty windows, inter-arrival times, query types, mDNS, remote public IPs and TLS SNI.
  4. Builds behavioural window features per device (default 60 s windows, set with --window).
  5. Writes tables, a Markdown report and paper figures (PNG 300 dpi + PDF).

Requirements: Python 3.8+, pandas, numpy, matplotlib      (pip install pandas numpy matplotlib)

Usage (from the project folder, e.g. H:\\IoMT):
    python src/cic_dns_analysis.py                         # data/ -> results/
    python src/cic_dns_analysis.py --data data --out results --window 60
    python src/cic_dns_analysis.py --skip-figures          # tables only
    python src/cic_dns_analysis.py --mac-map mac_map.csv   # name extra MACs yourself

Outputs (--out):
    report.md                         main per-device report
    tables/files.csv                  every pcap: state, device, scenario, duration, duplicate-of
    tables/mac_map.csv                MAC -> device used (learned + overrides)
    tables/dns_records.csv            every DNS message (query/response, unicast and mDNS)
    tables/device_state_summary.csv   one row per device x state
    tables/device_summary.csv         one row per device (all states)
    tables/domains_per_device.csv     device x domain query counts
    tables/window_features.csv        behavioural features per device per window
    figures/fig1..fig9 (.png, .pdf)
"""
import argparse
import hashlib
import math
import os
import re
import struct
import time
from collections import Counter, defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.colors import LogNorm  # noqa: E402

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
          28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}
MULTI_DEVICE = {"idle": "Idle", "active": "Active", "activebroker": "ActiveBroker"}
DEVICE_ALIASES = {"SenseU": "SenseUBaby"}
LAB_ARTIFACT_SUFFIX = ".mshome.net"   # Windows mobile-hotspot search suffix, not real device behaviour
GAP_MIN = 10                          # silence longer than this (minutes) = capture gap, not device silence
STATE_ORDER = ["Power", "Interaction", "Idle", "Active", "ActiveBroker"]


# =============================================================================== PCAP / packets
def iter_pcap(path):
    """Yield (timestamp, linktype, raw bytes) from a classic libpcap file."""
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = gh[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            raise ValueError(f"{path}: not a classic pcap (convert pcapng with: editcap -F pcap in.pcapng out.pcap)")
        div = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
        linktype = struct.unpack(e + "I", gh[20:24])[0]
        hdr = struct.Struct(e + "IIII")
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                return
            ts_s, ts_f, incl, _ = hdr.unpack(ph)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield ts_s + ts_f / div, linktype, data


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def ip_str(b):
    if len(b) == 4:
        return "%d.%d.%d.%d" % tuple(b)
    return ":".join(f"{b[i] << 8 | b[i + 1]:x}" for i in range(0, 16, 2))


def is_private(ip):
    return (ip.startswith(("10.", "192.168.", "169.254.", "fe80", "fd", "fc", "127."))
            or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip) is not None)


def is_multicast(ip):
    return ip.startswith(("224.", "239.", "255.", "ff0")) or ip.endswith(".255")


def decode(linktype, pkt):
    """Return (src_mac, dst_mac, src_ip, dst_ip, proto, sport, dport, l4_payload) or None."""
    smac = dmac = ""
    if linktype == 1:
        if len(pkt) < 14:
            return None
        dmac, smac = mac_str(pkt[0:6]), mac_str(pkt[6:12])
        etype = (pkt[12] << 8) | pkt[13]
        off = 14
        while etype in (0x8100, 0x88A8) and len(pkt) >= off + 4:
            etype = (pkt[off + 2] << 8) | pkt[off + 3]
            off += 4
    elif linktype == 113:
        etype, off = (pkt[14] << 8) | pkt[15], 16
    elif linktype in (101, 228):
        etype, off = (0x0800 if pkt[0] >> 4 == 4 else 0x86DD), 0
    else:
        return None
    if etype == 0x0800 and len(pkt) >= off + 20:
        ihl = (pkt[off] & 0x0F) * 4
        proto = pkt[off + 9]
        sip, dip = ip_str(pkt[off + 12:off + 16]), ip_str(pkt[off + 16:off + 20])
        off += ihl
    elif etype == 0x86DD and len(pkt) >= off + 40:
        proto = pkt[off + 6]
        sip, dip = ip_str(pkt[off + 8:off + 24]), ip_str(pkt[off + 24:off + 40])
        off += 40
    else:
        return None
    if proto == 17 and len(pkt) >= off + 8:
        sp, dp = (pkt[off] << 8) | pkt[off + 1], (pkt[off + 2] << 8) | pkt[off + 3]
        return smac, dmac, sip, dip, "udp", sp, dp, pkt[off + 8:]
    if proto == 6 and len(pkt) >= off + 20:
        sp, dp = (pkt[off] << 8) | pkt[off + 1], (pkt[off + 2] << 8) | pkt[off + 3]
        return smac, dmac, sip, dip, "tcp", sp, dp, pkt[off + ((pkt[off + 12] >> 4) * 4):]
    return smac, dmac, sip, dip, str(proto), 0, 0, b""


# =============================================================================== DNS / TLS
def read_name(msg, off):
    labels, jumped, end, hops = [], False, off, 0
    while off < len(msg) and hops < 20:
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                break
            if not jumped:
                end = off + 2
            jumped, off, hops = True, ((n & 0x3F) << 8) | msg[off + 1], hops + 1
            continue
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels).lower(), (end if jumped else off)


def parse_dns(msg):
    if len(msg) < 12:
        return None
    tid, flags, qd, an = struct.unpack("!HHHH", msg[:8])
    if qd == 0 or qd > 10:
        return None
    qname, off = read_name(msg, 12)
    if off + 4 > len(msg):
        return None
    qtype = (msg[off] << 8) | msg[off + 1]
    return {"tid": tid, "is_response": bool(flags & 0x8000), "rcode": flags & 0x0F,
            "qname": qname, "qtype": QTYPES.get(qtype, str(qtype)), "ancount": an}


def tls_sni(p):
    """SNI from a TLS ClientHello payload, else None."""
    try:
        if len(p) < 43 or p[0] != 0x16 or p[5] != 0x01:
            return None
        i = 43
        i += 1 + p[i]
        i += 2 + struct.unpack("!H", p[i:i + 2])[0]
        i += 1 + p[i]
        end = i + 2 + struct.unpack("!H", p[i:i + 2])[0]
        i += 2
        while i + 4 <= end:
            et, el = struct.unpack("!HH", p[i:i + 4])
            if et == 0:
                n = struct.unpack("!H", p[i + 7:i + 9])[0]
                return p[i + 9:i + 9 + n].decode("ascii", "replace").lower()
            i += 4 + el
    except Exception:
        return None
    return None


# =============================================================================== helpers
def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def sld(name):
    p = [x for x in name.split(".") if x]
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in ("co", "com", "net", "org", "gov", "ac"):
        return ".".join(p[-3:])
    return ".".join(p[-2:]) if len(p) >= 2 else name


def md5(path, chunk=1 << 20):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def describe_file(rel):
    """(state, device or None for multi-device captures, scenario) from the file name."""
    base = re.sub(r"\s*\(\d+\)$", "", os.path.splitext(os.path.basename(rel))[0])
    if base.lower() in MULTI_DEVICE:
        st = MULTI_DEVICE[base.lower()]
        return st, None, st.upper()
    m = re.match(r"^(.*?)_(LAN|WAN)_([A-Za-z]+)$", base)
    if m:
        dev, scen, state = m.group(1), f"{m.group(2)}_{m.group(3)}".upper(), "Interaction"
    elif re.search(r"_Power$", base, re.I):
        dev, scen, state = re.sub(r"_Power$", "", base, flags=re.I), "POWER", "Power"
    else:
        dev, scen, state = base, "OTHER", "Other"
    return state, DEVICE_ALIASES.get(dev, dev), scen


def pretty(d):
    return str(d).replace("_", " ")


# =============================================================================== step 1: scan
def scan(data_dir):
    pcaps = sorted(os.path.join(r, f) for r, _, fs in os.walk(data_dir) for f in fs
                   if f.lower().endswith((".pcap", ".cap")))
    files, dns_rows, seen = [], [], {}
    mac_pkts = defaultdict(Counter)                        # file -> mac -> packets sent
    mac_ips = defaultdict(lambda: defaultdict(Counter))    # file -> mac -> private ip -> pkts
    remote = defaultdict(lambda: defaultdict(set))         # file -> mac -> public IPs contacted
    sni = defaultdict(lambda: defaultdict(Counter))        # file -> mac -> SNI -> count
    for path in pcaps:
        rel = os.path.relpath(path, data_dir).replace("\\", "/")
        state, device, scen = describe_file(rel)
        h = md5(path)
        info = {"file": rel, "state": state, "device": device or "ALL (multi-device)", "scenario": scen,
                "multi_device": device is None, "size_mb": round(os.path.getsize(path) / 1e6, 2), "md5": h,
                "duplicate_of": seen.get(h, "")}
        if h in seen:
            files.append(info)
            print(f"  skip duplicate {rel} (= {seen[h]})")
            continue
        seen[h] = rel
        t_start = time.time()
        n, t0, t1 = 0, None, None
        minutes = set()   # minutes with at least one packet (long captures have multi-day gaps)
        for ts, lt, pkt in iter_pcap(path):
            n += 1
            minutes.add(int(ts // 60))
            if t0 is None or ts < t0:
                t0 = ts
            if t1 is None or ts > t1:
                t1 = ts
            r = decode(lt, pkt)
            if not r:
                continue
            smac, dmac, sip, dip, proto, sp, dp, pl = r
            mac_pkts[rel][smac] += 1
            if is_private(sip):
                mac_ips[rel][smac][sip] += 1
            if not is_private(dip) and not is_multicast(dip):
                remote[rel][smac].add(dip)
            if proto == "tcp" and dp == 443 and pl[:1] == b"\x16":
                s = tls_sni(pl)
                if s:
                    sni[rel][smac][s] += 1
            if (sp in (53, 5353) or dp in (53, 5353)) and proto in ("udp", "tcp"):
                d = parse_dns(pl[2:] if proto == "tcp" else pl)
                if d:
                    dns_rows.append({"file": rel, "ts": ts, "src_mac": smac, "dst_mac": dmac, "src": sip,
                                     "dst": dip, "proto": "mdns" if 5353 in (sp, dp) else proto, **d})
        span = round((t1 - t0) / 60, 2) if t0 else 0
        # observed time = span minus capture gaps longer than GAP_MIN (the Active capture is ~10 sessions over 18 days)
        mm = sorted(minutes)
        observed = 1 + sum(y - x for x, y in zip(mm, mm[1:]) if y - x <= GAP_MIN) if mm else 0
        info.update(packets=n, start=t0, end=t1, span_min=span, duration_min=float(min(span, observed)))
        files.append(info)
        print(f"  {rel}: {n:,} packets, span {span / 60:.1f} h, observed {info['duration_min'] / 60:.1f} h, "
              f"{time.time() - t_start:.0f}s")
    return pd.DataFrame(files), pd.DataFrame(dns_rows), mac_pkts, mac_ips, remote, sni


def learn_mac_map(files, dns, mac_pkts, mac_ips, override):
    """
    Learn device MACs from the single-device captures.

    In each single-device capture the device under test is the busiest sender with a private IP
    (the gateway, i.e. the DNS responder, is excluded). Other hosts on the hotspot (the controlling
    phone, a lab PC) also appear in these files, which is why DNS-based guessing is not used.
    If one MAC is the device of two file names (e.g. Blink_Mini_Camera_Power and Blink_Camera_*),
    the names are merged under the name with more files (returned as aliases).
    """
    gw = set(dns[(dns.proto != "mdns") & dns.is_response].src_mac) if len(dns) else set()
    votes = defaultdict(Counter)   # mac -> device name -> number of files
    for _, f in files[(~files.multi_device) & (files.duplicate_of == "")].iterrows():
        cands = [m for m, _ in mac_pkts[f.file].most_common() if m not in gw and mac_ips[f.file].get(m)]
        if cands:
            votes[cands[0]][f.device] += 1
    mac_map, aliases = {}, {}
    for m, v in votes.items():
        ranked = v.most_common()
        mac_map[m] = ranked[0][0]
        for other, _ in ranked[1:]:
            aliases[other] = ranked[0][0]
    mac_map.update(override)
    return mac_map, gw, aliases


# =============================================================================== step 2: analysis
def analyse(files, dns, mac_map, gw, mac_pkts, remote, sni, W):
    files = files[files.duplicate_of == ""].copy()
    fi = files.set_index("file")
    dur, state_of, multi, t0 = fi.duration_min.to_dict(), fi.state.to_dict(), fi.multi_device.to_dict(), fi.start.to_dict()
    single_dev = fi.device.to_dict()

    def name(mac):
        return mac_map.get(mac, f"unknown_{mac}")

    dns = dns[dns.file.isin(files.file)].copy()
    dns["state"] = dns.file.map(state_of)
    # device-originated unicast queries. Single-device file: only that device. Multi-device file: every MAC.
    q = dns[(dns.proto != "mdns") & (~dns.is_response) & (~dns.src_mac.isin(gw))].copy()
    q["device"] = q.src_mac.map(name)
    keep = [multi[f] or d == single_dev[f] for f, d in zip(q.file, q.device)]
    q = q[keep]
    q["artifact"] = q.qname.str.endswith(LAB_ARTIFACT_SUFFIX)
    q = q.sort_values("ts")
    resp = dns[(dns.proto != "mdns") & dns.is_response]
    nx = resp[resp.rcode == 3][["file", "tid", "qname"]].drop_duplicates().assign(nx=1)
    qc = q[~q.artifact].merge(nx, on=["file", "tid", "qname"], how="left").fillna({"nx": 0})
    qc["sld"] = qc.qname.map(sld)
    qc["qlen"] = qc.qname.str.len()
    qc["qent"] = qc.qname.map(entropy)
    mdns = dns[dns.proto == "mdns"].copy()
    mdns["device"] = mdns.src_mac.map(name)

    # (file, device) pairs: single-device files -> that device; multi-device -> every MAC with >= 10 packets
    pairs = []
    for _, f in files.iterrows():
        devs = ({name(m) for m, c in mac_pkts[f.file].items() if m not in gw and c >= 10}
                if f.multi_device else {f.device})
        pairs += [(f.file, d) for d in devs]
    pairs = pd.DataFrame(pairs, columns=["file", "device"])
    pairs["state"] = pairs.file.map(state_of)
    pairs["duration_min"] = pairs.file.map(dur)
    inv = defaultdict(list)
    for m, d in mac_map.items():
        inv[d].append(m)

    def macs_of(d):
        return inv.get(d, [d.replace("unknown_", "")])

    qc["win"] = ((qc.ts - qc.file.map(t0)) // W).astype(int)
    wf = qc.groupby(["device", "file", "win"]).agg(
        n_queries=("qname", "size"), n_unique=("qname", "nunique"), n_unique_sld=("sld", "nunique"),
        n_nx=("nx", "sum"), mean_len=("qlen", "mean"), mean_entropy=("qent", "mean"),
        n_aaaa=("qtype", lambda s: int((s == "AAAA").sum()))).reset_index()
    wf["state"] = wf.file.map(state_of)
    busy = wf.groupby(["file", "device"]).size().to_dict()
    pairs["windows"] = (pairs.duration_min * 60 // W + 1).astype(int)   # windows in observed (non-gap) time
    pairs["busy_windows"] = [busy.get((f, d), 0) for f, d in zip(pairs.file, pairs.device)]

    def summarise(g_q, g_pairs):
        files_ = list(g_pairs.file.unique())
        devs = set(g_pairs.device)
        minutes = g_pairs.duration_min.sum()
        iat = g_q.groupby("file").ts.diff().dropna()
        rem, sn = set(), Counter()
        for f in files_:
            for d in devs:
                for m in macs_of(d):
                    rem |= remote[f][m]
                    sn.update(sni[f][m])
        md = mdns[mdns.file.isin(files_) & mdns.device.isin(devs)]
        return {
            "captures": len(files_), "capture_hours": round(minutes / 60, 2),
            "dns_queries": len(g_q),
            "lab_artifact_queries": int((q.file.isin(files_) & q.device.isin(devs) & q.artifact).sum()),
            "unique_domains": g_q.qname.nunique(), "unique_slds": g_q.sld.nunique(),
            "nxdomain": int(g_q.nx.sum()),
            "nxdomain_ratio": round(g_q.nx.sum() / max(len(g_q), 1), 4),
            "queries_per_hour": round(len(g_q) / minutes * 60, 1) if minutes else 0.0,
            "empty_window_pct": round(100 * (1 - g_pairs.busy_windows.sum() / max(g_pairs.windows.sum(), 1)), 1),
            "iat_median_s": round(float(iat.median()), 2) if len(iat) else np.nan,
            "iat_p90_s": round(float(iat.quantile(0.9)), 1) if len(iat) else np.nan,
            "aaaa_share": round(float((g_q.qtype == "AAAA").mean()), 3) if len(g_q) else 0.0,
            "mean_qname_len": round(g_q.qlen.mean(), 1) if len(g_q) else np.nan,
            "mean_qname_entropy": round(g_q.qent.mean(), 2) if len(g_q) else np.nan,
            "mdns_msgs": len(md), "remote_public_ips": len(rem), "tls_sni_names": len(sn),
            "top_domains": "; ".join(f"{k} ({v})" for k, v in g_q.qname.value_counts().head(6).items()),
            "top_sni": "; ".join(f"{k} ({v})" for k, v in sn.most_common(4)),
        }

    rows_ds, rows_d = [], []
    for (d, st), gp in pairs.groupby(["device", "state"]):
        rows_ds.append({"device": d, "state": st, **summarise(qc[(qc.device == d) & qc.file.isin(gp.file)], gp)})
    for d, gp in pairs.groupby("device"):
        r = summarise(qc[(qc.device == d) & qc.file.isin(gp.file)], gp)
        r["states"] = ", ".join(s for s in STATE_ORDER if s in set(gp.state))
        rows_d.append({"device": d, **r})
    ds = pd.DataFrame(rows_ds)
    ds["state"] = pd.Categorical(ds.state, STATE_ORDER + ["Other"], ordered=True)
    ds = ds.sort_values(["device", "state"])
    dv = pd.DataFrame(rows_d).sort_values("dns_queries", ascending=False)
    dom = (qc.groupby(["device", "qname"]).size().rename("queries").reset_index()
           .sort_values(["device", "queries"], ascending=[True, False]))
    return qc, wf, ds, dv, dom, pairs


# =============================================================================== step 3: report
def write_report(out, files, mac_map, ds, dv, W, aliases=None):
    known = dv[~dv.device.str.startswith("unknown_")]
    unk = dv[dv.device.str.startswith("unknown_") & (dv.dns_queries > 0)]
    L = ["# CICIoMT2024: per-device DNS analysis", "",
         f"Files: {len(files)} pcaps, {int((files.duplicate_of != '').sum())} exact duplicates skipped. "
         f"Devices identified by MAC: {len(mac_map)}. Window: {W} s. "
         f"NXDOMAIN excludes the lab artifact `*{LAB_ARTIFACT_SUFFIX}`. "
         "Hours = observed time (capture span minus gaps over 10 min with no packets at all), so the multi-day gaps inside the Active capture "
         "do not dilute the rates.", "",
         "MAC map: " + ", ".join(f"{d} = `{m}`" for m, d in sorted(mac_map.items(), key=lambda x: x[1])), ""]
    if aliases:
        L += ["Merged file names (same MAC): " + ", ".join(f"{k} -> {v}" for k, v in aliases.items()), ""]
    L += [
         "## Per device (all capture states)", "",
         "| device | states | hours | DNS queries | domains | NXDOMAIN | q/hour | empty windows | median IAT (s) | remote IPs | SNI |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
    for _, r in known.iterrows():
        L.append(f"| {r.device} | {r.states} | {r.capture_hours} | {r.dns_queries} | {r.unique_domains} | {r.nxdomain} | "
                 f"{r.queries_per_hour} | {r.empty_window_pct}% | {r.iat_median_s} | {r.remote_public_ips} | {r.tls_sni_names} |")
    L += ["", "## Per device and state", "",
          "| device | state | captures | hours | DNS queries | domains | q/hour | empty windows |",
          "|---|---|---|---|---|---|---|---|"]
    for _, r in ds[~ds.device.str.startswith("unknown_")].iterrows():
        L.append(f"| {r.device} | {r.state} | {r.captures} | {r.capture_hours} | {r.dns_queries} | {r.unique_domains} | "
                 f"{r.queries_per_hour} | {r.empty_window_pct}% |")
    L += ["", "## Top domains and TLS server names", ""]
    for _, r in known.iterrows():
        L.append(f"- **{r.device}**: DNS: {r.top_domains or 'none'} | SNI: {r.top_sni or 'none'}")
    if len(unk):
        L += ["", "## MACs not in any single-device capture (name them with --mac-map)", "",
              "| MAC | states | DNS queries | domains | top domains |", "|---|---|---|---|---|"]
        for _, r in unk.iterrows():
            L.append(f"| {r.device.replace('unknown_', '')} | {r.states} | {r.dns_queries} | {r.unique_domains} | {r.top_domains} |")
    with open(os.path.join(out, "report.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(L) + "\n")


# =============================================================================== step 4: figures
PAL = ["#0072B2", "#E69F00", "#009E73", "#D55E00", "#CC79A7", "#56B4E9", "#F0E442", "#000000", "#999999"]


def save(fig, figs, name):
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(figs, f"{name}.{ext}"), dpi=300)
    plt.close(fig)
    print("  saved", name)


def figures(out, files, qc, wf, ds, dv, pairs, W):
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 9, "axes.titlesize": 10, "axes.labelsize": 9,
        "xtick.labelsize": 8, "ytick.labelsize": 8, "legend.fontsize": 8, "axes.spines.top": False,
        "axes.spines.right": False, "axes.grid": True, "grid.alpha": 0.25, "savefig.bbox": "tight"})
    figs = os.path.join(out, "figures")
    os.makedirs(figs, exist_ok=True)
    dv = dv[~dv.device.str.startswith("unknown_")].copy()
    devices = list(dv.device)
    col = {d: PAL[i % len(PAL)] for i, d in enumerate(devices)}
    qk = qc[qc.device.isin(devices)]
    dns_devs = [d for d in devices if (qk.device == d).any()]

    # fig1: overview
    fig, ax = plt.subplots(1, 3, figsize=(10.5, 0.42 * len(dv) + 1.2), sharey=True)
    y = np.arange(len(dv))
    for i, (c, t, cl, log) in enumerate([("dns_queries", "DNS queries (all captures)", PAL[0], True),
                                         ("queries_per_hour", "Queries per hour", PAL[0], True),
                                         ("empty_window_pct", f"Empty {W} s windows (%)", PAL[3], False)]):
        ax[i].barh(y, dv[c], color=cl, height=0.65)
        ax[i].set_title(t)
        if log:
            ax[i].set_xscale("symlog", linthresh=1)
        for yy, v in zip(y, dv[c]):
            ax[i].text(v, yy, f" {v:g}", va="center", fontsize=7)
        ax[i].grid(axis="y", visible=False)
    ax[2].set_xlim(0, 115)
    ax[0].set_yticks(y)
    ax[0].set_yticklabels([pretty(d) for d in dv.device])
    ax[0].invert_yaxis()
    fig.tight_layout()
    save(fig, figs, "fig1_dns_overview")

    # fig2: queries per hour over each long multi-device capture (device x hour heatmap)
    for _, f in files[(files.multi_device) & (files.duplicate_of == "")].iterrows():
        g = qk[qk.file == f.file]
        if g.empty:
            continue
        g = g.assign(hour=((g.ts - f.start) // 3600).astype(int))
        m = g.pivot_table(index="device", columns="hour", values="ts", aggfunc="size", fill_value=0)
        m = m.reindex([d for d in devices if d in m.index])
        m = m.reindex(columns=range(int(f.span_min // 60) + 1), fill_value=0)
        fig, ax = plt.subplots(figsize=(10, 0.4 * len(m) + 1.4))
        im = ax.imshow(m.replace(0, np.nan).values, aspect="auto", cmap="viridis",
                       norm=LogNorm(vmin=1, vmax=max(2, m.values.max())), interpolation="nearest")
        ax.set_yticks(range(len(m)))
        ax.set_yticklabels([pretty(d) for d in m.index])
        ax.set_xlabel("Hours since capture start")
        ax.set_title(f"DNS queries per hour, {f.state} capture ({f.span_min / 60:.0f} h span, "
                     f"{f.duration_min / 60:.0f} h with traffic); white = no queries")
        ax.grid(False)
        fig.colorbar(im, ax=ax, label="queries/hour (log)", fraction=0.03)
        fig.tight_layout()
        save(fig, figs, f"fig2_hourly_{f.state.lower()}")

    # fig3: domain heatmap (top 30 domains)
    m = qk.pivot_table(index="qname", columns="device", values="ts", aggfunc="size", fill_value=0)
    m = m.reindex(columns=[d for d in devices if d in m.columns])
    m = m.loc[m.sum(axis=1).sort_values(ascending=False).index[:30]]
    fig, ax = plt.subplots(figsize=(0.9 * m.shape[1] + 5, 0.27 * m.shape[0] + 1.5))
    im = ax.imshow(m.replace(0, np.nan).values, aspect="auto", cmap="viridis",
                   norm=LogNorm(vmin=1, vmax=max(2, m.values.max())))
    for (i, j), v in np.ndenumerate(m.values):
        if v:
            ax.text(j, i, int(v), ha="center", va="center", fontsize=6,
                    color="white" if v < m.values.max() ** 0.5 else "black")
    ax.set_xticks(range(m.shape[1]))
    ax.set_xticklabels([pretty(d) for d in m.columns], rotation=30, ha="right")
    ax.set_yticks(range(m.shape[0]))
    ax.set_yticklabels(m.index, fontsize=7)
    ax.grid(False)
    ax.set_title("Top 30 queried domains per device (count)")
    fig.colorbar(im, ax=ax, label="queries (log)", fraction=0.04)
    fig.tight_layout()
    save(fig, figs, "fig3_domain_heatmap")

    # fig4: inter-arrival ECDF
    fig, ax = plt.subplots(figsize=(6, 3.6))
    for d in dns_devs:
        iat = np.sort(qk[qk.device == d].groupby("file").ts.diff().dropna().clip(lower=1e-3).values)
        if len(iat) > 1:
            ax.step(iat, np.arange(1, len(iat) + 1) / len(iat), where="post", color=col[d],
                    label=f"{pretty(d)} (n={len(iat)})")
    ax.set_xscale("log")
    ax.set_xlabel("Inter-arrival time between DNS queries (s, log)")
    ax.set_ylabel("ECDF")
    ax.set_title("Benign IoMT DNS: bursts and long periodic silences")
    ax.legend(frameon=False, fontsize=7)
    fig.tight_layout()
    save(fig, figs, "fig4_iat_ecdf")

    # fig5: qtype mix
    qt = qk.groupby(["device", "qtype"]).size().unstack(fill_value=0).reindex(dns_devs)
    share = qt.div(qt.sum(axis=1), axis=0) * 100
    fig, ax = plt.subplots(figsize=(6, 0.4 * len(share) + 1.2))
    left = np.zeros(len(share))
    for i, c in enumerate(share.columns):
        ax.barh(range(len(share)), share[c], left=left, color=PAL[i % len(PAL)], label=c, height=0.6)
        left += share[c].values
    ax.set_yticks(range(len(share)))
    ax.set_yticklabels([pretty(d) for d in share.index])
    ax.invert_yaxis()
    ax.set_xlabel("Share of queries (%)")
    ax.set_title("DNS query type mix")
    ax.legend(frameon=False, ncol=min(6, len(share.columns)), loc="upper center", bbox_to_anchor=(0.5, -0.25))
    ax.grid(axis="y", visible=False)
    fig.tight_layout()
    save(fig, figs, "fig5_qtype_mix")

    # fig6: DNS vs remote IPs vs SNI
    fig, ax = plt.subplots(figsize=(9, 3.4))
    x = np.arange(len(dv))
    for k, (c, lab, cl) in enumerate([("unique_domains", "DNS domains", PAL[0]),
                                       ("remote_public_ips", "Remote public IPs", PAL[1]),
                                       ("tls_sni_names", "TLS SNI names", PAL[2])]):
        ax.bar(x + (k - 1) * 0.27, dv[c], width=0.27, color=cl, label=lab)
    ax.set_xticks(x)
    ax.set_xticklabels([pretty(d) for d in dv.device], rotation=25, ha="right")
    ax.set_yscale("symlog", linthresh=1)
    ax.set_ylabel("Distinct count (log)")
    ax.set_title("Cloud contacts per device: DNS names vs IPs vs TLS server names")
    ax.legend(frameon=False)
    ax.grid(axis="x", visible=False)
    fig.tight_layout()
    save(fig, figs, "fig6_traffic_context")

    # fig7: name length vs entropy
    nm = qk.drop_duplicates(["device", "qname"])
    fig, ax = plt.subplots(figsize=(6, 3.8))
    for d in dns_devs:
        n = nm[nm.device == d]
        ax.scatter(n.qlen, n.qent, s=30, color=col[d], alpha=0.85, edgecolor="white", linewidth=0.5, label=pretty(d))
    ax.set_xlabel("Domain name length (chars)")
    ax.set_ylabel("Character entropy (bits)")
    ax.set_title("Benign IoMT domain names (unique per device)")
    ax.legend(frameon=False, fontsize=7)
    fig.tight_layout()
    save(fig, figs, "fig7_name_features")

    # fig8: queries per window
    bins = [("0", lambda v: v == 0, "#d9d9d9"), ("1", lambda v: v == 1, PAL[5]),
            ("2-5", lambda v: (v >= 2) & (v <= 5), PAL[0]), (">5", lambda v: v > 5, PAL[3])]
    shares = []
    for d in devices:
        counts = wf[wf.device == d].n_queries.values
        zero = max(int(pairs[pairs.device == d].windows.sum()) - len(counts), 0)
        v = np.concatenate([np.zeros(zero), counts])
        shares.append([100 * fn(v).mean() if len(v) else 0 for _, fn, _ in bins])
    shares = np.array(shares)
    fig, ax = plt.subplots(figsize=(8, 0.4 * len(devices) + 1.4))
    left = np.zeros(len(devices))
    for k, (lab, _, cl) in enumerate(bins):
        ax.barh(range(len(devices)), shares[:, k], left=left, color=cl, label=f"{lab} queries", height=0.65)
        left += shares[:, k]
    ax.set_yticks(range(len(devices)))
    ax.set_yticklabels([pretty(d) for d in devices])
    ax.invert_yaxis()
    ax.set_xlabel(f"Share of {W} s windows (%)")
    ax.set_title(f"DNS queries per {W} s window and device")
    ax.legend(frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.18))
    ax.grid(axis="y", visible=False)
    fig.tight_layout()
    save(fig, figs, "fig8_window_activity")

    # fig9: query rate per state
    d2 = ds[ds.device.isin(devices)]
    piv = d2.pivot_table(index="device", columns="state", values="queries_per_hour", observed=False).reindex(devices)
    piv = piv[[s for s in STATE_ORDER if s in piv.columns and piv[s].notna().any()]]
    fig, ax = plt.subplots(figsize=(9, 3.4))
    w = 0.8 / max(len(piv.columns), 1)
    for k, s in enumerate(piv.columns):
        ax.bar(np.arange(len(piv)) + (k - (len(piv.columns) - 1) / 2) * w, piv[s].fillna(0), width=w, color=PAL[k], label=s)
    ax.set_xticks(range(len(piv)))
    ax.set_xticklabels([pretty(d) for d in piv.index], rotation=25, ha="right")
    ax.set_yscale("symlog", linthresh=1)
    ax.set_ylabel("DNS queries per hour (log)")
    ax.set_title("DNS query rate per device and capture state")
    ax.legend(frameon=False, ncol=len(piv.columns))
    ax.grid(axis="x", visible=False)
    fig.tight_layout()
    save(fig, figs, "fig9_rate_by_state")


# =============================================================================== main
def main():
    ap = argparse.ArgumentParser(description="Per-device DNS analysis of CICIoMT2024 PCAPs")
    ap.add_argument("--data", default="data", help="folder with .pcap files (searched recursively)")
    ap.add_argument("--out", default="results", help="output folder")
    ap.add_argument("--window", type=int, default=60, help="behavioural window length in seconds")
    ap.add_argument("--mac-map", default=None, help="optional CSV with columns mac,device to name MACs")
    ap.add_argument("--skip-figures", action="store_true", help="only write tables and report")
    a = ap.parse_args()
    tables = os.path.join(a.out, "tables")
    os.makedirs(tables, exist_ok=True)

    print("[1/4] Scanning PCAPs")
    files, dns, mac_pkts, mac_ips, remote, sni = scan(a.data)
    if dns.empty:
        print("No DNS found.")
        return
    override = {}
    if a.mac_map:
        mm = pd.read_csv(a.mac_map)
        override = {str(m).lower(): d for m, d in zip(mm.mac, mm.device)}
    mac_map, gw, aliases = learn_mac_map(files, dns, mac_pkts, mac_ips, override)
    files["device"] = files.device.replace(aliases)
    print("  MAC map:", mac_map, "| gateway MACs:", gw, "| merged names (same MAC):", aliases)

    print("[2/4] Per-device analysis")
    qc, wf, ds, dv, dom, pairs = analyse(files, dns, mac_map, gw, mac_pkts, remote, sni, a.window)
    files.to_csv(os.path.join(tables, "files.csv"), index=False)
    pd.DataFrame(sorted(mac_map.items()), columns=["mac", "device"]).to_csv(os.path.join(tables, "mac_map.csv"), index=False)
    dns.to_csv(os.path.join(tables, "dns_records.csv"), index=False)
    ds.to_csv(os.path.join(tables, "device_state_summary.csv"), index=False)
    dv.to_csv(os.path.join(tables, "device_summary.csv"), index=False)
    dom.to_csv(os.path.join(tables, "domains_per_device.csv"), index=False)
    wf.to_csv(os.path.join(tables, "window_features.csv"), index=False)

    print("[3/4] Report")
    write_report(a.out, files, mac_map, ds, dv, a.window, aliases)
    if not a.skip_figures:
        print("[4/4] Figures")
        figures(a.out, files, qc, wf, ds, dv, pairs, a.window)
    print("Done. Results in", os.path.abspath(a.out))


if __name__ == "__main__":
    main()
