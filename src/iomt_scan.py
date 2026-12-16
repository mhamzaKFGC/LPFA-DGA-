#!/usr/bin/env python3
"""
One-pass scanner for the CICIoMT2024 profiling PCAPs (LPFA-DGA project).

Pure Python + pandas (no scapy / tshark needed). For every .pcap under a data folder
it reads each packet once and collects:

  files.csv     one row per pcap: folder (state), device, scenario, packets, bytes, start/end, md5
  hosts.csv     one row per (pcap, source MAC, source IP): packets and bytes sent
  protocols.csv one row per (pcap, protocol bucket): packets (DNS, mDNS, MQTT, TLS/HTTPS, ...)
  dns.csv       one row per DNS message (query or response): MACs, rcode, answer records, TTL
  sni.csv       one row per (pcap, source MAC, TLS SNI name): count
  timeline.csv  packets per (pcap, minute)

Results are cached in an output folder, so a notebook can reuse them without re-reading
the 700+ MB of PCAPs every time.

Usage:
    python src/iomt_scan.py --data data --out data/processed/scan
"""
import argparse
import hashlib
import os
import re
import struct
import time
from collections import Counter, defaultdict

import pandas as pd

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
          28: "AAAA", 33: "SRV", 47: "NSEC", 65: "HTTPS", 255: "ANY"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

PORT_BUCKETS = {53: "DNS", 5353: "mDNS", 1883: "MQTT", 8883: "MQTT-TLS", 443: "TLS/HTTPS",
                80: "HTTP", 123: "NTP", 67: "DHCP", 68: "DHCP", 1900: "SSDP", 5683: "CoAP",
                3478: "STUN/TURN", 19302: "STUN/TURN", 554: "RTSP", 8080: "HTTP-alt",
                137: "NetBIOS", 138: "NetBIOS", 5355: "LLMNR"}

UNSTRUCT = struct.Struct


# ----------------------------------------------------------------------------- reading
def iter_pcap(path):
    """Yield (timestamp, linktype, raw bytes, original length) for a classic pcap file."""
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = gh[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError(f"{path}: not a classic pcap (pcapng not supported)")
        div = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
        linktype = struct.unpack(endian + "I", gh[20:24])[0]
        hdr = struct.Struct(endian + "IIII")
        read = f.read
        while True:
            ph = read(16)
            if len(ph) < 16:
                return
            ts_s, ts_f, incl, orig = hdr.unpack(ph)
            data = read(incl)
            if len(data) < incl:
                return
            yield ts_s + ts_f / div, linktype, data, orig


def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def ip_str(b):
    if len(b) == 4:
        return "%d.%d.%d.%d" % (b[0], b[1], b[2], b[3])
    return ":".join(f"{b[i] << 8 | b[i + 1]:x}" for i in range(0, 16, 2))


def is_private(ip):
    return (ip.startswith(("10.", "192.168.", "169.254.", "fe80", "fd", "fc"))
            or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip) is not None)


# ----------------------------------------------------------------------------- dns / tls
def read_name(msg, off, depth=0):
    labels, jumped, end = [], False, off
    while off < len(msg) and depth < 20:
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                break
            ptr = ((n & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            depth += 1
            continue
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    if not jumped:
        end = off
    return ".".join(labels).lower(), end


def parse_dns(msg):
    if len(msg) < 12:
        return None
    tid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", msg[:12])
    if qd == 0 or qd > 10:
        return None
    qname, off = read_name(msg, 12)
    if off + 4 > len(msg):
        return None
    qtype = struct.unpack("!H", msg[off:off + 2])[0]
    is_resp = bool(flags & 0x8000)
    answers, ttls = [], []
    if is_resp and an:
        p = off + 4
        for _ in range(min(an, 50)):          # answer section: type, TTL and data of each record
            _, p = read_name(msg, p)
            if p + 10 > len(msg):
                break
            rtype, _, ttl, rdlen = struct.unpack("!HHIH", msg[p:p + 10])
            p += 10
            rdata = msg[p:p + rdlen]
            if rtype == 1 and rdlen == 4:
                val = ip_str(rdata)
            elif rtype == 28 and rdlen == 16:
                val = ip_str(rdata)
            elif rtype in (5, 12, 2):
                val = read_name(msg, p)[0]
            else:
                val = ""
            answers.append(f"{QTYPES.get(rtype, str(rtype))}:{val}")
            ttls.append(ttl)
            p += rdlen
    return {"tid": tid, "is_response": is_resp, "rcode": flags & 0x000F,
            "qname": qname, "qtype": QTYPES.get(qtype, str(qtype)), "ancount": an,
            "answers": "|".join(answers), "min_ttl": min(ttls) if ttls else None}


def tls_sni(payload):
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        p = 43
        p += 1 + payload[p]
        p += 2 + struct.unpack("!H", payload[p:p + 2])[0]
        p += 1 + payload[p]
        end = p + 2 + struct.unpack("!H", payload[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            et, el = struct.unpack("!HH", payload[p:p + 4])
            if et == 0:
                n = struct.unpack("!H", payload[p + 7:p + 9])[0]
                return payload[p + 9:p + 9 + n].decode("ascii", "replace").lower()
            p += 4 + el
    except Exception:
        return None
    return None


# ----------------------------------------------------------------------------- naming
STATE_BY_FOLDER = {"power": "Power", "interaction": "Interaction", "idle": "Idle",
                   "activebroker": "Active (MQTT broker)", "blink_camera": "Interaction"}


def describe_file(rel):
    """Folder -> state, file name -> device + scenario."""
    folder = rel.replace("\\", "/").split("/")[0].lower()
    base = os.path.splitext(os.path.basename(rel))[0]
    base = re.sub(r"\s*\(\d+\)$", "", base)  # "X (1)" browser duplicate
    state = STATE_BY_FOLDER.get(folder, folder)
    if base.lower() in ("active", "idle", "activebroker"):
        state = {"active": "Active", "idle": "Idle", "activebroker": "Active (MQTT broker)"}[base.lower()]
        return state, "ALL DEVICES (mixed)", base.upper()
    m = re.match(r"(.+?)_(LAN|WAN)_(\w+)$", base, re.I)
    if m:
        return "Interaction", m.group(1), f"{m.group(2).upper()}_{m.group(3).upper()}"
    m = re.match(r"(.+?)_Power$", base, re.I)
    if m:
        return "Power", m.group(1), "POWER"
    return state, base, "OTHER"


def md5(path, chunk=1 << 20):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


# ----------------------------------------------------------------------------- scan one file
def scan_file(path, rel):
    n = nbytes = 0
    t0 = t1 = None
    hosts = Counter()        # (mac, ip) -> packets
    host_bytes = Counter()
    protos = Counter()
    minutes = Counter()
    sni = Counter()          # (mac, sni)
    dns = []
    u16 = struct.Struct("!H").unpack_from
    for ts, lt, pkt, orig in iter_pcap(path):
        n += 1
        nbytes += orig
        if t0 is None:
            t0 = ts
        t1 = ts
        minutes[int((ts - t0) // 60)] += 1
        if lt != 1 or len(pkt) < 14:
            protos["non-Ethernet"] += 1
            continue
        smac = pkt[6:12]
        etype = u16(pkt, 12)[0]
        off = 14
        while etype in (0x8100, 0x88A8) and len(pkt) >= off + 4:
            etype = u16(pkt, off + 2)[0]
            off += 4
        if etype == 0x0806:
            protos["ARP"] += 1
            key = (smac, "")
            hosts[key] += 1
            host_bytes[key] += orig
            continue
        if etype == 0x0800 and len(pkt) >= off + 20:
            ihl = (pkt[off] & 0x0F) * 4
            proto = pkt[off + 9]
            src, dst = pkt[off + 12:off + 16], pkt[off + 16:off + 20]
            off += ihl
        elif etype == 0x86DD and len(pkt) >= off + 40:
            proto = pkt[off + 6]
            src, dst = pkt[off + 8:off + 24], pkt[off + 24:off + 40]
            off += 40
        else:
            protos["other L2"] += 1
            hosts[(smac, "")] += 1
            host_bytes[(smac, "")] += orig
            continue
        key = (smac, src)
        hosts[key] += 1
        host_bytes[key] += orig
        if proto in (1, 58):
            protos["ICMP"] += 1
            continue
        if proto not in (6, 17) or len(pkt) < off + 8:
            protos["other IP"] += 1
            continue
        sp, dp = u16(pkt, off)[0], u16(pkt, off + 2)[0]
        bucket = PORT_BUCKETS.get(dp) or PORT_BUCKETS.get(sp)
        tcp = proto == 6
        if bucket is None:
            bucket = ("TCP" if tcp else "UDP") + " other"
        protos[bucket] += 1
        if tcp:
            if len(pkt) < off + 20:
                continue
            payload = pkt[off + (pkt[off + 12] >> 4) * 4:]
        else:
            payload = pkt[off + 8:]
        if bucket in ("DNS", "mDNS"):
            d = parse_dns(payload[2:] if tcp else payload)
            if d:
                dns.append({"ts": ts, "src_mac": mac_str(smac), "dst_mac": mac_str(pkt[0:6]),
                            "src": ip_str(src), "dst": ip_str(dst),
                            "proto": "mdns" if bucket == "mDNS" else ("tcp" if tcp else "udp"), **d})
        elif tcp and dp == 443 and payload[:1] == b"\x16":
            s = tls_sni(payload)
            if s:
                sni[(smac, s)] += 1
    state, device, scenario = describe_file(rel)
    info = {"file": rel, "folder": rel.replace("\\", "/").split("/")[0], "state": state,
            "device": device, "scenario": scenario, "size_mb": round(os.path.getsize(path) / 2**20, 2),
            "packets": n, "bytes": nbytes, "start": t0, "end": t1,
            "duration_min": round((t1 - t0) / 60, 2) if t0 else 0, "md5": md5(path)}
    host_rows = [{"file": rel, "src_mac": mac_str(m), "src_ip": ip_str(i) if i else "",
                  "packets": c, "bytes": host_bytes[(m, i)]} for (m, i), c in hosts.items()]
    proto_rows = [{"file": rel, "protocol": k, "packets": v} for k, v in protos.items()]
    sni_rows = [{"file": rel, "src_mac": mac_str(m), "sni": s, "count": c} for (m, s), c in sni.items()]
    tl_rows = [{"file": rel, "minute": k, "packets": v} for k, v in sorted(minutes.items())]
    for d in dns:
        d["file"] = rel
    return info, host_rows, proto_rows, dns, sni_rows, tl_rows


def scan(data, out, verbose=True):
    os.makedirs(out, exist_ok=True)
    pcaps = sorted(os.path.relpath(os.path.join(r, f), data).replace("\\", "/") for r, _, fs in os.walk(data) for f in fs
                   if f.lower().endswith((".pcap", ".cap")) and "processed" not in r)
    acc = defaultdict(list)
    for rel in pcaps:
        t = time.time()
        info, h, p, d, s, tl = scan_file(os.path.join(data, rel), rel)
        acc["files"].append(info)
        acc["hosts"] += h
        acc["protocols"] += p
        acc["dns"] += d
        acc["sni"] += s
        acc["timeline"] += tl
        if verbose:
            print(f"{rel}: {info['packets']:,} packets, {len(d)} DNS msgs ({time.time() - t:.0f}s)", flush=True)
    for name in ("files", "hosts", "protocols", "dns", "sni", "timeline"):
        pd.DataFrame(acc[name]).to_csv(os.path.join(out, f"{name}.csv"), index=False)
    return {k: pd.DataFrame(v) for k, v in acc.items()}


def load_or_scan(data, out, rescan=False):
    """Load cached tables from `out`, or scan the PCAPs if the cache is missing."""
    names = ("files", "hosts", "protocols", "dns", "sni", "timeline")
    if not rescan and all(os.path.exists(os.path.join(out, f"{n}.csv")) for n in names):
        return {n: pd.read_csv(os.path.join(out, f"{n}.csv")) for n in names}
    return scan(data, out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--out", default="data/processed/scan")
    a = ap.parse_args()
    scan(a.data, a.out)
