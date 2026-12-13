import matplotlib; matplotlib.use("Agg")
display=print
_r = None
import sys, re
from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

ROOT = Path.cwd().parent if Path.cwd().name == "notebooks" else Path.cwd()
DATA = ROOT / "data"
CACHE = DATA / "processed" / "scan"
sys.path.insert(0, str(ROOT / "src"))
import iomt_scan

pd.set_option("display.max_colwidth", 80)
pd.set_option("display.width", 160)
plt.rcParams.update({"figure.dpi": 110, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.grid": True, "grid.alpha": 0.3})
print("Project folder:", ROOT)

_r = None
# Set RESCAN = True if you add or remove PCAP files, so the summary tables are rebuilt.
RESCAN = False
T = iomt_scan.load_or_scan(DATA, CACHE, rescan=RESCAN)
files, hosts, protocols, dns, sni, timeline = (T[k] for k in
    ["files", "hosts", "protocols", "dns", "sni", "timeline"])
print({k: len(v) for k, v in T.items()})

_r = None
all_files = sorted(p for p in DATA.rglob("*") if p.is_file() and "processed" not in p.parts)
inv = pd.DataFrame({"file": [str(p.relative_to(DATA)) for p in all_files],
                    "folder": [p.relative_to(DATA).parts[0] for p in all_files],
                    "type": [p.suffix.lower() for p in all_files],
                    "size_MB": [round(p.stat().st_size / 2**20, 1) for p in all_files]})
print(f"{len(inv)} files, {inv.size_MB.sum() / 1024:.2f} GB in total")
inv.groupby(["folder", "type"]).agg(files=("file", "size"), size_MB=("size_MB", "sum")).round(1)

_r = None
non_pcap = inv[inv.type != ".pcap"]
print("Not a capture file:")
print(non_pcap.to_string(index=False), "\n")

dups = files[files.duplicated("md5", keep=False)].sort_values(["md5", "file"])
groups = dups.groupby("md5").file.apply(list)
print(f"{len(groups)} groups of identical PCAPs ({len(dups) - len(groups)} extra copies):")
for g in groups:
    print("  ", "  ==  ".join(g))

_r = None
# keep one copy of each identical file: prefer the name without "(1)" and the interaction/ folder
files["_rank"] = files.file.str.contains(r"\(1\)").astype(int) + files.file.str.startswith("Blink_Camera/").astype(int)
keep = files.sort_values("_rank").drop_duplicates("md5").file
F = files[files.file.isin(keep)].drop(columns="_rank").copy()
F["start_time"] = pd.to_datetime(F.start, unit="s").dt.strftime("%Y-%m-%d %H:%M")
F["device"] = F.device.replace({"SenseU": "SenseUBaby", "Blink_Mini_Camera": "Blink_Camera"})
print(f"{len(F)} unique PCAPs, {F.size_mb.sum():.0f} MB, {F.packets.sum():,} packets")
F[["file", "state", "device", "scenario", "size_mb", "packets", "duration_min", "start_time"]]

_r = None
active_min = timeline.groupby("file").minute.nunique().rename("minutes_with_traffic")
F = F.merge(active_min, left_on="file", right_index=True, how="left")
by_state = F.groupby("state").agg(pcaps=("file", "size"), size_MB=("size_mb", "sum"),
                                  packets=("packets", "sum"),
                                  hours_of_traffic=("minutes_with_traffic", lambda m: m.sum() / 60)).round(1)
display(by_state)

fig, ax = plt.subplots(1, 2, figsize=(12, 3.5))
by_state.size_MB.sort_values().plot.barh(ax=ax[0], color="#3b6ea5"); ax[0].set_title("Size (MB) per state")
by_state.hours_of_traffic.sort_values().plot.barh(ax=ax[1], color="#a5653b"); ax[1].set_title("Hours with traffic per state")
for a in ax: a.set_ylabel("")
plt.tight_layout(); plt.show()

_r = None
big = ["idle/Idle.pcap", "interaction/Active.pcap", "ActiveBroker/ActiveBroker.pcap"]
fig, ax = plt.subplots(3, 1, figsize=(12, 7))
for a, f in zip(ax, big):
    t = timeline[timeline.file == f]
    start = F.loc[F.file == f, "start"].iloc[0]
    when = pd.to_datetime(start + t.minute * 60, unit="s")
    a.scatter(when, t.packets, s=3, color="#3b6ea5")
    a.set_yscale("log"); a.set_title(f"{f}: packets per minute"); a.set_ylabel("packets")
plt.tight_layout(); plt.show()

_r = None
single = F[~F.device.str.startswith("ALL")]
hh = hosts.merge(single[["file", "device"]], on="file")
hh = hh[hh.src_ip.fillna("").str.match(r"^(192\.168|10\.|0\.0\.0\.0|$)")]   # local senders only
mac_votes = hh.groupby(["src_mac", "device"]).packets.sum().reset_index()
GATEWAY = mac_votes.groupby("src_mac").device.nunique().idxmax()   # appears in every capture
learned = (mac_votes[mac_votes.src_mac != GATEWAY].sort_values("packets", ascending=False)
           .drop_duplicates("device").set_index("src_mac").device.to_dict())
print("Gateway (the Windows hotspot laptop that every device talks through):", GATEWAY)
pd.Series(learned, name="device learned from single-device captures")

_r = None
q_all = dns[(~dns.is_response) & (dns.proto != "mdns")]
def top(s, n=4):
    return "; ".join(f"{k} ({v})" for k, v in s.value_counts().head(n).items())
evidence = q_all.groupby("src_mac").qname.apply(top).rename("top DNS lookups")

MANUAL = {   # named by hand from the DNS evidence (not from the file names)
    GATEWAY: "Gateway / hotspot laptop",
    "e6:aa:e4:09:fc:8a": "Phone running the device apps",
    "aa:d9:de:46:81:bb": "Second phone (Apple, Tuya app)",
    "00:27:10:cb:17:60": "Ubuntu PC (EMQX broker, Docker)",
    "30:de:4b:e2:06:4a": "Unknown TP-Link device (NTP only)",
    "30:de:4b:e2:1c:a6": "Unknown TP-Link device (NTP only)",
}
MAC2DEV = {**MANUAL, **learned}
IOMT = set(learned.values())   # the 7 real IoMT devices

bigh = hosts[hosts.file.isin(big)].groupby(["src_mac", "file"]).packets.sum().unstack(fill_value=0)
bigh.columns = [c.split("/")[-1] for c in bigh.columns]
bigh.insert(0, "device", bigh.index.map(lambda m: MAC2DEV.get(m, "other PC / VM")))
bigh = bigh.join(evidence).sort_values("Active.pcap", ascending=False)
bigh

_r = None
P = protocols[protocols.file.isin(F.file)].merge(F[["file", "state"]], on="file")
mix = P.pivot_table(index="state", columns="protocol", values="packets", aggfunc="sum", fill_value=0)
share = mix.div(mix.sum(axis=1), axis=0) * 100
main = share.max().sort_values(ascending=False).index[:9]
share_plot = share[main].assign(other=share.drop(columns=main).sum(axis=1))
ax = share_plot.plot.barh(stacked=True, figsize=(11, 3.8), colormap="tab20", width=0.8)
ax.set_xlabel("% of packets"); ax.set_ylabel(""); ax.legend(bbox_to_anchor=(1.01, 1), loc="upper left", fontsize=8)
ax.set_title("Traffic mix per state"); plt.tight_layout(); plt.show()
share_plot.round(1)

_r = None
D = dns.merge(F[["file", "state", "start"]], on="file")       # unique files only
D["device"] = D.src_mac.map(MAC2DEV)
q = D[(~D.is_response) & (D.proto != "mdns") & D.device.isin(IOMT)].copy()
q = q[~q.qname.str.endswith(".mshome.net")]
q["state"] = q.state.replace({"Active (MQTT broker)": "Active"})

# answers sent back to IoMT devices, to count "name does not exist"
dev_mac = {m for m, d in MAC2DEV.items() if d in IOMT}
ans = D[D.is_response & (D.proto != "mdns")].copy()
ans["dst_mac_dev"] = ans.dst.map(q.drop_duplicates("src").set_index("src").device)  # by device IP
ans = ans[ans.dst_mac_dev.notna() & ~ans.qname.str.endswith(".mshome.net")]

# hours each device was present (minutes in which the device sent any packet are not stored,
# so we use the capture length of every file the device appears in)
present = hosts[hosts.src_mac.isin(dev_mac)].groupby(["file", "src_mac"]).packets.sum().reset_index()
present["device"] = present.src_mac.map(MAC2DEV)
present = present.merge(F[["file", "state", "minutes_with_traffic"]], on="file")
present["state"] = present.state.replace({"Active (MQTT broker)": "Active"})
hours = present.groupby(["device", "state"]).minutes_with_traffic.sum().div(60)

tab = q.groupby(["device", "state"]).agg(queries=("qname", "size"), unique_names=("qname", "nunique")).reindex(hours.index, fill_value=0)
tab["hours_recorded"] = hours.round(1)
tab["queries_per_hour"] = (tab.queries / hours).round(1)
nx = ans[ans.rcode == 3].groupby(["dst_mac_dev", "state"]).size()
nx.index.names = ["device", "state"]
tab["NXDOMAIN"] = nx.reindex(tab.index, fill_value=0)
tab.unstack("state").fillna(0)["queries"].assign(TOTAL=lambda x: x.sum(axis=1)).sort_values("TOTAL", ascending=False).astype(int)

_r = None
per_dev = q.groupby("device").agg(queries=("qname", "size"), unique_names=("qname", "nunique"),
                                  top_names=("qname", lambda s: top(s, 3)))
per_dev["hours_recorded"] = hours.groupby("device").sum().round(1)
per_dev["queries_per_hour"] = (per_dev.queries / per_dev.hours_recorded).round(1)
old = {"Ecobee_Camera": 155, "M1T_Camera": 24, "Blink_Camera": 12, "SenseUBaby": 8,
       "Multifunctional_Pager": 0, "Owltron_Camera": 0, "Singcall": 0}   # 9 Dec numbers
per_dev.insert(0, "queries_on_9_Dec", per_dev.index.map(old))
per_dev = per_dev.reindex(sorted(IOMT)).fillna({"queries": 0}).sort_values("queries", ascending=False)
print(f"IoMT DNS questions now: {int(per_dev.queries.sum()):,}  (on 9 Dec: 199 after removing the .mshome.net artifact)")
per_dev

_r = None
fig, ax = plt.subplots(1, 2, figsize=(12, 3.6), sharey=True)
pd_ = per_dev.sort_values("queries")
yy = np.arange(len(pd_))
ax[0].barh(yy + 0.2, pd_.queries_on_9_Dec, height=0.4, color="#bbbbbb", label="9 Dec")
ax[0].barh(yy - 0.2, pd_.queries, height=0.4, color="#3b6ea5", label="now")
ax[0].set_yticks(yy); ax[0].set_yticklabels(pd_.index)
ax[0].set_xscale("symlog"); ax[0].set_title("DNS questions per device"); ax[0].legend()
ax[1].barh(pd_.index, pd_.queries_per_hour.fillna(0), color="#a5653b"); ax[1].set_title("DNS questions per hour")
plt.tight_layout(); plt.show()

_r = None
nx_names = ans[ans.rcode == 3].groupby(["dst_mac_dev", "qname"]).size().sort_values(ascending=False)
print("'Name does not exist' answers received by IoMT devices:", int(nx_names.sum()))
nx_names.head(10)

_r = None
qi = q[q.file == "idle/Idle.pcap"].copy()
qi["hour"] = ((qi.ts - qi.start) // 3600).astype(int)
hourly = qi.pivot_table(index="hour", columns="device", values="qname", aggfunc="size", fill_value=0)
ax = hourly.plot(figsize=(12, 3.8), marker=".", logy=True)
ax.set_xlabel("hour since the idle recording started"); ax.set_ylabel("DNS questions (log)")
ax.set_title("Idle state: DNS questions per hour per device"); ax.legend(fontsize=8, ncol=3)
plt.tight_layout(); plt.show()

_r = None
q = q.sort_values("ts")
q["gap_s"] = q.groupby(["file", "device"]).ts.diff()
fig, ax = plt.subplots(figsize=(10, 4))
for dev, g in q.dropna(subset=["gap_s"]).groupby("device"):
    if len(g) < 20: continue
    x = np.sort(g.gap_s.clip(lower=1e-3)); ax.plot(x, np.arange(1, len(x) + 1) / len(x), label=f"{dev} ({len(x)})")
for s, lab in [(1, "1 s"), (60, "1 min"), (600, "10 min"), (3600, "1 h")]:
    ax.axvline(s, color="grey", ls=":", lw=1); ax.text(s, 1.02, lab, fontsize=8, ha="center")
ax.set_xscale("log"); ax.set_xlabel("seconds between two DNS questions"); ax.set_ylabel("share of gaps")
ax.legend(fontsize=8); plt.tight_layout(); plt.show()
q.groupby("device").gap_s.describe(percentiles=[.1, .5, .9])[["count", "10%", "50%", "90%"]].round(1)

_r = None
# only count windows in which the recording was running (Idle.pcap has a gap of several hours)
idle_minutes = timeline.loc[timeline.file == "idle/Idle.pcap", "minute"]
rows = []
for W in [60, 300, 600, 1800]:
    n_win = (idle_minutes * 60 // W).nunique()
    for dev, g in qi.groupby("device"):
        busy = ((g.ts - g.start) // W).nunique()
        rows.append({"device": dev, "window": f"{W // 60} min", "empty_windows_%": round(100 * (1 - busy / n_win), 1)})
empty = pd.DataFrame(rows).pivot(index="device", columns="window", values="empty_windows_%")[["1 min", "5 min", "10 min", "30 min"]]
empty

_r = None
import math
from collections import Counter
def entropy(s):
    c = Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values()) if n else 0.0
def first_label(name):           # the left-most part, where DGAs put their random string
    return name.split(".")[0]

names = q.drop_duplicates(["device", "qname"])[["device", "qname"]].copy()
names["length"] = names.qname.str.len()
names["entropy"] = names.qname.map(lambda n: entropy(first_label(n)))

rng = np.random.default_rng(0)
fake = ["".join(rng.choice(list("abcdefghijklmnopqrstuvwxyz0123456789"), rng.integers(10, 25))) + ".com"
        for _ in range(60)]
fake = pd.DataFrame({"qname": fake}); fake["length"] = fake.qname.str.len()
fake["entropy"] = fake.qname.map(lambda n: entropy(first_label(n)))

fig, ax = plt.subplots(figsize=(8, 4.5))
for dev, g in names.groupby("device"):
    ax.scatter(g.length, g.entropy, label=dev, s=40, alpha=0.8)
ax.scatter(fake.length, fake.entropy, marker="x", color="grey", label="random names (illustration only)")
ax.set_xlabel("name length (characters)"); ax.set_ylabel("entropy of first label (bits)")
ax.legend(fontsize=7, bbox_to_anchor=(1.01, 1), loc="upper left"); plt.tight_layout(); plt.show()
names.sort_values(["device", "qname"]).reset_index(drop=True)