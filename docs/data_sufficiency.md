# CICIoMT2024 DNS check: is the data enough? (updated 2026-12-13)

Code: `src/cic_dns_analysis.py`. Full numbers: `results/report.md`, `results/tables/`, figures `results/figures/fig1..fig9`.

## Data analysed
40 unique PCAPs (2.3 GB) of 7 WiFi IoMT devices: Power, Interaction (LAN/WAN actions), Idle (37 h span, about 26 h of traffic) and Active (18-day span, about 29 h of traffic in about 10 sessions). ActiveBroker contains only simulated MQTT devices and no DNS.

## Results (all states, observed time)
| device | hours | DNS queries | domains | q/hour | empty 60 s windows |
|---|---|---|---|---|---|
| Ecobee camera | 55.9 | 7,850 | 12 | 140 | 2.5% |
| SenseUBaby | 55.5 | 2,021 | 2 | 36 | 82% |
| Owltron camera | 55.9 | 1,050 | 1 (PTR of gateway) | 19 | 69% |
| Multifunctional Pager | 55.9 | 333 | 2 | 6 | 92% |
| Singcall | 29.4 | 100 | 2 | 3.4 | 99.5% |
| M1T camera | 55.7 | 78 | 3 | 1.4 | 99.4% |
| Blink camera | 55.5 | 28 | 5 | 0.5 | 99.8% |

- 0 NXDOMAIN for every device once the lab artifact `*.mshome.net` (Windows hotspot suffix) is removed.
- Devices use 1 to 12 vendor-cloud names; most are strongly periodic (Ecobee about every 60 s, Owltron about every 189 s, SenseU about every 9 min).
- Idle and Active rates are almost the same per device; M1T and Blink query DNS mostly at boot and otherwise reuse cached IPs; Owltron (Tuya) also resolves over HTTPS (`h2.iot-dns.com`).
- A lab Ubuntu PC (`00:27:10:cb:17:60`) produces most DNS in Idle; it is not an IoMT device and is excluded.

## Verdict
1. **No DGA at all.** CICIoMT2024 has no DGA domains or families, and no benign NXDOMAIN baseline. All malicious data must come from outside.
2. **Benign DNS is now enough to build device profiles** (domain sets, rates, periodicity, A/AAAA mix, burst shape) for the simulator, with about 55 h per device. It is still too small and too regular to train and test on directly.
3. Only 7 WiFi device types have DNS; BLE/MQTT devices must be modelled at gateway/broker level.

## What to add
- **DGA domains with family labels:** UMUDGA (50 families, public), DGArchive (needs access request). Needed for the unseen-family split (Cebere et al.).
- **Benign domains:** Tranco top list plus the vendor domains found here.
- **Optional longer benign IoT traces** (e.g. UNSW IoT traces) for diurnal patterns.
- Then: simulator injects DGA queries into per-device benign traces (milestone ii).

## Implication for the detection unit
Most 60 s windows are empty for 5 of 7 devices, so a pure 60 s per-device window will not work. Suggested: per-query lexical score aggregated over a longer per-device window (5 to 10 min, or the last N queries) for behavioural features.
