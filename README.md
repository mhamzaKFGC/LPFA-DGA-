# LPFA-DGA: Lightweight Personalized Federated Autoencoder for DGA Detection in IoMT Networks

Research collaboration between **Muhammad Hamza Akhtar** (Govt Khawaja Fareed Graduate College) and **Vincenzo Sammartino** (University of Pisa). Target venue: Q1 journal.

## Idea in one paragraph
Medical IoT devices in hospitals can be infected by malware that uses Domain Generation Algorithms (DGA) to reach command-and-control servers. We detect DGA DNS activity with a lightweight autoencoder trained by federated learning across hospitals, personalized per device type (FiLM conditioning, cross decoder z_n + device type -> x_b), so that raw traffic never leaves each hospital.

## Folder layout
| Folder | What goes there |
|---|---|
| `data/` | CICIoMT2024 profiling PCAPs: `power/`, `interaction/` (incl. `Active.pcap`), `idle/`, `ActiveBroker/`; `processed/scan/` = cache of `iomt_scan.py` (not committed to git) |
| `src/` | Python code: `cic_dns_analysis.py` (complete per-device DNS analysis), `iomt_scan.py` (packet scanner used by the notebooks), `dns_responses.py` (DNS responses per device) |
| `notebooks/` | Exploratory analysis notebooks |
| `docs/` | Simulator spec, notes, meeting/update logs |
| `results/figures/`, `results/tables/` | Plots and tables for the paper |
| `paper/` | Drafts / figures synced with Overleaf |

## How to reproduce the DNS analysis
Get the CICIoMT2024 profiling PCAPs into `data/` (same folder names as above), then:

```
pip install pandas numpy matplotlib
python src/cic_dns_analysis.py --data data --out results --window 60
```

About 3 minutes for 2.3 GB of PCAPs. Writes `results/report.md`, `results/tables/*.csv` and `results/figures/fig1..fig9` (PNG + PDF). Devices are identified by MAC address (`results/tables/mac_map.csv`); exact duplicate PCAPs are skipped automatically.

The notebooks (`notebooks/01_new_dataset_walkthrough.ipynb`, `notebooks/02_dns_analysis.ipynb`) give the same analysis step by step; their figures are in `results/figures/dns/` and the simulator device profile in `results/tables/dns_device_profile.csv`.

### DNS responses per device
```
python src/iomt_scan.py --data data --out data/processed/scan
python src/dns_responses.py --scan data/processed/scan --out results/tables
```
Writes `results/tables/dns_responses_per_device.csv` (one row per device and state, plus an `All` row) and `results/tables/dns_responses_per_domain.csv` (one row per device and queried name, with resolved IPs).

## Milestone 1 (current)
1. **Per-device DNS analysis of CICIoMT2024**: query volume, NXDOMAIN rate, unique domains, query timing per device.
2. **Simulator specification** (`docs/simulator_spec.md`): device profiles, attack scenarios, hospital composition.

## Planned experiments (from Vincenzo's feedback)
- Baselines: local-only, centralized, FedAvg, FedProx, FedPer / FedRep, char-level DGA classifier.
- Ablations: no FiLM, no cross decoder, no perturbation; cross decoder with vs without device-type conditioning.
- Unseen-DGA-family split (Cebere et al.) with per-family results.

## Working rhythm
Async collaboration via shared GitHub repo + Overleaf, written update every 2 weeks.
