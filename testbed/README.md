# IoMT DNS testbed (minimal version: S0 and S2)

Implements `docs/testbed_design.md`, `scenarios.md`, `data_pipeline.md`.

## What is here
| Path | Purpose |
|---|---|
| `core/model.py` | Device behaviour model (TTL/reboot-driven re-queries, A/AAAA pairs, benign NXDOMAIN, Necurs infection). Used by both the lab and the simulator |
| `core/dga/necurs_original.py` | Bader's Necurs generator (vendored; tabs converted to spaces) |
| `profiles/*.json` | Device profiles. The 7 CICIoMT2024 devices and `pc01` (lab Ubuntu PC) are built from the real tables by `tools/build_profiles.py`; `nas01` is a synthetic placeholder |
| `scenarios/*.json` | `min_s0` (clean), `min_s2a` (Necurs, all names NXDOMAIN), `min_s2b` (one registered name) |
| `lab/` | Docker lab: CoreDNS resolver + upstream, Zeek, tcpdump, one container per device |
| `tools/build_profiles.py` | Builds profiles and `parameters.csv` from `results/tables/*.csv` |
| `tools/sim.py` | Fast simulator: no Docker, no real time. Writes ground truth and an *emulated* resolver log |
| `tools/pipeline.py` | Groups queries into lookup events and joins them with ground truth |
| `tools/detect_baseline.py` | Baseline 1 (distinct NXDOMAIN domains per device) with the device-alarm rule and metrics |
| `runs/` | First simulator datasets (S0, S2a, S2b), see `docs/first_results.md` |
| `tests/` | `python -m unittest tests.test_basic` (takes about 25 s) |

## Quick start (from the `testbed` folder)
```
python tools/build_profiles.py --tables ../results/tables --out profiles   # optional, profiles are already built
python tools/sim.py scenarios/min_s2a.json --out runs                      # about 10 s, no Docker
python tools/pipeline.py join runs/min_s2a_sim                             # labelled events + join report
lab/run_lab.sh scenarios/min_s2a.json                                      # real-time lab, needs Docker, takes 8 days
```
Needs Python 3.10+, `pandas` and `numpy` (only for `build_profiles.py`).
Output files per run: `run_meta.json`, `truth_lookups*.jsonl`, `truth_infections.csv`, and `dns_sim.jsonl` (simulator) or `zeek/dns.log` + `capture.pcap` (lab).

## What has been checked (30 and 31 Dec 2026)
- Unit tests pass: Necurs output shape and 4-day window, determinism, only the PC infected, S2b has exactly one registered name, simulator output joins with truth at 100%.
- The CoreDNS configs were run with the real CoreDNS 1.11.3 binary on loopback: known names answer, unknown names give NXDOMAIN, the cache counts TTLs down, and the live client got the expected answer codes.
- Profiles were built from the real tables. Ecobee: 7,854 queries become 3,947 lookup events. The 34 Ecobee NXDOMAIN responses are all `mshome.net`.

## What has NOT been checked
- `docker compose` has never been run (no Docker engine so far). Zeek and tcpdump containers are untested. Compose service names, Zeek flags and the shared network namespace need a first run.
- The upstream does not add response delay yet (the design says it should).
- Necurs output is not yet compared with DGArchive or with Bader's example list. Record commit hash and licence first (see `docs/data_pipeline.md`, section 10).
- `nas01` is synthetic. TTLs of the PC names are synthetic (300 s); the tables have no TTLs for the PC. Reboot rates are synthetic. `pc01` is a Linux trace, not Windows.
- Profiles are built from all capture states together; for the validation in `docs/paper_framing.md` section 4 they must be built from Power + Idle only.
- The simulator's resolver log is an emulation (simple cache), not Zeek, and is not yet validated against the lab.
- QSnatch, S5 (DoH, flows), the Mirai what-if and the other 13 devices are not implemented.

## Next steps
1. Install Docker Desktop (WSL 2) on Hamza-PC; run a 1-hour lab scenario; fix compose issues.
2. Move the profile builder into the single table script; settle the 7,854 vs 7,850 difference and the Sense-U timer definition.
3. Add the DGArchive comparison, response delay, then validation of the simulator against lab and real traces.
