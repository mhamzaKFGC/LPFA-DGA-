# IoMT DNS Traffic Simulator: Specification (draft)

Status: skeleton, to be filled after the CICIoMT2024 per-device DNS analysis.

## 1. Device profiles
For each device type: protocol (WiFi / MQTT / BLE), DNS query rate (benign), typical domains, NXDOMAIN baseline, diurnal pattern. Values grounded in CICIoMT2024 analysis.

## 2. Attack scenarios
DGA families (seen vs unseen split, following Cebere et al.), infection rate per device, C2 beacon timing, query bursts.

## 3. Hospital composition
Number of clients (hospitals/wards), device mix per client, non-IID degree, sizes.

## 4. Detection unit
Behavioral feature time window; per-query vs per-device-window detection.

## 5. Outputs
Format of generated traces, labels, train/val/test splits.
