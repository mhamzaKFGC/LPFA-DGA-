# CICIoMT2024: per-device DNS analysis

Files: 51 pcaps, 11 exact duplicates skipped. Devices identified by MAC: 7. Window: 60 s. NXDOMAIN excludes the lab artifact `*.mshome.net`. Hours = observed time (capture span minus gaps over 10 min with no packets at all), so the multi-day gaps inside the Active capture do not dilute the rates.

MAC map: Blink_Camera = `90:11:95:16:40:3b`, Ecobee_Camera = `44:61:32:e8:88:2f`, M1T_Camera = `f4:b1:9c:c9:79:ff`, Multifunctional_Pager = `fc:67:1f:e1:9e:58`, Owltron_Camera = `fc:67:1f:f7:cb:07`, SenseUBaby = `34:94:54:f0:db:f0`, Singcall = `1c:90:ff:e6:e2:4b`

Merged file names (same MAC): Blink_Mini_Camera -> Blink_Camera

## Per device (all capture states)

| device | states | hours | DNS queries | domains | NXDOMAIN | q/hour | empty windows | median IAT (s) | remote IPs | SNI |
|---|---|---|---|---|---|---|---|---|---|---|
| Ecobee_Camera | Power, Interaction, Idle, Active | 55.86 | 7850 | 12 | 0 | 140.5 | 2.5% | 0.01 | 61 | 9 |
| SenseUBaby | Power, Interaction, Idle, Active | 55.52 | 2021 | 2 | 0 | 36.4 | 81.7% | 0.09 | 2 | 0 |
| Owltron_Camera | Power, Interaction, Idle, Active | 55.85 | 1050 | 1 | 0 | 18.8 | 68.7% | 188.9 | 52 | 3 |
| Multifunctional_Pager | Power, Interaction, Idle, Active | 55.88 | 333 | 2 | 0 | 6.0 | 91.7% | 414.47 | 24 | 0 |
| Singcall | Power, Interaction, Active | 29.36 | 100 | 2 | 0 | 3.4 | 99.5% | 1.0 | 12 | 0 |
| M1T_Camera | Power, Interaction, Idle, Active | 55.72 | 78 | 3 | 0 | 1.4 | 99.4% | 0.3 | 28 | 1 |
| Blink_Camera | Power, Interaction, Idle, Active | 55.51 | 28 | 5 | 0 | 0.5 | 99.8% | 2.26 | 32 | 1 |

## Per device and state

| device | state | captures | hours | DNS queries | domains | q/hour | empty windows |
|---|---|---|---|---|---|---|---|
| Blink_Camera | Power | 1 | 0.33 | 12 | 3 | 36.0 | 85.7% |
| Blink_Camera | Interaction | 4 | 0.39 | 0 | 0 | 0.0 | 100.0% |
| Blink_Camera | Idle | 1 | 26.0 | 0 | 0 | 0.0 | 100.0% |
| Blink_Camera | Active | 1 | 28.78 | 16 | 5 | 0.6 | 99.8% |
| Ecobee_Camera | Power | 1 | 0.46 | 63 | 8 | 136.5 | 67.9% |
| Ecobee_Camera | Interaction | 4 | 0.61 | 124 | 6 | 201.8 | 41.0% |
| Ecobee_Camera | Idle | 1 | 26.0 | 3509 | 9 | 135.0 | 0.4% |
| Ecobee_Camera | Active | 1 | 28.78 | 4154 | 12 | 144.3 | 2.5% |
| M1T_Camera | Power | 1 | 0.32 | 24 | 2 | 74.7 | 85.0% |
| M1T_Camera | Interaction | 7 | 0.62 | 0 | 0 | 0.0 | 100.0% |
| M1T_Camera | Idle | 1 | 26.0 | 0 | 0 | 0.0 | 100.0% |
| M1T_Camera | Active | 1 | 28.78 | 54 | 2 | 1.9 | 99.0% |
| Multifunctional_Pager | Power | 1 | 0.59 | 0 | 0 | 0.0 | 100.0% |
| Multifunctional_Pager | Interaction | 4 | 0.5 | 0 | 0 | 0.0 | 100.0% |
| Multifunctional_Pager | Idle | 1 | 26.0 | 141 | 2 | 5.4 | 91.9% |
| Multifunctional_Pager | Active | 1 | 28.78 | 192 | 2 | 6.7 | 91.3% |
| Owltron_Camera | Power | 1 | 0.47 | 0 | 0 | 0.0 | 100.0% |
| Owltron_Camera | Interaction | 7 | 0.59 | 5 | 1 | 8.5 | 87.5% |
| Owltron_Camera | Idle | 1 | 26.0 | 496 | 1 | 19.1 | 68.2% |
| Owltron_Camera | Active | 1 | 28.78 | 549 | 1 | 19.1 | 68.2% |
| SenseUBaby | Power | 1 | 0.38 | 8 | 2 | 21.1 | 87.0% |
| SenseUBaby | Interaction | 2 | 0.36 | 0 | 0 | 0.0 | 100.0% |
| SenseUBaby | Idle | 1 | 26.0 | 1016 | 2 | 39.1 | 81.2% |
| SenseUBaby | Active | 1 | 28.78 | 997 | 2 | 34.6 | 81.9% |
| Singcall | Power | 1 | 0.44 | 0 | 0 | 0.0 | 100.0% |
| Singcall | Interaction | 2 | 0.14 | 0 | 0 | 0.0 | 100.0% |
| Singcall | Active | 1 | 28.78 | 100 | 2 | 3.5 | 99.5% |

## Top domains and TLS server names

- **Ecobee_Camera**: DNS: home-monitor.ecobee.com (6310); metrics.pl-prod.ecobee.com (664); arthur-production-storage-us-east-1.s3-accelerate.amazonaws.com (438); logs-01.loggly.com (184); global.turn.twilio.com (71); mqtt.prod.encore.ecobee.com (46) | SNI: home-monitor.ecobee.com (3155); metrics.pl-prod.ecobee.com (332); arthur-production-storage-us-east-1.s3-accelerate.amazonaws.com (219); logs-01.loggly.com (100)
- **SenseUBaby**: DNS: mq.us.sense-u.com (1091); v2.sense-u.com (930) | SNI: none
- **Owltron_Camera**: DNS: 1.137.168.192.in-addr.arpa (1050) | SNI: a2.tuyaus.com (278); ty-us-storage30.s3.us-west-2.amazonaws.com (88); h2.iot-dns.com (2)
- **Multifunctional_Pager**: DNS: m2.tuyaus.com (294); a3.tuyaus.com (39) | SNI: none
- **Singcall**: DNS: m2.tuyaus.com (92); a3.tuyaus.com (8) | SNI: none
- **M1T_Camera**: DNS: apis-us-west.arenti.net (50); meari-us.oss-us-west-1.aliyuncs.com (22); us.mearicloud.com (6) | SNI: apis-us-west.arenti.net (25)
- **Blink_Camera**: DNS: rest-hw-u053.immedia-semi.com (15); ccs-u053.immedia-semi.com (5); is-cam-u053.immedia-semi.com (5); m2-cam-u053.immedia-semi.com (2); rest-u053.immedia-semi.com (1) | SNI: immedia-semi.com (43)

## MACs not in any single-device capture (name them with --mac-map)

| MAC | states | DNS queries | domains | top domains |
|---|---|---|---|---|
| 00:27:10:cb:17:60 | Idle, Active | 25266 | 34 | connectivity-check.ubuntu.com (22184); ntp.ubuntu.com (1059); api.snapcraft.io (238); packages.emqx.com (96); dl.google.com (95); download.docker.com (94) |
| aa:d9:de:46:81:bb | Active | 54 | 27 | a1.tuyaus.com (4); sailormoon.tuyaus.com (4); m1.tuyaus.com (3); ocsp2-lb.apple.com.akadns.net (2); configuration.ls.apple.com (2); e10499.dsce9.akamaiedge.net (2) |
| 30:de:4b:e2:06:4a | Idle, Active | 53 | 1 | time.nist.gov (53) |
