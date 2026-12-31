#!/usr/bin/env python3
"""Generate lab/config/Corefile.upstream and Corefile.resolver for one run.
Usage: make_config.py <scenario.json> <START_TS>   (START_TS must equal the one the clients get)"""
import json, os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from core import model

scn = model.load_json(sys.argv[1]); t0 = float(sys.argv[2])
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
plan = model.plan(scn, root, t0)
names = {}
for dev in plan["profiles"].values():
    for n in dev.get("names", []):
        names[n["name"]] = n["ttl"]
names.update({k: 300 for k in model.KNOWN_EXTRA}); names.update({r: 300 for r in plan["registered"]})
SOA = '. 60 IN SOA ns.lab. admin.lab. 1 60 60 60 60'
blocks = []
for i, (nm, ttl) in enumerate(sorted(names.items())):
    rx = "^" + re.escape(nm).replace("\\-", "-") + "\\.$"
    for typ, rr in (("A", f"10.20.{(i // 250) % 250}.{i % 250 + 1}"), ("AAAA", f"fd00:20::{i + 1:x}")):
        blocks.append(f'  template IN {typ} {{\n    match "{rx}"\n    answer "{{{{ .Name }}}} {int(ttl)} IN {typ} {rr}"\n    fallthrough\n  }}')
blocks.append(f'  template ANY ANY {{\n    rcode NXDOMAIN\n    authority "{SOA}"\n  }}')
cd = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config")
open(f"{cd}/Corefile.upstream", "w").write(".:53 {\n  errors\n" + "\n".join(blocks) + "\n}\n")
max_ttl = int(max(list(names.values()) + [3600]))
open(f"{cd}/Corefile.resolver", "w").write(f""".:53 {{
  errors
  log
  cache {{
    success 9984 {max_ttl} 5
    denial 9984 3600 5
  }}
  forward . 10.10.0.3
}}
""")
print(f"names: {len(names)}  registered: {plan['registered']}")
