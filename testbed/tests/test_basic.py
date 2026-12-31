import datetime as dt, json, os, subprocess, sys, tempfile, unittest
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
from core.dga import necurs
from core import model


class T(unittest.TestCase):
    def test_necurs_shape(self):
        d = necurs.domains_for(dt.datetime(2027, 1, 11))
        self.assertEqual(len(d), 2048)
        for n in d:
            host, tld = n.rsplit(".", 1)
            self.assertTrue(7 <= len(host) <= 21 and host.isalpha() and host.islower() and "z" not in host)

    def test_necurs_four_day_window(self):          # day>>2: 8..11 same list, 7 differs
        f = lambda day: necurs.domains_for(dt.datetime(2027, 1, day))
        self.assertEqual(f(8), f(11)); self.assertNotEqual(f(7), f(8))

    def test_deterministic(self):
        scn = model.load_json(os.path.join(ROOT, "scenarios/min_s2a.json"))
        self.assertEqual(model.plan(scn, ROOT)["events"], model.plan(scn, ROOT)["events"])

    def test_scenarios(self):
        for name in ("min_s0", "min_s2a", "min_s2b"):
            scn = model.load_json(os.path.join(ROOT, f"scenarios/{name}.json")); p = model.plan(scn, ROOT)
            labs = [e for e in p["events"] if e["label"] == "dga"]
            if name == "min_s0":
                self.assertEqual(len(labs), 0)
            else:
                self.assertEqual({e["device_id"] for e in labs}, {"pc01"})       # only the PC is infected
            if name == "min_s2a":
                self.assertEqual(len(labs) % 2048, 0)
            if name == "min_s2b":
                self.assertEqual(len(p["registered"]), 1)
                reg = [e for e in labs if e["qname"] == p["registered"][0]]
                self.assertEqual(len(reg), 1); self.assertEqual(reg[0]["expected_rcode"], "NOERROR")
                self.assertTrue(len(labs) <= 2048)

    def test_no_iomt_infected(self):
        scn = model.load_json(os.path.join(ROOT, "scenarios/min_s2a.json")); p = model.plan(scn, ROOT)
        self.assertTrue(all(e["device_group"] != "iomt" for e in p["events"] if e["label"] != "clean"))

    def test_sim_and_join(self):
        with tempfile.TemporaryDirectory() as t:
            subprocess.check_call([sys.executable, os.path.join(ROOT, "tools/sim.py"), os.path.join(ROOT, "scenarios/min_s2b.json"), "--out", t], stdout=subprocess.DEVNULL)
            run = os.path.join(t, "min_s2b_sim")
            subprocess.check_call([sys.executable, os.path.join(ROOT, "tools/pipeline.py"), "join", run], stdout=subprocess.DEVNULL)
            self.assertEqual(json.load(open(run + "/join_report.json"))["match_rate"], 1.0)

    def test_join_ignores_upstream_lines(self):    # Zeek logs device->resolver and resolver->upstream
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(t + "/zeek")
            q = {"ts": 1.0, "trans_id": 7, "query": "a.lab", "qtype_name": "A", "rcode_name": "NOERROR"}
            with open(t + "/zeek/dns.log", "w") as f:
                f.write(json.dumps({**q, "id.orig_h": "10.10.0.11", "id.resp_h": "10.10.0.2"}) + "\n")
                f.write(json.dumps({**q, "id.orig_h": "10.10.0.2", "id.resp_h": "10.10.0.3"}) + "\n")
            with open(t + "/truth_lookups_ecobee.jsonl", "w") as f:
                f.write(json.dumps({"src_ip": "10.10.0.11", "trans_id": 7, "qname": "a.lab", "qtype": "A", "ts": 1.0, "label": "clean", "device_id": "ecobee"}) + "\n")
            subprocess.check_call([sys.executable, os.path.join(ROOT, "tools/pipeline.py"), "join", t], stdout=subprocess.DEVNULL)
            rep = json.load(open(t + "/join_report.json"))
            self.assertEqual((rep["dns_lines"], rep["dns_without_truth"], rep["events"], rep["match_rate"]), (1, 0, 1, 1.0))
            self.assertNotIn("unlabelled", open(t + "/events_labelled.csv").read())


if __name__ == "__main__":
    unittest.main()
