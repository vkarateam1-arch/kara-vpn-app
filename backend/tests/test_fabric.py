import json
import os
import tempfile
import unittest
from unittest import mock

from kalan import config, fabric, signing, worker, links
from kalan.db import DB


class Fabric(unittest.TestCase):
    def test_credential_key_ignores_query_order_and_fragment(self):
        a = "vless://u@h.example.com:443?security=tls&type=ws&path=/x#DE-1"
        b = "vless://u@h.example.com:443?path=/x&type=ws&security=tls#OTHER"
        self.assertEqual(fabric.credential_key(a), fabric.credential_key(b))
        c = "vless://other@h.example.com:443?security=tls&type=ws&path=/x#DE-1"
        self.assertNotEqual(fabric.credential_key(a), fabric.credential_key(c))

    def test_subnet_and_port_class(self):
        self.assertEqual(fabric.subnet_key("151.242.31.117"), "151.242.31.0/24")
        self.assertEqual(fabric.subnet_key("64.204.147.9"), "64.204.147.0/24")
        self.assertEqual(fabric.port_class(443), "443")
        self.assertEqual(fabric.port_class(19999), "shared-bulk")
        self.assertEqual(fabric.port_class(8443), "alt-web")

    def test_diversity_filter_caps_subnet_host_and_port_bucket(self):
        rows = [{"host": "151.242.31.%d" % i, "port": 19999, "id": str(i)} for i in range(1, 9)]
        rows += [{"host": "10.0.0.1", "port": 443, "id": "a"}, {"host": "10.0.0.1", "port": 8443, "id": "b"}]
        out = fabric.diversity_filter(rows, per_subnet=3, per_host=1)
        self.assertEqual(len([r for r in out if r["host"].startswith("151.242.31.")]), 3)
        self.assertEqual(len([r for r in out if r["host"] == "10.0.0.1"]), 1)

    def test_water_markers_burst_steady_conservation(self):
        cfg = dict(config.DEFAULTS, pool_low_watermark=80, pool_high_watermark=160)
        self.assertEqual(fabric.water_markers(cfg, 20)["mode"], "burst")
        self.assertEqual(fabric.water_markers(cfg, 120)["mode"], "steady")
        cm = fabric.water_markers(cfg, 200)
        self.assertEqual(cm["mode"], "conservation")
        self.assertGreaterEqual(cm["worker_budget"], 0.1)
        self.assertGreater(cm["target_admit_per_hour"], 100)

    def test_infra_failure_never_penalises_candidates(self):
        batch = [{"id": "a"}, {"id": "b"}, {"id": "c"}]
        real, infra = fabric.partition_results(batch, {"a": ({"reason": ""}, 80.0)},
                                              {"b": "batch_no_results", "c": "unstable: ok_ratio=0.2"})
        self.assertEqual(set(real), {"a", "c"})
        self.assertEqual(infra, ["b"])
        self.assertTrue(fabric.is_infra_failure("batch_too_slow"))
        self.assertFalse(fabric.is_infra_failure("unstable"))

    def test_signed_active_snapshot_and_delta(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = dict(config.DEFAULTS, data_dir=d, public_dir=os.path.join(d, "public"),
                       pool_valid_hours=6, active_pool_size=5, per_subnet_limit=2, per_host_limit=1)
            db = DB(os.path.join(d, "fabric.db"))
            self.addCleanup(db.close)
            key_path, pub = signing.generate(os.path.join(d, "keys"))
            priv = signing.load_private(key_path)
            rows = [{"id": "s%d" % i, "link": "trojan://p@h%d.example.com:443#d" % i,
                     "proto": "Trojan", "host": "h%d.example.com" % i, "port": 443,
                     "country": "DE", "score": 90 - i, "ping": 100 + i, "jitter": 5,
                     "loss": 0.0, "speed": 12.0, "last_check": 1700000000, "survival_s": 18}
                    for i in range(4)]
            doc = fabric.build_active_doc(cfg, db, rows, ["main"])
            self.assertEqual(len(doc["servers"]), 4)
            self.assertEqual(doc["country"], "DE")
            delta = fabric.build_delta(None, doc)
            self.assertEqual(len(delta["added"]), 4)
            fabric.write_active(cfg, doc, delta, priv)
            with open(os.path.join(cfg["public_dir"], "active_pool.json"), "rb") as f:
                body = f.read()
            with open(os.path.join(cfg["public_dir"], "active_pool.sig")) as f:
                sig = f.read()
            self.assertTrue(signing.verify(pub, body, sig))
            doc2 = fabric.build_active_doc(cfg, db, rows[:2], ["main"])
            d2 = fabric.build_delta(doc, doc2)
            self.assertEqual(set(d2["removed"]), {"s2", "s3"})

    def test_worker_cycle_publishes_signed_active_pool_and_delta(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = dict(config.DEFAULTS, data_dir=d, public_dir=os.path.join(d, "public"),
                       interval_minutes=5, pool_valid_hours=6)
            db = DB(os.path.join(d, "cycle.db"))
            self.addCleanup(db.close)
            key_path, pub = signing.generate(os.path.join(d, "keys"))
            priv = signing.load_private(key_path)
            parsed = [dict(links.parse("trojan://p@10.%d.31.7:443?sni=a#DE" % i)) for i in range(1, 15)]

            class FakeChecker:
                def run_batch(self, batch):
                    return {it["id"]: (dict(ok_ratio=1, median_ms=90, p90_ms=120, jitter_ms=4, loss=0.0,
                                            speed_mbps=9.0, upload_mbps=2.0, dest_ok=True, country="DE",
                                            exit_ip="203.0.113.7", consecutive_ok=3, download_ok=True,
                                            survival_s=21), 88.0) for it in batch}

            status = {}
            with mock.patch.object(worker.collector, "fetch_all", return_value=parsed):
                worker.run_cycle(cfg, db, FakeChecker(), priv, status, log=lambda *_: None)
            self.assertEqual(status["last_cycle_result"], "published")
            pubdir = cfg["public_dir"]
            for base in ("active_pool", "active_delta"):
                body = open(os.path.join(pubdir, base + ".json"), "rb").read()
                sig = open(os.path.join(pubdir, base + ".sig")).read()
                self.assertTrue(signing.verify(pub, body, sig))
            self.assertEqual(len(json.loads(open(os.path.join(pubdir, "active_pool.json")).read())["servers"]), 14)
            self.assertIn("water_markers", status)
            self.assertEqual(status["water_markers"]["mode"], "burst")


if __name__ == "__main__":
    unittest.main()
