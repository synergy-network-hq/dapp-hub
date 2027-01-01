"""Public release originals survive the publisher and role-account handoff."""
import hashlib
import os
from pathlib import Path
import runpy
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BUNDLE = runpy.run_path(str(ROOT / "tools/bundle_community_release.py"))
PREVIOUS = "network/r1/service-history/" + "2" * 64 + "/"


class RegistrationHistory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.history = self.base / "source" / BUNDLE["HISTORY"]
        self.add("package.json")
        self.add("network/r1/service-transport-upgrade.cbor")

    def add(self, name):
        path = self.history / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode())

    def pins(self):
        items = BUNDLE["history"](self.history)
        return {name[len(BUNDLE["HISTORY"]):]: digest for name, (_, digest) in items.items()}

    def originals(self):
        self.add("network/r1/service-transport-upgrade-history.json")
        for prefix in ("", PREVIOUS):
            for name in ("package.json", "lib/apqe/r1-execution-selection.cbor",
                         "lib/apqe/processing-epoch.cbor", "lib/apqe/release-root-policy.cbor",
                         "network/r1/release-manifest.cbor", "network/r1/release-manifest-signatures.cbor"):
                self.add(prefix + name)

    def test_publisher_pins_every_original(self):
        self.assertEqual(len(self.pins()), 2)
        self.originals()
        pins = self.pins()
        self.assertEqual(len(pins), 14)
        for name, digest in pins.items():
            self.assertEqual(digest, hashlib.sha256(name.encode()).hexdigest())

    def test_only_public_detached_files(self):
        for name in ("lib/apqe/provider.so", "network/r1/release-manifest.cbor.tmp",
                     "network/r1/release-manifest-extra.cbor", "lib/apqe/release-root-private.cbor",
                     "network/r1/service-history/bad/network/r1/release-manifest.cbor"):
            for prefix in ("", PREVIOUS):
                with self.subTest(path=prefix + name):
                    self.add(prefix + name)
                    with self.assertRaises(ValueError):
                        self.pins()
                    (self.history / (prefix + name)).unlink()

    @unittest.skipUnless(os.name == "posix", "Linux role-account operations")
    def test_role_retains_originals_and_rejects_a_changed_receipt(self):
        role = runpy.run_path(str(ROOT / "native/src/community/role.py"))
        self.originals()
        pins = self.pins()
        target = self.base / "role"
        (target / "network/r1").mkdir(parents=True)
        for _ in range(2):
            role["retain_history"](self.base / "source", target, pins)
        saved = target / BUNDLE["HISTORY"]
        self.assertEqual(role["network_inventory"](saved), pins)
        (saved / (PREVIOUS + "network/r1/release-manifest.cbor")).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            role["retain_history"](self.base / "source", target, pins)
        self.assertFalse(role["network_member"](Path(PREVIOUS + "lib/apqe/provider.so")))


if __name__ == "__main__":
    unittest.main()
