"""Isolated receive/restart fixtures. No managed host, custody or signing."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).parent.parent / "src" / "community" / "role.py"
SPEC = importlib.util.spec_from_file_location("community_role", SCRIPT)
role = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(role)


class RoleReceiver(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.area = Path(temp.name).resolve()
        self.root = self.area / "synergy"
        (self.root / "network/r1").mkdir(mode=0o700, parents=True)
        self.source = self.area / "source"
        self.history = self.source / role.REGISTRATION
        self.pins = {}
        for name in ["package.json", "network/r1/service-transport-upgrade.cbor",
                     "network/r1/service-transport-upgrade-history.json",
                     "network/r1/service-history/" + "a"*64 + "/lib/apqe/processing-profile.cbor",
                     "lib/apqe/r1-execution-catalog.cbor"]:
            path = self.history/name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            path.chmod(0o600)
            self.pins[name] = hashlib.sha256(name.encode()).hexdigest()

    def test_reconnect_preserves_complete_originals_and_root_package(self):
        manifest = self.root/"package.json"
        manifest.write_bytes(b"original master")
        role.retain_history(self.source, self.root, self.pins)
        installed = self.root/role.REGISTRATION
        before = (installed/"package.json").stat()
        role.retain_history(self.source, self.root, self.pins)
        self.assertEqual(role.network_inventory(installed), self.pins)
        self.assertEqual((installed/"package.json").stat().st_ino, before.st_ino)
        self.assertEqual(manifest.read_bytes(), b"original master")

    def test_different_installed_history_is_not_replaced(self):
        role.retain_history(self.source, self.root, self.pins)
        installed = self.root/role.REGISTRATION/"package.json"
        installed.write_bytes(b"different")
        with self.assertRaises(ValueError):
            role.retain_history(self.source, self.root, self.pins)
        self.assertEqual(installed.read_bytes(), b"different")

    def test_missing_changed_or_unlisted_input_never_becomes_an_origin(self):
        file = self.history/"package.json"
        original = file.read_bytes()
        for replacement in [None, b"different"]:
            if replacement is None:
                file.unlink()
            else:
                file.write_bytes(replacement)
            with self.assertRaises(ValueError):
                role.retain_history(self.source, self.root, self.pins)
            self.assertFalse((self.root/role.REGISTRATION).exists())
        file.write_bytes(original)
        unexpected = self.history/"keys"
        unexpected.symlink_to(self.root)
        with self.assertRaises(ValueError):
            role.retain_history(self.source, self.root, self.pins)
        self.assertFalse((self.root/role.REGISTRATION).exists())

    def test_initial_genesis_needs_no_successor_files(self):
        initial = self.area / "initial"
        initial.mkdir()
        role.retain_history(initial, self.root, {})
        self.assertFalse((self.root/role.REGISTRATION).exists())
        with self.assertRaises(ValueError):
            role.retain_history(self.source, self.root, {})

    def test_archive_traversal_and_indirect_members_are_rejected(self):
        for index, name in enumerate(["../outside", "/absolute", "bin/apqe"]):
            archive = self.area/"invalid.tgz"
            with tarfile.open(archive, "w:gz") as tar:
                item = tarfile.TarInfo(name)
                if index == 2:
                    item.type = tarfile.SYMTYPE
                    item.linkname = "/bin/sh"
                tar.addfile(item)
            with self.assertRaises(ValueError):
                role.provision_source(archive, self.area / ("isolated" + str(index)))
            self.assertFalse((self.area/"outside").exists())

    def test_exact_role_and_same_physical_root_required(self):
        descriptor = dict(files={"bin/apqe":"a", "lib/apqe/build-report.json":"b"}, release_id="selected")
        package = self.root/"package.json"
        package.write_bytes(json.dumps(descriptor).encode())
        package.chmod(0o600)
        record = dict(root=str(self.root),root_identity=[self.root.stat().st_dev, self.root.stat().st_ino],
                      role="validator", network_id="synergy-testnet", chain_id=9969,
                      release_id="selected", package_sha256=role.sha(package.read_bytes()), canonical_release_manifest_sha256="c")
        document = self.root/"installation.json"
        policy=self.root/"tmp/controller/policy.json"
        policy.parent.mkdir(parents=True)
        policy.write_bytes(b"{}")
        policy.chmod(0o600)
        document.write_text(json.dumps(record))
        document.chmod(0o600)
        installed, ready = role.probe(self.root)
        self.assertFalse(ready)
        self.assertEqual(installed["role"], "validator")
        from unittest.mock import patch
        retained = {name: role.sha(name.encode()) for name in role.GENESIS}
        for name in retained:
            path = self.root/name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            path.chmod(0o600)
        policy.write_text(json.dumps(dict(validator_commissioning_files=retained)))
        observed = {}
        self.assertEqual(role.probe(self.root, observed), (installed, True))
        self.assertEqual(observed, retained)
        wrong = dict(observed)
        wrong[role.GENESIS[0]] = "8"*64
        policy.write_text(json.dumps(dict(validator_commissioning_files=wrong)))
        with patch.object(role.os, "execve", side_effect=AssertionError("wrong Genesis dispatched")):
            with self.assertRaises(ValueError):
                role.invoke(self.root, "provision.start", installed, observed)
        for change in [dict(root_identity=[1,1]),dict(role="rpc_gateway"),dict(chain_id=1266),dict(root="/opt/unrelated")]:
            document.write_text(json.dumps(dict(record, **change)))
            with self.assertRaises(ValueError):
                role.probe(self.root)

    def test_role_exec_inherits_only_checked_executable_by_descriptor(self):
        from unittest.mock import patch
        files = {}
        def retained(name, raw):
            path = self.root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o600)
            files[name] = role.sha(raw)
        retained("bin/apqe", b"non-executable test input")
        artifacts = []
        for name in ("mldsa65", "mldsa87", "mlkem1024"):
            binary = "libaegis"+name+".so"
            leaf = "lib/apqe/"+binary
            retained(leaf, name.encode())
            artifacts.append(dict(variant=name, path=binary, sha256=files[leaf]))
        report = dict(artifacts=artifacts, validation=False, entropy_failure_test=False)
        retained("lib/apqe/build-report.json", json.dumps(report).encode())
        retained("package.json", json.dumps(dict(files=files)).encode())
        expected = dict(package_sha256=files["package.json"], apqe_sha256=files["bin/apqe"],
                        apqe_report_sha256=files["lib/apqe/build-report.json"])
        pins = {name:role.sha(name.encode()) for name in role.GENESIS}
        def inspect(directory, observed):
            observed.update(pins)
            return expected, True
        original = self.root/"bin/apqe"
        held_files = []
        fdopen = os.fdopen
        def track(*args, **kwargs):
            handle = fdopen(*args, **kwargs)
            held_files.append(handle)
            return handle
        def execute(fd, argv, env):
            self.assertIsInstance(fd, int)
            self.assertEqual([h.fileno() for h in held_files
                              if not h.closed and os.get_inheritable(h.fileno())], [fd])
            self.assertTrue(os.path.samestat(os.fstat(fd), original.stat()))
            # Replacing the directory entry cannot redirect the pending exec.
            original.rename(original.with_suffix(".previous"))
            original.write_bytes(b"replacement")
            self.assertFalse(os.path.samestat(os.fstat(fd), original.stat()))
            self.assertEqual(os.read(fd, 128), b"non-executable test input")
            self.assertEqual(argv, [str(self.root/"bin/apqe"), "provision.status", str(self.root)])
            self.assertEqual(env, {})
        with patch.object(role, "probe", side_effect=inspect), patch.object(role.os, "fchdir"), \
                patch.object(role.os, "fdopen", side_effect=track), patch.object(role.os, "execve", side_effect=execute) as launched:
            role.invoke(self.root, "provision.status", expected, pins)
            launched.assert_called_once()
            (self.root/"bin/apqe").write_bytes(b"changed image")
            with self.assertRaises(ValueError):
                role.invoke(self.root, "provision.status", expected, pins)
            launched.assert_called_once()

    def test_private_frame_stays_unread_after_public_header(self):
        from unittest.mock import patch
        stream = io.BytesIO(b"abcdprivate")
        with patch.object(os, "read", lambda _, n: stream.read(min(n,2))):
            self.assertEqual(role.read_exact(4), b"abcd")
            self.assertEqual(stream.read(), b"private")


if __name__ == "__main__":
    unittest.main()
