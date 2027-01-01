"""Offline catalog retention only. APQE verification is a separate release step."""
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


tools = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'tools/bundle_community_release.py'))
retain = tools['retain_installed']
network = dict(chain_id=9969, nic_hex='a' * 128, genesis_digest='b' * 96, profile_set='c' * 128)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(record):
    return json.dumps(record, sort_keys=True).encode()


def source(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for name, payload in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))
    return gzip.compress(data.getvalue(), mtime=0)


def release(sequence):
    # Small, fixed public byte strings stand in for the verifier's input records.
    manifest = str(sequence).encode()
    files = {'network/r1/release-manifest.cbor': manifest,
             'network/r1/release-manifest-signatures.cbor': b'collection',
             'lib/apqe/release-root-policy.cbor': b'policy',
             'lib/apqe/build-report.json': b'{}', 'bin/apqe': b'component',
             'tools/bootstrap.py': b'installer'}
    receipt = dict(schema='synergy-release-manifest-v1-verification',
                   release_authenticated=True, target='x86_64-unknown-linux-gnu', chain_id=9969,
                   manifest_sha256=sha(manifest), package_sha256=sha(b'package' + manifest),
                   root_policy_sha3_384=hashlib.sha3_384(b'policy').hexdigest(),
                   sequence=sequence, minimum_release_sequence=1,
                   previous_manifest=sha(str(sequence - 1).encode()))
    row = dict(platform='linux', arch='x86_64', current=True, registration_enabled=True,
               publisher_manifest_sha256=sha(manifest), package_sha256=receipt['package_sha256'],
               previous_sequence=sequence - 1, verified_at_utc=None,
               source_pins={'tools/bootstrap.py': sha(b'installer')},
               apqe_sha256=sha(b'component'), apqe_report_sha256=sha(b'{}'),
               source_sha256=sha(source(files)), archive_sha256=sha(b'archive' + manifest),
               verification_sha256=sha(encode(receipt)))
    return row, receipt, files


class InstalledCatalog(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.out = root / 'new'
        self.out.mkdir()
        self.path = root / 'catalog.json'
        self.head, self.receipt, self.files = release(62)
        self.new, self.verified, _ = release(63)
        self.old = root / self.receipt['manifest_sha256']
        self.old.mkdir()
        self.previous = dict(network, releases=[self.head])
        self.next = dict(network, releases=[self.new])
        self.args = SimpleNamespace(previous_catalog=self.path, previous_sequence=62)
        self.save()

    def save(self):
        # Re-pin the outer containers to exercise the checks inside each layer.
        src, result = source(self.files), encode(self.receipt)
        (self.old / 'source.tar.gz').write_bytes(src)
        (self.old / 'verified.json').write_bytes(result)
        self.head.update(source_sha256=sha(src), verification_sha256=sha(result))
        self.path.write_bytes(encode(self.previous))
        self.args.previous_catalog_sha256 = sha(self.path.read_bytes())

    def carry(self):
        return retain(self.args, self.out, self.next, self.verified)

    def test_successive_updates_preserve_exact_installed_inputs_only(self):
        self.assertIsNone(self.carry())
        historical = dict(self.head, current=False)
        self.assertEqual(self.next['releases'], [self.new, historical])
        saved = self.out / self.old.name
        self.assertEqual(sorted(p.name for p in saved.iterdir()), ['source.tar.gz', 'verified.json'])
        for p in saved.iterdir():
            self.assertEqual(p.read_bytes(), (self.old / p.name).read_bytes())
        row, receipt, files = release(63)
        folder = self.out / receipt['manifest_sha256']
        folder.mkdir()
        (folder / 'source.tar.gz').write_bytes(source(files))
        (folder / 'verified.json').write_bytes(encode(receipt))
        path = self.out / 'catalog.json'
        path.write_bytes(encode(self.next))
        latest, verified, _ = release(64)
        catalog = dict(network, releases=[latest])
        args = SimpleNamespace(previous_catalog=path, previous_catalog_sha256=sha(path.read_bytes()),
                               previous_sequence=63)
        fresh = self.out / 'next'
        fresh.mkdir()
        self.assertIsNone(retain(args, fresh, catalog, verified))
        self.assertEqual(catalog['releases'], [latest, dict(row, current=False), historical])

    def test_same_publication_reuses_archive_from_older_catalog_format(self):
        self.head.pop('registration_enabled')
        self.save()
        self.args.previous_sequence = 61
        current, verified, _ = release(62)
        catalog = dict(network, releases=[current])
        archive = self.old / 'package.tar.gz'
        archive.write_bytes(b'archive62')
        self.assertEqual(retain(self.args, self.out, catalog, verified), (archive, sha(b'archive62')))
        self.assertEqual(catalog['releases'], [current])
        destination = self.out / 'package.tar.gz'
        tools['stage_archive'](archive, destination, current['archive_sha256'])
        self.assertFalse(archive.samefile(destination))
        archive.write_bytes(b'old catalog changed')
        self.assertEqual(destination.read_bytes(), b'archive62')
        destination.write_bytes(b'new catalog changed')
        self.assertEqual(archive.read_bytes(), b'old catalog changed')

    def test_cross_device_copy_verifies_staged_bytes_and_never_overwrites(self):
        source, destination = self.old / 'package.tar.gz', self.out / 'package.tar.gz'
        original = b'signed archive' * 90000
        source.write_bytes(original)
        with patch.object(os, 'link', side_effect=OSError(errno.EXDEV, 'cross device')):
            tools['stage_archive'](source, destination, sha(original))
            self.assertEqual(destination.read_bytes(), original)
            self.assertFalse(source.samefile(destination))
            destination.write_bytes(b'existing')
            with self.assertRaises(FileExistsError):
                tools['stage_archive'](source, destination, sha(original))
            self.assertEqual(destination.read_bytes(), b'existing')
            destination.unlink()
            with patch('shutil.copyfileobj', side_effect=lambda src, dst, length: dst.write(b'truncated')):
                with self.assertRaisesRegex(ValueError, 'archive changed'):
                    tools['stage_archive'](source, destination, sha(original))
        self.assertFalse(destination.exists())
        self.assertEqual(source.read_bytes(), original)

    def test_copy_failures_and_replaced_originals_are_rejected(self):
        source, destination = self.old / 'package.tar.gz', self.out / 'package.tar.gz'
        source.write_bytes(b'archive')
        with patch('shutil.copyfileobj', side_effect=PermissionError(errno.EACCES, 'denied')):
            with self.assertRaises(PermissionError):
                tools['stage_archive'](source, destination, sha(b'archive'))
        self.assertFalse(destination.exists())

        def replace(original, staged, length):
            source.rename(source.with_suffix('.saved'))
            source.write_bytes(b'archive')
            staged.write(original.read(length))

        with patch('shutil.copyfileobj', side_effect=replace):
            with self.assertRaisesRegex(ValueError, 'archive replaced'):
                tools['stage_archive'](source, destination, sha(b'archive'))
        self.assertFalse(destination.exists())

    def test_damaged_pinned_bytes(self):
        for path in (self.path, self.old / 'verified.json', self.old / 'source.tar.gz'):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.write_bytes(original + b'!')
                with self.assertRaisesRegex(ValueError, 'authenticated digest'):
                    self.carry()
                path.write_bytes(original)

    def test_damaged_inner_inputs_with_recomputed_outer_digests(self):
        for name in self.files:
            with self.subTest(name=name):
                original = self.files[name]
                self.files[name] = b'' if 'signatures' in name else b'changed'
                self.save()
                with self.assertRaises(ValueError):
                    self.carry()
                self.files[name] = original

    def test_unrelated_or_unverified_predecessor(self):
        for record, field, bad in (
            (self.previous, 'profile_set', 'f' * 128),
            (self.previous, 'releases', [self.head, self.head]),
            (self.verified, 'previous_manifest', '0' * 64),
            (self.receipt, 'sequence', 61),
            (self.receipt, 'release_authenticated', False),
            (self.receipt, 'package_sha256', '0' * 64),
        ):
            with self.subTest(field=field):
                original = record[field]
                record[field] = bad
                self.save()
                with self.assertRaises(ValueError):
                    self.carry()
                record[field] = original


if __name__ == '__main__':
    unittest.main()
