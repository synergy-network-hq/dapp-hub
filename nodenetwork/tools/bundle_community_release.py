"""Bundle verified Core distribution inputs for the native NodeNetwork installer.

The APQE verifier runs separately against the independent policy and previous
publisher receipt. Its exact result and selected bootstrap are pinned by the
release builder. The target replays APQE verification before installing bytes.
"""
import argparse
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile

HISTORY = 'network/r1/registration-source/'
APQE_REPORT = 'lib/apqe/build-report.json'
CATALOG = 'lib/apqe/r1-profile-catalog.cbor'
BOOTSTRAP = 'tools/bootstrap.py'
GENESIS = 'config/genesis/genesis.cbor'
APPROVALS = 'config/genesis/genesis-auth.cbor'
PINNED = 'network/r1/pinned-bootstrap.json'
CONSTRUCTION = 'network/r1/genesis-construction-input.json'


def require(value, reason):
    if not value:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def regular(path):
    require(path.is_absolute() and path.resolve(strict=True) == path
            and path.is_file(), 'Expected a regular original file')
    return path


def read(path, digest):
    data = regular(path).read_bytes()
    require(sha(data) == digest, 'Original file differs from its authenticated digest')
    return data


# Immutable public Ubuntu x86_64 runtime for cross-host release assembly.
# The local Linux build uses the same dispatcher directly.
PROBE_IMAGE = 'ubuntu@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd'


def registration_operations(apqe):
    """Exercise authenticated Linux commands with malformed input and no role."""
    probes = {
        'provision.start': b'apqe: Registration evidence differs\n',
        'provision.status': b'apqe: Registration evidence differs\n',
        'provision.resume': b'apqe: Protected native review root required\n',
    }
    results = []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        binary = root/'apqe'
        with binary.open('xb') as f:
            f.write(apqe)
        binary.chmod(0o555)
        if platform.system() == 'Linux' and platform.machine() == 'x86_64':
            runner = [str(binary)]
            role = str(root/'absent')
            environment = {}
        else:
            # The target cannot read host state, reach any network, or install.
            # Its only input is a private copy of the verified executable.
            runner = ['docker', 'run', '--rm', '--pull=never', '--platform=linux/amd64',
                      '--read-only', '--network=none', '--cap-drop=ALL', '--user=65534:65534',
                      '--security-opt=no-new-privileges', '--mount',
                      'type=bind,src='+str(binary)+',dst=/usr/local/bin/apqe,readonly',
                      '--entrypoint=/usr/local/bin/apqe', '-i', PROBE_IMAGE]
            role = '/absent'
            environment = None
        for command, expected in probes.items():
            attempt = subprocess.run([*runner, command, role], input=b'{}', cwd=root,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env=environment)
            unknown = ('apqe: native cryptographic command '+command+
                       ' is fail-closed until its role-bound explicit APQE implementation '
                       'is available; embedded and historical compatibility providers are forbidden\n').encode()
            require(attempt.returncode == 1 and not attempt.stdout
                    and attempt.stderr in (expected, unknown),
                    'Unable to establish APQE dispatcher support for '+command)
            results.append(attempt.stderr == expected)
        require(binary.read_bytes() == apqe, 'APQE command probe executable changed')
    return all(results)


def name_ok(key):
    path = PurePosixPath(key)
    return (not path.is_absolute() and key == path.as_posix() and
            '..' not in path.parts and path.parts and '\\' not in key)


def digest_file(path):
    with regular(path).open('rb') as f:
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024**2), b''):
            h.update(chunk)
        return h.hexdigest()


def bundle(path, members):
    """Stable USTAR stream. Hash each exact member while adding it."""
    with path.open('xb') as out, gzip.GzipFile(
            filename='', fileobj=out, compresslevel=3, mode='wb', mtime=0) as stream, \
            tarfile.open(fileobj=stream, mode='w|', format=tarfile.USTAR_FORMAT) as archive:
        for name, (source, expected) in members.items():
            require(name_ok(name), 'Unsupported package file name')
            with regular(source).open('rb') as f:
                h = hashlib.sha256()

                class Reader:
                    def read(self, size):
                        data = f.read(size)
                        h.update(data)
                        return data

                info = tarfile.TarInfo(name)
                info.mode = 0o700 if name.startswith('bin/') else 0o600
                info.size = os.fstat(f.fileno()).st_size
                archive.addfile(info, Reader())
                require(not f.read(1) and h.hexdigest() == expected,
                        'Package differs from the signed inventory at '+name)
    return digest_file(path)


def history(directory):
    if directory is None:
        return {}
    originals = {}
    for path in directory.rglob('*'):
        require(not path.is_symlink(), 'Not a public execution history original')
        if path.is_dir():
            continue
        name = path.relative_to(directory).as_posix()
        require(name in ('network/r1/service-transport-upgrade.cbor',
                         'network/r1/service-transport-upgrade-history.json') or re.fullmatch(
                    r'(?:network/r1/service-history/[a-f0-9]{64}/)?(?:package\.json|'
                    r'network/r1/release-manifest(?:-signatures)?\.cbor|'
                    r'lib/apqe/(?:(?:r1-execution-(?:selection|catalog)|release-root-policy)\.cbor'
                    r'|processing-[a-zA-Z0-9_.-]+))', name),
                'Unsupported public execution history member')
        originals[HISTORY+name] = (path, digest_file(path))
    require(HISTORY+'network/r1/service-transport-upgrade.cbor' in originals and
            HISTORY+'package.json' in originals, 'Missing signed execution origin')
    return dict(sorted(originals.items()))


def check_installed_source(source, item, verification):
    """Bind the copied installer inputs to the exact earlier verification."""
    expected = {**item['source_pins'], 'bin/apqe': item['apqe_sha256'],
                APQE_REPORT: item['apqe_report_sha256'],
                'network/r1/release-manifest.cbor': verification['manifest_sha256']}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(source), mode='r|gz') as archive:
        for member in archive:
            path = member.name
            require(name_ok(path) and path not in seen and member.isfile()
                    and not member.issparse(), 'Invalid installed source')
            if path == 'network/r1/release-manifest-signatures.cbor':
                require(member.size > 0, 'Empty release signature collection')
            seen.add(path)
            if path in expected:
                require(sha(archive.extractfile(member).read()) == expected.pop(path),
                        'Different archived installer input')
            elif path == 'lib/apqe/release-root-policy.cbor':
                policy = archive.extractfile(member).read()
                require(hashlib.sha3_384(policy).hexdigest() == verification['root_policy_sha3_384'],
                        'Different original release policy')
    require(not expected and {'network/r1/release-manifest-signatures.cbor',
                              'lib/apqe/release-root-policy.cbor'} <= seen,
            'Missing signed installation input')


def retain_installed(args, out, catalog, verified):
    """Keep the authenticated ancestry for exact installed-origin lookup.

    The previous catalog pin comes from the verified Portal build. The new
    signed release identifies its predecessor. Installed roles need that
    release's own source and verification, never a second software archive.
    Return an archive only for a rebuild of the same authenticated release.
    """
    if args.previous_catalog is None:
        require(args.previous_catalog_sha256 is None, 'Missing previous catalog')
        return None
    prior = json.loads(read(args.previous_catalog, args.previous_catalog_sha256))
    role = catalog['releases'][0]
    require({k: v for k, v in prior.items() if k != 'releases'} ==
            {k: v for k, v in catalog.items() if k != 'releases'},
            'Previous catalog belongs to a different network or profile')
    entries = prior['releases']
    require(entries and all((item['platform'], item['arch']) == (role['platform'], role['arch'])
                            and type(item['current']) is bool for item in entries),
            'Invalid previous installation selection')
    pending = {item['publisher_manifest_sha256']: item for item in entries}
    heads = [item for item in entries if item['current']]
    require(len(pending) == len(entries) and len(heads) == 1,
            'Ambiguous previous installation selection')
    head = heads[0]
    same = head['publisher_manifest_sha256'] == verified['manifest_sha256']
    digest, sequence = ((verified['manifest_sha256'], verified['sequence']) if same else
                        (verified['previous_manifest'], args.previous_sequence))
    require(head['publisher_manifest_sha256'] == digest,
            'Previous catalog is not the authenticated predecessor')
    archive = None
    while pending:
        require(digest in pending and re.fullmatch('[0-9a-f]{64}', digest),
                'Broken previous catalog ancestry')
        item = pending.pop(digest)
        folder = args.previous_catalog.parent/digest
        result = read(folder/'verified.json', item['verification_sha256'])
        original = json.loads(result)
        require(original['schema'] == verified['schema'] and original['release_authenticated'] is True
                and original['chain_id'] == verified['chain_id'] and original['target'] == verified['target']
                and original['manifest_sha256'] == digest and original['sequence'] == sequence
                and original['package_sha256'] == item['package_sha256']
                and original['minimum_release_sequence'] <= sequence
                and 0 <= item['previous_sequence'] < sequence,
                'Wrong authenticated predecessor record')
        if same and item is head:
            # Archive reuse predates the registration capability flag. The
            # current operation probe supplies that flag on the rebuilt row.
            require(original == verified and item['previous_sequence'] == args.previous_sequence,
                    'Different verification for this publication')
            archive = folder/'package.tar.gz', item['archive_sha256']
        else:
            require(digest != verified['manifest_sha256'] and set(item) == set(role)
                    and type(item['registration_enabled']) is bool,
                    'Invalid historical installation descriptor')
            source = read(folder/'source.tar.gz', item['source_sha256'])
            check_installed_source(source, item, original)
            old = out/digest
            old.mkdir()
            (old/'verified.json').write_bytes(result)
            (old/'source.tar.gz').write_bytes(source)
            catalog['releases'].append(dict(item, current=False))
        digest, sequence = original['previous_manifest'], item['previous_sequence']
    return archive



def stage_archive(source, destination, expected):
    """Reuse the exact archive in the fresh, unpublished assembly directory."""
    with regular(source).open('rb') as original:
        opened = os.fstat(original.fileno())
        try:
            os.link(source, destination, follow_symlinks=False)
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise
            # The previous catalog can live on a different release volume.
            with destination.open('xb') as staged:
                shutil.copyfileobj(original, staged, length=1024**2)
        else:
            require(os.path.samestat(opened, destination.lstat()), 'Previous software archive replaced')
        require(digest_file(destination) == expected, 'Previous software archive changed')
        require(os.path.samestat(opened, regular(source).stat()), 'Previous software archive replaced')


def assemble(args, out):
    check = read(args.verified, args.verification_sha256)
    v = json.loads(check)
    require(v['schema'] == 'synergy-release-manifest-v1-verification'
            and v['release_authenticated'] is True and v['chain_id'] == 9969
            and v['target'] == 'x86_64-unknown-linux-gnu'
            and v['sequence'] > args.previous_sequence >= 0
            and v['minimum_release_sequence'] <= v['sequence']
            and v['previous_manifest'] == args.previous_manifest
            and v['root_policy_sha3_384'] == args.root_policy_sha3_384,
            'APQE verification does not match the selected release')
    require(not v['expires_at_unix_seconds'] or args.verified_at_utc is not None and
            v['published_at_unix_seconds'] <= args.verified_at_utc < v['expires_at_unix_seconds'],
            'Signed validity interval is unverified')
    policy = regular(args.policy).read_bytes()
    require(hashlib.sha3_384(policy).hexdigest() == args.root_policy_sha3_384,
            'Independent APQE policy mismatch')
    signed = args.publication/'release-manifest.cbor'
    signatures = args.publication/'release-manifest-signatures.cbor'
    require(digest_file(signed) == v['manifest_sha256'] and
            digest_file(signatures) == args.signatures_sha256, 'Publisher originals changed')
    master = args.package/'package.json'
    package = json.loads(read(master, v['package_sha256']))
    files = package['files']
    require(package['release_id'] == v['release_id'] and package['architecture'] == 'x86_64'
            and sorted([*files, 'package.json']) == sorted(v['artifact_paths']) and 'package.json' not in files,
            'Signed master descriptor differs')
    g = json.loads(read(args.genesis/'genesis.public.json', args.genesis_sha256))
    selection = g['genesis_selection']
    pin = selection['pinned_bootstrap_input_sha256']
    original = json.loads(read(args.genesis/PINNED, pin))
    require(g['chain_id'] == '9969' and selection['expected_genesis_hex'] == g['genesis_digest_hex']
            and selection['expected_nic_hex'] == g['nic_hex']
            and files[CATALOG] == selection['profile_catalog_sha256'], 'Wrong Genesis selection')
    public = {
        GENESIS: (args.genesis/GENESIS, g['core_sha256']),
        APPROVALS: (args.genesis/APPROVALS, g['approvals_sha256']),
        PINNED: (args.genesis/PINNED, pin),
        CONSTRUCTION: (args.construction, args.construction_sha256),
        CATALOG: (args.genesis/CATALOG, files[CATALOG]),
        BOOTSTRAP: (args.bootstrap, args.bootstrap_sha256),
        **history(args.history)
    }
    source = {
        **public,
        'network/r1/release-manifest.cbor': (signed, v['manifest_sha256']),
        'network/r1/release-manifest-signatures.cbor': (signatures, args.signatures_sha256),
        'lib/apqe/release-root-policy.cbor': (args.policy, sha(policy))
    }
    for key, value in sorted(files.items()):
        if key == 'bin/apqe' or key.startswith('lib/apqe/') and key != CATALOG:
            require(key not in source, 'Duplicate independent trust original')
            source[key] = (args.package/key, value)
    folder = out/v['manifest_sha256']
    folder.mkdir()
    (folder/'verified.json').write_bytes(check)
    source_hash = bundle(folder/'source.tar.gz', source)
    inventory = {k: (args.package/k, value) for k, value in sorted(files.items())}
    supported = registration_operations(read(args.package/'bin/apqe', files['bin/apqe']))
    entry = dict(platform='linux', arch='x86_64', current=True, registration_enabled=supported,
                 package_sha256=v['package_sha256'], publisher_manifest_sha256=v['manifest_sha256'],
                 apqe_sha256=files['bin/apqe'], apqe_report_sha256=files[APQE_REPORT],
                 source_pins={key: value[1] for key, value in public.items()},
                 source_sha256=source_hash, archive_sha256=None,
                 previous_sequence=args.previous_sequence, verified_at_utc=args.verified_at_utc,
                 verification_sha256=args.verification_sha256)
    catalog = dict(chain_id=9969, nic_hex=g['nic_hex'], genesis_digest=g['genesis_digest_hex'],
                   profile_set=original['initial_profile_set_commitment_hex'], releases=[entry])
    previous = retain_installed(args, out, catalog, v)
    if previous is None:
        entry['archive_sha256'] = bundle(folder/'package.tar.gz',
                                         {'package.json': (master, v['package_sha256']), **inventory})
    else:
        # A changed installer does not change this signed universal archive.
        original_archive, archive_hash = previous
        stage_archive(original_archive, folder/'package.tar.gz', archive_hash)
        entry['archive_sha256'] = archive_hash
    data = (json.dumps(catalog, sort_keys=True, separators=(',', ':'))+'\n').encode()
    (out/'catalog.json').write_bytes(data)
    return sha(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('package', 'publication', 'policy', 'genesis', 'construction', 'bootstrap', 'verified', 'output'):
        parser.add_argument('--'+name, required=True, type=Path)
    for name in ('root-policy-sha3-384', 'previous-manifest', 'verification-sha256', 'signatures-sha256',
                 'genesis-sha256', 'bootstrap-sha256', 'construction-sha256'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--previous-sequence', required=True, type=int)
    parser.add_argument('--verified-at-utc', type=int)
    parser.add_argument('--history', type=Path)
    parser.add_argument('--previous-catalog', type=Path,
                        help='Prior verified build catalog for exact installed-origin recovery')
    parser.add_argument('--previous-catalog-sha256')
    args = parser.parse_args()
    require(args.output.is_absolute() and not os.path.lexists(args.output), 'Use a fresh release destination')
    with tempfile.TemporaryDirectory(dir=args.output.parent) as staging:
        pending = Path(staging)/'community-validators'
        pending.mkdir()
        pin = assemble(args, pending)
        pending.rename(args.output)
        print('PORTAL_COMMUNITY_CATALOG_SHA256='+pin)


if __name__ == '__main__':
    main()
