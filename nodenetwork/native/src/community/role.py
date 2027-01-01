"""Finite role-account bridge embedded in the native client.

Only the authenticated host session can invoke it. No paths, Python source,
credentials, or program arguments are selected by the renderer. The private
approval frame remains unread on fd 0 for the installed APQE executable.
"""
import base64
import contextlib
import fcntl
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import pwd
import re
import signal
import stat
import sys
import tarfile
import tempfile


def require(condition):
    if not condition:
        raise ValueError("installation or authenticated operation differs")


def read_exact(size):
    chunks = bytearray()
    while len(chunks) < size:
        block = os.read(0, min(size-len(chunks), 1024*1024))
        require(block)
        chunks.extend(block)
    return bytes(chunks)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checksummed(file):
    digest = hashlib.sha256()
    for block in iter(lambda: file.read(1024*1024), b""):
        digest.update(block)
    file.seek(0)
    return digest.hexdigest()


def data(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf8")


def emit(value):
    sys.stdout.buffer.write(data(value))
    sys.stdout.buffer.flush()


@contextlib.contextmanager
def member(path, pin=None):
    require(path.resolve(strict=True) == path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as file:
        held = os.fstat(file.fileno())
        require(stat.S_ISREG(held.st_mode) and held.st_uid in (0, os.geteuid())
                and not held.st_mode & 0o022 and os.path.samestat(held, path.lstat()))
        if pin is not None:
            require(checksummed(file) == pin)
        yield file


def public(path, pin=None):
    with member(path, pin) as file:
        require(os.fstat(file.fileno()).st_size <= 16 * 1024 * 1024)
        return json.load(file)


def scope():
    user = pwd.getpwuid(os.geteuid())
    require(os.getuid() == user.pw_uid != 0)
    home = Path(user.pw_dir)
    require(home.is_absolute() and home.resolve(strict=True) == home)
    root = home / "synergy"
    # An installation at the native system root is relevant only when
    # retained by this same role. Never adopt another user's installation.
    existing = []
    for path in (root, Path("/opt/synergy")):
        try:
            attrs = path.lstat()
        except (FileNotFoundError, PermissionError):
            continue
        if attrs.st_uid == user.pw_uid and os.path.lexists(path / "installation.json"):
            existing.append(path)
    require(len(set(existing)) <= 1)
    if existing:
        root = existing[0]
    for path in root.parents:
        check = path.lstat()
        require(stat.S_ISDIR(check.st_mode) and check.st_uid in (0, user.pw_uid)
                and (not check.st_mode & 0o022 or (check.st_uid == 0 and check.st_mode & stat.S_ISVTX)))
    if os.path.lexists(root):
        check = root.lstat()
        require(stat.S_ISDIR(check.st_mode) and check.st_uid == user.pw_uid and not check.st_mode & 0o022)
    return user, home, root


GENESIS = ("config/genesis/genesis.cbor", "config/genesis/genesis-auth.cbor",
           "network/r1/pinned-bootstrap.json", "network/r1/genesis-construction-input.json",
           "lib/apqe/r1-profile-catalog.cbor")


REGISTRATION = Path("network/r1/registration-source")


def network_member(path):
    key = path.as_posix()
    if key in ("network/r1/service-transport-upgrade.cbor", "network/r1/service-transport-upgrade-history.json"):
        return True
    if key.startswith("network/r1/service-history/"):
        pieces = key.split("/", 4)
        if len(pieces) != 5 or not re.fullmatch("[0-9a-f]{64}", pieces[3]):
            return False
        key = pieces[4]
    # Owner-authorized transitions carry a detached public software release.
    # Core authenticates these originals for both current and prior actions.
    return (key in ("package.json", "lib/apqe/r1-execution-selection.cbor", "lib/apqe/r1-execution-catalog.cbor",
                    "network/r1/release-manifest.cbor", "network/r1/release-manifest-signatures.cbor",
                    "lib/apqe/release-root-policy.cbor")
            or re.fullmatch(r"lib/apqe/processing-[a-zA-Z0-9_.-]+", key) is not None)


def network_inventory(directory):
    files = {}
    for path in directory.rglob("*"):
        relative = path.relative_to(directory)
        require(not path.is_symlink())
        if not path.is_dir():
            require(network_member(relative))
            with member(path) as file:
                files[relative.as_posix()] = checksummed(file)
    require("package.json" in files and "network/r1/service-transport-upgrade.cbor" in files)
    return files


def sync(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def retain_history(source, root, pins):
    # This public proof tree has its own package descriptor. It cannot
    # overwrite the master, any private keys or an existing publication.
    if not pins:
        # Initial activation is authenticated by Genesis itself. Do not
        # synthesize an empty successor or replace any retained history.
        require(not os.path.lexists(source / REGISTRATION))
        return
    require(network_inventory(source / REGISTRATION) == pins)
    final = root / REGISTRATION
    require(final.parent.resolve(strict=True) == final.parent)
    lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if os.path.lexists(final):
            require(final.is_dir() and not final.is_symlink() and network_inventory(final) == pins)
            return
        with tempfile.TemporaryDirectory(prefix=".registration-", dir=final.parent) as temporary:
            stage = Path(temporary) / "verified"
            stage.mkdir(mode=0o700)
            for name, expected in pins.items():
                path = stage / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with member(source / REGISTRATION / name, expected) as old, path.open("xb") as new:
                    for block in iter(lambda: old.read(1024*1024), b""):
                        new.write(block)
                    new.flush()
                    os.fsync(new.fileno())
            require(network_inventory(stage) == pins)
            for child in stage.rglob("*"):
                if child.is_dir():
                    sync(child)
            sync(stage)
            stage.rename(final)
            sync(final.parent)
    finally:
        os.close(lock)


def probe(root, commissioned=None):
    if not os.path.lexists(root/"installation.json"):
        return None, False
    receipt = public(root/"installation.json")
    held = root.lstat()
    require(receipt["root"] == str(root) and receipt["root_identity"] == [held.st_dev, held.st_ino]
            and receipt["role"] == "validator" and receipt["network_id"] == "synergy-testnet"
            and receipt["chain_id"] == 9969)
    descriptor = public(root/"package.json", receipt["package_sha256"])
    require(descriptor["release_id"] == receipt["release_id"])
    files = descriptor["files"]
    selected = dict(chain_id=9969, role="validator", release_id=receipt["release_id"],
                    package_sha256=receipt["package_sha256"], apqe_sha256=files["bin/apqe"],
                    apqe_report_sha256=files["lib/apqe/build-report.json"],
                    publisher_manifest_sha256=receipt["canonical_release_manifest_sha256"])
    config = public(root/"tmp/controller/policy.json")
    retained = config.get("validator_commissioning_files", {})
    # Only the five public Genesis pins are relevant to this pre-address
    # operation. The native APQE owner verifies their originals before use.
    require(isinstance(retained, dict))
    if commissioned is not None:
        for name in GENESIS:
            if name in retained:
                require(isinstance(retained[name], str) and re.fullmatch("[0-9a-f]{64}", retained[name]))
                commissioned[name] = retained[name]
    ready = all(name in retained and (root/name).is_file() for name in GENESIS)
    return selected, ready


def transfer(folder, tag, length, expected):
    path = folder/tag
    digest = hashlib.sha256()
    with path.open('xb') as out:
        while length:
            block = read_exact(min(length, 1024*1024))
            length -= len(block)
            digest.update(block)
            out.write(block)
    require(digest.hexdigest() == expected)
    return path


def provision_source(archive, source):
    source.mkdir(mode=0o700)
    with tarfile.open(archive, "r|gz") as stream:
        for item in stream:
            relative = PurePosixPath(item.name)
            require(not relative.is_absolute() and '..' not in relative.parts
                    and item.name == relative.as_posix())
            path = source / relative
            if item.isdir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            require(item.isfile() and not item.issparse())
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with stream.extractfile(item) as incoming, path.open('xb') as out:
                for block in iter(lambda: incoming.read(1024*1024), b""):
                    out.write(block)
            require(path.stat().st_size == item.size)
            path.chmod(0o700 if item.name == 'bin/apqe' else 0o600)


def install(home, root, control):
    expectation = control["release"]
    # The program receives a verified independent release archive, never a
    # candidate-supplied executable or path. Extract regular originals only.
    with tempfile.TemporaryDirectory(prefix=".synergy-receive-", dir=home) as work:
        directory = Path(work)
        source = directory / "source"
        independent = transfer(directory, "originals.tgz", control["source_length"], control["source_sha256"])
        provision_source(independent, source)
        path = source/"tools/bootstrap.py"
        with member(path, control["bootstrap_sha256"]) as handle:
            spec = importlib.util.spec_from_file_location("bootstrap", path)
            bootstrap = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = bootstrap
            exec(compile(handle.read(), str(path), "exec"), bootstrap.__dict__)
        prior = {}
        old, _ = probe(root, prior)
        if old is not None:
            require(old == expectation and all(control["genesis_pins"].get(k)==v for k,v in prior.items()))
            name = public(root/"installation.json")["node_name"]
        else:
            name = "validator"
        header = dict(release_id=expectation["release_id"], manifest_sha256=expectation["package_sha256"],
                      network_id="synergy-testnet", chain_id=9969, node_name=name)
        selection = data(dict(header, role="validator", root=str(root)))
        verification = base64.b64decode(control["verification"], validate=True)
        pins = control["genesis_pins"]
        require(set(pins) == set(GENESIS))
        originals = {}
        for name in GENESIS:
            with member(source/name, pins[name]) as original:
                originals[name] = original.read()
        if old is not None:
            policy = public(root/"tmp/controller/policy.json")
            retained = policy.get("validator_commissioning_files", {})
            if all(retained.get(key) == value for key, value in pins.items()):
                for name, expected in pins.items():
                    with member(root/name, expected):
                        pass
                retain_history(source, root, control["registration_pins"])
                installed, ready = probe(root)
                require(installed == expectation and ready)
                emit({"installed":installed, "ready":ready})
                return
        package = None
        if control["archive_length"]:
            package = transfer(directory, "release.tgz", control["archive_length"], control["archive_sha256"])
        # A detached, finite authenticated receive may finish even if the
        # operator closes the view. The installed owner retains its lock and
        # handles interrupted delivery under the same verified selection.
        signal.signal(signal.SIGHUP, signal.SIG_IGN)

        def archive(release_id, publisher_digest, package_digest):
            require(package is not None and release_id == expectation["release_id"]
                    and publisher_digest == expectation["publisher_manifest_sha256"]
                    and package_digest == expectation["package_sha256"])
            return gzip.open(package, "rb")

        result = bootstrap.receive_native_role(
            io.BytesIO(data(dict(header, version=1)) + b"\n"), open_archive=archive,
            source=source, selection=selection, selection_sha256=sha(selection),
            verification=verification, verification_sha256=sha(verification),
            verifier_sha256=expectation["apqe_sha256"], report_sha256=expectation["apqe_report_sha256"],
            root_policy_sha3_384=control["root_policy_sha3_384"],
            manifest_sha256=expectation["publisher_manifest_sha256"],
            previous_manifest_sha256=control["previous_manifest_sha256"],
            previous_sequence=control["previous_sequence"], minimum_release_sequence=control["minimum_release_sequence"],
            verified_at_utc=control["verified_at_utc"], genesis_pins=pins, genesis_originals=originals,
            require_direct_receipt=False)
        require(result["softwareInstalled"] is True and result["manifestSha256"] == header["manifest_sha256"])
        retain_history(source, root, control["registration_pins"])
        installed, ready = probe(root)
        require(installed == expectation and ready)
        emit({"installed": installed, "ready": ready})


def invoke(root, operation, expected, genesis_pins):
    require(operation in ("provision.start", "provision.status"))
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    with contextlib.ExitStack() as holds:
        holds.callback(os.close, descriptor)
        fcntl.flock(descriptor, fcntl.LOCK_SH)
        commissioned = {}
        installed, ready = probe(root, commissioned)
        require(installed == expected and ready and commissioned == genesis_pins)
        verifier = holds.enter_context(member(root/"bin/apqe", expected["apqe_sha256"]))
        report = public(root/"lib/apqe/build-report.json", expected["apqe_report_sha256"])
        require(report["validation"] is False and report["entropy_failure_test"] is False)
        files = public(root/"package.json", expected["package_sha256"])["files"]
        for variant in ("mldsa65", "mldsa87", "mlkem1024"):
            name = "libaegis" + variant + ".so"
            row, = [r for r in report["artifacts"] if r["variant"] == variant]
            relative = "lib/apqe/" + name
            require(row["path"] == name and files[relative] == row["sha256"])
            holds.enter_context(member(root/relative, row["sha256"]))
        require(os.path.samestat(os.fstat(descriptor), root.lstat()))
        os.fchdir(descriptor)
        # Launch the verified inode, never re-open its pathname for execution.
        # Translated Linux needs the read-only executable descriptor across
        # execveat to resolve current_exe to the authenticated installation.
        # All provider and directory handles remain close-on-exec.
        executable = verifier.fileno()
        require(os.path.samestat(os.fstat(executable), (root/"bin/apqe").lstat()))
        os.set_inheritable(executable, True)
        os.execve(executable, [str(root/"bin/apqe"), operation, str(root)], {})


def scope_digest(user, home, root):
    host = []
    for path in [Path("/etc/machine-id"), *sorted(Path("/etc/ssh").glob("ssh_host_*_key.pub"))]:
        try:
            with member(path) as file:
                host.append(checksummed(file))
        except (OSError, ValueError):
            continue
    return sha(data([user.pw_uid, user.pw_name, str(root), home.stat().st_dev, home.stat().st_ino, host]))


def main():
    os.umask(0o077)
    size = int.from_bytes(read_exact(4), "big")
    require(0 < size <= 4*1024*1024)
    control = json.loads(read_exact(size))
    user, home, root = scope()
    require(control["account"] is None or user.pw_name == control["account"])
    if control["action"] == "probe":
        try:
            commissioned = {}
            installed, ready = probe(root, commissioned)
        except (KeyError, ValueError, OSError, TypeError):
            emit({"condition_code": "INSTALLED_MISMATCH"})
            return
        emit(dict(platform=sys.platform, arch=platform.machine(), installed=installed, ready=ready, role_root=str(root),
                  genesis_pins=commissioned,
                  history=(root/REGISTRATION/"package.json").is_file() and (
                  root/REGISTRATION/"network/r1/service-transport-upgrade.cbor").is_file(),
                  scope=scope_digest(user, home, root)))
        return
    require(control["scope"] == scope_digest(user, home, root))
    if control["action"] == "install":
        install(home, root, control)
    else:
        invoke(root, control["action"], control["release"], control["genesis_pins"])


if __name__ == "__main__":
    main()
