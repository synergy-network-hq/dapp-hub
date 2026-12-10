"""Read-only proof for an unconsumed start on an existing managed RPC gateway."""

import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path


ROOT = Path('/opt/synergy')
CONTROL = ROOT / 'tmp/controller'
RELAY = 'synergy-canary-rpc-relay.service'
UNIT = Path('/etc/systemd/system') / RELAY
PIN = re.compile(r'[a-f0-9]{64}')
REQUEST = hashlib.sha256(b'{"operation":"start","parameters":{},"version":1}').hexdigest()


def require(condition):
    if not condition:
        raise ValueError('Original gateway start remains uncertain')


def read(path, maximum):
    require(path.resolve(strict=True) == path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as source:
        metadata = os.fstat(source.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0
                and not metadata.st_mode & 0o022 and 0 < metadata.st_size <= maximum)
        data = source.read(maximum + 1)
        require(len(data) == metadata.st_size)
        return data


def audit_has_no_start(data):
    lines = data.splitlines()
    require(0 < len(lines) <= 4096)
    for line in lines:
        row = json.loads(line)
        require(set(row) == {'operation', 'request_sha256', 'time'}
                and isinstance(row['operation'], str) and PIN.fullmatch(row['request_sha256'])
                and type(row['time']) is int and row['time'] >= 0)
        require(row['operation'] != 'start' and row['request_sha256'] != REQUEST)


def observe(wire):
    require(os.geteuid() == 0 and set(wire) == {'request_sha256', 'manifest_sha256',
            'initial_sha256', 'authorization_sha256', 'challenge'})
    require(all(isinstance(value, str) and PIN.fullmatch(value) for value in wire.values()))
    require(wire['request_sha256'] == REQUEST and ROOT.resolve(strict=True) == ROOT)
    fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        manifest = hashlib.sha256(read(ROOT / 'package.json', 1024 * 1024)).hexdigest()
        receipt = json.loads(read(ROOT / 'installation.json', 1024 * 1024))
        policy = json.loads(read(CONTROL / 'policy.json', 1024 * 1024))
        require(manifest == wire['manifest_sha256'] == receipt['package_sha256']
                and receipt['root'] == str(ROOT) and receipt['role'] == 'rpc_gateway'
                and receipt['gateway_commissioned'] is True
                and policy['engineering_initial_authorization_sha256'] == wire['initial_sha256']
                and policy['engineering_authorization']['sha256'] == wire['authorization_sha256'])
        grant = CONTROL / 'grants' / (REQUEST + '.json')
        require(not os.path.lexists(grant))
        audit_has_no_start(read(CONTROL / 'audit.jsonl', 1024 * 1024))
        plan = json.loads(read(ROOT / 'evidence/host-integrations.json', 65536))
        installed_unit = UNIT.resolve(strict=True)
        require(installed_unit in (UNIT, ROOT / 'systemd' / RELAY)
                and plan['root'] == str(ROOT) and str(UNIT) in plan['paths']
                and hashlib.sha256(read(installed_unit, 65536)).hexdigest() == plan['sha256'][str(UNIT)])
        state = subprocess.run(['/usr/bin/systemctl', 'show', '--no-pager',
            '--property=LoadState,FragmentPath,DropInPaths,ActiveState,MainPID,Job', RELAY],
            capture_output=True, check=True, text=True, timeout=6)
        require(len(state.stdout) <= 65536 and not state.stderr)
        fields = dict(line.split('=', 1) for line in state.stdout.splitlines())
        require(fields['LoadState'] == 'loaded' and fields['FragmentPath'] == str(UNIT)
                and fields['DropInPaths'] == '' and fields['ActiveState'] in ('inactive', 'failed')
                and fields['MainPID'] == '0' and fields.get('Job', '') in ('', '0'))
        return {**wire, 'schema': 'nodenetwork-gateway-start-not-applied-v1',
                'not_applied': True, 'mutation_performed': False}
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        wire = sys.stdin.buffer.read(4097)
        require(len(wire) <= 4096)
        print(json.dumps(observe(json.loads(wire)), separators=(',', ':')))
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError):
        sys.exit(1)
