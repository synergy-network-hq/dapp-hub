"""Disposable local provider fixtures; no host, token or network access."""
import base64
from copy import deepcopy
import importlib.util
from pathlib import Path
import os
import tempfile
import types
import unittest
from unittest.mock import patch

CORE = Path(os.environ.get('SYNERGY_NODE_ENGINE_ROOT', '/Volumes/PortableSSD/02-Synergy-Network/10-Consensus/20-Repositories/testnet-9969/01-Core-Protocol/node-platform/tools/linux-node')) / 'vpn_authorization.py'
SOURCE = Path(__file__).resolve().parents[1] / 'src/vpn_renewal_recovery.py'
spec = importlib.util.spec_from_file_location('canonical_provider_fixture', CORE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
r = types.ModuleType('renewal_recovery_fixture')
r.__dict__.update(vars(v))
exec(compile(SOURCE.read_bytes(), str(SOURCE), 'exec'), r.__dict__)


class Provider:
    def __init__(self, key):
        self.keys = {key['id']: deepcopy(key)}
        self.peers = []
        self.calls = []
        self.lose_delete = False
        self.keep_delete = False
        self.lose_post = False
        self.account = 'account1'

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, deepcopy(body)))
        if method == 'GET':
            if path == '/api/accounts':
                return 200, [{'id': self.account}]
            if path == '/api/peers':
                return 200, deepcopy(self.peers)
            if path.startswith('/api/peers/'):
                return 404, None
            if path == '/api/setup-keys':
                return 200, deepcopy(list(self.keys.values()))
            key = self.keys.get(path.removeprefix('/api/setup-keys/'))
            return (200, deepcopy(key)) if key else (404, None)
        if method == 'DELETE':
            if not self.keep_delete:
                self.keys.pop(path.removeprefix('/api/setup-keys/'), None)
            if self.lose_delete:
                raise OSError('fixture lost reply')
            return 204, None
        assert method == 'POST' and path == '/api/setup-keys'
        key = {**body, 'id': 'retry-key', 'used_times': 0,
               'revoked': False, 'key': 'MEMORY-ONLY-RETRY-SECRET'}
        self.keys[key['id']] = key
        if self.lose_post:
            raise OSError('fixture lost POST reply')
        return 201, deepcopy(key)


class RenewalRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1000
        clock = patch.object(r.time, 'time', side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.root = Path(self.temp.name).resolve() / 'vpn'
        self.root.mkdir(mode=0o700)
        self.binding = {'target_sha256': 'a'*64, 'manifest_sha256': 'b'*64,
                        'formation_sha256': 'c'*64,
                        'network_id': 'synergy-posy-canary-20261117', 'chain_id': 99999}
        self.policy = {'version': 1, 'profile': v.CONTROLLED_PROFILE,
            'api_origin': 'https://127.0.0.1:18443',
            'management_origin': 'https://10.0.2.100:8443',
            'account_id': 'account1', 'auto_groups': ['group1'],
            'expires_at': 900, 'ca_sha256': 'e'*64,
            'network_binding': {k: self.binding[k] for k in
                ('network_id', 'chain_id', 'formation_sha256')}}
        self.name = 'nn-' + r._renewal_pin(self.binding)[:60]
        public_key = base64.b64encode(bytes(range(32))).decode()
        provider_pin = r._renewal_pin(self.policy)
        self.intent = {'version': 1, 'binding': self.binding, 'name': self.name,
            'account_id': 'account1', 'peer_ids_before': [], 'created_at': 500,
            'provider_sha256': provider_pin, 'persistent_peer': True}
        self.bound = {'binding': self.binding, 'provider_account_id': 'account1',
            'name': self.name, 'peer_id': 'original-peer', 'ip': '10.69.0.1',
            'hostname': 'validator-03', 'wireguard_public_key': public_key}
        enrollment = {'native_enrollment_verified': True, 'hostname': self.name,
            'management_url': self.policy['management_origin'],
            'overlay_address': '10.69.0.1/16', 'wireguard_public_key': public_key}
        self.preflight = {'schema': 'nodenetwork-vpn-reauthorization-preflight-v1',
            'node_stopped': True, 'daemon_status': 'NeedsLogin',
            'resume_consumed': True, 'resume_audit_count': 1,
            'resume_grant_present': False, 'mutation_performed': False,
            'observed_at': 1000, 'challenge': 'f'*64, 'request_sha256': '1'*64,
            'original_enrollment_sha256': '2'*64,
            'original_server_binding_sha256': '3'*64,
            'binding': self.binding, 'wireguard_public_key': public_key,
            'provider_sha256': provider_pin, 'enrollment': enrollment}
        self.scope = r._renewal_pin({'binding': self.binding, 'enrollment': '2'*64,
                                    'server_binding': '3'*64, 'peer_id': 'original-peer'})
        self.child = self.root / ('renewal-' + self.scope)
        self.child.mkdir(mode=0o700)
        self.issued = {'setup_key_id': 'original-renewal-key', 'name': self.name,
                       'binding': self.binding}
        for directory, name, value in [
            (self.root, 'intent.json', self.intent), (self.root, 'bound.json', self.bound),
            (self.root, 'renewal.json', {'schema': 'nodenetwork-vpn-reauthorization-intent-v1',
                'reauthorization_sha256': self.scope, 'preflight': self.preflight,
                'provider_observation': {'peer_absence_verified': True, 'peer_present': False}}),
            (self.child, 'intent.json', self.intent), (self.child, 'issued.json', self.issued)]:
            v._write_state(directory, name, value)
        self.host = {'schema': 'nodenetwork-vpn-renewal-undispatched-v1',
            'binding': self.binding, 'provider_sha256': provider_pin,
            'reauthorization_sha256': self.scope,
            'request_sha256': r._renewal_pin({'version': 1, 'operation': 'vpn_reauthorize',
                'parameters': {'reauthorization_sha256': self.scope}}),
            'original_enrollment_sha256': '2'*64,
            'original_server_binding_sha256': '3'*64, 'wireguard_public_key': public_key,
            **{k: True for k in ('no_record', 'no_staged_input', 'no_grant',
                'no_audit', 'node_stopped', 'identity_preserved')},
            'mutation_performed': False, 'observed_at': 1000, 'challenge': '4'*64}
        self.provider = Provider({'id': self.issued['setup_key_id'], 'name': self.name,
            'type': 'one-off', 'usage_limit': 1, 'ephemeral': False,
            'auto_groups': ['group1'], 'used_times': 0, 'revoked': False})

    def call(self, name, host=None):
        return getattr(r, name)(self.root, self.policy, self.provider, self.binding,
                                self.host if host is None else host)

    def mutations(self, method):
        return [call for call in self.provider.calls if call[0] == method]

    def test_inspection_is_get_only_and_does_not_write(self):
        before = {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob('*.json')}
        report = self.call('inspect_renewal_unused')
        self.assertTrue(report['setup_key_present'] and report['unused_verified'])
        self.assertFalse(report['mutation_performed'] or report['cancellation_pending'])
        self.assertTrue(all(c[0] == 'GET' for c in self.provider.calls))
        self.assertEqual(before, {p.relative_to(self.root): p.read_bytes() for p in self.root.rglob('*.json')})
        self.assertEqual(r.renewal_child(self.root, self.scope), self.child)

    def test_cancel_stable_lost_ack_and_fresh_reobservation_delete_once(self):
        self.provider.lose_delete = True
        with self.assertRaises(OSError):
            self.call('cancel_renewal_unused')
        self.assertTrue((self.child / 'cancel-unused-intent.json').exists())
        self.provider.lose_delete = False
        self.now += 1
        host = {**self.host, 'observed_at': self.now, 'challenge': '5'*64}
        proof = self.call('cancel_renewal_unused', host)
        self.assertEqual(proof, self.call('cancel_renewal_unused', {**host, 'challenge': '6'*64}))
        self.assertEqual(len(self.mutations('DELETE')), 1)
        self.assertNotIn('observed_at', proof)
        self.assertNotIn('challenge', proof)

    def test_uncertain_delete_with_surviving_key_never_replays(self):
        self.provider.lose_delete = self.provider.keep_delete = True
        with self.assertRaises(OSError):
            self.call('cancel_renewal_unused')
        self.provider.lose_delete = False
        with self.assertRaisesRegex(ValueError, 'will not be repeated'):
            self.call('cancel_renewal_unused')
        self.assertEqual(len(self.mutations('DELETE')), 1)
        self.assertFalse((self.child / 'cancelled-unused.json').exists())

    def test_absence_without_zero_use_fence_cannot_authorize_retry(self):
        self.provider.keys.clear()
        report = self.call('inspect_renewal_unused')
        self.assertTrue(report['setup_key_absent'])
        self.assertFalse(report['unused_verified'])
        with self.assertRaises(ValueError):
            self.call('cancel_renewal_unused')
        self.assertFalse(self.mutations('DELETE'))

    def test_same_key_retry_preserves_original_and_reserves_only_one_post(self):
        original = (self.root / 'renewal.json').read_bytes()
        proof = self.call('cancel_renewal_unused')
        public, secret = r.retry_renewal_prepare(self.root, self.policy, self.provider,
                            self.binding, self.preflight, self.host)
        self.assertEqual(secret, 'MEMORY-ONLY-RETRY-SECRET')
        self.assertEqual(public['binding'], self.binding)
        self.assertEqual(public['reauthorization_sha256'], self.scope)
        child = r.renewal_child(self.root, self.scope)
        self.assertEqual(child, self.child / ('retry-' + r._renewal_pin(proof)))
        self.assertEqual((self.root / 'renewal.json').read_bytes(), original)
        self.assertEqual(len(self.mutations('POST')), 1)
        self.assertFalse(self.mutations('POST')[0][2]['ephemeral'])
        with self.assertRaises(ValueError):
            r.retry_renewal_prepare(self.root, self.policy, self.provider,
                                  self.binding, self.preflight, self.host)
        self.assertEqual(len(self.mutations('POST')), 1)
        for path in self.root.rglob('*.json'):
            self.assertNotIn(secret, path.read_text())

    def test_lost_retry_post_or_reservation_crash_never_reposts(self):
        self.call('cancel_renewal_unused')
        self.provider.lose_post = True
        with self.assertRaises(OSError):
            r.retry_renewal_prepare(self.root, self.policy, self.provider,
                                  self.binding, self.preflight, self.host)
        self.assertTrue((self.child / 'renewal-retry.json').exists())
        self.provider.keys.clear()  # Even later provider absence cannot reset the fence.
        with self.assertRaises(ValueError):
            r.retry_renewal_prepare(self.root, self.policy, self.provider,
                                  self.binding, self.preflight, self.host)
        self.assertEqual(len(self.mutations('POST')), 1)

    def test_retry_resolver_rejects_foreign_terminal_and_marker(self):
        self.call('cancel_renewal_unused')
        r.retry_renewal_prepare(self.root, self.policy, self.provider,
                               self.binding, self.preflight, self.host)
        path = self.child / 'renewal-retry.json'
        original = path.read_bytes()
        marker = v._read_state(self.child, path.name)
        path.write_bytes(v.encode({**marker, 'child': '../foreign'}))
        with self.assertRaises(ValueError):
            r.renewal_child(self.root, self.scope)
        path.write_bytes(original)
        terminal = self.child / 'cancelled-unused.json'
        proof = v._read_state(self.child, terminal.name)
        terminal.write_bytes(v.encode({**proof, 'account_id': 'foreign'}))
        with self.assertRaises(ValueError):
            r.renewal_child(self.root, self.scope)

    def test_freshness_is_rechecked_at_the_actual_provider_mutation(self):
        real = self.provider
        def delayed(method, path, body=None):
            response = real(method, path, body)
            if method == 'GET' and path.endswith('/original-renewal-key'):
                self.now = 1121
            return response
        with self.assertRaises(ValueError):
            r.cancel_renewal_unused(self.root, self.policy, delayed, self.binding, self.host)
        self.assertFalse(self.mutations('DELETE'))
        self.now = 1000
        self.call('cancel_renewal_unused')
        accounts = 0
        def delayed_post(method, path, body=None):
            nonlocal accounts
            if method == 'GET' and path == '/api/accounts':
                accounts += 1
                # _context original+renewal, fresh Reauthorization, retry.prepare.
                if accounts == 4:
                    self.now = 1121
            return real(method, path, body)
        with self.assertRaises(ValueError):
            r.retry_renewal_prepare(self.root, self.policy, delayed_post,
                                   self.binding, self.preflight, self.host)
        self.assertFalse(self.mutations('POST'))

    def test_foreign_stale_used_ephemeral_and_ambiguous_states_fail_before_delete(self):
        for field, value in [('used_times', 1), ('ephemeral', True),
                             ('auto_groups', ['foreign']), ('name', 'foreign')]:
            with self.subTest(field=field):
                old = deepcopy(self.provider.keys)
                self.provider.keys['original-renewal-key'][field] = value
                with self.assertRaises(ValueError):
                    self.call('cancel_renewal_unused')
                self.provider.keys = old
        for field, value in [('observed_at', 879), ('observed_at', 1001),
                             ('no_audit', False), ('wireguard_public_key', 'foreign'),
                             ('provider_sha256', '0'*64), ('request_sha256', '0'*64),
                             ('extra', True)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.call('cancel_renewal_unused', {**self.host, field: value})
        self.provider.account = 'foreign'
        with self.assertRaises(ValueError):
            self.call('cancel_renewal_unused')
        self.assertFalse(self.mutations('DELETE'))

    def test_matching_peer_and_original_bound_renewal_are_not_unused(self):
        self.provider.peers = [{'id': 'foreign-peer', 'name': self.name}]
        with self.assertRaises(ValueError):
            self.call('cancel_renewal_unused')
        self.provider.peers = []
        v._write_state(self.child, 'bound.json', {})
        with self.assertRaises(ValueError):
            self.call('cancel_renewal_unused')
        self.assertFalse(self.mutations('DELETE'))

    def test_concurrent_cancellation_and_symlink_fences_fail_closed(self):
        import fcntl
        import os
        fd = os.open(self.child, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.call('cancel_renewal_unused')
        finally:
            os.close(fd)
        (self.child / 'cancel-unused-intent.json').symlink_to('missing')
        with self.assertRaises(OSError):
            self.call('cancel_renewal_unused')
        self.assertFalse(self.mutations('DELETE'))


if __name__ == '__main__':
    unittest.main()
