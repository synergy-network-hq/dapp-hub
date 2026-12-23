"""App-only recovery of one issued, provably undispatched validator renewal.

Executed after the authenticated canonical vpn_authorization.py in its namespace.
No token, setup secret, host mutation or provider issuance authority is persisted.
"""
import base64
import fcntl
import hashlib
import os
from pathlib import Path
import stat
import time


_RENEWAL_HOST_FIELDS = {
    'schema', 'binding', 'provider_sha256', 'reauthorization_sha256',
    'request_sha256', 'original_enrollment_sha256',
    'original_server_binding_sha256', 'wireguard_public_key', 'no_record',
    'no_staged_input', 'no_grant', 'no_audit', 'node_stopped',
    'identity_preserved', 'mutation_performed', 'observed_at', 'challenge',
}
_RENEWAL_CANCEL_FORMAT = 'nodenetwork-vpn-renewal-unused-cancellation-v1'
_RENEWAL_CANCEL_FIELDS = {
    'format', 'binding', 'provider_sha256', 'account_id',
    'reauthorization_sha256', 'request_sha256', 'original_enrollment_sha256',
    'original_server_binding_sha256', 'wireguard_public_key', 'setup_key_id',
    'name', 'intent_sha256', 'unused_verified', 'setup_key_absent',
    'peer_absence_verified',
}


def _renewal_pin(value):
    return hashlib.sha256(encode(value)).hexdigest()


def _renewal_directory(path):
    path = Path(path)
    for parent in (path, *path.parents):
        require(not parent.is_symlink(), 'Renewal state ancestry contains a link')
    meta = path.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
            and not meta.st_mode & 0o077, 'Private native renewal state required')
    return path


def _renewal_present(path):
    # A dangling link is never mistaken for an absent fence.
    return path.exists() or path.is_symlink()


def _renewal_public_key(value):
    try:
        raw = base64.b64decode(value, validate=True)
        return len(raw) == 32 and base64.b64encode(raw).decode() == value
    except (ValueError, TypeError):
        return False


def _renewal_fresh(proof):
    require(type(proof.get('observed_at')) is int
            and 0 <= time.time() - proof['observed_at'] <= 120,
            'Native renewal proof expired before provider mutation')


def _renewal_cancel_shape(proof):
    require(isinstance(proof, dict) and set(proof) == _RENEWAL_CANCEL_FIELDS
            and proof['format'] == _RENEWAL_CANCEL_FORMAT
            and all(pin(proof[k]) for k in ('provider_sha256',
                'reauthorization_sha256', 'request_sha256', 'intent_sha256',
                'original_enrollment_sha256', 'original_server_binding_sha256'))
            and _renewal_public_key(proof['wireguard_public_key'])
            and identifier(proof['setup_key_id']) and identifier(proof['account_id'])
            and isinstance(proof['binding'], dict)
            and proof['name'] == 'nn-' + _renewal_pin(proof['binding'])[:60]
            and proof['request_sha256'] == _renewal_pin({'version': 1,
                'operation': 'vpn_reauthorize', 'parameters': {
                    'reauthorization_sha256': proof['reauthorization_sha256']}})
            and all(proof[k] is True for k in ('unused_verified',
                'setup_key_absent', 'peer_absence_verified')),
            'Exact renewal cancellation proof required')
    return proof


def renewal_child(directory, scope):
    """Select only the original child or its single fenced retry; no writes."""
    require(pin(scope), 'Exact renewal scope required')
    directory = _renewal_directory(directory)
    original = _renewal_directory(directory / ('renewal-' + scope))
    marker = original / 'renewal-retry.json'
    if not _renewal_present(marker):
        return original
    proof = _renewal_cancel_shape(_read_state(original, 'cancelled-unused.json'))
    require(_read_state(original, 'cancel-unused-intent.json') == proof,
            'Retry cancellation fence differs')
    intent = _read_state(original, 'intent.json')
    issued = _read_state(original, 'issued.json')
    meta = _read_state(directory, 'renewal.json')
    preflight = meta['preflight']
    require(meta['schema'] == 'nodenetwork-vpn-reauthorization-intent-v1'
            and meta['reauthorization_sha256'] == proof['reauthorization_sha256'] == scope
            and proof['intent_sha256'] == _renewal_pin(intent)
            and proof['provider_sha256'] == intent['provider_sha256'] == preflight['provider_sha256']
            and proof['account_id'] == intent['account_id']
            and proof['binding'] == intent['binding'] == issued['binding'] == preflight['binding']
            and proof['name'] == intent['name'] == issued['name']
            and proof['setup_key_id'] == issued['setup_key_id']
            and all(proof[k] == preflight[k] for k in
                ('original_enrollment_sha256', 'original_server_binding_sha256', 'wireguard_public_key')),
            'Retry cancellation differs from original renewal records')
    cancellation = _renewal_pin(proof)
    expected = {'schema': 'nodenetwork-vpn-renewal-retry-v1',
                'reauthorization_sha256': scope, 'cancellation_sha256': cancellation,
                'binding': proof['binding'], 'child': 'retry-' + cancellation}
    require(proof['reauthorization_sha256'] == scope
            and _read_state(original, 'renewal-retry.json') == expected,
            'Renewal retry reservation differs')
    child = original / expected['child']
    if _renewal_present(child):
        _renewal_directory(child)
    # A reservation without a child is uncertain, never permission to issue.
    return child


def _renewal_context(directory, policy, request, binding, hostproof):
    directory = _renewal_directory(directory)
    require(policy.get('profile') == CONTROLLED_PROFILE,
            'Only persistent validator renewal recovery is supported')
    require(isinstance(hostproof, dict) and set(hostproof) == _RENEWAL_HOST_FIELDS
            and hostproof['schema'] == 'nodenetwork-vpn-renewal-undispatched-v1'
            and all(hostproof[k] is True for k in ('no_record', 'no_staged_input',
                'no_grant', 'no_audit', 'node_stopped', 'identity_preserved'))
            and hostproof['mutation_performed'] is False
            and type(hostproof['observed_at']) is int
            and 0 <= time.time() - hostproof['observed_at'] <= 120
            and all(pin(hostproof[k]) for k in ('challenge', 'provider_sha256',
                'reauthorization_sha256', 'request_sha256',
                'original_enrollment_sha256', 'original_server_binding_sha256'))
            and _renewal_public_key(hostproof['wireguard_public_key']),
            'Fresh exact native undispatched renewal proof required')

    def get_only(method, path, body=None):
        require(method == 'GET' and body is None, 'Renewal observation is GET-only')
        return request(method, path)

    old = Authorization(directory, policy, get_only, cleanup_action='inspect')
    intent, bound = old._read('intent.json'), old._read('bound.json')
    meta = _read_state(directory, 'renewal.json')
    require(isinstance(meta, dict) and set(meta) == {'schema',
                'reauthorization_sha256', 'preflight', 'provider_observation'}
            and meta['schema'] == 'nodenetwork-vpn-reauthorization-intent-v1',
            'Original renewal metadata differs')
    preflight = meta['preflight']
    scope = _renewal_pin({'binding': intent['binding'],
        'enrollment': preflight['original_enrollment_sha256'],
        'server_binding': preflight['original_server_binding_sha256'],
        'peer_id': bound['peer_id']})
    request_pin = _renewal_pin({'version': 1, 'operation': 'vpn_reauthorize',
                              'parameters': {'reauthorization_sha256': scope}})
    require(scope == meta['reauthorization_sha256'] == hostproof['reauthorization_sha256']
            and request_pin == hostproof['request_sha256']
            and binding == intent['binding'] == bound['binding'] == preflight['binding'] == hostproof['binding']
            and hostproof['provider_sha256'] == intent['provider_sha256'] == preflight['provider_sha256']
            and hostproof['wireguard_public_key'] == bound['wireguard_public_key'] == preflight['wireguard_public_key']
            and all(hostproof[k] == preflight[k] for k in
                ('original_enrollment_sha256', 'original_server_binding_sha256'))
            and meta['provider_observation'].get('peer_absence_verified') is True
            and meta['provider_observation'].get('peer_present') is False,
            'Renewal recovery differs from original native/provider scope')
    require(old.observe_bound_peer(preflight['enrollment'])['peer_absence_verified'] is True,
            'Original peer reappeared; renewal recovery refused')
    original = _renewal_directory(directory / ('renewal-' + scope))
    flow = Authorization(original, policy, get_only, cleanup_action='revoke')
    flow._account('revoke')
    renewed, issued = flow._read('intent.json'), flow._read('issued.json')
    require(renewed['binding'] == binding and renewed.get('persistent_peer') is True
            and renewed['name'] == 'nn-' + _renewal_pin(binding)[:60]
            and issued == {'setup_key_id': issued.get('setup_key_id'),
                'name': renewed['name'], 'binding': binding}
            and identifier(issued['setup_key_id'])
            and not any(_renewal_present(original / name) for name in
                ('bound.json', 'revoke-intent.json', 'retire-intent.json', 'retired.json'))
            and not _renewal_present(directory / 'current-authorization.json'),
            'Original issued renewal is bound or has conflicting lifecycle state')
    proof = _renewal_cancel_shape({'format': _RENEWAL_CANCEL_FORMAT,
        'binding': binding, 'provider_sha256': renewed['provider_sha256'],
        'account_id': renewed['account_id'], 'reauthorization_sha256': scope,
        'request_sha256': request_pin, 'setup_key_id': issued['setup_key_id'],
        'name': renewed['name'], 'intent_sha256': _renewal_pin(renewed),
        'original_enrollment_sha256': hostproof['original_enrollment_sha256'],
        'original_server_binding_sha256': hostproof['original_server_binding_sha256'],
        'wireguard_public_key': hostproof['wireguard_public_key'],
        'unused_verified': True, 'setup_key_absent': True, 'peer_absence_verified': True})
    return flow, renewed, issued, proof


def _renewal_observe(flow, intent, issued, proof):
    peers = flow._list('peers')
    require(not any(peer.get('name') == intent['name']
                or peer.get('key') == proof['wireguard_public_key']
                or peer.get('wireguard_public_key') == proof['wireguard_public_key']
                for peer in peers), 'Matching peer prevents unused renewal recovery')
    keys = [key for key in flow._list('setup-keys') if key.get('name') == intent['name']
            or str(key.get('id')) == issued['setup_key_id']]
    code, key = flow.request('GET', '/api/setup-keys/' + issued['setup_key_id'])
    require(code in (200, 404), 'Original renewal key lookup failed')
    pending = _renewal_present(flow.directory / 'cancel-unused-intent.json')
    terminal = _renewal_present(flow.directory / 'cancelled-unused.json')
    if pending:
        require(flow._read('cancel-unused-intent.json') == proof, 'Renewal cancellation fence differs')
    if terminal:
        require(pending and flow._read('cancelled-unused.json') == proof,
                'Renewal cancellation terminal differs')
    if code == 200:
        require(not terminal and len(keys) == 1
                and str(key.get('id')) == str(keys[0]['id']) == issued['setup_key_id'],
                'Original renewal key inventory differs')
        flow._key(key, intent, consumed=False)
        flow._key(keys[0], intent, consumed=False)
    else:
        require(not keys, 'Renewal key absence conflicts with inventory')
    return code == 200, pending, terminal


def inspect_renewal_unused(directory, policy, request, binding, hostproof):
    """GET-only; absence without an earlier zero-use fence grants no retry."""
    flow, intent, issued, proof = _renewal_context(directory, policy, request, binding, hostproof)
    present, pending, terminal = _renewal_observe(flow, intent, issued, proof)
    return {**proof, 'schema': 'nodenetwork-vpn-renewal-unused-observation-v1',
            'setup_key_present': present, 'setup_key_absent': not present,
            'unused_verified': present or pending, 'cancellation_pending': pending,
            'cancellation_verified': terminal, 'mutation_performed': False}


def cancel_renewal_unused(directory, policy, request, binding, hostproof):
    """Fence one DELETE; lost replies reconcile by GET, never replay DELETE."""
    # The existing original child is the serialization/fence owner throughout.
    scope = hostproof.get('reauthorization_sha256') if isinstance(hostproof, dict) else None
    require(pin(scope), 'Exact renewal scope required')
    child = _renewal_directory(_renewal_directory(directory) / ('renewal-' + scope))
    fd = os.open(child, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        flow, intent, issued, proof = _renewal_context(directory, policy, request, binding, hostproof)
        present, pending, terminal = _renewal_observe(flow, intent, issued, proof)
        if not pending:
            require(present, 'Unfenced key absence cannot prove unused renewal')
            _renewal_fresh(hostproof)
            flow._cancel_write('cancel-unused-intent.json', proof)
            _renewal_fresh(hostproof)
            code, _ = request('DELETE', '/api/setup-keys/' + issued['setup_key_id'])
            require(code in (200, 204, 404), 'Renewal key deletion uncertain; observe without repeating DELETE')
        present, _, _ = _renewal_observe(flow, intent, issued, proof)
        require(not present, 'Fenced renewal key is not absent; DELETE will not be repeated')
        if not terminal:
            flow._cancel_write('cancelled-unused.json', proof)
        return proof
    finally:
        os.close(fd)


def retry_renewal_prepare(directory, policy, request, binding, fresh_preflight, hostproof):
    """Reserve exactly one retry before its only POST; keep original metadata."""
    scope = hostproof.get('reauthorization_sha256') if isinstance(hostproof, dict) else None
    require(pin(scope), 'Exact renewal scope required')
    original = _renewal_directory(_renewal_directory(directory) / ('renewal-' + scope))
    fd = os.open(original, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        flow, intent, issued, proof = _renewal_context(directory, policy, request, binding, hostproof)
        present, pending, terminal = _renewal_observe(flow, intent, issued, proof)
        require(not present and pending and terminal, 'Verified unused cancellation required before retry')
        require(not _renewal_present(original / 'renewal-retry.json'),
                'Renewal retry already reserved; reconcile without another POST')
        fresh = Reauthorization(directory, policy, request, fresh_preflight)
        require(fresh.scope == scope and fresh_preflight['binding'] == binding
                and all(fresh_preflight[k] == hostproof[k] for k in
                    ('provider_sha256', 'wireguard_public_key',
                     'original_enrollment_sha256', 'original_server_binding_sha256')),
                'Fresh retry differs from original same-key renewal')
        cancellation = _renewal_pin(proof)
        marker = {'schema': 'nodenetwork-vpn-renewal-retry-v1',
                  'reauthorization_sha256': scope, 'cancellation_sha256': cancellation,
                  'binding': binding, 'child': 'retry-' + cancellation}
        require(not _renewal_present(original / marker['child']), 'Unattributed retry directory exists')
        _renewal_fresh(hostproof)
        _renewal_fresh(fresh_preflight)
        _write_state(original, 'renewal-retry.json', marker)  # Durable before POST.
        def issue_once(method, path, body=None):
            if method == 'POST':
                _renewal_fresh(hostproof)
                _renewal_fresh(fresh_preflight)
                require(path == '/api/setup-keys', 'Only the exact renewal key may be issued')
            return request(method, path, body) if body is not None else request(method, path)
        retry = Authorization(original / marker['child'], policy, issue_once,
                              renewal_expires_at=int(time.time()) + 240)
        public, secret = retry.prepare(binding)
        return {**public, 'reauthorization_sha256': scope,
                'cancellation_sha256': cancellation,
                'provider_observation': fresh.observation}, secret
    finally:
        os.close(fd)
