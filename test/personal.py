#!/usr/bin/env python3
"""Disposable personal and delegated key integration test. From the repository root, run
BAO_BIN=bao VAULT_BIN=vault python3 test/personal.py
Requires Go, Python 3, OpenSSL, OpenSSH >=8.9 (including sshd) and the server binaries.
Pass --backend openbao or --backend vault to test just one server, and --v09 with
a certssh 0.9 binary to check that it can share an index with this version.
"""

import argparse
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import uuid
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from oidc import provider, sign as sign_jwt


ROOT = Path(__file__).resolve().parents[1]


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def ready(check):
    for _ in range(100):
        try:
            if check():
                return
        except (URLError, ConnectionError):
            pass
        time.sleep(0.1)
    raise RuntimeError('service did not start')


def setup_claims(api, root, work):
    # Simulate one tenant with a disposable signing key. No discovery endpoint
    # or shared entity is needed: each mount creates its own alias and entity.
    issuer = 'https://issuer.example.test/tenant'
    key = work / 'issuer.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-out', key],
                   check=True, stderr=subprocess.DEVNULL)
    public = subprocess.check_output(['openssl', 'pkey', '-in', key, '-pubout'], text=True)
    api(root, 'PUT', 'sys/mounts/ssh-keys-v2', {'type': 'transit'})
    api(root, 'PUT', 'sys/mounts/certssh-index-v2', {'type': 'kv', 'options': {'version': '2'}})
    policies = {'humans': 'personal-claims', 'agents': 'certssh-delegated'}
    for mount, policy in policies.items():
        api(root, 'PUT', 'sys/auth/' + mount, {'type': 'jwt'})
        accessor = api(root, 'GET', 'sys/auth')['data'][mount + '/']['accessor']
        acl = (ROOT / 'examples' / (policy.removeprefix('certssh-') + '.hcl')).read_text()
        api(root, 'PUT', 'sys/policies/acl/' + policy, {'policy': acl.replace('ACCESSOR', accessor)})
        api(root, 'PUT', f'auth/{mount}/config', {
            'jwt_validation_pubkeys': [public], 'jwt_supported_algs': ['RS256'], 'bound_issuer': issuer,
        })
        api(root, 'PUT', f'auth/{mount}/role/keys', {
            'role_type': 'jwt', 'bound_audiences': [mount], 'user_claim': 'oid',
            'claim_mappings': {'oid': 'oid'}, 'token_policies': [policy], 'token_no_default_policy': True,
            'token_ttl': '30m', 'token_max_ttl': '30m', 'token_explicit_max_ttl': '30m',
        })

    def assertion(mount, oid, iss):
        claims = {'iss': iss, 'aud': mount, 'oid': oid, 'exp': int(time.time()) + 60}
        return {'role': 'keys', 'jwt': sign_jwt(key, claims)}

    # Even a correctly signed assertion for another tenant must fail.
    for mount in policies:
        foreign = assertion(mount, str(uuid.uuid4()), 'https://issuer.example.test/other')
        api('', 'POST', f'auth/{mount}/login', foreign, deny=True)

    def issue(mount, oid):
        auth = api('', 'POST', f'auth/{mount}/login', assertion(mount, oid, issuer))['auth']
        token = auth['client_token']
        info = api(token, 'GET', 'auth/token/lookup-self')['data']
        assert info['meta']['oid'] == oid and info['entity_id'] and info['entity_id'] != oid
        assert info['policies'] == [policies[mount]] and not info.get('identity_policies')
        assert 0 < info['ttl'] <= 1800 and info['explicit_max_ttl'] == 1800
        return token, info['entity_id']

    return issue


def exercise_leases(api, root, addr, work, stack, oid, certssh, env, ssh):
    # Reuse the JWT agent mount (including its policy and owner alias) for
    # browser login. Only the identity provider is mocked, not OpenBao.
    callback = f'http://{addr}/v1/auth/agents/oidc/callback'
    issuer, cert = provider(stack, work, oid, callback)
    browser = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context(cafile=cert)))
    api(root, 'PUT', 'auth/agents/config', {
        'oidc_discovery_url': issuer, 'oidc_discovery_ca_pem': cert.read_text(),
        'oidc_client_id': 'certssh', 'oidc_client_secret': 'test',
    })
    api(root, 'PUT', 'auth/agents/role/keys', {
        'role_type': 'oidc', 'user_claim': 'oid', 'bound_audiences': ['certssh'],
        'claim_mappings': {'oid': 'oid'}, 'allowed_redirect_uris': [callback],
        'callback_mode': 'direct', 'oidc_disable_confirmation': True, 'poll_interval': 1,
        'token_policies': ['certssh-delegated'], 'token_no_default_policy': True,
        'token_ttl': '30m', 'token_max_ttl': '24h', 'token_explicit_max_ttl': '24h',
    })
    session = work / '.config/certssh/sessions/delegated.json'

    def login(*args, reject=False):
        cmd = [certssh, 'login', '-as', 'agent', '-no-browser', *args]
        log = work / 'login.log'
        with log.open('w') as out, ExitStack() as cleanup:
            proc = cleanup.enter_context(subprocess.Popen(cmd, env=env, stdout=out, stderr=out))
            cleanup.callback(proc.kill)
            ready(lambda: proc.poll() is not None or 'Waiting for approval' in log.read_text())
            links = [s for s in log.read_text().split() if s.startswith(issuer + '/authorize?')]
            assert len(links) == 1, log.read_text()
            with browser.open(links[0], timeout=10) as response:
                assert response.status == 200
            result = proc.wait(timeout=15)
        if reject:
            assert result and 'ttl' in log.read_text().lower() and not session.exists(), log.read_text()
            return
        assert result == 0, log.read_text()
        saved = json.loads(session.read_text())
        info = api(saved['token'], 'GET', 'auth/token/lookup-self')['data']
        assert info['explicit_max_ttl'] == 86400 and info['creation_ttl'] == 1800
        expires = datetime.fromisoformat(saved['expires_at'].replace('Z', '+00:00')).timestamp()
        assert abs(expires - time.time() - info['ttl']) < 3
        ssh()
        return saved['token'], info['ttl']

    def logout(token):
        subprocess.run([certssh, 'logout'], env=env, check=True)
        api(token, 'GET', 'auth/token/lookup-self', deny=True)

    token, ttl = login('-method', 'oidc', '-mount', 'agents', '-role', 'keys', '-callback', 'direct', '-ttl', '45m')
    assert 2690 <= ttl <= 2700, ttl
    logout(token)
    for args, seconds in [(('-ttl', '3h30m'), 12600), (('-ttl', '24h'), 86400), ((), 1800)]:
        token, ttl = login(*args)
        assert seconds - 10 <= ttl <= seconds, ttl
        # A raw renewal cannot exceed the original 24h deadline either.
        if not args:
            api(token, 'PUT', 'auth/token/renew-self', {'increment': '25h'})
            info = api(token, 'GET', 'auth/token/lookup-self')['data']
            assert 86390 <= info['ttl'] <= 86400
            assert time.time() + info['ttl'] <= info['creation_time'] + 86402
        logout(token)
    before = set(api(root, 'LIST', 'auth/token/accessors')['data']['keys'])
    login('-ttl', '25h', reject=True)
    assert set(api(root, 'LIST', 'auth/token/accessors')['data']['keys']) <= before
    ssh(False)
    print('PASS: OIDC agent TTL, default on re-login, hard cap, logout and failed login revocation', flush=True)

    token, ttl = login('-ttl', '20s')
    assert 10 < ttl <= 20, ttl
    time.sleep(ttl + 2)
    api(token, 'GET', 'auth/token/lookup-self', deny=True)
    ssh(False)
    print('PASS: short OIDC lease expired without automatic renewal; fresh SSH denied', flush=True)


def exercise(backend, binary, certssh, work, stack, v09=None):
    print(f'== {backend}', flush=True)
    env = dict(PATH=os.environ['PATH'], HOME=str(work), CERTSSH_SYSTEM_CONFIG='',
               SSH_AUTH_SOCK=str(work / '.certssh/agent.sock'))

    def start(*args, **extra_env):
        proc = stack.enter_context(subprocess.Popen(args, env=dict(env, **extra_env), stdout=subprocess.DEVNULL))
        stack.callback(proc.terminate)

    addr = f'127.0.0.1:{port()}'
    http = build_opener(ProxyHandler({}))
    root = secrets.token_hex(24)
    start(binary, 'server', '-dev', '-log-level=error', '-dev-no-store-token',
          '-dev-listen-address=' + addr, BAO_DEV_ROOT_TOKEN_ID=root, VAULT_DEV_ROOT_TOKEN_ID=root)

    def api(token, method, path, data=None, deny=False):
        req = Request(f'http://{addr}/v1/{path}', method=method,
                      headers={'X-Vault-Token': token, 'Content-Type': 'application/json'},
                      data=json.dumps(data).encode() if data is not None else None)
        try:
            with http.open(req, timeout=10) as res:
                result = json.loads(res.read() or '{}')
        except HTTPError as err:
            # JWT login rejects invalid assertions with 400; ACLs must return 403.
            if deny and err.code == (403 if token else 400):
                return
            raise RuntimeError(f'{method} {path}: {err.code}: {err.read()}') from err
        if deny:
            raise RuntimeError(f'{method} {path} unexpectedly permitted')
        return result

    ready(lambda: api(root, 'GET', 'sys/health'))
    api(root, 'PUT', 'sys/mounts/ssh-keys', {'type': 'transit'})
    api(root, 'PUT', 'sys/auth/userpass', {'type': 'userpass'})
    api(root, 'PUT', 'sys/policies/acl/personal', {'policy': (ROOT / 'examples/personal.hcl').read_text()})

    def user(name):
        password = {'password': secrets.token_hex(24)}
        api(root, 'PUT', 'auth/userpass/users/' + name,
            dict(password, token_policies=['personal'], token_no_default_policy=True))
        token = api('', 'POST', 'auth/userpass/login/' + name, password)['auth']['client_token']
        info = api(token, 'GET', 'auth/token/lookup-self')['data']
        assert info['policies'] == ['personal'] and info['entity_id']
        return token, info['entity_id']

    alice, a = user('alice')
    bob, b = user('bob')
    assert a != b
    index = 'secret/data/certssh/users/'
    key = f'ssh-keys/keys/{a}-work'
    for path in ['ssh-keys/keys', 'secret/metadata/certssh/users']:
        api(alice, 'LIST', path, deny=True)
    for field in ['exportable', 'allow_plaintext_backup']:
        api(alice, 'PUT', key, {field: True}, deny=True)
        api(alice, 'PUT', key + '/import', {'type': 'ed25519', field: True, 'ciphertext': 'AA=='}, deny=True)

    config = work / '.config/certssh/config.yaml'
    config.parent.mkdir(parents=True)
    config.write_text(f'''current: test
contexts:
  test:
    backend: {backend}
    address: http://{addr}
    ca: {{host: '-'}}
    personal_keys: {{transit_mount: ssh-keys, index_mount: secret}}
  claims:
    backend: {backend}
    address: http://{addr}
    ca: {{host: '-'}}
    personal_keys:
      transit_mount: ssh-keys-v2
      index_mount: certssh-index-v2
      owner: {{source: token_metadata, field: oid}}
''')

    def login(token, *args):
        result = subprocess.run([certssh, 'login', '-method', 'token', *args], env=dict(env, BAO_TOKEN=token),
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stderr)

    def keys(*args):
        return subprocess.check_output([certssh, 'keys', *args], env=env, text=True)

    def keygen(path, kind='ed25519', *args):
        subprocess.run(['ssh-keygen', '-q', '-t', kind, *args, '-N', '', '-f', path], env=env, check=True)
        return ' '.join(Path(str(path) + '.pub').read_text().split()[:2])

    login(alice)
    assert keys('owner').strip() == f'owner: {a}'
    with tempfile.TemporaryDirectory(dir=work) as src:
        private = Path(src) / 'existing'
        public = keygen(private)
        fingerprint = subprocess.check_output(['ssh-keygen', '-lf', private], text=True).split()[1]
        keys('import', 'work', private)
    assert keys('public', 'work').strip() == public
    assert fingerprint in keys('list')
    metadata = api(alice, 'GET', key)['data']
    assert not metadata['exportable'] and not metadata['allow_plaintext_backup']
    assert metadata['type'] == 'ed25519' and metadata['latest_version'] == 1
    for field in ['exportable', 'allow_plaintext_backup', 'deletion_allowed']:
        api(alice, 'PUT', key + '/config', {field: True}, deny=True)
    api(alice, 'GET', f'ssh-keys/export/signing-key/{a}-work', deny=True)
    api(alice, 'GET', f'ssh-keys/backup/{a}-work', deny=True)
    api(alice, 'DELETE', key, deny=True)

    # Even knowing Alice's full key name and index path gives Bob no access.
    api(bob, 'GET', key, deny=True)
    api(bob, 'PUT', f'ssh-keys/keys/{a}-other', {'type': 'ed25519'}, deny=True)
    api(bob, 'PUT', key + '/rotate', {}, deny=True)
    api(bob, 'PUT', f'ssh-keys/sign/{a}-work', {'input': 'YQ==', 'key_version': 1}, deny=True)
    api(bob, 'GET', index + a, deny=True)
    api(bob, 'PUT', index + a, {'data': {'version': 1, 'keys': []}}, deny=True)
    api(bob, 'PUT', index + b, {'data': {'version': 1, 'keys': ['work', a + '-work']}})
    login(bob)
    assert not keys('list').strip()
    api(bob, 'PUT', index + b, {'data': {'version': 1, 'keys': []}})
    keys('generate', 'work', '-type', 'rsa-2048')
    rsa = keys('public', 'work').strip()
    assert rsa.startswith('ssh-rsa ')
    metadata = api(bob, 'GET', f'ssh-keys/keys/{b}-work')['data']
    assert metadata['type'] == 'rsa-2048' and metadata['latest_version'] == 1
    assert not metadata['exportable'] and not metadata['allow_plaintext_backup']

    # A policy from before P-384 was the default refuses the new type. That is
    # an error naming the fix, never a key of another type.
    policy = (ROOT / 'examples/personal.hcl').read_text()
    older = policy.replace('"ecdsa-p384", ', '').replace('"sha2-384", ', '')
    assert older != policy
    api(root, 'PUT', 'sys/policies/acl/personal', {'policy': older})
    result = subprocess.run([certssh, 'keys', 'generate', 'new'], env=env, capture_output=True, text=True)
    assert result.returncode and 'ecdsa-p384' in result.stderr and '-type' in result.stderr, result.stderr
    assert 'new' not in keys('list')
    api(root, 'PUT', 'sys/policies/acl/personal', {'policy': policy})

    login(alice)
    print('PASS: import, generation and policy isolation', flush=True)

    def offered(env=env):
        result = subprocess.run(['ssh-add', '-L'], env=env, capture_output=True, text=True)
        if result.returncode == 1 and 'no identities' in result.stdout:
            return []
        assert result.returncode == 0, result.stderr
        return [' '.join(line.split()[:2]) for line in result.stdout.splitlines()]

    def check_unbound():
        # ssh-add -T asks for a signature without binding to an SSH connection.
        challenge = subprocess.run(['ssh-add', '-T', authorized], env=env, capture_output=True, text=True)
        assert challenge.returncode == 1 and 'agent refused operation' in challenge.stderr, challenge.stderr

    # Start a new agent after import, with no local private key, no upstream,
    # no certificates and no host profiles. Trust the generated sshd key only.
    start(certssh, 'agent', '-upstream', 'none')
    ready(Path(env['SSH_AUTH_SOCK']).is_socket)
    assert fingerprint in subprocess.check_output(['ssh-add', '-l'], env=env, text=True)
    assert offered() == [public]
    host = keygen(work / 'host')
    ssh_port = port()
    known = work / 'known_hosts'
    known.write_text(f'[127.0.0.1]:{ssh_port} {host}\n')
    authorized = work / 'authorized_keys'
    authorized.write_text(public + '\n')
    check_unbound()
    sshd_config = work / 'sshd_config'
    sshd_config.write_text(f'''Port {ssh_port}
ListenAddress 127.0.0.1
HostKey {work}/host
PidFile {work}/sshd.pid
AuthorizedKeysFile {authorized}
AuthenticationMethods publickey
UsePAM no
StrictModes no
LogLevel ERROR
''')
    sshd = shutil.which('sshd') or '/usr/sbin/sshd'
    # OpenSSH 9.8+ refuses connections from an address after a few failed logins.
    option = 'PerSourcePenalties=no'
    if subprocess.run([sshd, '-t', '-f', sshd_config, '-o', option], capture_output=True).returncode == 0:
        start(sshd, '-D', '-e', '-f', sshd_config, '-o', option)
    else:
        start(sshd, '-D', '-e', '-f', sshd_config)
    ready((work / 'sshd.pid').exists)

    def ssh(success=True, env=env):
        result = subprocess.run(['ssh', '-F', '/dev/null', '-p', str(ssh_port),
                                 '-o', 'BatchMode=yes', '-o', 'IdentityFile=none',
                                 '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={known}',
                                 '-o', 'GlobalKnownHostsFile=/dev/null', '127.0.0.1', 'true'],
                                env=env, capture_output=True, text=True, timeout=15)
        if success:
            assert result.returncode == 0, result.stderr
        else:
            assert result.returncode == 255 and 'Permission denied' in result.stderr, result.stderr

    ssh()
    assert 'NOT revocation' in keys('remove', 'work')
    ssh(False)
    keys('add', 'work')
    ssh()
    login(bob)
    ssh(False)
    authorized.write_text(rsa + '\n')
    ssh()
    # Exercise stdin import and verify that multiple keys retain index order.
    imported = []
    for name, *kind in [('personal', 'rsa'), ('p384', 'ecdsa', '-b', '384')]:
        with tempfile.TemporaryDirectory(dir=work) as src:
            private = Path(src) / 'existing'
            imported.append(keygen(private, *kind))
            subprocess.run([certssh, 'keys', 'import', name, '-'], env=env,
                           input=private.read_bytes(), check=True, stdout=subprocess.DEVNULL)
        assert keys('public', name).strip() == imported[-1]

    assert offered() == [rsa, *imported]
    for pub in imported:
        authorized.write_text(pub + '\n')
        ssh()
    print('PASS: fresh agent, SSH, remove/add and owner switch', flush=True)

    # Moving to P-384 one server at a time: every key is offered, and a server
    # that knows only one of them accepts the login.
    keys('generate', 'old', '-type', 'ed25519')
    keys('generate', 'new')
    mixed = [keys('public', name).strip() for name in ['old', 'new']]
    assert [pub.split()[0] for pub in mixed] == ['ssh-ed25519', 'ecdsa-sha2-nistp384']
    assert offered() == [rsa, *imported, *mixed]
    for pub in mixed:
        authorized.write_text(pub + '\n')
        ssh()

    # A type this version does not know hides only itself.
    entries = api(bob, 'GET', index + b)['data']['data']['keys']
    assert entries == ['work', 'personal', 'v2--p384', 'old', 'v2--new'], entries
    api(root, 'PUT', f'ssh-keys/keys/{b}-p256', {'type': 'ecdsa-p256'})
    api(bob, 'PUT', index + b, {'data': {'version': 1, 'keys': ['p256', *entries]}})
    result = subprocess.run([certssh, 'keys', 'list'], env=env, capture_output=True, text=True, check=True)
    assert 'ecdsa-p256' in result.stderr and len(result.stdout.splitlines()) == 5, result
    assert offered() == [rsa, *imported, *mixed]
    api(bob, 'PUT', index + b, {'data': {'version': 1, 'keys': entries}})
    keys('list')
    # A deleted P-384 key hides nothing, even if the policy lists exact paths.
    exact = policy.replace('ssh-keys/keys/{{identity.entity.id}}-*', 'ssh-keys/keys/{{identity.entity.id}}-work')
    assert exact != policy
    api(root, 'PUT', 'sys/policies/acl/personal', {'policy': exact + '''
path "ssh-keys/keys/{{identity.entity.id}}-deleted" { capabilities = ["read"] }
'''})
    api(bob, 'PUT', index + b, {'data': {'version': 1, 'keys': ['work', 'v2--deleted']}})
    api(bob, 'GET', f'ssh-keys/keys/{b}-v2--deleted', deny=True)
    assert [line.split()[0] for line in keys('list').splitlines()] == ['work']
    api(root, 'PUT', 'sys/policies/acl/personal', {'policy': policy})
    api(bob, 'PUT', index + b, {'data': {'version': 1, 'keys': entries}})
    print('PASS: mixed key types, one key per server, unknown type skipped', flush=True)

    if v09:
        old_env = dict(env, SSH_AUTH_SOCK=str(work / 'v09.sock'))

        def old(*args):
            return subprocess.run([v09, 'keys', *args], env=old_env, capture_output=True, text=True)

        def names(result):
            assert result.returncode == 0, result.stderr
            return [line.split()[0] for line in result.stdout.splitlines()]

        start(v09, 'agent', '-upstream', 'none', '-socket', old_env['SSH_AUTH_SOCK'])
        ready(Path(old_env['SSH_AUTH_SOCK']).is_socket)
        # 0.9 offers the keys it can read, logs in with them, and ignores P-384.
        assert names(old('list')) == ['work', 'personal', 'old']
        assert offered(old_env) == [rsa, imported[0], mixed[0]]
        for pub in [rsa, imported[0], mixed[0]]:
            authorized.write_text(pub + '\n')
            ssh(env=old_env)
        authorized.write_text(mixed[1] + '\n')
        ssh(False, env=old_env)
        ssh()
        # Its edits keep the entries it does not understand.
        assert old('generate', 'from-v09', '-type', 'ed25519').returncode == 0
        assert old('remove', 'old').returncode == 0
        assert old('add', 'old').returncode == 0
        assert names(old('list')) == ['work', 'personal', 'from-v09', 'old']
        assert [line.split()[0] for line in keys('list').splitlines()] == ['work', 'personal', 'p384', 'new', 'from-v09', 'old']
        assert old('generate', 'new', '-type', 'ed25519').returncode  # the name is taken
        # Without the prefix, one P-384 key hides all the others from 0.9.
        entries = api(bob, 'GET', index + b)['data']['data']['keys']
        api(bob, 'PUT', index + b, {'data': {'version': 1, 'keys': [e.removeprefix('v2--') for e in entries]}})
        result = old('list')
        assert result.returncode and 'unsupported Transit key type' in result.stderr, result
        api(bob, 'PUT', index + b, {'data': {'version': 1, 'keys': entries}})
        print('PASS: certssh 0.9 shares the index, offers its keys and ignores P-384', flush=True)

    issue = setup_claims(api, root, work)
    oid, other = str(uuid.uuid4()), str(uuid.uuid4())
    human, human_id = issue('humans', oid)
    login(human, '-context', 'claims')
    assert keys('owner').strip() == f'owner: {oid}'
    assert not keys('list').strip()
    keys('generate', 'work')
    public = keys('public', 'work').strip()
    assert public.startswith('ecdsa-sha2-nistp384 '), public
    delegated, agent_id = issue('agents', oid)
    assert human_id != agent_id

    # Removing a name hides it, but the raw token can still sign arbitrary data.
    index = 'certssh-index-v2/data/certssh/users/' + oid
    key = f'ssh-keys-v2/keys/{oid}-work'
    sign = f'ssh-keys-v2/sign/{oid}-work'
    challenge = {'input': 'YQ==', 'key_version': 1, 'hash_algorithm': 'sha2-384'}
    keys('remove', 'work')
    assert not offered()
    assert api(delegated, 'PUT', sign, challenge)['data']['signature']
    keys('add', 'work')
    # A key enrolled after token issuance needs no additional grants.
    keys('generate', 'later', '-type', 'rsa-2048')
    later = keys('public', 'later').strip()
    assert offered() == [public, later]

    for mount in ['humans', 'agents']:
        stranger, _ = issue(mount, other)
        api(stranger, 'GET', index, deny=True)
        api(stranger, 'GET', key, deny=True)
        api(stranger, 'PUT', sign, challenge, deny=True)
        api(stranger, 'PUT', index, {'data': {'version': 1, 'keys': []}}, deny=True)
        api(stranger, 'PUT', key + '/rotate', {}, deny=True)
    for path in ['ssh-keys-v2/keys', 'certssh-index-v2/metadata/certssh/users']:
        api(delegated, 'LIST', path, deny=True)
    api(delegated, 'PUT', index, {'data': {'version': 1, 'keys': []}}, deny=True)
    api(delegated, 'PUT', f'ssh-keys-v2/keys/{oid}-other', {'type': 'ed25519'}, deny=True)
    api(delegated, 'GET', 'ssh-keys-v2/wrapping_key', deny=True)
    api(delegated, 'PUT', key + '/import', {'type': 'ed25519', 'ciphertext': 'AA=='}, deny=True)
    api(delegated, 'PUT', key + '/rotate', {}, deny=True)
    api(delegated, 'PUT', key + '/config', {'deletion_allowed': True}, deny=True)
    api(delegated, 'DELETE', key, deny=True)
    print('PASS: JWT claim ownership, token scope and cross-user isolation', flush=True)

    login(delegated, '-as', 'agent', '-context', 'delegated', '-backend', backend, '-host-ca', '-',
          '-delegated-keys', 'ssh-keys-v2,certssh-index-v2', '-key-owner-field', 'oid', f'http://{addr}')
    assert keys('owner').strip() == f'owner: {oid}'
    assert offered() == [public, later]
    assert [line.split()[0] for line in keys('list').splitlines()] == ['work', 'later']
    assert keys('public', 'work').strip() == public
    for args in [('generate', 'other'), ('import', 'other', '-'), ('remove', 'work'), ('add', 'work')]:
        result = subprocess.run([certssh, 'keys', *args], env=env, input='', capture_output=True, text=True)
        assert result.returncode and 'human' in result.stderr, result.stderr
    ssh(False)  # Bob's key is still the only one authorized.
    for pub in [public, later]:
        authorized.write_text(pub + '\n')
        check_unbound()
        ssh()
    subprocess.run([certssh, 'logout'], env=env, check=True)
    api(delegated, 'GET', 'auth/token/lookup-self', deny=True)
    assert not offered()
    ssh(False)
    # Even a token with full access to the right keys lacks the agent grant.
    # Conversely, an agent grant alone cannot make an invalid oid an owner.
    invalid, _ = issue('agents', 'not-a-uuid')
    for token in [human, invalid]:
        login(token, '-as', 'agent')
        for command in ['owner', 'list']:
            result = subprocess.run([certssh, 'keys', command], env=env, capture_output=True, text=True)
            assert result.returncode and not result.stdout, result.stderr
        assert not offered()
        ssh(False)
    # A fresh token reuses the saved mounts and owner field.
    fresh, _ = issue('agents', oid)
    login(fresh, '-as', 'agent')
    assert offered() == [public, later]
    ssh()
    print('PASS: delegated SSH, management denial, logout and re-login', flush=True)
    if backend == 'openbao':
        subprocess.run([certssh, 'logout'], env=env, check=True)
        exercise_leases(api, root, addr, work, stack, oid, certssh, env, ssh)


if __name__ == '__main__':
    servers = {'openbao': os.getenv('BAO_BIN', 'bao'), 'vault': os.getenv('VAULT_BIN', 'vault')}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--backend', choices=servers)
    parser.add_argument('--v09', metavar='CERTSSH')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Run this test without Python optimization so assertions are enabled')
    with tempfile.TemporaryDirectory() as build:
        certssh = Path(build) / 'certssh'
        subprocess.run(['go', 'build', '-o', certssh, './cmd/certssh'], cwd=ROOT, check=True)
        for backend in [args.backend] if args.backend else servers:
            with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
                exercise(backend, servers[backend], certssh, Path(temp), stack, args.v09)
