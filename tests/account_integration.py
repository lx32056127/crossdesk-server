"""Real WSS enrollment, ownership and invite tests against credential_server_fixture."""
import asyncio
import base64
import hmac
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import sqlite3
import subprocess
import sys
import tempfile
import time

import requests
import websockets
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


async def receive(ws, kind):
    while True:
        data = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        if data.get('type') == kind:
            return data


async def identity(url, tls, sockets, key=None, identity_id='', login_reply=None, resume=False):
    ws = await websockets.connect(url, ssl=tls)
    sockets.append(ws)
    key = key or Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    proof = {'version': 1, 'public_key': public}
    login = {'type': 'login', 'user_id': identity_id, 'device_key': proof}
    if resume:
        login['session_resume_version'] = 1
    await ws.send(json.dumps(login))
    nonce = (await receive(ws, 'login_challenge'))['nonce']
    signed = json.dumps(['crossdesk.device-login.v1', identity_id, public, nonce], separators=(',', ':')).encode()
    proof.update(nonce=nonce, signature=key.sign(signed).hex())
    await ws.send(json.dumps(login))
    reply = await receive(ws, 'login')
    assert reply['status'] == 'success', reply
    assert 'turn' not in reply and 'ice' not in reply
    if login_reply is not None:
        login_reply.update(reply)
    if not identity_id.startswith('C-'):
        state = await receive(ws, 'account_result')
        assert state['operation'] == 'bootstrap' and 'account' in state
    return ws, key, reply['user_id'].split('@')[0]


async def account(ws, op, **fields):
    await ws.send(json.dumps(dict(type='account_request', operation=op, **fields)))
    return await receive(ws, 'account_result')


async def run(binary, directory):
    cert = directory / 'api.crossdesk.cn_bundle.crt'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                    '-keyout', str(directory / 'api.crossdesk.cn.key'), '-out', str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0)); port = probe.getsockname()[1]
    origin = 'https://127.0.0.1:' + str(port)
    tls = ssl.create_default_context(cafile=str(cert))
    admin = secrets.token_urlsafe(24)
    turn_secret = secrets.token_hex(32)
    env = dict(os.environ, ADMIN_USERNAME='tester', ADMIN_PASSWORD=admin,
               COTURN_AUTH_SECRET=turn_secret,
               CROSSDESK_ICE_SERVERS='[{"urls":["turn:127.0.0.1:23478?transport=udp"]}]')

    def check_turn(reply, recipient):
        credential = reply['turn']
        expires, device, _ = credential['username'].split(':')
        assert device == recipient and 0 < int(expires) - time.time() <= 3600
        expected = hmac.digest(turn_secret.encode(), credential['username'].encode(), 'sha1')
        assert hmac.compare_digest(credential['password'], base64.b64encode(expected).decode())
        if 'ice' in reply:
            assert reply['ice']['servers'][0]['credential'] == credential['password']

    async def refresh(ws, recipient=None):
        await ws.send(json.dumps({'type':'turn_credentials'}))
        reply = await receive(ws, 'turn_credentials')
        if recipient:
            assert reply['status'] == 'success'
            check_turn(reply, recipient)
        else:
            assert reply['status'] == 'fail' and 'turn' not in reply and 'ice' not in reply
    sockets = []
    # A pre-upgrade database may contain unexpired single-use invites.
    legacy = secrets.token_hex(16)
    with sqlite3.connect(directory / 'test.db') as db:
        db.execute('CREATE TABLE account_invites(digest TEXT PRIMARY KEY,expires INTEGER NOT NULL)')
        db.execute("INSERT INTO account_invites VALUES(?,strftime('%s','now')+86400)",
                   (hashlib.sha256(legacy.encode()).hexdigest(),))
    with (directory / 'log').open('w') as log:
        async def start_server():
            offset = log.tell()
            proc = subprocess.Popen([binary, str(port), str(directory)], env=env, stdout=log, stderr=subprocess.STDOUT)
            for _ in range(120):
                with (directory / 'log').open() as reader:
                    reader.seek(offset)
                    if 'Signal server listening' in reader.read(): return proc
                if proc.poll() is not None: raise RuntimeError('fixture exited')
                await asyncio.sleep(.1)
            proc.terminate()
            proc.wait(timeout=15)
            raise RuntimeError('fixture failed to listen')

        proc = await start_server()
        try:
            with requests.Session() as http:
                http.verify = str(cert)
                http.post(origin + '/api/admin/login', json={'username':'tester','password':admin}, timeout=5).raise_for_status()
                csrf = http.get(origin + '/api/admin/data-session', timeout=5).json()['csrf_token']
                assert http.post(origin + '/api/admin/account-invites', timeout=5).status_code == 403
                api = origin + '/api/admin/account-invites'
                headers = {'X-CrossDesk-CSRF': csrf}
                assert requests.get(api, verify=str(cert), timeout=5).status_code == 401
                assert 'data-page="invites"' in http.get(origin + '/admin/invites', timeout=5).text
                transient = http.post(api, headers=headers, json={'quantity': 3}, timeout=5).json()['invite']
                ref = hashlib.sha256(transient.encode()).hexdigest()
                items = http.get(api, timeout=5).json()['items']
                assert any(row['id'] == ref and row['remaining'] == 3 for row in items)
                assert all(transient not in str(row) for row in items)
                assert http.post(api + '/revoke', json={'id':ref}, timeout=5).status_code == 403
                assert http.post(api + '/revoke', headers=headers, json={'id':ref}, timeout=5).status_code == 200
                assert not any(row['id'] == ref for row in http.get(api, timeout=5).json()['items'])

                for invalid in (0, -1, 1.1, '2', True, 2**40):
                    assert http.post(api, headers=headers, json={'quantity': invalid}, timeout=5).status_code == 400
                single = http.post(api, headers=headers, timeout=5).json()
                assert single['quantity'] == 1
                issued = http.post(api, headers=headers, json={'quantity': 2}, timeout=5).json()
                assert issued['quantity'] == 2 and issued['expires_in'] == 86400
                invite = issued['invite']
            url = origin.replace('https:', 'wss:')
            raw = await websockets.connect(url, ssl=tls)
            sockets.append(raw)
            await refresh(raw)
            enrollment = {}
            host, host_key, target = await identity(url, tls, sockets, login_reply=enrollment, resume=True)
            def admin_device(device):
                with requests.Session() as dashboard:
                    dashboard.verify = str(cert)
                    dashboard.post(origin + '/api/admin/login', json={'username':'tester','password':admin}, timeout=5).raise_for_status()
                    data = dashboard.get(origin + '/api/admin/overview', params={'device_search':device,'device_filter':'all'}, timeout=5).json()
                    return next(row for row in data['devices'] if row['id'] == device)

            await host.send(json.dumps({'type':'client_info','version':'test','platform':'linux','device_name':'实验室主机'}))
            device_password = enrollment['user_id'].split('@')[1]
            await refresh(host)
            unbound_login = {}
            other, key, source = await identity(url, tls, sockets, login_reply=unbound_login)
            user = {'username':'alice','password':secrets.token_urlsafe(20)}
            assert admin_device(target)['device_name'] == '实验室主机'
            assert admin_device(target)['account'] == ''
            registered = await account(host, 'register', invite=invite, **user)
            assert registered['devices'][0]['name'] == '实验室主机'
            assert admin_device(target)['account'] == 'alice'
            assert registered['account'] == 'alice' and registered['self'] == target
            async def register(ws, code, name):
                return await account(ws, 'register', invite=code, username=name, password=user['password'])

            # Binding a new account to an already-owned device must roll back its slot.
            assert 'error' in await register(host, invite, 'rejected')
            peers = [await identity(url, tls, sockets) for _ in range(4)]
            replies = await asyncio.gather(register(peers[0][0], invite, 'second'),
                                          register(peers[1][0], invite, 'third'))
            assert sum('account' in reply for reply in replies) == 1
            assert 'error' in await register(other, invite, 'exhausted')
            assert 'account' in await register(peers[2][0], legacy, 'legacy')
            assert 'error' in await register(other, legacy, 'reused')
            assert 'account' in await register(peers[3][0], single['invite'], 'one')
            assert 'error' in await register(other, single['invite'], 'another')
            controller, _, _ = await identity(url,tls,sockets,key,'C-'+source,resume=True)
            join = json.dumps({'type':'join_transmission','user_id':'C-'+source,'transmission_id':target+'@'})
            await controller.send(join)
            assert (await receive(controller,'user_join_transmission'))['error_code'] == 'ACCOUNT_REQUIRED'
            unbound_password = unbound_login['user_id'].split('@')[1]
            await other.send(json.dumps({'type':'client_info','platform':'linux','version':'test',
                                         'password_access':{'version':1}}))
            assert (await account(other, 'list'))['account'] == ''
            await host.send(json.dumps({'type':'join_transmission','user_id':target,
                                        'transmission_id':source+'@'+unbound_password,
                                        'request_id':'unbound-host'}))
            inbound = await receive(other, 'user_join_transmission')
            assert inbound['status'] == 'success'
            check_turn(inbound, source)
            await other.send(json.dumps({'type':'join_receipt','transmission_id':source,
                                         'user_id':target,'delivery_id':inbound['delivery_id']}))
            assert (await receive(host, 'join_delivery'))['status'] == 'received'
            for sender, recipient, own_id, peer_id, kind in (
                (other, host, source, target, 'offer'),
                (host, other, target, source, 'answer'),
            ):
                await sender.send(json.dumps({'type':kind,'transmission_id':source,
                                              'remote_user_id':peer_id,'user_id':own_id,'sdp':''}))
                signal = await receive(recipient, kind)
                assert signal['remote_user_id'] == own_id
            await refresh(other, source)
            await refresh(host, target)
            await other.send(json.dumps({'type':'disconnect_peer','transmission_id':source,
                                         'remote_user_id':target,'user_id':source}))
            await receive(host, 'user_leave_transmission')
            await refresh(other)
            assert (await account(other,'login',**user))['account'] == 'alice'
            await refresh(controller)
            await refresh(host)
            outsider, _, _ = peers[2]
            guest_id = peers[2][2]
            async def password_join(value):
                await outsider.send(json.dumps({'type':'join_transmission','user_id':guest_id,
                                                'transmission_id':target+'@'+value}))
            await password_join(device_password)
            assert (await receive(outsider,'user_join_transmission'))['error_code'] == 'AUTHENTICATION_FAILED'
            await refresh(outsider)
            fixed = 'bench-fixed-password'
            salt = secrets.token_bytes(16)
            digest = Argon2id(salt=salt, length=32, iterations=2, lanes=1, memory_cost=19456).derive(fixed.encode())
            policy = {'version':1, 'fixed':{'salt':salt.hex(),'hash':'argon2id$v=19$m=19456,t=2,p=1$'+digest.hex()}}
            await host.send(json.dumps({'type':'client_info','platform':'linux','version':'test','password_access':policy}))
            await account(host, 'list')
            await password_join('')
            assert (await receive(outsider,'user_join_transmission'))['error_code'] == 'PASSWORD_REQUIRED'
            await password_join('wrong-password')
            assert (await receive(outsider,'user_join_transmission'))['error_code'] == 'AUTHENTICATION_FAILED'
            await refresh(outsider)
            for password in (fixed, device_password):
                await password_join(password)
                check_turn(await receive(host, 'user_join_transmission'), target)
                await host.send(json.dumps({'type':'offer','transmission_id':target,
                                            'remote_user_id':guest_id,'user_id':target,'sdp':''}))
                check_turn(await receive(outsider, 'offer'), guest_id)
                await refresh(outsider, guest_id)
                await outsider.send(json.dumps({'type':'user_leave_transmission','transmission_id':target,'user_id':guest_id}))
                await receive(host, 'user_leave_transmission')
                await refresh(outsider)
            devices = (await account(host,'rename',device=source,name='bench'))['devices']
            assert {d['id'] for d in devices} == {target,source}
            assert any(d['name']=='bench' for d in devices)
            await other.send(json.dumps({'type':'client_info','version':'test','platform':'linux','device_name':'station-2'}))
            assert (await account(other, 'list'))['account'] == 'alice'
            assert admin_device(source)['device_name'] == 'bench'
            await controller.send(join)
            ticket = await receive(host, 'session_ticket')
            admitted = await receive(host, 'user_join_transmission')
            assert admitted['status'] == 'success'
            check_turn(admitted, target)
            await host.send(json.dumps({'type':'offer','transmission_id':target,
                                        'remote_user_id':'C-'+source,'user_id':target,'sdp':''}))
            check_turn(await receive(controller, 'offer'), 'C-'+source)
            await refresh(host, target)
            await refresh(controller, 'C-'+source)
            idle, _, _ = await identity(url,tls,sockets,key,'C-'+source)
            await refresh(idle)  # Same signed identity, different socket.
            await refresh(outsider)
            # A persisted ticket alone cannot grant TURN after a server restart.
            proc.kill()
            proc.wait(timeout=10)
            for ws in sockets: await ws.close()
            sockets.clear()
            proc = await start_server()
            host, _, _ = await identity(url, tls, sockets, host_key, target, resume=True)
            controller, _, _ = await identity(url, tls, sockets, key, 'C-'+source, resume=True)
            await refresh(host)
            await refresh(controller)
            report = json.dumps(dict(ticket, type='session_report', alive=True))
            await host.send(report)
            await refresh(host)
            await controller.send(report)
            for link in (host, controller):
                assert (await receive(link, 'session_resumed'))['transmission_id'] == target
            await refresh(controller, 'C-'+source)
            assert len((await account(host,'unbind',device=source))['devices']) == 1
            assert admin_device(source)['account'] == ''
            assert admin_device(source)['device_name'] == 'station-2'
            assert (await receive(controller,'user_leave_transmission'))['user_id'] == target
            for ws in (host, controller):
                await ws.send(json.dumps(dict(ticket, type='session_report', alive=True)))
                await refresh(ws)
            await controller.send(join)
            assert (await receive(controller,'user_join_transmission'))['error_code'] == 'ACCOUNT_REQUIRED'
        finally:
            for ws in sockets: await ws.close()
            proc.terminate(); proc.wait(timeout=15)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as d:
        asyncio.run(run(str(Path(sys.argv[1]).resolve()), Path(d)))
    print('Invite quotas, rollback, concurrent registration, legacy invites, same-account and password sessions, scoped TURN issuance and revocation passed')
