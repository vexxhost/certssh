"""Disposable loopback issuer for the OpenBao CLI integration test."""

import base64
import json
import secrets
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=')


def sign(key, claims):
    payload = encode(b'{"alg":"RS256","kid":"test"}') + b'.' + encode(json.dumps(claims).encode())
    signature = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', key], input=payload)
    return (payload + b'.' + encode(signature)).decode()


def provider(stack, work, oid, callback):
    key = work / 'issuer.pem'
    cert = work / 'issuer.crt'
    subprocess.run(['openssl', 'req', '-new', '-x509', '-key', key, '-out', cert,
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1'], check=True)
    modulus = subprocess.check_output(['openssl', 'rsa', '-in', key, '-noout', '-modulus'], text=True)
    n = encode(bytes.fromhex(modulus.split('=')[1])).decode()
    codes = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Do not log browser links.

        def reply(self, data):
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            url = urlsplit(self.path)
            if url.path == '/.well-known/openid-configuration':
                self.reply({'issuer': issuer, 'authorization_endpoint': issuer + '/authorize',
                            'token_endpoint': issuer + '/token', 'jwks_uri': issuer + '/keys',
                            'response_types_supported': ['code'], 'subject_types_supported': ['public'],
                            'id_token_signing_alg_values_supported': ['RS256']})
            elif url.path == '/keys':
                self.reply({'keys': [{'kty': 'RSA', 'kid': 'test', 'alg': 'RS256', 'n': n, 'e': 'AQAB'}]})
            elif url.path == '/authorize':
                query = parse_qs(url.query)
                if query['redirect_uri'] != [callback]:
                    return self.send_error(400)
                code = secrets.token_hex(16)
                codes[code] = query['nonce'][0]
                self.send_response(302)
                self.send_header('Location', callback + '?' + urlencode({'state': query['state'][0], 'code': code}))
                self.end_headers()
            else:
                self.send_error(404)

        def do_POST(self):
            form = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
            nonce = codes.pop(form['code'][0], None)
            if self.path != '/token' or not nonce:
                return self.send_error(400)
            now = int(time.time())
            token = sign(key, {'iss': issuer, 'sub': oid, 'oid': oid, 'aud': 'certssh',
                               'iat': now, 'exp': now + 60, 'nonce': nonce})
            self.reply({'access_token': 'test', 'token_type': 'Bearer', 'expires_in': 60, 'id_token': token})

    server = stack.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Handler))
    issuer = f'https://127.0.0.1:{server.server_port}'
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(cert, key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.shutdown)
    return issuer, cert
