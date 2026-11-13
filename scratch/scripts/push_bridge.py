#!/usr/bin/env python3
"""PoC HTTPS-upstream queue: APNs wakeup → enclave certificate → Docker SSH."""
import argparse
import base64
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import threading
import time
import uuid
import e2e

STATE = e2e.ROOT / 'e2e/push'
CONFIG = e2e.ROOT / 'build/push/connection.json'


def atomic(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.chmod(0o600)
    temporary.replace(path)


class Bridge:
    def __init__(self):
        self.config = json.loads(CONFIG.read_text())
        self.lock = threading.RLock()

    def requests(self):
        paths = sorted(STATE.glob('*-request.json'))
        if (STATE / 'request.json').exists(): paths.append(STATE / 'request.json')
        requests = {item['id']: item for item in (json.loads(path.read_text()) for path in paths)}
        return list(requests.values())

    def pending(self):
        with self.lock:
            return [request for request in self.requests()
                    if request['expiresAt'] > time.time()
                    and not (STATE / (request['id'] + '-result.json')).exists()
                    and not (STATE / (request['id'] + '-denied.json')).exists()]

    def response(self, request_id):
        request_id = str(uuid.UUID(request_id))
        with self.lock:
            for suffix, status in [('-denied.json', 'denied'), ('-result.json', 'approved')]:
                path = STATE / (request_id + suffix)
                if path.exists():
                    value = json.loads(path.read_text())
                    return dict(value, status=status)
            request = next((r for r in self.requests() if r['id'] == request_id), None)
            if request:
                return {'id': request_id, 'status': 'expired' if request['expiresAt'] <= time.time() else 'pending'}
            armed = STATE / 'armed.json'
            if armed.exists() and request_id in json.loads(armed.read_text()).get('ids', []):
                return {'id': request_id, 'status': 'pending'}
            return None

    def decide(self, data, deny=False):
        with self.lock:
            request = next((r for r in self.requests() if uuid.UUID(data['id']) == uuid.UUID(r['id'])), None)
            if request is None: raise ValueError('Request mismatch')
            data['id'] = request['id']
            if deny:
                if set(data) - {'id', 'reason'}: raise ValueError('Invalid denial fields')
                reason = data.get('reason', '')
                if not isinstance(reason, str) or len(reason.encode('utf-8')) > 4096:
                    raise ValueError('Invalid denial reason')
                if not reason.strip(): data.pop('reason', None)
            path = STATE / (request['id'] + ('-denied.json' if deny else '-result.json'))
            other = STATE / (request['id'] + ('-result.json' if deny else '-denied.json'))
            if other.exists(): raise ValueError('Already decided')
            if path.exists():
                if json.loads(path.read_text()) != data: raise ValueError('Conflicting result')
                return
            if time.time() >= request['expiresAt']: raise ValueError('Request expired')
            if not deny and request.get('kind') == 'simulated-secret':
                if set(data) != {'id', 'simulated', 'decision'} or data['simulated'] is not True or data['decision'] != 'approved':
                    raise ValueError('Expected simulated decision only')
            elif not deny:
                if set(data) != {'id', 'certificate', 'caPublicKey'}: raise ValueError('Invalid result')
                expected = (STATE / 'enrolled-ca.pub').read_text().strip()
                if data['caPublicKey'].strip() != expected: raise ValueError('CA differs from enrolled phone')
                if not data['certificate'].startswith('ssh-ed25519-cert-v01@openssh.com '): raise ValueError('Invalid certificate')
            atomic(path, data)


def handler(bridge):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def reply(self, code, value):
            data = json.dumps(value).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers(); self.wfile.write(data)
        def authenticated(self):
            if hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + bridge.config['token']): return True
            self.reply(401, {'error': 'unauthenticated'}); return False
        def do_GET(self):
            if not self.authenticated(): return
            if self.path == '/request': self.reply(200, bridge.pending())
            elif self.path.startswith('/responses/'):
                try:
                    response = bridge.response(self.path.removeprefix('/responses/'))
                    self.reply(200, response) if response else self.reply(404, {'error': 'not found'})
                except ValueError: self.reply(400, {'error': 'invalid request id'})
            elif self.path == '/health': self.reply(200, {'ok': True})
            else: self.reply(404, {'error': 'not found'})
        def do_POST(self):
            if not self.authenticated(): return
            self.connection.settimeout(10)
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 16384: raise ValueError('Invalid length')
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict): raise ValueError('Expected object')
                if self.path == '/device':
                    token = data.get('deviceToken')
                    if not isinstance(token, str) or not re.fullmatch('[a-f0-9]{64,256}', token): raise ValueError('Invalid token')
                    with bridge.lock: atomic(STATE / 'device.json', data)
                elif self.path in ['/result', '/deny', '/simulate']:
                    bridge.decide(data, deny=self.path == '/deny')
                else: self.reply(404, {'error': 'not found'}); return
                self.reply(200, {'ok': True})
            except (ValueError, KeyError, TypeError, OSError): self.reply(400, {'error': 'invalid or conflicting request'})
    return Handler


def send_push(token, request_id):
    def encode(value): return base64.urlsafe_b64encode(json.dumps(value, separators=(',', ':')).encode()).decode().rstrip('=')
    unsigned = encode({'alg': 'ES256', 'kid': os.environ['ROGERS_APNS_KEY_ID']}) + '.' + encode({'iss': os.environ['ROGERS_TEAM_ID'], 'iat': int(time.time())})
    signature = subprocess.run([str(e2e.ROOT / 'build/push/apns-sign'), os.environ['ROGERS_APNS_KEY_FILE']], input=unsigned, text=True, capture_output=True, check=True, timeout=10).stdout.strip()
    config = 'header = "authorization: bearer ' + unsigned + '.' + signature + '"\n'
    payload = json.dumps({'aps': {'alert': {'title': 'Roger', 'body': 'Open Roger to review an approval request.'}, 'sound': 'default'}, 'requestID': request_id})
    environment = os.environ.get('ROGERS_APNS_ENVIRONMENT', 'development')
    host = 'api.sandbox.push.apple.com' if environment == 'development' else 'api.push.apple.com'
    result = subprocess.run(['/usr/bin/curl', '--http2', '--silent', '--show-error', '--max-time', '20', '--config', '-',
        '--header', 'apns-topic: ' + os.environ['ROGERS_BUNDLE_ID'], '--header', 'apns-push-type: alert',
        '--header', 'apns-priority: 10', '--header', 'apns-collapse-id: ' + request_id,
        '--data-binary', payload, '--write-out', '\n%{http_code}', 'https://' + host + '/3/device/' + token],
        input=config, text=True, capture_output=True, check=True, timeout=25)
    body, code = result.stdout.rsplit('\n', 1)
    if code != '200': raise ValueError('APNs rejected push: HTTP ' + code + ' ' + body)


def watcher(bridge, stop):
    while not stop.wait(1):
        try:
            armed = STATE / 'armed.json'
            if armed.exists() and (STATE / 'device.json').exists():
                options = json.loads(armed.read_text())
                # Start the delay when registration is first available, so the user can lock the phone.
                if 'sendAt' not in options:
                    options['sendAt'] = time.time() + options['delay']; atomic(armed, options)
                if time.time() >= options['sendAt']:
                    with bridge.lock:
                        token = json.loads((STATE / 'device.json').read_text())['deviceToken']
                        for index in range(options.get('count', 1)):
                            request = {k: bridge.config[k] for k in ['leafPublicKey', 'principal', 'sourceAddress']}
                            request.update(id=options.get('ids', [])[index] if options.get('ids') else str(uuid.uuid4()), expiresAt=time.time() + 300,
                                           reason=f'Test SSH access to the disposable Docker host as spike. Request {index + 1} of {options.get("count", 1)}.')
                            request['account'] = options.get('account', 'spike')
                            request['principal'] = request['account'] + '@test'
                            if options.get('source_cidrs'): request['sourceAddress'] = options['source_cidrs']
                            request['kind'] = options.get('kind', 'ssh')
                            if request['kind'] == 'simulated-secret':
                                request.update(itemName='Demo API credential', vaultName='Rogers Demo',
                                               reason='Run an example deployment using the demo API credential. No real secret is accessed.')
                            atomic(STATE / (request['id'] + '-request.json'), request)
                            atomic(STATE / 'request.json', request)
                            send_push(token, request['id'])
                            atomic(STATE / 'push-receipt.json', {'id': request['id'], 'acceptedAt': time.time()})
                            print('APNs accepted certificate request: ' + request['id'], flush=True)
                        armed.unlink()
            for request in bridge.requests():
                result_path = STATE / (request['id'] + '-result.json')
                evidence = STATE / (request['id'] + '-evidence.json')
                if result_path.exists() and not evidence.exists():
                    result = json.loads(result_path.read_text())
                    if request.get('kind') == 'simulated-secret':
                        report = {'mode': 'simulated-secret', 'id': request['id'], 'decision': result['decision'],
                                  'no_secret_released': True, 'no_certificate_issued': True, 'time': time.time()}
                    else:
                        atomic(e2e.STATE / 'e2e-request.json', request)
                        report = e2e.verify(result, mode='push-phone')
                    atomic(evidence, report)
                    print('PASS: simulated secret approval received; no secret released.' if request.get('kind') == 'simulated-secret' else 'PASS: push-approved phone certificate authenticated to Docker SSH.', flush=True)
        except Exception as error:
            # Keep private subprocess arguments and tokens out of logs.
            detail = str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__
            print('Push bridge: ' + detail, flush=True)
            stop.wait(10)


def configure(base_url):
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    request = json.loads((e2e.STATE / 'e2e-request.json').read_text())
    previous = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
    token = previous.get('token') or secrets.token_urlsafe(32)
    policy = {key: previous[key] for key in ['allowedAccounts', 'allowedSourceCIDRs'] if key in previous}
    atomic(CONFIG, dict(baseURL=base_url, token=token, **policy, **{k: request[k] for k in ['leafPublicKey', 'principal', 'sourceAddress']}))
    ca_path = STATE / 'enrolled-ca.pub'
    if not ca_path.exists(): ca_path.write_text((e2e.STATE / 'sshd/ca.pub').read_text())
    print('Configured private push helper:', base_url)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['configure', 'serve', 'request', 'status', 'response', 'wait'])
    parser.add_argument('--base-url')
    parser.add_argument('--delay', type=int, default=20)
    parser.add_argument('--count', type=int, default=1)
    parser.add_argument('--account', default='spike')
    parser.add_argument('--source-cidrs')
    parser.add_argument('--kind', choices=['ssh', 'simulated-secret'], default='ssh')
    parser.add_argument('--request-id')
    parser.add_argument('--timeout', type=int, default=300)
    parser.add_argument('--port', type=int, default=8766)
    args = parser.parse_args()
    if args.command == 'configure': configure(args.base_url); return
    if args.command in ['response', 'wait']:
        if not args.request_id: parser.error('--request-id is required')
        deadline = time.monotonic() + max(0, args.timeout)
        while True:
            value = Bridge().response(args.request_id)
            if value is None: parser.error('Unknown request ID')
            if args.command == 'response' or value['status'] != 'pending' or time.monotonic() >= deadline:
                print(json.dumps(value, indent=2))
                if value['status'] == 'denied': raise SystemExit(2)
                if value['status'] in ['pending', 'expired']: raise SystemExit(3)
                return
            time.sleep(1)
    if args.command == 'request':
        if not re.fullmatch(r'[A-Za-z0-9_.][A-Za-z0-9_.-]{0,31}', args.account): parser.error('Invalid SSH account')
        if not 1 <= args.count <= 10: parser.error('count must be 1..10')
        if not 0 <= args.delay <= 300: parser.error('delay must be 0..300 seconds')
        ids = [str(uuid.uuid4()) for _ in range(args.count)]
        atomic(STATE / 'armed.json', {'ids': ids, 'delay': args.delay, 'count': args.count, 'kind': args.kind, 'account': args.account, 'source_cidrs': args.source_cidrs})
        print('Armed request IDs: ' + ', '.join(ids)); return
    if args.command == 'status':
        print(json.dumps({'deviceRegistered': (STATE / 'device.json').exists(), 'armed': (STATE / 'armed.json').exists(),
                          'pending': len(Bridge().pending()), 'evidence': [p.name for p in STATE.glob('*-evidence.json')]}, indent=2)); return
    bridge = Bridge(); stop = threading.Event()
    server = HTTPServer(('127.0.0.1', args.port), handler(bridge))
    thread = threading.Thread(target=watcher, args=(bridge, stop), daemon=True); thread.start()
    print(f'Rogers push bridge listening on 127.0.0.1:{args.port}', flush=True)
    try: server.serve_forever()
    finally: stop.set(); server.server_close(); thread.join(timeout=30)


if __name__ == '__main__': main()
