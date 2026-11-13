import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.request
import urllib.error
import uuid
from unittest.mock import patch
import push_bridge


class PushBridgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        folder = Path(self.temp.name)
        self.state = folder / 'state'; self.state.mkdir()
        self.config = folder / 'config.json'
        self.config.write_text(json.dumps({'token': 'test-only-token'}))
        self.patch_state = patch.object(push_bridge, 'STATE', self.state); self.patch_state.start()
        self.patch_config = patch.object(push_bridge, 'CONFIG', self.config); self.patch_config.start()
        self.addCleanup(self.patch_state.stop); self.addCleanup(self.patch_config.stop)
        self.id = str(uuid.uuid4())
        self.request = {'id': self.id, 'expiresAt': time.time() + 300}
        (self.state / 'request.json').write_text(json.dumps(self.request))
        (self.state / 'enrolled-ca.pub').write_text('test-ca\n')
        self.bridge = push_bridge.Bridge()
        self.result = {'id': self.id.upper(), 'caPublicKey': 'test-ca\n',
                       'certificate': 'ssh-ed25519-cert-v01@openssh.com test'}

    def test_uuid_case_and_idempotent_delivery(self):
        self.bridge.decide(dict(self.result))
        self.bridge.decide(dict(self.result))
        self.assertEqual(self.bridge.pending(), [])
        self.assertEqual(len(list(self.state.glob('*-result.json'))), 1)
        with self.assertRaises(ValueError):
            self.bridge.decide(dict(self.result, certificate='changed'))

    def test_wrong_ca_and_expired_request(self):
        with self.assertRaises(ValueError): self.bridge.decide(dict(self.result, caPublicKey='different-ca'))
        self.request['expiresAt'] = time.time() - 1
        (self.state / 'request.json').write_text(json.dumps(self.request))
        self.assertEqual(self.bridge.pending(), [])
        with self.assertRaises(ValueError): self.bridge.decide(dict(self.result))
        self.assertFalse(list(self.state.glob('*-result.json')))

    def test_denied_request_cannot_issue(self):
        self.bridge.decide({'id': self.id}, deny=True)
        with self.assertRaises(ValueError): self.bridge.decide(dict(self.result))
        self.assertEqual(self.bridge.pending(), [])

    def test_simulated_secret_never_accepts_certificate(self):
        self.request['kind'] = 'simulated-secret'
        (self.state / 'request.json').write_text(json.dumps(self.request))
        with self.assertRaises(ValueError): self.bridge.decide(dict(self.result))
        decision = {'id': self.id, 'simulated': True, 'decision': 'approved'}
        self.bridge.decide(dict(decision))
        self.bridge.decide(dict(decision))
        self.assertEqual(self.bridge.pending(), [])
        self.assertEqual(json.loads((self.state / (self.id + '-result.json')).read_text()), decision)

    def test_denial_reason_roundtrip_and_retry(self):
        reason = "Please use staging instead.\nNeeds review first — thanks."
        denial = {'id': self.id.upper(), 'reason': reason}
        self.bridge.decide(dict(denial), deny=True)
        self.bridge.decide(dict(denial), deny=True)
        self.assertEqual(self.bridge.response(self.id), {'id': self.id, 'status': 'denied', 'reason': reason})
        self.assertEqual(self.bridge.pending(), [])
        with self.assertRaises(ValueError): self.bridge.decide({'id': self.id, 'reason': 'different'}, deny=True)
        with self.assertRaises(ValueError): self.bridge.decide(dict(self.result))

    def test_optional_and_invalid_denial_reasons(self):
        for reason in [None, 42, "a" * 4097]:
            with self.assertRaises(ValueError): self.bridge.decide({'id': self.id, 'reason': reason}, deny=True)
        self.bridge.decide({'id': self.id, 'reason': '  \n'}, deny=True)
        self.assertEqual(self.bridge.response(self.id), {'id': self.id, 'status': 'denied'})

    def test_multiple_requests_complete_independently(self):
        other = dict(self.request, id=str(uuid.uuid4()))
        (self.state / (other['id'] + '-request.json')).write_text(json.dumps(other))
        self.assertEqual(len(self.bridge.pending()), 2)
        self.bridge.decide({'id': self.id}, deny=True)
        self.assertEqual([r['id'] for r in self.bridge.pending()], [other['id']])
        self.bridge.decide({'id': other['id']}, deny=True)
        self.assertEqual(self.bridge.pending(), [])

    def test_http_auth_body_limit_and_registration(self):
        server = push_bridge.HTTPServer(('127.0.0.1', 0), push_bridge.handler(self.bridge))
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(lambda: (server.shutdown(), thread.join()))
        url = 'http://127.0.0.1:' + str(server.server_port)
        with self.assertRaises(urllib.error.HTTPError) as ctx: urllib.request.urlopen(url + '/request')
        self.assertEqual(ctx.exception.code, 401)
        ctx.exception.close()
        headers = {'Authorization': 'Bearer test-only-token'}
        req = urllib.request.Request(url + '/request', headers=headers)
        with urllib.request.urlopen(req) as response: self.assertEqual(json.load(response)[0]['id'], self.id)
        bad = urllib.request.Request(url + '/device', data=b'x' * 16385, headers=headers)
        with self.assertRaises(urllib.error.HTTPError) as ctx: urllib.request.urlopen(bad)
        self.assertEqual(ctx.exception.code, 400)
        ctx.exception.close()
        registration = urllib.request.Request(url + '/device', data=json.dumps({'deviceToken': 'ab' * 32}).encode(), headers=headers)
        with urllib.request.urlopen(registration) as response: self.assertEqual(response.status, 200)
        self.assertTrue((self.state / 'device.json').exists())
        note = "Use the staging account, please."
        denial = urllib.request.Request(url + '/deny', data=json.dumps({'id': self.id, 'reason': note}).encode(), headers=headers)
        with urllib.request.urlopen(denial) as response: self.assertEqual(response.status, 200)
        result_request = urllib.request.Request(url + '/responses/' + self.id, headers=headers)
        with urllib.request.urlopen(result_request) as response:
            self.assertEqual(json.load(response), {'id': self.id, 'status': 'denied', 'reason': note})



if __name__ == '__main__': unittest.main()
